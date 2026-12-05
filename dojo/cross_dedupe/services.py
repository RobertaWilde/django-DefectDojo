"""
Business logic for cross-scan fingerprint deduplication and status merge.

This layer is the only place that touches the ORM for the cross-dedupe
ledger. UI views and the API ViewSets call these functions; the pure clustering
and merge rules live in :mod:`dojo.cross_dedupe.engine` and fingerprint
construction in :mod:`dojo.cross_dedupe.fingerprint`.

The flow is:

1. Build a stable :class:`~dojo.cross_dedupe.fingerprint.FingerprintResult`
   and an :class:`~dojo.cross_dedupe.engine.Occurrence` per ``Finding``.
2. Plan clusters with :func:`dojo.cross_dedupe.engine.plan_clusters` (O(n)
   grouping, chronological merge, conflict detection).
3. Upsert the ledger tables (``Fingerprint``, ``FingerprintFinding``,
   ``FingerprintStatusHistory``, ``MergeConflict``) idempotently.
4. Apply the decided merged severity/status to the canonical (earliest)
   ``Finding`` so the existing DefectDojo models reflect the merge.

The subsystem is additive: it never rewrites the legacy ``hash_code``/
``duplicate_finding`` dedup state.
"""

from __future__ import annotations

import hashlib
import logging
import time
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

from django.db import transaction
from django.utils import timezone

from dojo.cross_dedupe.engine import (
    EVENT_CONFLICT_DETECTED,
    EVENT_CONFLICT_RESOLVED,
    OPEN_STATUSES,
    STATUS_FALSE_POSITIVE,
    STATUS_MITIGATED,
    STATUS_OPEN,
    STATUS_UNKNOWN,
    STATUS_VERIFIED,
    Occurrence,
    PlanResult,
    canonical_severity,
    coerce_status,
    group_by_fingerprint,
    plan_clusters,
)
from dojo.cross_dedupe.fingerprint import FINGERPRINT_ALGORITHM_VERSION, compute_fingerprint
from dojo.cross_dedupe.models import (
    Fingerprint,
    FingerprintFinding,
    FingerprintStatusHistory,
    MergeConflict,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

#: Statuses the merge layer is allowed to write back to a canonical Finding.
MERGEABLE_STATUSES = frozenset({
    STATUS_OPEN,
    STATUS_VERIFIED,
    STATUS_MITIGATED,
    STATUS_FALSE_POSITIVE,
})

logger = logging.getLogger(__name__)

SEVERITY_POLICY_MAX = "max"
STATUS_POLICY_LATEST = "latest"


def _uid(*parts: Any) -> str:
    """Deterministic 64-char idempotency key from stable parts."""
    raw = "\x1f".join(str(part) for part in parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _as_datetime(value: Any) -> datetime | None:
    """Coerce date/datetime/None to a timezone-aware datetime when possible."""
    if value is None or (isinstance(value, str) and not value):
        return None
    if isinstance(value, datetime):
        return value if timezone.is_aware(value) else timezone.make_aware(value)
    if isinstance(value, date):
        return timezone.make_aware(datetime.combine(value, datetime.min.time()))
    return None


def normalize_finding_status(finding: Any) -> str:
    """Map a DefectDojo ``Finding``'s boolean state to a normalized status."""
    if getattr(finding, "false_p", False):
        return STATUS_FALSE_POSITIVE
    if getattr(finding, "is_mitigated", False) or getattr(finding, "mitigated", None):
        return STATUS_MITIGATED
    if getattr(finding, "duplicate", False):
        return "duplicate"
    if getattr(finding, "verified", False) and getattr(finding, "active", False):
        return STATUS_VERIFIED
    if getattr(finding, "active", False):
        return STATUS_OPEN
    return STATUS_UNKNOWN


def finding_scan_time(finding: Any) -> datetime | date | None:
    """Best available timestamp for the scan that produced the finding."""
    test = getattr(finding, "test", None)
    if test is not None:
        for attr in ("target_end", "target_start", "created"):
            value = getattr(test, attr, None)
            if value:
                return value
    return getattr(finding, "date", None) or getattr(finding, "created", None)


def fingerprint_for_finding(
    finding: Any,
    *,
    scope_product: bool = True,
    explicit: str | None = None,
) -> Any:
    """Build the stable :class:`FingerprintResult` for a DefectDojo Finding."""
    scope = "global"
    if scope_product:
        try:
            product_id = finding.test.engagement.product_id
            if product_id:
                scope = f"product:{product_id}"
        except (AttributeError, KeyError):
            scope = "global"

    endpoint_kwargs: dict[str, Any] = {}
    endpoints = getattr(finding, "endpoints", None)
    if endpoints is not None:
        try:
            endpoint = endpoints.all()[:1]
            if endpoint:
                ep = endpoint[0]
                endpoint_kwargs = {
                    "protocol": getattr(ep, "protocol", None),
                    "host": getattr(ep, "host", None),
                    "port": getattr(ep, "port", None),
                    "path": getattr(ep, "path", None),
                }
        except Exception:
            logger.debug("could not read endpoints for finding %s", getattr(finding, "id", "?"), exc_info=True)

    return compute_fingerprint(
        title=getattr(finding, "title", None),
        cwe=getattr(finding, "cwe", None),
        scope=scope,
        file_path=getattr(finding, "file_path", None),
        component_name=getattr(finding, "component_name", None),
        component_version=getattr(finding, "component_version", None),
        explicit=explicit,
        **endpoint_kwargs,
    )


def occurrence_from_finding(finding: Any, fingerprint_result: Any | None = None) -> Occurrence:
    """Build the engine :class:`Occurrence` for one Finding row."""
    fp_result = fingerprint_result or fingerprint_for_finding(finding)
    test = getattr(finding, "test", None)
    scan_name = ""
    scan_id = getattr(finding, "test_id", None)
    if test is not None:
        scan_id = getattr(test, "id", scan_id)
        test_type = getattr(test, "test_type", None)
        scan_name = getattr(test_type, "name", "") or getattr(test, "title", "") or ""

    manual = bool(getattr(finding, "is_mitigated", False) and getattr(finding, "mitigated_by_id", None))
    return Occurrence(
        finding_id=getattr(finding, "id", None),
        key=fp_result.key,
        scan_id=scan_id,
        scan_name=scan_name or "",
        scan_time=finding_scan_time(finding),
        severity=getattr(finding, "severity", None),
        status=normalize_finding_status(finding),
        manual=manual,
        actor_id=getattr(finding, "mitigated_by_id", None) if manual else None,
        status_time=getattr(finding, "mitigated", None),
        title=getattr(finding, "title", "") or "",
        scope=fp_result.components.get("scope", "global"),
    )


@dataclass
class ReconcileReport:

    """Outcome of a reconciliation run."""

    total_findings: int = 0
    fingerprinted: int = 0
    unfingerprinted: int = 0
    clusters: int = 0
    conflicts_detected: int = 0
    conflicts_auto_resolved: int = 0
    conflicts_open: int = 0
    reappeared_clusters: int = 0
    canonical_updates: int = 0
    elapsed_seconds: float = 0.0
    severity_policy: str = SEVERITY_POLICY_MAX
    status_policy: str = STATUS_POLICY_LATEST
    cluster_keys: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def build_plan_for_findings(
    findings: Iterable[Any],
    *,
    severity_policy: str = SEVERITY_POLICY_MAX,
    status_policy: str = STATUS_POLICY_LATEST,
    fingerprint_overrides: Mapping[int, str] | None = None,
) -> tuple[PlanResult, dict[int, Any], dict[str, Any]]:
    """
    Compute the merge plan for Finding instances without touching the DB.

    Returns ``(plan, findings_by_id, fingerprint_results_by_key)``.
    ``fingerprint_overrides`` maps finding id -> explicit fingerprint string
    (useful for callers that already have a scanner-provided identity).
    """
    findings_by_id: dict[int, Any] = {}
    occurrences: list[Occurrence] = []
    fp_results_by_key: dict[str, Any] = {}

    for finding in findings:
        findings_by_id[finding.id] = finding
        override = None
        if fingerprint_overrides and finding.id in fingerprint_overrides:
            override = fingerprint_overrides[finding.id]
        fp_result = fingerprint_for_finding(finding, explicit=override)
        if fp_result.key:
            fp_results_by_key.setdefault(fp_result.key, fp_result)
        occurrences.append(occurrence_from_finding(finding, fp_result))

    plan = plan_clusters(
        occurrences,
        severity_policy=severity_policy,
        status_policy=status_policy,
    )
    return plan, findings_by_id, fp_results_by_key


def _apply_status_to_finding(finding: Any, target_status: str, user: Any = None) -> None:
    """
    Mutate a Finding's status fields to the merged normalized status.

    The Finding ``pre_save`` signal (``update_finding_status``) performs the
    canonical bookkeeping on ``save()``; this only sets the target state.
    """
    now = timezone.now()
    if target_status in OPEN_STATUSES:
        finding.active = True
        finding.verified = target_status == STATUS_VERIFIED
        finding.false_p = False
        finding.out_of_scope = False
        finding.is_mitigated = False
        finding.mitigated = None
        finding.mitigated_by = None
    elif target_status == STATUS_MITIGATED:
        finding.active = False
        finding.verified = False
        finding.false_p = False
        finding.is_mitigated = True
        if not finding.mitigated:
            finding.mitigated = now
        if user is not None and not getattr(finding, "mitigated_by_id", None):
            finding.mitigated_by = user
    elif target_status == STATUS_FALSE_POSITIVE:
        finding.false_p = True
        finding.active = False
        finding.verified = False
        finding.is_mitigated = True
        finding.mitigated = finding.mitigated or now
        if user is not None and not getattr(finding, "mitigated_by_id", None):
            finding.mitigated_by = user
    # STATUS_DUPLICATE / UNKNOWN: the legacy dedup subsystem owns duplicate
    # flags; leave the canonical finding untouched.


def apply_cluster_to_finding(cluster: Any, finding: Any, user: Any = None) -> bool:
    """
    Apply a cluster's merged severity/status to its canonical Finding.

    Returns ``True`` when the Finding was saved (state changed).
    """
    if finding is None:
        return False
    changed = False
    if cluster.merged_severity and getattr(finding, "severity", None) != cluster.merged_severity:
        finding.severity = cluster.merged_severity
        changed = True

    current_status = normalize_finding_status(finding)
    target_status = cluster.merged_status
    status_applicable = target_status in MERGEABLE_STATUSES
    if status_applicable and current_status != target_status:
        _apply_status_to_finding(finding, target_status, user)
        changed = True

    if changed:
        finding.save()
        logger.info(
            "cross-dedupe merged cluster %s onto canonical finding %s "
            "(severity=%s status=%s)",
            cluster.key[:12],
            finding.id,
            cluster.merged_severity,
            cluster.merged_status,
        )
    return changed


def _persist_plan(
    plan: PlanResult,
    findings_by_id: Mapping[int, Any],
    fp_results_by_key: Mapping[str, Any],
    *,
    user: Any = None,
    apply_state: bool,
) -> ReconcileReport:
    report = ReconcileReport(
        total_findings=plan.total,
        fingerprinted=plan.fingerprinted,
        unfingerprinted=len(plan.unfingerprinted),
        clusters=plan.cluster_count,
        reappeared_clusters=plan.reappeared_count,
    )

    with transaction.atomic():
        # 1) Fingerprint rows (bulk insert missing, then map key -> row).
        keys = [cluster.key for cluster in plan.clusters]
        existing_keys = set(
            Fingerprint.objects.filter(key__in=keys).values_list("key", flat=True),
        ) if keys else set()
        new_fingerprints = []
        for cluster in plan.clusters:
            if cluster.key in existing_keys:
                continue
            fp_result = fp_results_by_key.get(cluster.key)
            new_fingerprints.append(
                Fingerprint(
                    key=cluster.key,
                    algorithm_version=FINGERPRINT_ALGORITHM_VERSION,
                    scope=cluster.scope,
                    source=getattr(fp_result, "source", "computed") or "computed",
                    canonical=getattr(fp_result, "canonical", "") or "",
                    components=getattr(fp_result, "components", {}) or {},
                ),
            )
        if new_fingerprints:
            Fingerprint.objects.bulk_create(new_fingerprints, ignore_conflicts=True)
        fingerprint_by_key: dict[str, Fingerprint] = {
            fp.key: fp for fp in Fingerprint.objects.filter(key__in=keys)
        }

        # 2) Observation (fingerprint-finding-scan) rows, idempotent per finding.
        observation_rows: list[FingerprintFinding] = []
        all_occurrences = [occ for cluster in plan.clusters for occ in cluster.occurrences]
        all_occurrences.extend(plan.unfingerprinted)
        for occ in all_occurrences:
            finding = findings_by_id.get(occ.finding_id)
            scan_id = occ.scan_id or getattr(finding, "test_id", None)
            if finding is None or not scan_id:
                # Persistence is best-effort for records without resolvable ORM rows.
                continue
            fingerprint = fingerprint_by_key.get(occ.key) if occ.key else None
            observation_rows.append(
                FingerprintFinding(
                    fingerprint=fingerprint,
                    finding_id=occ.finding_id,
                    scan_id=scan_id,
                    fingerprint_key=occ.key or "",
                    scan_name=occ.scan_name or "",
                    scan_time=_as_datetime(occ.scan_time),
                    status=occ.status if occ.status in dict(FingerprintFinding.STATUS_CHOICES) else STATUS_UNKNOWN,
                    severity=occ.severity or "",
                    is_manual=occ.manual,
                    actor_id=occ.actor_id,
                ),
            )
        if observation_rows:
            FingerprintFinding.objects.bulk_create(observation_rows, ignore_conflicts=True)

        # Map finding id -> observation for history linking (best effort).
        observation_by_finding: dict[int, FingerprintFinding] = {
            row.finding_id: row
            for row in FingerprintFinding.objects.filter(
                finding_id__in=[row.finding_id for row in observation_rows],
            )
        }

        # 3) Status history transitions (deterministic uids => idempotent).
        history_rows: list[FingerprintStatusHistory] = []
        for cluster in plan.clusters:
            fingerprint = fingerprint_by_key.get(cluster.key)
            if fingerprint is None:
                continue
            # One append-only observed snapshot per scan occurrence, so the
            # history table records every scan's reported state in time order
            # even when the merged state does not change.
            for occ in cluster.occurrences:
                snapshot_at = _as_datetime(occ.scan_time) or timezone.now()
                history_rows.append(
                    FingerprintStatusHistory(
                        fingerprint=fingerprint,
                        observation=observation_by_finding.get(occ.finding_id),
                        finding_id=occ.finding_id,
                        scan_id=occ.scan_id,
                        event_uid=_uid(
                            "snapshot", cluster.key, occ.finding_id,
                            snapshot_at.isoformat(), occ.status,
                        ),
                        event_type="observed",
                        to_status=occ.status or "",
                        source="scan",
                        actor_id=occ.actor_id,
                        occurred_at=snapshot_at,
                        detail={"scan_name": occ.scan_name, "severity": occ.severity or ""},
                    ),
                )
            for transition in cluster.transitions:
                if transition.event_type == "observed":
                    # The initial observation is already persisted as a
                    # per-occurrence snapshot above.
                    continue
                occurred_at = _as_datetime(transition.at) or timezone.now()
                uid = _uid(
                    "transition",
                    cluster.key,
                    transition.event_type,
                    transition.finding_id,
                    occurred_at.isoformat(),
                    transition.from_status,
                    transition.to_status,
                )
                history_rows.append(
                    FingerprintStatusHistory(
                        fingerprint=fingerprint,
                        observation=observation_by_finding.get(transition.finding_id),
                        finding_id=transition.finding_id,
                        scan_id=transition.scan_id,
                        event_uid=uid,
                        event_type=transition.event_type,
                        from_status=transition.from_status or "",
                        to_status=transition.to_status or "",
                        source=transition.source,
                        actor_id=transition.actor_id,
                        occurred_at=occurred_at,
                        detail=transition.detail or {},
                    ),
                )

            # Conflict rows + conflict-detected history.
            for conflict in cluster.conflicts:
                uid = _uid("conflict", cluster.key, conflict.kind, ",".join(conflict.values))
                existing = MergeConflict.objects.filter(uid=uid).first()
                if existing is not None:
                    report.conflicts_detected += 1
                    if existing.status == MergeConflict.STATUS_AUTO_RESOLVED:
                        report.conflicts_auto_resolved += 1
                    elif existing.status == MergeConflict.STATUS_OPEN:
                        report.conflicts_open += 1
                    continue
                is_open = conflict.needs_adjudication or not conflict.resolution
                MergeConflict.objects.create(
                    uid=uid,
                    fingerprint=fingerprint,
                    kind=conflict.kind,
                    status=MergeConflict.STATUS_OPEN if is_open else MergeConflict.STATUS_AUTO_RESOLVED,
                    policy=conflict.policy,
                    payload=conflict.to_payload(),
                    resolution=conflict.resolution or "",
                    canonical_finding_id=cluster.canonical.finding_id,
                )
                report.conflicts_detected += 1
                if is_open:
                    report.conflicts_open += 1
                else:
                    report.conflicts_auto_resolved += 1
                history_rows.append(
                    FingerprintStatusHistory(
                        fingerprint=fingerprint,
                        event_uid=_uid("conflict-detected", uid),
                        event_type=EVENT_CONFLICT_DETECTED,
                        to_status=cluster.merged_status or "",
                        source="merge",
                        occurred_at=timezone.now(),
                        detail={"conflict_uid": uid, **conflict.to_payload()},
                    ),
                )

            report.cluster_keys.append(cluster.key)

        if history_rows:
            FingerprintStatusHistory.objects.bulk_create(history_rows, ignore_conflicts=True)

        # 4) Apply merged state to canonical findings.
        if apply_state:
            for cluster in plan.clusters:
                finding = findings_by_id.get(cluster.canonical.finding_id)
                if finding is None:
                    continue
                if apply_cluster_to_finding(cluster, finding, user):
                    report.canonical_updates += 1
                    fingerprint = fingerprint_by_key.get(cluster.key)
                    if fingerprint is not None:
                        FingerprintStatusHistory.objects.get_or_create(
                            event_uid=_uid(
                                "merged-applied",
                                cluster.key,
                                cluster.canonical.finding_id,
                                cluster.merged_severity or "",
                                cluster.merged_status,
                            ),
                            defaults={
                                "fingerprint": fingerprint,
                                "finding_id": cluster.canonical.finding_id,
                                "scan_id": cluster.canonical.scan_id,
                                "event_type": "merged",
                                "to_status": cluster.merged_status or "",
                                "source": "merge",
                                "actor": user if getattr(user, "id", None) else None,
                                "occurred_at": timezone.now(),
                                "detail": {
                                    "severity": cluster.merged_severity,
                                    "canonical_finding_id": cluster.canonical.finding_id,
                                    "reappeared": cluster.reappeared,
                                },
                            },
                        )

    return report


def reconcile_findings(
    findings: Iterable[Any],
    *,
    user: Any = None,
    severity_policy: str = SEVERITY_POLICY_MAX,
    status_policy: str = STATUS_POLICY_LATEST,
    persist: bool = True,
    apply_state: bool = True,
    fingerprint_overrides: Mapping[int, str] | None = None,
) -> ReconcileReport | PlanResult:
    """
    Deduplicate and merge a set of DefectDojo Findings.

    With ``persist=True`` (default) the ledger tables are upserted, conflicts
    are recorded and the merged state is applied to canonical findings; the
    returned :class:`ReconcileReport` summarizes the run. With
    ``persist=False`` only the pure :class:`PlanResult` is returned (useful
    for dry runs and benchmarks).
    """
    started = time.perf_counter()
    findings_list = list(findings)
    plan, findings_by_id, fp_results = build_plan_for_findings(
        findings_list,
        severity_policy=severity_policy,
        status_policy=status_policy,
        fingerprint_overrides=fingerprint_overrides,
    )
    if not persist:
        return plan
    report = _persist_plan(
        plan,
        findings_by_id,
        fp_results,
        user=user,
        apply_state=apply_state,
    )
    report.severity_policy = severity_policy
    report.status_policy = status_policy
    report.elapsed_seconds = time.perf_counter() - started
    return report


def reconcile_finding_ids(
    finding_ids: Iterable[int],
    *,
    user: Any = None,
    severity_policy: str = SEVERITY_POLICY_MAX,
    status_policy: str = STATUS_POLICY_LATEST,
    apply_state: bool = True,
) -> ReconcileReport:
    """Convenience entry point used by the API and management command."""
    from dojo.models import Finding  # noqa: PLC0415 -- lazy import, avoids module load cycle

    findings = Finding.objects.select_related(
        "test",
        "test__test_type",
        "test__engagement",
        "test__engagement__product",
        "mitigated_by",
    ).filter(id__in=list(finding_ids))
    return reconcile_findings(
        findings,
        user=user,
        severity_policy=severity_policy,
        status_policy=status_policy,
        apply_state=apply_state,
    )


def resolve_conflict(
    conflict: MergeConflict,
    *,
    resolution: str,
    user: Any = None,
    note: str = "",
) -> MergeConflict:
    """
    Adjudicate a :class:`MergeConflict`.

    Supported resolution strings:

    * ``severity:<Critical|High|Medium|Low|Info>`` -- set the canonical
      finding's severity;
    * ``status:<open|verified|mitigated|false_positive>`` -- apply the status
      to the canonical finding;
    * ``canonical:<finding_id>`` -- choose a different representative finding
      for the cluster (recorded on the conflict);
    * ``dismiss`` -- close the conflict without changing findings.
    """
    resolution = (resolution or "").strip()
    if not resolution:
        message = "resolution must be one of severity:<level>, status:<code>, canonical:<id>, dismiss"
        raise ValueError(message)

    now = timezone.now()
    applied_detail: dict[str, Any] = {"resolution": resolution}

    if resolution == "dismiss":
        conflict.status = MergeConflict.STATUS_DISMISSED
    elif resolution.startswith("severity:"):
        label = canonical_severity(resolution.split(":", 1)[1])
        if label is None:
            message = f"unknown severity in resolution: {resolution!r}"
            raise ValueError(message)
        conflict.resolution = f"severity:{label}"
        if conflict.canonical_finding_id:
            from dojo.models import Finding  # noqa: PLC0415

            finding = Finding.objects.filter(id=conflict.canonical_finding_id).first()
            if finding is not None and finding.severity != label:
                finding.severity = label
                finding.save()
                applied_detail["applied_to_finding"] = finding.id
        conflict.status = MergeConflict.STATUS_RESOLVED
    elif resolution.startswith("status:"):
        target = coerce_status(resolution.split(":", 1)[1])
        if target not in MERGEABLE_STATUSES:
            message = f"unsupported status resolution: {resolution!r}"
            raise ValueError(message)
        conflict.resolution = f"status:{target}"
        if conflict.canonical_finding_id:
            from dojo.models import Finding  # noqa: PLC0415

            finding = Finding.objects.filter(id=conflict.canonical_finding_id).first()
            if finding is not None:
                _apply_status_to_finding(finding, target, user)
                finding.save()
                applied_detail["applied_to_finding"] = finding.id
        conflict.status = MergeConflict.STATUS_RESOLVED
    elif resolution.startswith("canonical:"):
        try:
            canonical_id = int(resolution.split(":", 1)[1])
        except ValueError as exc:
            message = f"canonical resolution needs a numeric finding id: {resolution!r}"
            raise ValueError(message) from exc
        from dojo.models import Finding  # noqa: PLC0415

        if not Finding.objects.filter(id=canonical_id).exists():
            message = f"finding {canonical_id} does not exist"
            raise ValueError(message)
        conflict.canonical_finding_id = canonical_id
        conflict.resolution = f"canonical:{canonical_id}"
        conflict.status = MergeConflict.STATUS_RESOLVED
    else:
        message = (
            "resolution must be 'severity:<level>', 'status:<code>', "
            "'canonical:<finding_id>' or 'dismiss'"
        )
        raise ValueError(message)

    conflict.resolved_by = user if getattr(user, "id", None) else None
    conflict.resolved_at = now
    if note:
        conflict.note = note
    conflict.save(update_fields=[
        "status", "resolution", "canonical_finding", "resolved_by", "resolved_at", "note", "updated",
    ])

    FingerprintStatusHistory.objects.get_or_create(
        event_uid=_uid(EVENT_CONFLICT_RESOLVED, conflict.uid, conflict.resolution),
        defaults={
            "fingerprint": conflict.fingerprint,
            "event_type": EVENT_CONFLICT_RESOLVED,
            "to_status": conflict.resolution,
            "source": "adjudication",
            "actor": conflict.resolved_by,
            "occurred_at": now,
            "detail": {**conflict.payload, **applied_detail, "note": note},
        },
    )
    return conflict


def resolve_conflict_by_id(conflict_id: int, **kwargs: Any) -> MergeConflict:
    conflict = MergeConflict.objects.get(id=conflict_id)
    return resolve_conflict(conflict, **kwargs)


def cluster_timeline(fingerprint_key: str) -> list[FingerprintStatusHistory]:
    return list(
        FingerprintStatusHistory.objects.filter(fingerprint__key=fingerprint_key)
        .select_related("actor", "finding", "scan")
        .order_by("occurred_at", "id"),
    )


def cluster_detail(fingerprint_key: str) -> dict[str, Any] | None:
    fingerprint = Fingerprint.objects.filter(key=fingerprint_key).first()
    if fingerprint is None:
        return None
    return {
        "fingerprint": {
            "key": fingerprint.key,
            "algorithm_version": fingerprint.algorithm_version,
            "scope": fingerprint.scope,
            "source": fingerprint.source,
            "canonical": fingerprint.canonical,
            "components": fingerprint.components,
        },
        "observations": [
            {
                "finding_id": obs.finding_id,
                "scan_id": obs.scan_id,
                "scan_name": obs.scan_name,
                "scan_time": obs.scan_time,
                "status": obs.status,
                "severity": obs.severity,
                "is_manual": obs.is_manual,
                "actor_id": obs.actor_id,
            }
            for obs in fingerprint.observations.order_by("scan_time", "finding_id")
        ],
        "history": [
            {
                "event_type": event.event_type,
                "from_status": event.from_status,
                "to_status": event.to_status,
                "source": event.source,
                "occurred_at": event.occurred_at,
                "finding_id": event.finding_id,
                "actor_id": event.actor_id,
                "detail": event.detail,
            }
            for event in cluster_timeline(fingerprint_key)
        ],
        "conflicts": [
            {
                "id": conflict.id,
                "kind": conflict.kind,
                "status": conflict.status,
                "policy": conflict.policy,
                "resolution": conflict.resolution,
                "payload": conflict.payload,
                "resolved_by_id": conflict.resolved_by_id,
                "resolved_at": conflict.resolved_at,
                "note": conflict.note,
            }
            for conflict in fingerprint.conflicts.order_by("created")
        ],
    }


def benchmark_dedupe(record_count: int = 100_000) -> dict[str, float | int]:
    """
    Run the pure dedup hot path on synthetic records and return timings.

    Used by the management command and the performance gate test. The measured
    numbers cover, respectively, the O(n) fingerprint grouping primitive (the
    actual dedup match), full cluster merge planning, and the end-to-end
    fingerprint construction + planning over finding-like objects.
    """
    # Worst-ish case for grouping: mostly unique fingerprints, a few clusters.
    occurrences: list[Occurrence] = []
    for index in range(record_count):
        key = f"fp-{index:06d}" if index % 17 else f"fp-cluster-{index % 5000:04d}"
        occurrences.append(
            Occurrence(
                finding_id=index + 1,
                key=key,
                scan_id=(index % 3) + 1,
                scan_time=timezone.now() - timedelta(days=index % 30),
                severity=("Critical", "High", "Medium", "Low", "Info")[index % 5],
                status=STATUS_OPEN,
            ),
        )

    started = time.perf_counter()
    groups, unfingerprinted, _total = group_by_fingerprint(occurrences)
    grouping_seconds = time.perf_counter() - started

    started = time.perf_counter()
    result = plan_clusters(occurrences)
    plan_seconds = time.perf_counter() - started

    findings = [
        SimpleNamespace(
            id=index + 1,
            title=f"Vulnerability {index}",
            cwe=89 + (index % 20),
            file_path=f"src/module_{index % 500}.py",
            component_name=None,
            component_version=None,
            severity="High",
            test=SimpleNamespace(
                id=(index % 3) + 1,
                title=f"Scan {(index % 3) + 1}",
                target_end=timezone.now() - timedelta(days=index % 30),
                test_type=SimpleNamespace(name="ZAP"),
                engagement=SimpleNamespace(product_id=7),
            ),
            endpoints=None,
        )
        for index in range(record_count)
    ]
    started = time.perf_counter()
    full_plan, _, _ = build_plan_for_findings(findings)
    fingerprint_and_plan_seconds = time.perf_counter() - started

    return {
        "record_count": record_count,
        "groups": len(groups),
        "unfingerprinted": len(unfingerprinted),
        "grouping_seconds": round(grouping_seconds, 4),
        "clusters": result.cluster_count,
        "plan_seconds": round(plan_seconds, 4),
        "conflicts": result.conflict_count,
        "fingerprint_and_plan_seconds": round(fingerprint_and_plan_seconds, 4),
        "full_path_clusters": full_plan.cluster_count,
    }

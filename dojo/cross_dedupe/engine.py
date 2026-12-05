"""
Pure cross-scan clustering, chronological status merge and conflict policy.

This module has **no Django/ORM dependency** so the hot deduplication path can
be benchmarked and unit-tested with 100k findings in well under a second. The
Django layer (:mod:`dojo.cross_dedupe.services`) turns :class:`Occurrence`
records built from ``Finding`` rows into persisted ledger tables and applies the
decided merged state back to the canonical finding.

Merge model
-----------
* Findings are grouped by their stable fingerprint ``key`` (empty keys are
  never grouped -- an empty fingerprint means "identity unknown", not "all
  unknown findings are the same vulnerability").
* Inside a cluster occurrences are ordered chronologically by scan time
  (``scan_time``) with the finding id as a deterministic tie-break. The earliest
  occurrence is the canonical/original finding.
* Severity and status disagreements become explicit :class:`Conflict` objects
  with a deterministic policy resolution (``max`` severity is the safe
  default; chronological latest status wins) or stay open for manual
  adjudication (``ask``).
* A manual close followed by a later open scan observation is detected as
  ``reappeared`` and produces a ``reopened`` transition; the manual-close event
  is retained in the timeline instead of being overwritten.
"""

from __future__ import annotations

import calendar
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime
from operator import itemgetter
from typing import Any

try:  # pragma: no cover - normal package import under Django
    from dojo.cross_dedupe.fingerprint import fingerprint_from_mapping
except ImportError:  # pragma: no cover - standalone file loading (scripts/cross_dedupe_selftest.py)
    from fingerprint import fingerprint_from_mapping  # type: ignore[no-redef]

# ---------------------------------------------------------------------------
# Status vocabulary (normalized, storage-independent)
# ---------------------------------------------------------------------------

STATUS_OPEN = "open"
STATUS_VERIFIED = "verified"
STATUS_MITIGATED = "mitigated"
STATUS_FALSE_POSITIVE = "false_positive"
STATUS_DUPLICATE = "duplicate"
STATUS_UNKNOWN = "unknown"

#: Statuses that represent a still-active vulnerability.
OPEN_STATUSES = frozenset({STATUS_OPEN, STATUS_VERIFIED})
#: Statuses that represent a closed/resolved vulnerability.
CLOSED_STATUSES = frozenset({
    STATUS_MITIGATED,
    STATUS_FALSE_POSITIVE,
    STATUS_DUPLICATE,
})

_STATUS_ALIASES = {
    "active": STATUS_OPEN,
    "open": STATUS_OPEN,
    "new": STATUS_OPEN,
    "confirmed": STATUS_OPEN,
    "verified": STATUS_VERIFIED,
    "mitigated": STATUS_MITIGATED,
    "mitigation": STATUS_MITIGATED,
    "closed": STATUS_MITIGATED,
    "resolved": STATUS_MITIGATED,
    "fixed": STATUS_MITIGATED,
    "remediated": STATUS_MITIGATED,
    "false positive": STATUS_FALSE_POSITIVE,
    "false-positive": STATUS_FALSE_POSITIVE,
    "false_positive": STATUS_FALSE_POSITIVE,
    "fp": STATUS_FALSE_POSITIVE,
    "duplicate": STATUS_DUPLICATE,
    "dupe": STATUS_DUPLICATE,
}

# ---------------------------------------------------------------------------
# Severity vocabulary
# ---------------------------------------------------------------------------

#: Rank where higher means more severe. DefectDojo's internal numerical
#: severity uses the inverse (Critical=0); this rank is for merge policy only.
SEVERITY_RANK = {
    "Critical": 5,
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Info": 1,
}
SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Info")

SEVERITY_POLICY_MAX = "max"
SEVERITY_POLICY_MIN = "min"
SEVERITY_POLICY_EARLIEST = "earliest"
SEVERITY_POLICY_LATEST = "latest"
SEVERITY_POLICY_ASK = "ask"
SEVERITY_POLICIES = frozenset({
    SEVERITY_POLICY_MAX,
    SEVERITY_POLICY_MIN,
    SEVERITY_POLICY_EARLIEST,
    SEVERITY_POLICY_LATEST,
    SEVERITY_POLICY_ASK,
})

STATUS_POLICY_LATEST = "latest"
STATUS_POLICY_EARLIEST = "earliest"
STATUS_POLICY_MANUAL = "manual"
STATUS_POLICY_ASK = "ask"
STATUS_POLICIES = frozenset({
    STATUS_POLICY_LATEST,
    STATUS_POLICY_EARLIEST,
    STATUS_POLICY_MANUAL,
    STATUS_POLICY_ASK,
})

CONFLICT_KIND_SEVERITY = "severity"
CONFLICT_KIND_STATUS = "status"

EVENT_OBSERVED = "observed"
EVENT_STATUS_CHANGED = "status_changed"
EVENT_MANUAL_CLOSE = "manual_close"
EVENT_MANUAL_STATUS = "manual_status"
EVENT_REOPENED = "reopened"
EVENT_CONFLICT_DETECTED = "conflict_detected"
EVENT_CONFLICT_RESOLVED = "conflict_resolved"


def coerce_status(value: Any) -> str:
    """Map a raw status label/boolean-ish value to a normalized status code."""
    if value is None:
        return STATUS_UNKNOWN
    if isinstance(value, bool):
        # Booleans are ambiguous at this layer; callers should pass labels.
        return STATUS_UNKNOWN
    text = str(value).strip().casefold()
    if not text:
        return STATUS_UNKNOWN
    return _STATUS_ALIASES.get(text, STATUS_UNKNOWN)


def canonical_severity(value: Any) -> str | None:
    """Return the canonical DefectDojo severity label or ``None`` if unknown."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return next((label for label in SEVERITY_ORDER if label.casefold() == text.casefold()), None)


def severity_rank(value: Any) -> int:
    label = canonical_severity(value)
    return SEVERITY_RANK.get(label or "", 0)


def time_sort_key(value: Any) -> float:
    """
    Convert a datetime/date/epoch/ISO-string to a comparable epoch float.

    ``None`` sorts before every real timestamp. Naive datetimes are interpreted
    as UTC so ordering is deterministic regardless of the host timezone.
    """
    if value is None or (isinstance(value, str) and not value):
        return float("-inf")
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            return value.timestamp()
        return float(calendar.timegm(value.timetuple())) + value.microsecond / 1_000_000
    if isinstance(value, date):
        return float(calendar.timegm(value.timetuple()))
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    text = str(value).strip()
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return float("-inf")
    return time_sort_key(parsed)


def _id_sort_key(finding_id: Any) -> tuple[int, Any]:
    if isinstance(finding_id, int) and not isinstance(finding_id, bool):
        return (0, finding_id)
    try:
        return (0, int(str(finding_id)))
    except (TypeError, ValueError):
        return (1, str(finding_id))


@dataclass
class Occurrence:

    """One observation of a fingerprint in one scan (one Finding row)."""

    finding_id: Any
    key: str = ""
    scan_id: Any = None
    scan_name: str = ""
    scan_time: Any = None
    severity: str | None = None
    status: str = STATUS_UNKNOWN
    manual: bool = False
    actor_id: Any = None
    status_time: Any = None
    title: str = ""
    scope: str = "global"
    detail: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_any(cls, record: Any) -> Occurrence:
        """Build an occurrence from an :class:`Occurrence`, mapping or object."""
        if isinstance(record, Occurrence):
            return record
        if isinstance(record, Mapping):
            get = record.get
            return cls(
                finding_id=get("finding_id", get("id")),
                key=str(get("key") or get("fingerprint_key") or get("fingerprint") or ""),
                scan_id=get("scan_id", get("test_id", get("scan"))),
                scan_name=str(get("scan_name") or get("test_name") or ""),
                scan_time=get("scan_time", get("occurred_at", get("date", get("found_on")))),
                severity=get("severity"),
                status=coerce_status(get("status")),
                manual=bool(get("manual", get("is_manual", False))),
                actor_id=get("actor_id", get("mitigated_by_id")),
                status_time=get("status_time", get("mitigated_at", get("mitigated"))),
                title=str(get("title") or ""),
                scope=str(get("scope") or "global"),
                detail=dict(get("detail") or {}),
            )
        return cls(
            finding_id=getattr(record, "finding_id", getattr(record, "id", None)),
            key=str(getattr(record, "key", "") or getattr(record, "fingerprint_key", "") or ""),
            scan_id=getattr(record, "scan_id", getattr(record, "test_id", None)),
            scan_name=getattr(record, "scan_name", ""),
            scan_time=getattr(record, "scan_time", getattr(record, "occurred_at", None)),
            severity=getattr(record, "severity", None),
            status=coerce_status(getattr(record, "status", STATUS_UNKNOWN)),
            manual=bool(getattr(record, "manual", getattr(record, "is_manual", False))),
            actor_id=getattr(record, "actor_id", None),
            status_time=getattr(record, "status_time", getattr(record, "mitigated", None)),
            title=getattr(record, "title", ""),
            scope=getattr(record, "scope", "global"),
            detail=dict(getattr(record, "detail", {}) or {}),
        )


@dataclass
class Conflict:

    """A detected merge disagreement with its deterministic adjudication."""

    kind: str
    key: str
    values: list[str]
    by_finding: dict[str, list[Any]]
    policy: str
    resolution: str | None
    needs_adjudication: bool
    detail: dict[str, Any] = field(default_factory=dict)

    def to_payload(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "fingerprint_key": self.key,
            "values": list(self.values),
            "by_finding": {str(k): list(v) for k, v in self.by_finding.items()},
            "policy": self.policy,
            "resolution": self.resolution,
            "needs_adjudication": self.needs_adjudication,
            "detail": dict(self.detail),
        }


@dataclass
class TimelineTransition:

    """One append-only state transition in a cluster's merged timeline."""

    at: Any
    ts: float
    event_type: str
    from_status: str
    to_status: str
    finding_id: Any = None
    scan_id: Any = None
    source: str = "scan"
    actor_id: Any = None
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class ClusterPlan:

    """The fully decided merge plan for one fingerprint key."""

    key: str
    scope: str
    occurrences: list[Occurrence]
    canonical: Occurrence
    merged_severity: str | None
    merged_status: str
    severity_conflict: Conflict | None
    status_conflict: Conflict | None
    reappeared: bool
    transitions: list[TimelineTransition] = field(default_factory=list)

    @property
    def finding_ids(self) -> list[Any]:
        return [occ.finding_id for occ in self.occurrences]

    @property
    def scan_ids(self) -> list[Any]:
        return [occ.scan_id for occ in self.occurrences if occ.scan_id is not None]

    @property
    def conflicts(self) -> list[Conflict]:
        return [c for c in (self.severity_conflict, self.status_conflict) if c is not None]


@dataclass
class PlanResult:
    clusters: list[ClusterPlan]
    unfingerprinted: list[Occurrence]
    total: int
    fingerprinted: int

    @property
    def cluster_count(self) -> int:
        return len(self.clusters)

    @property
    def conflict_count(self) -> int:
        return sum(len(cluster.conflicts) for cluster in self.clusters)

    @property
    def reappeared_count(self) -> int:
        return sum(1 for cluster in self.clusters if cluster.reappeared)

    def cluster_by_key(self, key: str) -> ClusterPlan | None:
        for cluster in self.clusters:
            if cluster.key == key:
                return cluster
        return None


def _severity_conflict(cluster_key: str, occs: Sequence[Occurrence], policy: str) -> tuple[str | None, Conflict | None]:
    by_label: dict[str, list[Any]] = {}
    for occ in occs:
        label = canonical_severity(occ.severity)
        if label is None:
            continue
        by_label.setdefault(label, []).append(occ.finding_id)
    if len(by_label) < 2:
        merged = next(iter(by_label)) if by_label else None
        return merged, None

    # Deterministic value ordering by severity rank for the payload.
    values = sorted(by_label, key=lambda label: (-SEVERITY_RANK[label], SEVERITY_ORDER.index(label)))
    conflict = Conflict(
        kind=CONFLICT_KIND_SEVERITY,
        key=cluster_key,
        values=values,
        by_finding=dict(by_label),
        policy=policy,
        resolution=None,
        needs_adjudication=False,
    )

    if policy == SEVERITY_POLICY_ASK:
        conflict.needs_adjudication = True
        # Safe provisional merge: never under-report severity.
        merged = values[0]
    elif policy == SEVERITY_POLICY_MIN:
        merged = values[-1]
        conflict.resolution = f"severity:{merged}"
    elif policy == SEVERITY_POLICY_EARLIEST:
        canonical_label = canonical_severity(occs[0].severity)
        merged = canonical_label or values[0]
        conflict.resolution = f"severity:{merged}"
    elif policy == SEVERITY_POLICY_LATEST:
        latest_label = None
        for occ in reversed(occs):
            latest_label = canonical_severity(occ.severity)
            if latest_label:
                break
        merged = latest_label or values[0]
        conflict.resolution = f"severity:{merged}"
    else:  # max (default)
        merged = values[0]
        conflict.resolution = f"severity:{merged}"
    return merged, conflict


def _build_events(occs: Sequence[Occurrence]) -> list[tuple[float, int, Occurrence, str]]:
    events: list[tuple[float, int, Occurrence, str]] = []
    for occ in occs:
        scan_ts = time_sort_key(occ.scan_time)
        events.append((scan_ts, 0, occ, EVENT_OBSERVED))
        if occ.manual:
            manual_ts = time_sort_key(occ.status_time if occ.status_time is not None else occ.scan_time)
            event_type = EVENT_MANUAL_CLOSE if coerce_status(occ.status) in CLOSED_STATUSES else EVENT_MANUAL_STATUS
            events.append((manual_ts, 1, occ, event_type))
    events.sort(key=itemgetter(0, 1))
    return events


def _status_merge(
    cluster_key: str,
    occs: list[Occurrence],
    policy: str,
) -> tuple[str, Conflict | None, bool, list[TimelineTransition]]:
    # Conflict detection over the per-scan reported statuses (both families
    # present means the scans/humans disagree about the state).
    by_status: dict[str, list[Any]] = {}
    for occ in occs:
        status = coerce_status(occ.status)
        if status in OPEN_STATUSES or status in CLOSED_STATUSES:
            by_status.setdefault(status, []).append(occ.finding_id)

    status_conflict: Conflict | None = None
    has_open = any(status in OPEN_STATUSES for status in by_status)
    has_closed = any(status in CLOSED_STATUSES for status in by_status)
    if has_open and has_closed:
        values = [status for status in (STATUS_OPEN, STATUS_VERIFIED, STATUS_MITIGATED, STATUS_FALSE_POSITIVE, STATUS_DUPLICATE) if status in by_status]
        status_conflict = Conflict(
            kind=CONFLICT_KIND_STATUS,
            key=cluster_key,
            values=values,
            by_finding=dict(by_status),
            policy=policy,
            resolution=None,
            needs_adjudication=False,
        )

    # Chronological event reduction -> factual timeline + reappearance flag.
    transitions: list[TimelineTransition] = []
    state = STATUS_UNKNOWN
    manual_close_seen = False
    reappeared = False
    last_manual_target = STATUS_UNKNOWN

    for ts, _order, occ, event_type in _build_events(occs):
        raw_status = coerce_status(occ.status)
        if event_type in {EVENT_MANUAL_CLOSE, EVENT_MANUAL_STATUS}:
            target = raw_status if raw_status != STATUS_UNKNOWN else STATUS_MITIGATED
            if target in CLOSED_STATUSES:
                manual_close_seen = True
                last_manual_target = target
            if state != target:
                transitions.append(
                    TimelineTransition(
                        at=occ.status_time or occ.scan_time,
                        ts=ts,
                        event_type=EVENT_MANUAL_CLOSE if target == STATUS_MITIGATED else EVENT_MANUAL_STATUS,
                        from_status=state,
                        to_status=target,
                        finding_id=occ.finding_id,
                        scan_id=occ.scan_id,
                        source="manual",
                        actor_id=occ.actor_id,
                        detail={"title": occ.title},
                    ),
                )
            state = target
            continue

        target = raw_status
        if occ.manual and target in CLOSED_STATUSES:
            # This occurrence's closed snapshot is explained by its own manual
            # action; the dedicated manual event below records the transition at
            # the action timestamp. Skip the duplicate snapshot transition so the
            # timeline keeps one authoritative manual_close entry.
            continue
        if state in CLOSED_STATUSES and target in OPEN_STATUSES and manual_close_seen:
            reappeared = True
            transitions.append(
                TimelineTransition(
                    at=occ.scan_time,
                    ts=ts,
                    event_type=EVENT_REOPENED,
                    from_status=state,
                    to_status=target,
                    finding_id=occ.finding_id,
                    scan_id=occ.scan_id,
                    source="scan",
                    detail={"reason": "manual_close_then_later_open_scan"},
                ),
            )
        elif state != target:
            transitions.append(
                TimelineTransition(
                    at=occ.scan_time,
                    ts=ts,
                    event_type=EVENT_OBSERVED if state == STATUS_UNKNOWN else EVENT_STATUS_CHANGED,
                    from_status=state,
                    to_status=target,
                    finding_id=occ.finding_id,
                    scan_id=occ.scan_id,
                    source="scan",
                    detail={"title": occ.title},
                ),
            )
        state = target

    walk_status = state

    if status_conflict is not None:
        if policy == STATUS_POLICY_ASK:
            status_conflict.needs_adjudication = True
            merged = walk_status
        elif policy == STATUS_POLICY_EARLIEST:
            merged = coerce_status(occs[0].status)
            if merged == STATUS_UNKNOWN:
                merged = walk_status
            status_conflict.resolution = f"status:{merged}"
        elif policy == STATUS_POLICY_MANUAL:
            merged = last_manual_target if manual_close_seen else walk_status
            status_conflict.resolution = f"status:{merged}"
        else:  # latest (default): chronological reduction already implements it
            merged = walk_status
            status_conflict.resolution = f"status:{merged}"
    else:
        merged = walk_status

    return merged, status_conflict, reappeared, transitions


def plan_cluster(key: str, occurrences: Sequence[Occurrence], *, scope: str = "global",
                 severity_policy: str = SEVERITY_POLICY_MAX,
                 status_policy: str = STATUS_POLICY_LATEST) -> ClusterPlan:
    """Merge one fingerprint group into a :class:`ClusterPlan`."""
    if len(occurrences) == 1:
        # Fast path for the overwhelmingly common case in a 100k finding run
        # (most fingerprints occur once): no sorting, no conflict analysis
        # and no timeline reduction.
        only = occurrences[0]
        return ClusterPlan(
            key=key,
            scope=scope or only.scope or "global",
            occurrences=[only],
            canonical=only,
            merged_severity=canonical_severity(only.severity),
            merged_status=coerce_status(only.status),
            severity_conflict=None,
            status_conflict=None,
            reappeared=False,
            transitions=[],
        )
    ordered = sorted(
        occurrences,
        key=lambda occ: (time_sort_key(occ.scan_time), _id_sort_key(occ.finding_id)),
    )
    canonical = ordered[0]

    merged_severity, severity_conflict = _severity_conflict(key, ordered, severity_policy)
    merged_status, status_conflict, reappeared, transitions = _status_merge(
        key, ordered, status_policy,
    )

    return ClusterPlan(
        key=key,
        scope=scope or canonical.scope or "global",
        occurrences=list(ordered),
        canonical=canonical,
        merged_severity=merged_severity,
        merged_status=merged_status,
        severity_conflict=severity_conflict,
        status_conflict=status_conflict,
        reappeared=reappeared,
        transitions=transitions,
    )


def group_by_fingerprint(
    occurrences: Iterable[Occurrence | Mapping[str, Any] | Any],
) -> tuple[dict[str, list[Occurrence]], list[Occurrence], int]:
    """
    Single O(n) dict pass assigning records to fingerprint groups.

    Empty/blank keys are returned as ``unfingerprinted`` and are never grouped
    together. This is the core dedup matching primitive and the hottest path
    for the 100k-finding SLA.
    """
    groups: dict[str, list[Occurrence]] = {}
    unfingerprinted: list[Occurrence] = []
    total = 0
    for raw in occurrences:
        total += 1
        occ = raw if isinstance(raw, Occurrence) else Occurrence.from_any(raw)
        key = (occ.key or "").strip()
        if not key:
            unfingerprinted.append(occ)
            continue
        groups.setdefault(key, []).append(occ)
    return groups, unfingerprinted, total


def plan_clusters(
    occurrences: Iterable[Occurrence | Mapping[str, Any] | Any],
    *,
    severity_policy: str = SEVERITY_POLICY_MAX,
    status_policy: str = STATUS_POLICY_LATEST,
) -> PlanResult:
    """
    Group occurrences by fingerprint and plan every cluster merge.

    The grouping itself is a single dict pass (O(n)); per-cluster sorting is
    O(sum k log k) and degenerates to O(n) when fingerprints are unique.
    """
    if severity_policy not in SEVERITY_POLICIES:
        message = f"unknown severity_policy: {severity_policy!r}"
        raise ValueError(message)
    if status_policy not in STATUS_POLICIES:
        message = f"unknown status_policy: {status_policy!r}"
        raise ValueError(message)

    groups, unfingerprinted, total = group_by_fingerprint(occurrences)
    fingerprinted = total - len(unfingerprinted)

    clusters = [
        plan_cluster(
            key,
            group,
            scope=group[0].scope,
            severity_policy=severity_policy,
            status_policy=status_policy,
        )
        for key, group in groups.items()
    ]
    clusters.sort(key=lambda cluster: cluster.key)
    unfingerprinted.sort(key=lambda occ: _id_sort_key(occ.finding_id))

    return PlanResult(
        clusters=clusters,
        unfingerprinted=unfingerprinted,
        total=total,
        fingerprinted=fingerprinted,
    )


def deduplicate_records(
    records: Iterable[Mapping[str, Any] | Any],
    *,
    severity_policy: str = SEVERITY_POLICY_MAX,
    status_policy: str = STATUS_POLICY_LATEST,
) -> PlanResult:
    """
    End-to-end convenience path: compute fingerprints for raw records then
    group and plan. Records may carry identity fields (``title``/``cwe``/...),
    an explicit ``fingerprint`` key, or a precomputed ``key``.
    """
    occurrences: list[Occurrence] = []
    for record in records:
        if isinstance(record, Occurrence):
            occurrences.append(record)
            continue
        occ = Occurrence.from_any(record)
        if not occ.key:
            fp = fingerprint_from_mapping(record)
            occ.key = fp.key
            if not occ.scope or occ.scope == "global":
                occ.scope = fp.components.get("scope", "global")
        occurrences.append(occ)
    return plan_clusters(
        occurrences,
        severity_policy=severity_policy,
        status_policy=status_policy,
    )

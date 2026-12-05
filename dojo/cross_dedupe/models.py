"""
Models for cross-scan fingerprint deduplication and status merging.

The ledger is additive and references the existing domain models without
changing their schema:

* :class:`Fingerprint` -- one stable, explainable fingerprint identity
  (the "指纹" table);
* :class:`FingerprintFinding` -- the fingerprint <-> Finding <-> Scan (Test)
  observation link, one row per finding/scan occurrence (the
  "指纹-发现-扫描" table);
* :class:`FingerprintStatusHistory` -- append-only cluster status timeline
  (the "状态历史" table);
* :class:`MergeConflict` -- severity/status disagreement records with manual
  adjudication.

All foreign keys to models outside this module use string references
(``"dojo.Finding"`` etc.) so this module stays free of top-level
``dojo.models`` imports and cannot participate in an import cycle.
"""

from __future__ import annotations

from django.db import models

from dojo.cross_dedupe.engine import (
    STATUS_FALSE_POSITIVE,
    STATUS_MITIGATED,
    STATUS_OPEN,
    STATUS_UNKNOWN,
    STATUS_VERIFIED,
)
from dojo.cross_dedupe.fingerprint import FINGERPRINT_ALGORITHM_VERSION


class Fingerprint(models.Model):

    """
    A stable cross-scan vulnerability identity.

    ``key`` is the SHA-256 hex digest of the versioned canonical pre-image
    (see :mod:`dojo.cross_dedupe.fingerprint`). The ``canonical`` text and
    ``components`` JSON retain the exact inputs so every fingerprint is
    explainable and recomputable.
    """

    key = models.CharField(max_length=64, unique=True, db_index=True, help_text="SHA-256 hex of the versioned canonical identity")
    algorithm_version = models.CharField(max_length=64, default=FINGERPRINT_ALGORITHM_VERSION, db_index=True)
    scope = models.CharField(max_length=128, default="global", db_index=True, help_text="Isolation scope, e.g. product:42 or global")
    source = models.CharField(
        max_length=16,
        default="computed",
        choices=(("computed", "Computed from finding fields"), ("explicit", "Caller/scanner supplied")),
    )
    canonical = models.TextField(blank=True, default="", help_text="Human-readable canonical pre-image that was hashed")
    components = models.JSONField(default=dict, blank=True, help_text="Ordered identity component breakdown")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Cross-scan fingerprint"
        verbose_name_plural = "Cross-scan fingerprints"
        indexes = [
            models.Index(fields=["scope", "algorithm_version"], name="xsd_fp_scope_ver_idx"),
        ]

    def __str__(self) -> str:
        return f"Fingerprint({self.key[:12]}…, scope={self.scope})"


class FingerprintFinding(models.Model):

    """
    One finding observed in one scan (``Test``) under a fingerprint.

    This is the fingerprint-finding-scan junction. There is exactly one
    observation row per ``Finding`` (a finding belongs to exactly one scan),
    which makes reconciliation idempotent. Rows with an empty fingerprint
    keep ``fingerprint=NULL`` and ``fingerprint_key=""``: empty fingerprints
    are recorded for visibility but never clustered together.
    """

    fingerprint = models.ForeignKey(
        Fingerprint,
        on_delete=models.CASCADE,
        related_name="observations",
        null=True,
        blank=True,
    )
    finding = models.OneToOneField(
        "dojo.Finding",
        on_delete=models.CASCADE,
        related_name="cross_scan_observation",
    )
    scan = models.ForeignKey(
        "dojo.Test",
        on_delete=models.CASCADE,
        related_name="cross_scan_observations",
    )
    fingerprint_key = models.CharField(max_length=64, blank=True, default="", db_index=True)
    scan_name = models.CharField(max_length=255, blank=True, default="")
    scan_time = models.DateTimeField(null=True, blank=True, db_index=True)
    STATUS_CHOICES = (
        (STATUS_OPEN, "Open"),
        (STATUS_VERIFIED, "Verified"),
        (STATUS_MITIGATED, "Mitigated/Closed"),
        (STATUS_FALSE_POSITIVE, "False Positive"),
        ("duplicate", "Duplicate"),
        (STATUS_UNKNOWN, "Unknown"),
    )

    status = models.CharField(max_length=32, default=STATUS_UNKNOWN, choices=STATUS_CHOICES)
    severity = models.CharField(max_length=32, blank=True, default="")
    is_manual = models.BooleanField(default=False, help_text="The observed terminal state was set by a user")
    actor = models.ForeignKey(
        "dojo.Dojo_User",
        on_delete=models.SET_NULL,
        related_name="cross_scan_observations",
        null=True,
        blank=True,
    )
    recorded_at = models.DateTimeField(auto_now=True)
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "Fingerprint finding scan observation"
        verbose_name_plural = "Fingerprint finding scan observations"
        indexes = [
            models.Index(fields=["fingerprint", "scan"], name="xsd_ff_fp_scan_idx"),
            models.Index(fields=["scan"], name="xsd_ff_scan_idx"),
            models.Index(fields=["status"], name="xsd_ff_status_idx"),
        ]

    def __str__(self) -> str:
        return f"Observation(finding={self.finding_id}, scan={self.scan_id}, fp={self.fingerprint_key[:12]})"


class FingerprintStatusHistory(models.Model):

    """Append-only status timeline for a fingerprint cluster."""

    EVENT_CHOICES = (
        ("observed", "Scan observation"),
        ("status_changed", "Status changed"),
        ("manual_close", "Manually closed"),
        ("manual_status", "Manual status change"),
        ("reopened", "Reopened after manual close / rediscovery"),
        ("conflict_detected", "Merge conflict detected"),
        ("conflict_resolved", "Merge conflict adjudicated"),
        ("merged", "Cluster merge applied"),
    )

    fingerprint = models.ForeignKey(
        Fingerprint,
        on_delete=models.CASCADE,
        related_name="status_history",
    )
    observation = models.ForeignKey(
        FingerprintFinding,
        on_delete=models.SET_NULL,
        related_name="history_events",
        null=True,
        blank=True,
    )
    finding = models.ForeignKey(
        "dojo.Finding",
        on_delete=models.SET_NULL,
        related_name="cross_scan_status_history",
        null=True,
        blank=True,
    )
    scan = models.ForeignKey(
        "dojo.Test",
        on_delete=models.SET_NULL,
        related_name="cross_scan_status_history",
        null=True,
        blank=True,
    )
    event_uid = models.CharField(max_length=64, unique=True, help_text="Deterministic idempotency key for the event")
    event_type = models.CharField(max_length=32, choices=EVENT_CHOICES, db_index=True)
    from_status = models.CharField(max_length=32, blank=True, default="")
    to_status = models.CharField(max_length=32, blank=True, default="")
    source = models.CharField(max_length=32, blank=True, default="scan", choices=(
        ("scan", "Scan"),
        ("manual", "Manual"),
        ("merge", "Merge policy"),
        ("adjudication", "Conflict adjudication"),
    ))
    actor = models.ForeignKey(
        "dojo.Dojo_User",
        on_delete=models.SET_NULL,
        related_name="cross_scan_status_events",
        null=True,
        blank=True,
    )
    occurred_at = models.DateTimeField(db_index=True)
    detail = models.JSONField(default=dict, blank=True)
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "Fingerprint status history event"
        verbose_name_plural = "Fingerprint status history"
        ordering = ("occurred_at", "id")
        indexes = [
            models.Index(fields=["fingerprint", "occurred_at"], name="xsd_fsh_fp_time_idx"),
            models.Index(fields=["event_type"], name="xsd_fsh_type_idx"),
        ]

    def __str__(self) -> str:
        return f"{self.event_type}: {self.from_status}->{self.to_status} @ {self.occurred_at}"


class MergeConflict(models.Model):

    """
    A severity/status disagreement inside one fingerprint cluster.

    Conflicts are created by reconciliation with the policy's deterministic
    resolution (``auto_resolved``) or left ``open`` for a human to adjudicate
    through :func:`dojo.cross_dedupe.services.resolve_conflict`.
    """

    KIND_SEVERITY = "severity"
    KIND_STATUS = "status"
    KIND_CHOICES = (
        (KIND_SEVERITY, "Severity disagreement"),
        (KIND_STATUS, "Status disagreement"),
    )
    STATUS_OPEN = "open"
    STATUS_AUTO_RESOLVED = "auto_resolved"
    STATUS_RESOLVED = "resolved"
    STATUS_DISMISSED = "dismissed"
    STATUS_CHOICES = (
        (STATUS_OPEN, "Open"),
        (STATUS_AUTO_RESOLVED, "Auto-resolved by policy"),
        (STATUS_RESOLVED, "Resolved by user"),
        (STATUS_DISMISSED, "Dismissed"),
    )

    uid = models.CharField(max_length=64, unique=True, help_text="Deterministic idempotency key for the conflict")
    fingerprint = models.ForeignKey(
        Fingerprint,
        on_delete=models.CASCADE,
        related_name="conflicts",
    )
    kind = models.CharField(max_length=16, choices=KIND_CHOICES, db_index=True)
    status = models.CharField(max_length=16, default=STATUS_OPEN, choices=STATUS_CHOICES, db_index=True)
    policy = models.CharField(max_length=32, blank=True, default="")
    payload = models.JSONField(default=dict, blank=True, help_text="Conflicting values and the findings reporting them")
    resolution = models.CharField(max_length=255, blank=True, default="", help_text="Applied decision, e.g. severity=Critical or status=open")
    canonical_finding = models.ForeignKey(
        "dojo.Finding",
        on_delete=models.SET_NULL,
        related_name="cross_scan_conflicts",
        null=True,
        blank=True,
    )
    resolved_by = models.ForeignKey(
        "dojo.Dojo_User",
        on_delete=models.SET_NULL,
        related_name="cross_scan_conflict_resolutions",
        null=True,
        blank=True,
    )
    resolved_at = models.DateTimeField(null=True, blank=True)
    note = models.TextField(blank=True, default="")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Cross-scan merge conflict"
        verbose_name_plural = "Cross-scan merge conflicts"
        ordering = ("-created",)
        indexes = [
            models.Index(fields=["fingerprint", "kind", "status"], name="xsd_mc_fp_kind_status_idx"),
            models.Index(fields=["status"], name="xsd_mc_status_idx"),
        ]

    def __str__(self) -> str:
        return f"MergeConflict({self.kind}/{self.status}) for {self.fingerprint_id}"

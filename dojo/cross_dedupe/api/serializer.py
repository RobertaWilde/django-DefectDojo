"""DRF serializers for the cross-scan deduplication ledger."""

from __future__ import annotations

from rest_framework import serializers

from dojo.cross_dedupe.engine import SEVERITY_POLICIES, STATUS_POLICIES
from dojo.cross_dedupe.models import (
    Fingerprint,
    FingerprintFinding,
    FingerprintStatusHistory,
    MergeConflict,
)


class FingerprintSerializer(serializers.ModelSerializer):
    observation_count = serializers.IntegerField(source="observations.count", read_only=True)
    conflict_count = serializers.IntegerField(source="conflicts.count", read_only=True)

    class Meta:
        model = Fingerprint
        fields = [
            "id",
            "key",
            "algorithm_version",
            "scope",
            "source",
            "canonical",
            "components",
            "observation_count",
            "conflict_count",
            "created",
            "updated",
        ]
        read_only_fields = fields


class FingerprintFindingSerializer(serializers.ModelSerializer):
    class Meta:
        model = FingerprintFinding
        fields = "__all__"
        read_only_fields = ["id", "recorded_at", "created"]


class FingerprintStatusHistorySerializer(serializers.ModelSerializer):
    class Meta:
        model = FingerprintStatusHistory
        fields = "__all__"
        read_only_fields = ["id", "event_uid", "created"]


class MergeConflictSerializer(serializers.ModelSerializer):
    class Meta:
        model = MergeConflict
        fields = "__all__"
        read_only_fields = [
            "id",
            "uid",
            "fingerprint",
            "kind",
            "status",
            "policy",
            "payload",
            "resolution",
            "canonical_finding",
            "resolved_by",
            "resolved_at",
            "created",
            "updated",
        ]


class ReconcileRequestSerializer(serializers.Serializer):
    finding_ids = serializers.ListField(
        child=serializers.IntegerField(min_value=1),
        required=False,
        allow_empty=False,
        help_text="Finding ids to reconcile. Ignored when ``all`` is true.",
    )
    all = serializers.BooleanField(default=False, help_text="Reconcile every finding in the database")
    severity_policy = serializers.ChoiceField(choices=sorted(SEVERITY_POLICIES), default="max")
    status_policy = serializers.ChoiceField(choices=sorted(STATUS_POLICIES), default="latest")
    apply_state = serializers.BooleanField(default=True, help_text="Apply merged status/severity to canonical findings")

    def validate(self, attrs):
        if not attrs.get("all") and not attrs.get("finding_ids"):
            message = "Provide either 'finding_ids' or set 'all=true'."
            raise serializers.ValidationError(message)
        return attrs


class ConflictResolutionSerializer(serializers.Serializer):
    resolution = serializers.CharField(
        max_length=255,
        help_text="severity:<Level>, status:<code>, canonical:<finding_id> or dismiss",
    )
    note = serializers.CharField(required=False, allow_blank=True, default="")

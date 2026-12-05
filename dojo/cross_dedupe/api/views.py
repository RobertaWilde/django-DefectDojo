"""
API viewsets for cross-scan fingerprint deduplication.

Views are thin HTTP adapters: all business logic lives in
:mod:`dojo.cross_dedupe.services`.
"""

from __future__ import annotations

from rest_framework import viewsets
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from dojo.cross_dedupe.api.serializer import (
    ConflictResolutionSerializer,
    FingerprintSerializer,
    MergeConflictSerializer,
    ReconcileRequestSerializer,
)
from dojo.cross_dedupe.models import Fingerprint, MergeConflict
from dojo.cross_dedupe.services import (
    cluster_detail,
    reconcile_finding_ids,
    resolve_conflict_by_id,
)


class FingerprintViewSet(viewsets.ReadOnlyModelViewSet):

    """Stable fingerprints and their cross-scan clusters."""

    serializer_class = FingerprintSerializer
    permission_classes = (IsAuthenticated,)
    lookup_field = "key"
    lookup_value_regex = r"[0-9a-f]{64}"
    filterset_fields = ["scope", "algorithm_version", "source"]

    def get_queryset(self):
        return Fingerprint.objects.all().order_by("-created")

    @action(detail=True, methods=["get"], url_path="timeline")
    def timeline(self, request, key: str):
        detail = cluster_detail(key)
        if detail is None:
            return Response({"detail": "Fingerprint not found."}, status=404)
        return Response(detail)

    @action(detail=False, methods=["post"], url_path="reconcile")
    def reconcile(self, request):
        serializer = ReconcileRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        if data["all"]:
            from dojo.models import Finding  # noqa: PLC0415 -- lazy import, avoids load cycle

            finding_ids = list(Finding.objects.values_list("id", flat=True))
        else:
            finding_ids = data["finding_ids"]

        user = request.user if getattr(request.user, "is_authenticated", False) else None
        report = reconcile_finding_ids(
            finding_ids,
            user=user,
            severity_policy=data["severity_policy"],
            status_policy=data["status_policy"],
            apply_state=data["apply_state"],
        )
        return Response(report.as_dict())


class MergeConflictViewSet(viewsets.ReadOnlyModelViewSet):

    """Merge conflicts and manual adjudication."""

    serializer_class = MergeConflictSerializer
    permission_classes = (IsAuthenticated,)
    filterset_fields = ["kind", "status", "fingerprint"]

    def get_queryset(self):
        return MergeConflict.objects.select_related("fingerprint", "resolved_by").all().order_by("-created")

    @action(detail=True, methods=["post"], url_path="resolve")
    def resolve(self, request, pk: int):
        serializer = ConflictResolutionSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = request.user if getattr(request.user, "is_authenticated", False) else None
        conflict = resolve_conflict_by_id(
            pk,
            resolution=serializer.validated_data["resolution"],
            note=serializer.validated_data.get("note", ""),
            user=user,
        )
        return Response(MergeConflictSerializer(conflict).data)

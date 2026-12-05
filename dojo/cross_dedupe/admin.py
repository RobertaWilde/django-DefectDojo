from django.contrib import admin

from dojo.cross_dedupe.models import (
    Fingerprint,
    FingerprintFinding,
    FingerprintStatusHistory,
    MergeConflict,
)


@admin.register(Fingerprint)
class FingerprintAdmin(admin.ModelAdmin):
    list_display = ("key_short", "algorithm_version", "scope", "source", "observation_count", "created")
    list_filter = ("algorithm_version", "scope", "source", "created")
    search_fields = ("key", "canonical", "scope")
    readonly_fields = ("key", "algorithm_version", "scope", "source", "canonical", "components", "created", "updated")

    @admin.display(description="Fingerprint key")
    def key_short(self, obj: Fingerprint) -> str:
        return f"{obj.key[:16]}…" if len(obj.key) > 17 else obj.key

    @admin.display(description="Observations")
    def observation_count(self, obj: Fingerprint) -> int:
        return obj.observations.count()


@admin.register(FingerprintFinding)
class FingerprintFindingAdmin(admin.ModelAdmin):
    list_display = ("id", "finding", "scan", "fingerprint_short", "status", "severity", "is_manual", "scan_time")
    list_filter = ("status", "is_manual", "severity", "scan_time")
    search_fields = ("fingerprint_key", "finding__title", "scan__title", "scan_name")
    raw_id_fields = ("finding", "scan", "fingerprint", "actor")

    @admin.display(description="Fingerprint")
    def fingerprint_short(self, obj: FingerprintFinding) -> str:
        return f"{obj.fingerprint_key[:12]}…" if obj.fingerprint_key else "(empty)"


@admin.register(FingerprintStatusHistory)
class FingerprintStatusHistoryAdmin(admin.ModelAdmin):
    list_display = ("occurred_at", "fingerprint_short", "event_type", "from_status", "to_status", "source", "finding", "actor")
    list_filter = ("event_type", "source", "to_status", "occurred_at")
    search_fields = ("event_uid", "fingerprint__key", "finding__title")
    readonly_fields = ("event_uid", "created")
    raw_id_fields = ("fingerprint", "observation", "finding", "scan", "actor")

    @admin.display(description="Fingerprint")
    def fingerprint_short(self, obj: FingerprintStatusHistory) -> str:
        return f"{obj.fingerprint.key[:12]}…" if obj.fingerprint_id else ""


@admin.register(MergeConflict)
class MergeConflictAdmin(admin.ModelAdmin):
    list_display = ("id", "kind", "status", "fingerprint_short", "policy", "resolution", "canonical_finding", "resolved_by", "created")
    list_filter = ("kind", "status", "policy", "created")
    search_fields = ("uid", "resolution", "note", "fingerprint__key")
    readonly_fields = ("uid", "payload", "created", "updated")
    raw_id_fields = ("fingerprint", "canonical_finding", "resolved_by")

    @admin.display(description="Fingerprint")
    def fingerprint_short(self, obj: MergeConflict) -> str:
        return f"{obj.fingerprint.key[:12]}…" if obj.fingerprint_id else ""

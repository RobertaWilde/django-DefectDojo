from dojo.cross_dedupe.api import path
from dojo.cross_dedupe.api.views import FingerprintViewSet, MergeConflictViewSet


def add_cross_dedupe_urls(router):
    router.register(path, FingerprintViewSet, basename="cross-dedupe-fingerprint")
    router.register("cross-dedupe-conflicts", MergeConflictViewSet, basename="cross-dedupe-conflict")
    return router

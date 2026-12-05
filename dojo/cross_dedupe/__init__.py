"""
Cross-scan fingerprint deduplication and status-merge ledger.

This package is an additive, self-contained domain module on top of the
existing Finding/Test models. It keeps a stable, explainable fingerprint for
each vulnerability identity seen across scans, a fingerprint -> finding ->
scan observation ledger, an append-only status history and a conflict
adjudication table.

The package ``__init__`` imports the admin module so model registration happens
through the same chain as the other reorganized domain modules
(``dojo.models`` re-exports the models, which imports this package).
"""

import dojo.cross_dedupe.admin  # noqa: F401

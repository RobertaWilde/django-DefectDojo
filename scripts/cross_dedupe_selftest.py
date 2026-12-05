#!/usr/bin/env python3
# ruff: noqa: T201 -- standalone CLI self-check, stdout is the deliverable
"""
Zero-dependency self-check for the cross-scan deduplication engine.

Runs the fingerprint stability/explainability checks, the four required
boundary cases (same fingerprint + different severity, status conflict,
manual close then reappear, empty fingerprint) and the 100k-findings
performance gate (<= 1 s) using only the Python standard library.

Usage:
    python3 scripts/cross_dedupe_selftest.py

For the ORM/API/management-command coverage run the Django test module:
    ./run-unittest.sh --test-case unittests.test_cross_scan_dedup
"""

from __future__ import annotations

import hashlib
import importlib.util
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent.parent / "dojo" / "cross_dedupe"
sys.path.insert(0, str(MODULE_DIR))


def _load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, MODULE_DIR / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


fingerprint = _load("fingerprint", "fingerprint.py")
engine = _load("cross_dedupe_engine_standalone", "engine.py")


def check(condition, message: str) -> None:
    if not condition:
        raise AssertionError(message)
    print(f"  PASS  {message}")


def main() -> int:
    now = datetime.now(UTC)
    days_ago = lambda days: now - timedelta(days=days)  # noqa: E731 -- compact test helper

    print("fingerprint stability / explainability")
    first = fingerprint.compute_fingerprint(
        title="  SQL Injection!! ", cwe="CWE-089", file_path="SRC/Foo/Bar.py", scope="product:7",
    )
    second = fingerprint.compute_fingerprint(
        title="sql injection", cwe=89, file_path="src/foo/bar.py", scope="product:7",
    )
    check(first.key == second.key and len(first.key) == 64, "normalization variants yield one stable 64-char key")
    check("title=sql injection" in first.canonical and "cwe=cwe-89" in first.canonical,
          "canonical pre-image explains the hash")
    reproduced = hashlib.sha256(
        f"{first.version}\n{first.canonical}".encode(),
    ).hexdigest()
    check(reproduced == first.key, "key reproduces from version + canonical")
    check(fingerprint.compute_fingerprint(title="   ", cwe=0).is_empty, "blank identity -> empty fingerprint")
    check(fingerprint.compute_fingerprint(explicit="fp-1").source == "explicit", "explicit fingerprint supported")

    print("boundary 1: same fingerprint, different severity")
    occs = [
        engine.Occurrence(finding_id=1, key="K", scan_id=1, scan_time=days_ago(9), severity="Low", status="open"),
        engine.Occurrence(finding_id=2, key="K", scan_id=2, scan_time=days_ago(5), severity="High", status="open"),
        engine.Occurrence(finding_id=3, key="K", scan_id=3, scan_time=days_ago(1), severity="Critical", status="open"),
    ]
    cluster = engine.plan_clusters(occs).clusters[0]
    check(cluster.severity_conflict is not None and set(cluster.severity_conflict.values) == {"Low", "High", "Critical"},
          "severity disagreement becomes a conflict")
    check(cluster.merged_severity == "Critical" and cluster.canonical.finding_id == 1,
          "default policy merges to max severity and keeps the earliest finding as canonical")
    check(engine.plan_clusters(occs, severity_policy="earliest").clusters[0].merged_severity == "Low",
          "earliest-severity policy is available for adjudication")

    print("boundary 2: status conflict")
    status_occs = [
        engine.Occurrence(finding_id=10, key="S", scan_time=days_ago(9), status="open"),
        engine.Occurrence(finding_id=11, key="S", scan_time=days_ago(5), status="false_positive"),
        engine.Occurrence(finding_id=12, key="S", scan_time=days_ago(1), status="verified"),
    ]
    status_cluster = engine.plan_clusters(status_occs).clusters[0]
    check(status_cluster.status_conflict is not None and status_cluster.merged_status == "verified",
          "contradictory statuses are flagged and chronological latest wins by default")

    print("boundary 3: manually closed then reappears in a later scan")
    reopen_occs = [
        engine.Occurrence(finding_id=20, key="R", scan_id=1, scan_time=days_ago(10), status="open"),
        engine.Occurrence(
            finding_id=21, key="R", scan_id=2, scan_time=days_ago(6), status="mitigated",
            manual=True, actor_id=99, status_time=days_ago(3),
        ),
        engine.Occurrence(finding_id=22, key="R", scan_id=3, scan_time=days_ago(1), status="open"),
    ]
    reopen_cluster = engine.plan_clusters(reopen_occs).clusters[0]
    types = [transition.event_type for transition in reopen_cluster.transitions]
    check(reopen_cluster.reappeared and "manual_close" in types and "reopened" in types,
          "manual close is retained in history and the later open scan triggers reopen")
    check(reopen_cluster.merged_status == "open", "merged state returns to open after reappearance")

    print("boundary 4: empty fingerprint")
    empty_occs = [
        engine.Occurrence(finding_id=30, key="", scan_time=days_ago(1), status="open"),
        engine.Occurrence(finding_id=31, key=None, scan_time=days_ago(2), status="open"),
        engine.Occurrence(finding_id=32, key="   ", scan_time=days_ago(3), status="open"),
    ]
    empty_plan = engine.plan_clusters(empty_occs)
    check(empty_plan.cluster_count == 0 and len(empty_plan.unfingerprinted) == 3,
          "empty fingerprints are never grouped together")

    print("performance gate: 100,000 findings")
    count = 100_000
    big = [
        engine.Occurrence(
            finding_id=index + 1,
            key=f"fp-{index:06d}" if index % 17 else f"fp-cluster-{index % 5000:04d}",
            scan_id=(index % 3) + 1,
            scan_time=now - timedelta(days=index % 30),
            severity=("Critical", "High", "Medium", "Low", "Info")[index % 5],
            status="open",
        )
        for index in range(count)
    ]
    started = time.perf_counter()
    groups, _unfp, _total = engine.group_by_fingerprint(big)
    grouping_seconds = time.perf_counter() - started
    started = time.perf_counter()
    plan = engine.plan_clusters(big)
    planning_seconds = time.perf_counter() - started
    print(f"  info   grouping={grouping_seconds:.4f}s planning={planning_seconds:.4f}s "
          f"groups={len(groups)} clusters={plan.cluster_count}")
    check(grouping_seconds < 1.0, f"grouping 100k in {grouping_seconds:.3f}s (<= 1s)")
    check(planning_seconds < 1.0, f"full merge planning 100k in {planning_seconds:.3f}s (<= 1s)")

    print("\nALL CROSS-DEDUPE SELF-CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

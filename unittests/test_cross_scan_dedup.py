"""
Tests for cross-scan fingerprint deduplication and status merging.

Coverage map:

* fingerprint stability / explainability / empty handling;
* the four required boundaries: same fingerprint + different severity,
  status conflicts, manual-close-then-reappear, empty fingerprint;
* the 100k-findings dedup performance gate (<= 1s);
* the ledger tables (fingerprint / finding-scan observation / status history /
  merge conflict), idempotent reconciliation and manual adjudication;
* the DRF API and the management command.
"""

from __future__ import annotations

import hashlib
import io
import json
import time
from datetime import timedelta

from django.core.management import call_command
from django.test import SimpleTestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APITestCase

from dojo.cross_dedupe.engine import (
    Occurrence,
    group_by_fingerprint,
    plan_clusters,
)
from dojo.cross_dedupe.fingerprint import compute_fingerprint
from dojo.cross_dedupe.models import (
    Fingerprint,
    FingerprintFinding,
    FingerprintStatusHistory,
    MergeConflict,
)
from dojo.cross_dedupe.services import benchmark_dedupe, reconcile_findings, resolve_conflict
from dojo.models import (
    Engagement,
    Finding,
    Product,
    Product_Type,
    Test,
    Test_Type,
    User,
    UserContactInfo,
)

from .dojo_test_case import DojoTestCase


class FingerprintStabilityTests(SimpleTestCase):

    """Fingerprints must be deterministic, stable and explainable."""

    def test_same_identity_produces_same_explainable_fingerprint(self):
        first = compute_fingerprint(
            title="  SQL Injection!! ",
            cwe="CWE-089",
            file_path="SRC/Foo/Bar.py",
            scope="product:7",
        )
        second = compute_fingerprint(
            title="sql injection",
            cwe=89,
            file_path="src/foo/bar.py",
            scope="product:7",
        )
        self.assertEqual(first.key, second.key)
        self.assertEqual(len(first.key), 64)
        self.assertEqual(first.version, second.version)
        # The canonical pre-image and component breakdown explain the hash.
        self.assertIn("title=sql injection", first.canonical)
        self.assertIn("cwe=cwe-89", first.canonical)
        self.assertIn("location=file:src/foo/bar.py", first.canonical)
        self.assertEqual(first.components["cwe"], "cwe-89")
        # The key is exactly sha256(version + canonical pre-image), so the
        # stored canonical text fully explains and reproduces the fingerprint.
        reproduced = hashlib.sha256(f"{first.version}\n{first.canonical}".encode()).hexdigest()
        self.assertEqual(reproduced, first.key)

    def test_different_identity_components_change_fingerprint(self):
        base = compute_fingerprint(title="SQL Injection", cwe=89, file_path="a.py", scope="product:1")
        self.assertNotEqual(base.key, compute_fingerprint(title="XSS", cwe=79, file_path="a.py", scope="product:1").key)
        self.assertNotEqual(base.key, compute_fingerprint(title="SQL Injection", cwe=79, file_path="a.py", scope="product:1").key)
        self.assertNotEqual(base.key, compute_fingerprint(title="SQL Injection", cwe=89, file_path="b.py", scope="product:1").key)
        self.assertNotEqual(base.key, compute_fingerprint(title="SQL Injection", cwe=89, file_path="a.py", scope="product:2").key)

    def test_explicit_fingerprint_is_supported_and_stable(self):
        first = compute_fingerprint(explicit="scanner-fp-42")
        second = compute_fingerprint(explicit="scanner-fp-42")
        self.assertEqual(first.key, second.key)
        self.assertEqual(first.source, "explicit")
        self.assertIn("scanner-fp-42", first.canonical)

    def test_empty_identity_has_empty_key(self):
        result = compute_fingerprint(title="   ", cwe=0, file_path=None)
        self.assertTrue(result.is_empty)
        self.assertEqual(result.key, "")
        self.assertEqual(compute_fingerprint(title=None, cwe=None).key, "")


class MergeBoundaryEngineTests(SimpleTestCase):

    """The four required boundary cases at the pure merge-engine level."""

    @staticmethod
    def _occ(finding_id, key="K", days_ago=1, **kwargs):
        return Occurrence(
            finding_id=finding_id,
            key=key,
            scan_id=kwargs.pop("scan_id", finding_id),
            scan_time=timezone.now() - timedelta(days=days_ago),
            **kwargs,
        )

    def test_same_fingerprint_different_severity_is_conflict_and_adjucated(self):
        occurrences = [
            self._occ(1, severity="Low", days_ago=9, status="open"),
            self._occ(2, severity="High", days_ago=5, status="open"),
            self._occ(3, severity="Critical", days_ago=1, status="open"),
        ]
        plan = plan_clusters(occurrences)
        self.assertEqual(plan.cluster_count, 1)
        cluster = plan.clusters[0]
        self.assertEqual(cluster.canonical.finding_id, 1)  # earliest scan wins
        conflict = cluster.severity_conflict
        self.assertIsNotNone(conflict)
        self.assertEqual(set(conflict.values), {"Low", "High", "Critical"})

        # Default safe policy: highest severity.
        self.assertEqual(cluster.merged_severity, "Critical")
        self.assertEqual(conflict.resolution, "severity:Critical")

        earliest = plan_clusters(occurrences, severity_policy="earliest").clusters[0]
        self.assertEqual(earliest.merged_severity, "Low")
        self.assertEqual(earliest.severity_conflict.resolution, "severity:Low")

        asked = plan_clusters(occurrences, severity_policy="ask").clusters[0]
        self.assertTrue(asked.severity_conflict.needs_adjudication)
        self.assertIsNone(asked.severity_conflict.resolution)

    def test_status_conflict_both_families_is_detected(self):
        occurrences = [
            self._occ(10, key="S", days_ago=9, status="open"),
            self._occ(11, key="S", days_ago=5, status="false_positive"),
            self._occ(12, key="S", days_ago=1, status="verified"),
        ]
        cluster = plan_clusters(occurrences).clusters[0]
        self.assertIsNotNone(cluster.status_conflict)
        self.assertEqual(cluster.status_conflict.kind, "status")
        self.assertIn("false_positive", cluster.status_conflict.values)
        # Chronological latest evidence wins by default.
        self.assertEqual(cluster.merged_status, "verified")
        self.assertEqual(cluster.status_conflict.resolution, "status:verified")

    def test_manual_close_then_later_open_scan_reopens(self):
        close_at = timezone.now() - timedelta(days=3)
        occurrences = [
            self._occ(20, key="R", days_ago=10, status="open"),
            Occurrence(
                finding_id=21, key="R", scan_id=21,
                scan_time=timezone.now() - timedelta(days=6),
                status="mitigated", manual=True, actor_id=99, status_time=close_at,
            ),
            self._occ(22, key="R", days_ago=1, status="open"),
        ]
        cluster = plan_clusters(occurrences).clusters[0]
        self.assertTrue(cluster.reappeared)
        event_types = [transition.event_type for transition in cluster.transitions]
        self.assertIn("manual_close", event_types)
        self.assertIn("reopened", event_types)
        manual = next(t for t in cluster.transitions if t.event_type == "manual_close")
        reopened = next(t for t in cluster.transitions if t.event_type == "reopened")
        self.assertLess(manual.ts, reopened.ts)
        self.assertEqual(cluster.merged_status, "open")
        self.assertEqual(manual.actor_id, 99)

    def test_empty_fingerprints_are_never_grouped(self):
        occurrences = [
            self._occ(30, key="", status="open"),
            self._occ(31, key=None, status="open"),
            self._occ(32, key="   ", status="open"),
        ]
        groups, unfingerprinted, total = group_by_fingerprint(occurrences)
        self.assertEqual(total, 3)
        self.assertEqual(groups, {})
        self.assertEqual(len(unfingerprinted), 3)
        plan = plan_clusters(occurrences)
        self.assertEqual(plan.cluster_count, 0)
        self.assertEqual(len(plan.unfingerprinted), 3)

    def test_100k_findings_dedup_within_one_second(self):
        record_count = 100_000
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
                    status="open",
                ),
            )

        started = time.perf_counter()
        _groups, _unfp, _total = group_by_fingerprint(occurrences)
        grouping_seconds = time.perf_counter() - started
        self.assertLess(grouping_seconds, 1.0, f"grouping 100k took {grouping_seconds:.3f}s")

        started = time.perf_counter()
        plan = plan_clusters(occurrences)
        planning_seconds = time.perf_counter() - started
        self.assertLess(planning_seconds, 1.0, f"planning 100k took {planning_seconds:.3f}s")
        self.assertEqual(plan.total, record_count)
        self.assertGreater(plan.cluster_count, 90_000)


class CrossDedupeLedgerTests(DojoTestCase):

    """ORM-backed ledger, merge application and adjudication."""

    def setUp(self):
        super().setUp()
        self.admin = User.objects.create(
            username="cross_dedupe_admin",
            email="cross-dedupe@example.com",
            is_staff=True,
            is_superuser=True,
        )
        UserContactInfo.objects.create(user=self.admin, block_execution=True)
        self.system_settings(enable_deduplication=False, enable_product_grade=False)

        self.product_type = Product_Type.objects.create(name="Cross Dedupe PT")
        self.product = Product.objects.create(
            name="Cross Dedupe Product",
            description="Test product",
            prod_type=self.product_type,
        )
        self.test_type = Test_Type.objects.get_or_create(name="Cross Dedupe Scanner")[0]
        self.engagement = Engagement.objects.create(
            name="Cross Dedupe Engagement",
            product=self.product,
            target_start=timezone.now() - timedelta(days=30),
            target_end=timezone.now(),
        )
        self.now = timezone.now()

    def make_scans(self, offsets=(10, 5, 1)):
        scans = []
        for index, days_ago in enumerate(offsets, start=1):
            target_end = self.now - timedelta(days=days_ago)
            scans.append(
                Test.objects.create(
                    engagement=self.engagement,
                    test_type=self.test_type,
                    title=f"Cross scan {index}",
                    target_start=target_end - timedelta(hours=2),
                    target_end=target_end,
                ),
            )
        return scans

    def make_finding(self, test, title="Cross-scan shared vulnerability", severity="High", *, cwe=89, **kwargs):
        defaults = {
            "test": test,
            "title": title,
            "severity": severity,
            "description": "Cross-dedupe test finding",
            "mitigation": "Test mitigation",
            "impact": "Test impact",
            "reporter": self.admin,
            "active": True,
            "verified": False,
            "cwe": cwe,
        }
        defaults.update(kwargs)
        return Finding.objects.create(**defaults)

    def test_three_scans_same_fingerprint_builds_full_ledger(self):
        scans = self.make_scans()
        findings = [self.make_finding(scan) for scan in scans]

        report = reconcile_findings(findings, user=self.admin)

        self.assertEqual(report.clusters, 1)
        self.assertEqual(report.fingerprinted, 3)
        self.assertEqual(report.unfingerprinted, 0)
        self.assertEqual(Fingerprint.objects.count(), 1)
        fingerprint = Fingerprint.objects.get()
        self.assertEqual(len(fingerprint.key), 64)
        # Punctuation (hyphens) is normalized away in the canonical pre-image.
        self.assertIn("title=cross scan shared vulnerability", fingerprint.canonical)
        self.assertEqual(fingerprint.components["cwe"], "cwe-89")
        self.assertEqual(fingerprint.scope, f"product:{self.product.id}")

        observations = FingerprintFinding.objects.order_by("scan_time")
        self.assertEqual(observations.count(), 3)
        self.assertEqual(set(observations.values_list("scan_id", flat=True)), {scan.id for scan in scans})
        self.assertEqual(set(observations.values_list("finding_id", flat=True)), {finding.id for finding in findings})
        self.assertTrue(all(obs.fingerprint_id == fingerprint.id for obs in observations))

        history_types = list(FingerprintStatusHistory.objects.values_list("event_type", flat=True))
        self.assertEqual(history_types.count("observed"), 3)

        # The ledger is idempotent: a second reconciliation adds no duplicate rows.
        reconcile_findings(findings, user=self.admin)
        self.assertEqual(Fingerprint.objects.count(), 1)
        self.assertEqual(FingerprintFinding.objects.count(), 3)
        self.assertEqual(FingerprintStatusHistory.objects.filter(event_type="observed").count(), 3)

    def test_same_fingerprint_different_severity_auto_merges_to_max(self):
        scans = self.make_scans()
        findings = [
            self.make_finding(scans[0], severity="Low"),
            self.make_finding(scans[1], severity="High"),
            self.make_finding(scans[2], severity="Critical"),
        ]

        report = reconcile_findings(findings, user=self.admin)

        self.assertEqual(report.conflicts_detected, 1)
        self.assertEqual(report.conflicts_auto_resolved, 1)
        conflict = MergeConflict.objects.get(kind="severity")
        self.assertEqual(conflict.status, MergeConflict.STATUS_AUTO_RESOLVED)
        self.assertEqual(conflict.resolution, "severity:Critical")
        self.assertEqual(set(conflict.payload["values"]), {"Low", "High", "Critical"})

        findings[0].refresh_from_db()
        self.assertEqual(findings[0].severity, "Critical")  # canonical = earliest scan

    def test_severity_conflict_can_be_adjudicated_manually(self):
        scans = self.make_scans()
        findings = [
            self.make_finding(scans[0], severity="Low"),
            self.make_finding(scans[1], severity="High"),
            self.make_finding(scans[2], severity="Critical"),
        ]

        reconcile_findings(findings, user=self.admin, severity_policy="ask")
        conflict = MergeConflict.objects.get(kind="severity", status=MergeConflict.STATUS_OPEN)

        resolved = resolve_conflict(
            conflict,
            resolution="severity:High",
            user=self.admin,
            note="Triage: keep High per asset context",
        )
        self.assertEqual(resolved.status, MergeConflict.STATUS_RESOLVED)
        self.assertEqual(resolved.resolution, "severity:High")
        self.assertEqual(resolved.resolved_by_id, self.admin.id)
        self.assertEqual(resolved.note, "Triage: keep High per asset context")

        findings[0].refresh_from_db()
        self.assertEqual(findings[0].severity, "High")
        self.assertTrue(
            FingerprintStatusHistory.objects.filter(
                event_type="conflict_resolved",
                fingerprint_id=conflict.fingerprint_id,
            ).exists(),
        )

        with self.assertRaises(ValueError):
            resolve_conflict(conflict, resolution="severity:Bogus", user=self.admin)

    def test_status_conflict_is_recorded_and_latest_state_wins(self):
        scans = self.make_scans()
        first = self.make_finding(scans[0], title="Status conflict vuln")
        false_positive = self.make_finding(scans[1], title="Status conflict vuln")
        false_positive.false_p = True
        false_positive.save()
        last = self.make_finding(scans[2], title="Status conflict vuln")

        report = reconcile_findings([first, false_positive, last], user=self.admin)

        self.assertEqual(report.clusters, 1)
        conflict = MergeConflict.objects.get(kind="status")
        self.assertEqual(conflict.status, MergeConflict.STATUS_AUTO_RESOLVED)
        self.assertEqual(conflict.resolution, "status:open")
        first.refresh_from_db()
        self.assertTrue(first.active)
        self.assertFalse(first.false_p)

    def test_manually_closed_finding_reappearing_in_later_scan_reopens_cluster(self):
        scans = self.make_scans(offsets=(10, 5, 1))
        first = self.make_finding(scans[0], title="Manual close reappear vuln")
        second = self.make_finding(scans[1], title="Manual close reappear vuln")
        third = self.make_finding(scans[2], title="Manual close reappear vuln")

        # A human closes the earliest finding after scan 2 but before scan 3.
        close_at = self.now - timedelta(days=2)
        first.is_mitigated = True
        first.active = False
        first.mitigated = close_at
        first.mitigated_by = self.admin
        first.save()

        report = reconcile_findings([first, second, third], user=self.admin)

        self.assertEqual(report.clusters, 1)
        self.assertEqual(report.reappeared_clusters, 1)
        first.refresh_from_db()
        self.assertTrue(first.active)
        self.assertFalse(first.is_mitigated)
        self.assertIsNone(first.mitigated)
        self.assertIsNone(first.mitigated_by_id)

        history = list(
            FingerprintStatusHistory.objects.filter(
                fingerprint__key__in=Fingerprint.objects.values_list("key", flat=True),
            ).order_by("occurred_at", "id"),
        )
        event_types = [event.event_type for event in history]
        self.assertIn("manual_close", event_types)
        self.assertIn("reopened", event_types)
        manual_close = next(event for event in history if event.event_type == "manual_close")
        reopened = next(event for event in history if event.event_type == "reopened")
        self.assertLessEqual(manual_close.occurred_at, reopened.occurred_at)
        self.assertEqual(manual_close.actor_id, self.admin.id)

    def test_empty_fingerprint_findings_are_not_clustered(self):
        scan = self.make_scans(offsets=(1,))[0]
        blank_one = self.make_finding(scan, title="   ", cwe=0)
        blank_two = self.make_finding(scan, title="\t\n", cwe=0)

        report = reconcile_findings([blank_one, blank_two], user=self.admin)

        self.assertEqual(report.clusters, 0)
        self.assertEqual(report.fingerprinted, 0)
        self.assertEqual(report.unfingerprinted, 2)
        self.assertEqual(Fingerprint.objects.count(), 0)
        orphan_observations = FingerprintFinding.objects.filter(fingerprint__isnull=True)
        self.assertEqual(orphan_observations.count(), 2)
        self.assertTrue(all(not obs.fingerprint_key for obs in orphan_observations))

    def test_management_command_reconciles_ids(self):
        scans = self.make_scans()
        findings = [self.make_finding(scan) for scan in scans[:2]]
        output = io.StringIO()
        call_command(
            "cross_dedupe_reconcile",
            finding_ids=f"{findings[0].id},{findings[1].id}",
            stdout=output,
        )
        self.assertIn("Reconciled 2 findings into 1 fingerprint cluster", output.getvalue())
        self.assertEqual(Fingerprint.objects.count(), 1)


@override_settings(SECRET_KEY="cross-dedupe-api-test-secret-key")  # noqa: S106 -- test-only key
class CrossDedupeApiTests(APITestCase):

    """The read-only ledger API plus reconcile/adjudication actions."""

    def setUp(self):
        self.admin = User.objects.create(username="cross_dedupe_api_admin", is_superuser=True, is_staff=True)
        self.client.force_authenticate(user=self.admin)

        product_type = Product_Type.objects.create(name="API PT")
        product = Product.objects.create(
            name="API Product", description="API product description", prod_type=product_type,
        )
        test_type = Test_Type.objects.get_or_create(name="API Scanner")[0]
        engagement = Engagement.objects.create(
            name="API Engagement", product=product,
            target_start=timezone.now() - timedelta(days=10), target_end=timezone.now(),
        )
        now = timezone.now()
        self.scans = [
            Test.objects.create(engagement=engagement, test_type=test_type,
                                target_start=now - timedelta(days=9), target_end=now - timedelta(days=9)),
            Test.objects.create(engagement=engagement, test_type=test_type,
                                target_start=now - timedelta(days=5), target_end=now - timedelta(days=5)),
            Test.objects.create(engagement=engagement, test_type=test_type,
                                target_start=now - timedelta(days=1), target_end=now - timedelta(days=1)),
        ]
        self.findings = [
            Finding.objects.create(test=self.scans[0], title="API shared vuln", severity="Low",
                                  description="d", mitigation="m", impact="i", reporter=self.admin, cwe=89),
            Finding.objects.create(test=self.scans[1], title="API shared vuln", severity="High",
                                  description="d", mitigation="m", impact="i", reporter=self.admin, cwe=89),
            Finding.objects.create(test=self.scans[2], title="API shared vuln", severity="Critical",
                                  description="d", mitigation="m", impact="i", reporter=self.admin, cwe=89),
        ]

    def test_reconcile_list_timeline_and_resolve(self):
        list_url = reverse("cross-dedupe-fingerprint-list")
        response = self.client.get(list_url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self._results(response.data), [])

        reconcile_url = reverse("cross-dedupe-fingerprint-reconcile")
        response = self.client.post(
            reconcile_url,
            {"finding_ids": [finding.id for finding in self.findings]},
            format="json",
        )
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.data["clusters"], 1)
        self.assertEqual(response.data["conflicts_detected"], 1)

        fingerprint = Fingerprint.objects.get()
        response = self.client.get(list_url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(self._results(response.data)), 1)

        timeline_url = reverse("cross-dedupe-fingerprint-timeline", kwargs={"key": fingerprint.key})
        response = self.client.get(timeline_url)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(len(response.data["observations"]), 3)
        self.assertTrue(any(event["event_type"] == "conflict_detected" for event in response.data["history"]))

        conflicts_url = reverse("cross-dedupe-conflict-list")
        response = self.client.get(conflicts_url)
        self.assertEqual(response.status_code, 200)
        conflict = self._results(response.data)[0]
        resolve_url = reverse("cross-dedupe-conflict-resolve", kwargs={"pk": conflict["id"]})
        response = self.client.post(resolve_url, {"resolution": "severity:Medium", "note": "API adjudication"}, format="json")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.data["status"], "resolved")
        self.assertEqual(response.data["resolution"], "severity:Medium")

        self.findings[0].refresh_from_db()
        self.assertEqual(self.findings[0].severity, "Medium")

    def test_reconcile_requires_ids_or_all(self):
        response = self.client.post(reverse("cross-dedupe-fingerprint-reconcile"), {}, format="json")
        self.assertEqual(response.status_code, 400)

    @staticmethod
    def _results(data):
        if isinstance(data, dict) and "results" in data:
            return data["results"]
        return data


class BenchmarkCommandOutputTests(SimpleTestCase):

    """The benchmark payload is JSON and reports the SLA timings."""

    def test_benchmark_dedupe_payload(self):
        timings = benchmark_dedupe(1_000)
        self.assertEqual(timings["record_count"], 1_000)
        self.assertLess(timings["grouping_seconds"], 1.0)
        self.assertLess(timings["plan_seconds"], 1.0)
        # JSON-serializable as the management command emits it.
        json.dumps(timings)

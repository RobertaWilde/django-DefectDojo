"""
Reconcile cross-scan fingerprints and merge statuses.

Examples
--------
    # Reconcile specific findings (e.g. after an import batch)
    python manage.py cross_dedupe_reconcile --finding-ids 12,13,14

    # Reconcile the whole database
    python manage.py cross_dedupe_reconcile --all

    # Compute the plan without writing ledger rows or changing findings
    python manage.py cross_dedupe_reconcile --all --dry-run

    # Measure the 100k-finding dedup performance gate
    python manage.py cross_dedupe_reconcile --benchmark 100000

"""

from __future__ import annotations

import json

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from dojo.cross_dedupe.engine import SEVERITY_POLICIES, STATUS_POLICIES
from dojo.cross_dedupe.services import benchmark_dedupe, reconcile_finding_ids, reconcile_findings


class Command(BaseCommand):
    help = "Build the cross-scan fingerprint ledger, cluster findings by fingerprint and merge statuses."

    def add_arguments(self, parser):
        parser.add_argument("--finding-ids", default="", help="Comma-separated Finding ids to reconcile")
        parser.add_argument("--all", action="store_true", help="Reconcile every Finding in the database")
        parser.add_argument("--dry-run", action="store_true", help="Compute and print the plan without persisting")
        parser.add_argument("--benchmark", type=int, nargs="?", const=100_000, default=0,
                            help="Run the dedup performance benchmark (default 100000 records)")
        parser.add_argument("--severity-policy", choices=sorted(SEVERITY_POLICIES), default="max")
        parser.add_argument("--status-policy", choices=sorted(STATUS_POLICIES), default="latest")
        parser.add_argument("--no-apply-state", action="store_true",
                            help="Record the ledger/conflicts but do not write merged state back to Findings")
        parser.add_argument("--user", default="", help="Username recorded as the actor for applied merges")

    def handle(self, *args, **options):
        if options["benchmark"]:
            timings = benchmark_dedupe(options["benchmark"])
            self.stdout.write(json.dumps(timings, indent=2, sort_keys=True))
            grouping = timings["grouping_seconds"]
            plan = timings["plan_seconds"]
            if grouping >= 1.0 or plan >= 1.0:
                message = (
                    f"Performance gate exceeded: grouping={grouping}s plan={plan}s "
                    f"for {timings['record_count']} records"
                )
                raise CommandError(message)
            self.stdout.write(self.style.SUCCESS(
                f"Performance gate OK: grouping {grouping}s, planning {plan}s for {timings['record_count']} findings (<=1s)",
            ))
            return

        finding_ids = self._parse_ids(options["finding_ids"])
        if not finding_ids and not options["all"]:
            message = "Provide --finding-ids 1,2,3, --all, or --benchmark"
            raise CommandError(message)

        user = None
        if options["user"]:
            user = get_user_model().objects.filter(username=options["user"]).first()
            if user is None:
                message = f"User {options['user']!r} not found"
                raise CommandError(message)

        if options["dry_run"]:
            from dojo.models import Finding  # noqa: PLC0415

            findings = Finding.objects.all() if options["all"] else Finding.objects.filter(id__in=finding_ids)
            plan = reconcile_findings(
                findings,
                severity_policy=options["severity_policy"],
                status_policy=options["status_policy"],
                persist=False,
            )
            self.stdout.write(json.dumps({
                "total": plan.total,
                "fingerprinted": plan.fingerprinted,
                "unfingerprinted": len(plan.unfingerprinted),
                "clusters": plan.cluster_count,
                "conflicts": plan.conflict_count,
                "reappeared": plan.reappeared_count,
            }, indent=2))
            return

        if options["all"]:
            from dojo.models import Finding  # noqa: PLC0415

            findings = Finding.objects.select_related(
                "test", "test__test_type", "test__engagement", "test__engagement__product", "mitigated_by",
            ).all()
            report = reconcile_findings(
                findings,
                user=user,
                severity_policy=options["severity_policy"],
                status_policy=options["status_policy"],
                apply_state=not options["no_apply_state"],
            )
        else:
            report = reconcile_finding_ids(
                finding_ids,
                user=user,
                severity_policy=options["severity_policy"],
                status_policy=options["status_policy"],
                apply_state=not options["no_apply_state"],
            )

        self.stdout.write(self.style.SUCCESS(
            f"Reconciled {report.total_findings} findings into {report.clusters} fingerprint cluster(s); "
            f"{report.conflicts_detected} conflict(s) "
            f"({report.conflicts_auto_resolved} auto-resolved, {report.conflicts_open} open); "
            f"{report.reappeared_clusters} reappeared cluster(s); "
            f"{report.canonical_updates} canonical finding(s) updated in {report.elapsed_seconds:.3f}s",
        ))

    @staticmethod
    def _parse_ids(raw: str) -> list[int]:
        ids: list[int] = []
        for token in (raw or "").split(","):
            piece = token.strip()
            if not piece:
                continue
            try:
                ids.append(int(piece))
            except ValueError as exc:
                message = f"Invalid finding id {piece!r}"
                raise CommandError(message) from exc
        return ids

"""G1: new maintenance jobs, Operations next run and scheduler heartbeat, cron service in the stacks."""

from datetime import timedelta
from pathlib import Path

import pytest
import yaml
from django.core.cache import cache
from django.utils import timezone

from orochi.website.defaults import DUMP_STATUS_COMPLETED, RESULT_STATUS_ERROR, RESULT_STATUS_RUNNING
from orochi.website.models import Dump, IntegrityCheck, Plugin, Result, TaskLog
from orochi.website.operations import (
    PERIODIC_JOBS,
    apply_log_retention,
    collect_operations_metrics,
    fail_stalled_results,
    integrity_sweep,
    run_due_periodic_jobs,
)

pytestmark = pytest.mark.django_db
ROOT = Path(__file__).resolve().parents[3]


def test_new_jobs_are_registered():
    assert {"stalled_results", "integrity_sweep", "log_retention"} <= set(PERIODIC_JOBS)


def test_stalled_results_are_failed(dump):
    plugin = Plugin.objects.create(name="windows.pslist.PsList", operating_system="Windows")
    stuck = Result.objects.create(dump=dump, plugin=plugin, result=RESULT_STATUS_RUNNING)
    Result.objects.filter(pk=stuck.pk).update(updated_at=timezone.now() - timedelta(hours=7))
    fresh_plugin = Plugin.objects.create(name="windows.netscan.NetScan", operating_system="Windows")
    fresh = Result.objects.create(dump=dump, plugin=fresh_plugin, result=RESULT_STATUS_RUNNING)

    assert fail_stalled_results() == 1
    stuck.refresh_from_db()
    fresh.refresh_from_db()
    assert stuck.result == RESULT_STATUS_ERROR and "scheduler" in stuck.description
    assert fresh.result == RESULT_STATUS_RUNNING


def test_integrity_sweep_rotates_least_recently_verified(dump, admin, monkeypatch):
    Dump.objects.filter(pk=dump.pk).update(status=DUMP_STATUS_COMPLETED)
    other = Dump.objects.create(
        operating_system="Linux", name="other", index="11111111-x", author=admin, status=DUMP_STATUS_COMPLETED
    )
    IntegrityCheck.objects.create(dump=dump, kind="verify", ok=True)
    seen = []

    def fake_verify(d, user=None):
        seen.append(d.pk)
        return IntegrityCheck.objects.create(dump=d, kind="verify", ok=True)

    monkeypatch.setattr("orochi.website.integrity.verify_dump", fake_verify)
    assert integrity_sweep()["verified"] == "other"
    integrity_sweep()
    assert seen == [other.pk, dump.pk]


def test_log_retention_keeps_audit_unless_configured(settings):
    old = timezone.now() - timedelta(days=400)
    for name in ("periodic:x", "audit:download"):
        entry = TaskLog.objects.create(task_id=name + "-1", name=name, status="Success")
        TaskLog.objects.filter(pk=entry.pk).update(created_at=old)

    assert apply_log_retention()["task_logs"] == 1
    assert TaskLog.objects.filter(name="audit:download").exists()

    settings.AUDIT_RETENTION_DAYS = 365
    assert apply_log_retention()["audit_task_logs"] == 1


def test_operations_reports_heartbeat_and_next_run(monkeypatch):
    # No real sync jobs (they download rules and symbols): only the scheduling bookkeeping is under test
    monkeypatch.setattr("orochi.website.operations._dispatch_job", lambda key: {"ok": key})
    cache.clear()
    assert collect_operations_metrics()["scheduler_heartbeat"] is None
    run_due_periodic_jobs()
    metrics = collect_operations_metrics()
    assert metrics["scheduler_heartbeat"] is not None
    job = next(j for j in metrics["jobs"] if j["key"] == "stalled_results")
    assert job["next_run"] == job["last_log"].created_at + timedelta(hours=1)


@pytest.mark.parametrize("compose", ["docker-compose.yml", "docker-compose-swarm.yml"])
def test_cron_service_runs_scheduler_loop(compose):
    services = yaml.safe_load((ROOT / compose).read_text())["services"]
    assert "run_scheduled_jobs --loop" in services["cron"]["command"]

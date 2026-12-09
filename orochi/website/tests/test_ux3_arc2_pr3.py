"""Tests for UX-3 (safe toast links, suppress dialog, masked case badge), ARC-2 (Dask priority & hunt sharding), PR-3 (Host baseline & standing hunts)."""

import shutil
import subprocess
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from guardian.shortcuts import assign_perm

from orochi.backends.dask import DaskTaskBackend
from orochi.website.defaults import DUMP_STATUS_COMPLETED, RESULT_STATUS_SUCCESS
from orochi.website.hosts import compute_baseline_diff
from orochi.website.hunting import HuntValidationError, run_due_standing_hunts, run_hunt, start_hunt
from orochi.website.models import Case, Dump, Evidence, Finding, Host, HuntRun, Plugin, Result, TriageFinding, Value
from orochi.website.tasks import run_hunt_task

pytestmark = pytest.mark.django_db

SAFE_HTML_JS = Path(__file__).resolve().parents[2] / "static" / "js" / "orochi_safe_html.js"


def test_ux3_sanitize_toast_html_allows_only_internal_links():
    if not shutil.which("node"):
        pytest.skip("node not installed")
    script = f"""
    const safe = require({str(SAFE_HTML_JS)!r});
    const ok = safe.sanitizeToastHtml('Hunt <a href="/hunt/3/?tab=1" onclick="alert(1)">done</a>');
    if (!ok.includes('<a href="/hunt/3/?tab=1" class="underline font-semibold">done</a>')) {{
      throw new Error('Expected internal link preserved, got: ' + ok);
    }}
    if (ok.includes('onclick')) throw new Error('onclick leaked: ' + ok);

    const ext = safe.sanitizeToastHtml('<a href="https://evil.example/x">click</a>');
    if (ext.includes('<a') || ext !== 'click') throw new Error('External link not stripped: ' + ext);

    const js = safe.sanitizeToastHtml('<a href="javascript:alert(1)">boom</a>');
    if (js.includes('<a') || js !== 'boom') throw new Error('JS link not stripped: ' + js);
    """
    proc = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr


def test_ux3_triage_masks_private_case_name_and_renders_suppress_dialog(client, django_user_model):
    owner = django_user_model.objects.create_user(username="ux3_owner", password="pw")
    analyst = django_user_model.objects.create_user(username="ux3_analyst", password="pw")
    host = Host.objects.create(name="UX3-HOST")
    dump = Dump.objects.create(
        name="ux3_dump",
        index="ux3-dump-001",
        operating_system="Windows",
        author=owner,
        host=host,
        tlp="amber",
    )
    assign_perm("website.can_see", analyst, dump)
    private_case = Case.objects.create(name="TOP_SECRET_CASE_NAME", user=owner)
    evidence = Evidence.objects.create(case=private_case, dump=dump, plugin="pslist", name="ev")
    case_finding = Finding.objects.create(case=private_case, evidence=evidence)
    TriageFinding.objects.create(
        dump=dump,
        rule_id="WIN_TEST_1",
        rule_name="Test Rule",
        severity="High",
        category="Execution",
        entity="powershell.exe",
        case_finding=case_finding,
        status="escalated",
    )
    TriageFinding.objects.create(
        dump=dump,
        rule_id="WIN_TEST_2",
        rule_name="Open Rule",
        severity="Medium",
        category="Execution",
        entity="cmd.exe",
        status="open",
    )

    client.force_login(analyst)
    resp = client.get(reverse("website:dump_triage", kwargs={"index": dump.index}))
    assert resp.status_code == 200
    body = resp.content.decode()
    assert "[TLP:AMBER]" in body
    assert "TOP_SECRET_CASE_NAME" not in body
    assert "In a case" in body
    assert 'id="triage-suppress-dialog"' in body
    assert 'data-action="openSuppressDialog"' in body


def test_arc2_dask_backend_passes_priority_and_resources(monkeypatch):
    submitted = []

    class FakeClient:
        def submit(self, fn, *args, **kwargs):
            submitted.append(kwargs)
            return SimpleNamespace(key=kwargs.get("key", "k"))

    backend = DaskTaskBackend("default", params={})
    assert backend.supports_priority is True
    backend.validate_task(run_hunt_task)
    monkeypatch.setattr(DaskTaskBackend, "client", property(lambda self: FakeClient()))
    monkeypatch.setattr("orochi.backends.dask.fire_and_forget", lambda f: None)

    with override_settings(DASK_TASK_RESOURCES={run_hunt_task.name: {"HUNT": 1}}):
        backend.enqueue(run_hunt_task, (123,), {})

    assert len(submitted) == 1
    assert submitted[0]["priority"] == 10
    assert submitted[0]["resources"] == {"HUNT": 1}


def test_arc2_hunt_shards_onto_dask_and_enforces_user_concurrency(admin_user, monkeypatch):
    d1 = Dump.objects.create(
        name="shard_d1", index="shard-d1", operating_system="Windows", author=admin_user, status=DUMP_STATUS_COMPLETED
    )
    d2 = Dump.objects.create(
        name="shard_d2", index="shard-d2", operating_system="Windows", author=admin_user, status=DUMP_STATUS_COMPLETED
    )
    run = HuntRun.objects.create(owner=admin_user, kind=HuntRun.KIND_TEXT, query="svchost")

    enqueued_shards = []
    monkeypatch.setattr("orochi.website.tasks._using_dummy_task_backend", lambda: False)
    monkeypatch.setattr(
        "orochi.website.tasks.run_hunt_shard_task",
        SimpleNamespace(enqueue=lambda run_pk, dump_pk: enqueued_shards.append((run_pk, dump_pk))),
    )

    run_hunt(run.pk)
    assert set(enqueued_shards) == {(run.pk, d1.pk), (run.pk, d2.pk)}

    with override_settings(MAX_CONCURRENT_HUNTS_PER_USER=1):
        with pytest.raises(HuntValidationError, match="active hunt"):
            start_hunt(admin_user, kind=HuntRun.KIND_TEXT, query="cmd")


def test_pr3_host_baseline_set_clear_and_drift_event(client, admin_user, monkeypatch):
    host = Host.objects.create(name="PR3-DC01", criticality="high")
    base_dump = Dump.objects.create(
        name="dc01_base",
        index="pr3-base",
        operating_system="Windows",
        author=admin_user,
        host=host,
        status=DUMP_STATUS_COMPLETED,
    )
    later_dump = Dump.objects.create(
        name="dc01_later",
        index="pr3-later",
        operating_system="Windows",
        author=admin_user,
        host=host,
        status=DUMP_STATUS_COMPLETED,
    )
    plugin, _ = Plugin.objects.get_or_create(name="windows.pslist.PsList", defaults={"operating_system": "Windows"})
    r_base = Result.objects.create(dump=base_dump, plugin=plugin, result=RESULT_STATUS_SUCCESS)
    r_later = Result.objects.create(dump=later_dump, plugin=plugin, result=RESULT_STATUS_SUCCESS)
    Value.objects.create(result=r_base, value={"PID": 4, "ImageFileName": "System"})
    Value.objects.create(result=r_later, value={"PID": 4, "ImageFileName": "System"})
    Value.objects.create(result=r_later, value={"PID": 666, "ImageFileName": "mimikatz.exe"})

    queued_events = []
    monkeypatch.setattr(
        "orochi.website.event_outbox.queue_event_deliveries",
        lambda evt, **kw: queued_events.append((evt["type"], kw)),
    )

    client.force_login(admin_user)
    resp = client.post(
        reverse("website:host_detail", kwargs={"pk": host.pk}), {"action": "set_baseline", "dump": base_dump.pk}
    )
    assert resp.status_code == 302
    host.refresh_from_db()
    assert host.baseline_dump_id == base_dump.pk
    assert any(t == "host.baseline_drift" for t, _ in queued_events)

    diff = compute_baseline_diff(host, later_dump)
    assert diff is not None and diff.has_changes

    client.post(reverse("website:host_detail", kwargs={"pk": host.pk}), {"action": "clear_baseline"})
    host.refresh_from_db()
    assert host.baseline_dump_id is None


def test_pr3_standing_hunt_scans_only_new_dumps_incrementally(admin_user, monkeypatch):
    plugin, _ = Plugin.objects.get_or_create(name="windows.pslist.PsList", defaults={"operating_system": "Windows"})
    d1 = Dump.objects.create(
        name="stand_d1", index="stand-d1", operating_system="Windows", author=admin_user, status=DUMP_STATUS_COMPLETED
    )
    r1 = Result.objects.create(dump=d1, plugin=plugin, result=RESULT_STATUS_SUCCESS)
    Value.objects.create(result=r1, value={"PID": 100, "ImageFileName": "evil_beacon.exe"})

    run = start_hunt(admin_user, kind=HuntRun.KIND_TEXT, query="evil_beacon", schedule_hours=6)
    assert run.status == HuntRun.STATUS_DONE
    assert run.hits_count == 1
    assert run.last_scanned_dump_id >= d1.pk
    assert run.next_run_at is not None

    # Add a new dump after the initial hunt and make the standing hunt due
    d2 = Dump.objects.create(
        name="stand_d2", index="stand-d2", operating_system="Windows", author=admin_user, status=DUMP_STATUS_COMPLETED
    )
    r2 = Result.objects.create(dump=d2, plugin=plugin, result=RESULT_STATUS_SUCCESS)
    Value.objects.create(result=r2, value={"PID": 200, "ImageFileName": "evil_beacon.exe"})
    HuntRun.objects.filter(pk=run.pk).update(next_run_at=timezone.now() - timedelta(minutes=5))

    notified = []
    monkeypatch.setattr("orochi.website.hunting._notify_done", lambda r: notified.append(r.pk))

    summary = run_due_standing_hunts()
    assert summary["checked"] == 1
    assert summary["dumps_scanned"] == 1
    assert summary["new_hits"] == 1
    assert notified == [run.pk]

    run.refresh_from_db()
    assert run.hits_count == 2
    assert run.last_scanned_dump_id == d2.pk

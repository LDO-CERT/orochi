"""Tests for Quick Wins (C3-email, D7, A1, D3) and Operations/Periodic Jobs (C1)."""

from unittest.mock import MagicMock, patch

import pytest
from django.core import mail
from django.core.cache import cache
from django.core.management import call_command
from django.urls import reverse
from guardian.shortcuts import assign_perm

from orochi.users.models import APIToken
from orochi.website.defaults import SERVICE_EMAIL
from orochi.website.models import Case, Dump, Evidence, Folder, Service, TaskLog
from orochi.website.notifications import send_external_notifications
from orochi.website.operations import PERIODIC_JOBS, collect_operations_metrics, run_periodic_job
from orochi.website.roles import ROLE_ANALYST, set_user_role
from orochi.website.tasks import enqueue_hub_task, evaluate_dump_triage_task, hub_task_lock_key
from orochi.website.views.common import user_can_see_dump

pytestmark = pytest.mark.django_db


def test_c3_email_recipient_prefers_user_email_over_service_url(django_user_model):
    """C3-email: user.email takes precedence over email_svc.url; email_svc.url is fallback only."""
    Service.objects.update_or_create(name=SERVICE_EMAIL, defaults={"url": "fallback-soc@example.com"})
    u_with_email = django_user_model.objects.create_user(
        username="analyst_mail", email="analyst@example.com", password="pw", notify_via_email=True
    )
    u_without_email = django_user_model.objects.create_user(
        username="analyst_nomail", email="", password="pw", notify_via_email=True
    )

    mail.outbox.clear()
    send_external_notifications(u_with_email, "Alert", "Body")
    assert len(mail.outbox) == 1
    assert mail.outbox[0].to == ["analyst@example.com"]

    mail.outbox.clear()
    send_external_notifications(u_without_email, "Alert", "Body")
    assert len(mail.outbox) == 1
    assert mail.outbox[0].to == ["fallback-soc@example.com"]


def test_a1_share_case_dumps_with_collaborators_ui_and_api(client, django_user_model):
    """A1: Enabling share_dumps on case edit/API grants can_see on actor-visible folder & evidence dumps."""
    owner = django_user_model.objects.create_user(username="case_owner_a1", password="pw")
    collab = django_user_model.objects.create_user(username="case_collab_a1", password="pw")
    outsider = django_user_model.objects.create_user(username="case_outsider_a1", password="pw")
    set_user_role(owner, ROLE_ANALYST)
    set_user_role(collab, ROLE_ANALYST)

    folder = Folder.objects.create(name="incident_a1", user=owner)
    d_folder = Dump.objects.create(
        name="d_folder", index="a1-folder-idx", author=owner, folder=folder, operating_system="Windows"
    )
    d_evidence = Dump.objects.create(name="d_ev", index="a1-ev-idx", author=owner, operating_system="Windows")
    d_secret = Dump.objects.create(name="d_secret", index="a1-secret-idx", author=outsider, operating_system="Windows")
    assign_perm("website.can_see", owner, d_folder)
    assign_perm("website.can_see", owner, d_evidence)
    assign_perm("website.can_see", outsider, d_secret)

    case = Case.objects.create(name="Case A1", user=owner, folder=folder)
    Evidence.objects.create(case=case, dump=d_evidence, plugin="windows.pslist.PsList", description="ev1")
    Evidence.objects.create(case=case, dump=d_secret, plugin="windows.pslist.PsList", description="ev_secret")

    assert not user_can_see_dump(collab, d_folder)
    assert not user_can_see_dump(collab, d_evidence)

    # PATCH API with share_dumps=True
    _, raw_token = APIToken.generate_token(user=owner, name="a1-tok")
    resp = client.patch(
        f"/api/cases/{case.pk}",
        data={"collaborators": [collab.pk], "share_dumps": True},
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {raw_token}",
    )
    assert resp.status_code == 200
    assert user_can_see_dump(collab, d_folder)
    assert user_can_see_dump(collab, d_evidence)
    # Owner cannot escalate access to a dump they cannot see
    assert not user_can_see_dump(collab, d_secret)


def test_d3_enqueue_hub_task_lock_and_async_dispatch(admin, settings):
    """D3: Hub task dispatcher enforces per-dump lock and uses async enqueue outside DummyBackend."""
    dump = Dump.objects.create(name="d3_dump", index="d3-dump-idx", author=admin, operating_system="Windows")
    lock_key = hub_task_lock_key("triage", dump.pk)
    cache.delete(lock_key)

    # Pre-existing lock blocks duplicate submission
    cache.set(lock_key, "1", timeout=60)
    enqueued, already_running = enqueue_hub_task("triage", evaluate_dump_triage_task, dump, admin.pk)
    assert enqueued is False
    assert already_running is True
    cache.delete(lock_key)

    # Non-dummy backend calls .enqueue()
    settings.TASKS = {"default": {"BACKEND": "orochi.backends.dask.DaskBackend"}}
    fake_task = MagicMock()
    enqueued, already_running = enqueue_hub_task("triage", fake_task, dump, admin.pk)
    assert enqueued is True
    assert already_running is False
    fake_task.enqueue.assert_called_once_with(dump.pk, admin.pk)
    cache.delete(lock_key)


def test_c1_periodic_jobs_and_operations_dashboard(client, admin, django_user_model):
    """C1: Periodic jobs honor locks/intervals, record TaskLog, and /operations is Admin-only."""
    cache.delete("orochi:periodic_lock:recycle_bin")
    cache.delete("orochi:periodic_last:recycle_bin")

    # Non-admin gets 403
    analyst = django_user_model.objects.create_user(username="ops_analyst", password="pw")
    set_user_role(analyst, ROLE_ANALYST)
    client.force_login(analyst)
    assert client.get(reverse("website:operations")).status_code == 403

    # Admin sees Operations dashboard
    client.force_login(admin)
    from orochi.api.models import WorkerInfo

    worker = WorkerInfo(name="w1", address="tcp://10.0.0.2:4000", status="paused")
    with patch("orochi.api.routers.tasks.get_dask_cluster_state", return_value=([worker], {}, {}, 0)):
        resp = client.get(reverse("website:operations"))
    assert resp.status_code == 200
    page = resp.content.decode("utf-8")
    assert "Operations &amp; Periodic Maintenance" in page
    assert "1 Connected" in page
    assert "0 running / 1 paused / 0 other" in page
    assert "w1: Paused" in page
    assert "Paused workers do not accept new tasks." in page
    assert "Disconnected" not in page

    # Force-run recycle_bin job via POST
    resp_post = client.post(reverse("website:operations"), {"job": "recycle_bin"})
    assert resp_post.status_code == 302
    assert TaskLog.objects.filter(name="periodic:recycle_bin", status="Success").exists()

    # Running non-forced immediately after reports not_due
    res = run_periodic_job("recycle_bin", force=False)
    assert res["status"] == "not_due"

    # Management command --force works
    call_command("run_scheduled_jobs", "--force", "recycle_bin")
    with patch("orochi.api.routers.tasks.get_dask_cluster_state", return_value=([], {}, {}, 0)):
        metrics = collect_operations_metrics()
    assert metrics["dask_state"]["connected"] is False
    assert "disk" in metrics and "db_sizes" in metrics and len(metrics["jobs"]) == len(PERIODIC_JOBS)

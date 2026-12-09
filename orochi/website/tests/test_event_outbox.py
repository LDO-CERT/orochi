"""A2: event outbox, one SIEM/webhook delivery per occurrence (not per user), retried with backoff."""

import json
from datetime import timedelta
from unittest import mock

import pytest
import requests
from django.urls import reverse
from django.utils import timezone
from guardian.shortcuts import assign_perm

from orochi.website import event_outbox
from orochi.website.defaults import (
    DUMP_STATUS_COMPLETED,
    SERVICE_SIEM,
    SERVICE_SLACK,
    SERVICE_WEBHOOK,
)
from orochi.website.events import build_event, emit_event
from orochi.website.models import EventDelivery, Service, TaskLog
from orochi.website.notifications import deliver_webhook_payload, notify_external, redact_url

pytestmark = pytest.mark.django_db

HOOK = "https://hooks.example.org/services/T000/B000/s3cr3tT0k3n?sig=abc"
OK = mock.Mock(status_code=200)


def _prefs(user, **channels):
    user.enable_notifications = True
    user.notify_on_dump_completion = True
    user.notify_on_task_completion = True
    for name in ("notify_via_webhook", "notify_via_slack", "notify_via_email"):
        setattr(user, name, channels.get(name, False))
    user.save()
    return user


@pytest.fixture
def three_viewers(dump, admin, analyst_user, user):
    for u in (admin, analyst_user, user):
        assign_perm("website.can_see", u, dump)
    return [admin, analyst_user, user]


@pytest.fixture
def siem():
    return Service.objects.create(name=SERVICE_SIEM, url="https://siem.example/services/collector", key="")


@pytest.fixture
def webhook():
    return Service.objects.create(name=SERVICE_WEBHOOK, url=HOOK, key="k")


def test_dump_status_change_reaches_siem_and_webhook_once(
    dump, three_viewers, siem, webhook, django_capture_on_commit_callbacks
):
    _prefs(three_viewers[0], notify_via_webhook=True)
    _prefs(three_viewers[1], notify_via_webhook=True)
    with (
        mock.patch("orochi.website.integrations.forward_to_siem", return_value={"success": True}) as fwd,
        mock.patch("orochi.website.notifications.requests.post", return_value=OK) as post,
        mock.patch("orochi.website.signals.notify_user"),
        django_capture_on_commit_callbacks(execute=True),
    ):
        dump.status = DUMP_STATUS_COMPLETED
        dump.save()

    assert fwd.call_count == 1  # three users can see the dump: one SIEM event
    hook_calls = [c for c in post.call_args_list if c.args[0] == HOOK]
    assert len(hook_calls) == 1  # two users asked for webhooks: one POST listing both
    body = json.loads(hook_calls[0].kwargs["data"])
    assert sorted(body["recipients"]) == sorted(u.username for u in three_viewers[:2])
    assert body["id"] == fwd.call_args.args[0]["id"]
    assert EventDelivery.objects.filter(status=EventDelivery.STATUS_DELIVERED).count() == 2


def test_webhook_needs_a_recipient_who_asked_for_it(dump, three_viewers, siem, webhook):
    queued = notify_external(three_viewers, "Dump Updated", "x", "dump")
    assert [d.service.name for d in EventDelivery.objects.filter(pk__in=queued["deliveries"])] == [SERVICE_SIEM]


def test_same_event_is_queued_once(siem, webhook, analyst_user):
    _prefs(analyst_user, notify_via_webhook=True)
    event = build_event("watchlist.hit", title="t")
    emit_event(event)
    emit_event(event)
    notify_external([analyst_user], "t", "m", "finding", event=event)
    notify_external([analyst_user], "t", "m", "finding", event=event)
    assert EventDelivery.objects.filter(event_id=event["id"]).count() == 2  # SIEM + webhook, once each


def test_retry_with_backoff_then_delivered(webhook, analyst_user):
    _prefs(analyst_user, notify_via_webhook=True)
    event = build_event("task.finished", title="t")
    (pk,) = event_outbox.queue_event_deliveries(event, siem=False, webhook_recipients=[analyst_user.username])
    with mock.patch("orochi.website.notifications.requests.post", return_value=mock.Mock(status_code=503)):
        assert event_outbox.deliver(pk) == EventDelivery.STATUS_PENDING
    d = EventDelivery.objects.get(pk=pk)
    assert d.attempts == 1 and d.last_status_code == 503 and d.next_attempt_at > timezone.now()

    with mock.patch("orochi.website.notifications.requests.post", return_value=OK) as post:
        assert event_outbox.retry_due_deliveries()["due"] == 0  # not due yet
        EventDelivery.objects.filter(pk=pk).update(next_attempt_at=timezone.now() - timedelta(seconds=1))
        assert event_outbox.retry_due_deliveries()["delivered"] == 1
    assert post.call_count == 1
    d.refresh_from_db()
    assert d.status == EventDelivery.STATUS_DELIVERED and d.attempts == 2 and d.delivered_at


@pytest.mark.parametrize(("code", "status"), [(400, "failed"), (404, "failed"), (429, "pending"), (500, "pending")])
def test_client_errors_fail_at_once(webhook, code, status):
    (pk,) = event_outbox.queue_event_deliveries(
        build_event("notification", title="t"), siem=False, webhook_recipients=["a"]
    )
    with mock.patch("orochi.website.notifications.requests.post", return_value=mock.Mock(status_code=code)):
        assert event_outbox.deliver(pk) == status


def test_gives_up_after_max_attempts(webhook):
    (pk,) = event_outbox.queue_event_deliveries(
        build_event("notification", title="t"), siem=False, webhook_recipients=["a"]
    )
    with mock.patch("orochi.website.notifications.requests.post", side_effect=requests.ConnectionError("down")):
        for _ in range(event_outbox.MAX_ATTEMPTS):
            EventDelivery.objects.filter(pk=pk).update(next_attempt_at=timezone.now())
            event_outbox.deliver(pk)
    d = EventDelivery.objects.get(pk=pk)
    assert d.status == EventDelivery.STATUS_FAILED and d.attempts == event_outbox.MAX_ATTEMPTS
    assert event_outbox.deliver(pk) is None  # failed rows are not sent again


def test_errors_never_store_the_webhook_token(webhook):
    (pk,) = event_outbox.queue_event_deliveries(
        build_event("notification", title="t"), siem=False, webhook_recipients=["a"]
    )
    exc = requests.ConnectionError(f"Max retries exceeded with url: {HOOK} (Caused by timeout)")
    with mock.patch("orochi.website.notifications.requests.post", side_effect=exc):
        event_outbox.deliver(pk)
    assert "s3cr3tT0k3n" not in EventDelivery.objects.get(pk=pk).last_error
    assert redact_url(HOOK) == "https://hooks.example.org/…"

    with mock.patch("orochi.website.notifications.requests.post", side_effect=exc):
        deliver_webhook_payload(HOOK, {"event": "x"}, max_attempts=1, backoff_base=0)
    log = TaskLog.objects.filter(name="webhook:dump").latest("created_at")
    assert "s3cr3tT0k3n" not in log.error and "hooks.example.org" in log.error


def test_webhook_title_is_plain_text(webhook, analyst_user, django_capture_on_commit_callbacks):
    _prefs(analyst_user, notify_via_webhook=True)
    with (
        mock.patch("orochi.website.notifications.requests.post", return_value=OK) as post,
        django_capture_on_commit_callbacks(execute=True),
    ):
        notify_external([analyst_user], "<b>Plugin</b> Updated", "<b>pslist</b> done", "dump")
    body = json.loads(post.call_args.kwargs["data"])
    assert body["title"] == "Plugin Updated" and body["message"] == "pslist done"


def test_slack_once_per_user_with_plain_title(analyst_user, user):
    Service.objects.create(name=SERVICE_SLACK, url="https://hooks.slack.example/x", key="")
    _prefs(analyst_user, notify_via_slack=True)
    _prefs(user)  # no personal channel
    with mock.patch("orochi.website.notifications.requests.post") as post:
        notify_external([analyst_user, user], "<b>Task</b> Ended", "done", "task")
    assert post.call_count == 1
    assert post.call_args.kwargs["json"]["text"].startswith("*Task Ended*")


def test_scheduler_loop_retries_and_operations_shows_deliveries(client, admin, webhook):
    from orochi.website.operations import apply_log_retention, run_due_periodic_jobs

    (pk,) = event_outbox.queue_event_deliveries(
        build_event("notification", title="t"), siem=False, webhook_recipients=["a"]
    )
    with (
        mock.patch("orochi.website.notifications.requests.post", return_value=OK),
        mock.patch("orochi.website.operations.run_periodic_job", return_value={"status": "not_due"}),
    ):
        results = run_due_periodic_jobs()
    assert results[0]["job"] == "event_deliveries" and results[0]["status"] == "ok"
    assert EventDelivery.objects.get(pk=pk).status == EventDelivery.STATUS_DELIVERED

    EventDelivery.objects.filter(pk=pk).update(created_at=timezone.now() - timedelta(days=31))
    assert apply_log_retention()["event_deliveries"] == 1

    failed = EventDelivery.objects.create(
        event_id="e1", event_type="notification", service=webhook, status="failed", attempts=5, last_error="HTTP 500"
    )
    client.force_login(admin)
    page = client.get(reverse("website:operations")).content.decode()
    assert "Event Deliveries" in page and "HTTP 500" in page
    assert failed.pk


def test_redact_url_handles_invalid_port_without_crashing():
    assert redact_url("https://hooks.example.org:notaport/secret") == "<invalid url>"
    assert redact_url("https://hooks.example.org:99999/secret") == "<invalid url>"


def test_slack_skips_empty_url_and_respects_verify_ssl(analyst_user):
    slack = Service.objects.create(name=SERVICE_SLACK, url="", key="")
    _prefs(analyst_user, notify_via_slack=True)
    with mock.patch("orochi.website.notifications.requests.post") as post:
        notify_external([analyst_user], "Task Ended", "done", "task")
    assert post.call_count == 0

    slack.url = "https://hooks.slack.example/ok"
    slack.verify_ssl = False
    slack.save(update_fields=["url", "verify_ssl"])
    with mock.patch("orochi.website.notifications.requests.post") as post:
        notify_external([analyst_user], "Task Ended", "done", "task")
    assert post.call_count == 1
    assert post.call_args.args[0] == "https://hooks.slack.example/ok"
    assert post.call_args.kwargs["verify"] is False


def test_queue_event_deliveries_generates_unique_id_when_missing(siem):
    first = event_outbox.queue_event_deliveries({"type": "notification", "title": "a"})
    second = event_outbox.queue_event_deliveries({"type": "notification", "title": "b"})
    assert len(first) == 1 and len(second) == 1 and first != second


def test_ops1_requeue_delivery_and_requeue_failed_never_touch_delivered(monkeypatch):
    from orochi.website.event_outbox import requeue_delivery, requeue_failed

    svc = Service.objects.create(name=SERVICE_WEBHOOK, url="https://hooks.example/ops1")
    failed_row = EventDelivery.objects.create(
        event_id="evt-ops1-fail",
        event_type="triage.findings",
        service=svc,
        payload={"type": "triage.findings"},
        status=EventDelivery.STATUS_FAILED,
        attempts=5,
        last_error="HTTP 500",
        last_status_code=500,
    )
    delivered_row = EventDelivery.objects.create(
        event_id="evt-ops1-ok",
        event_type="dump.status",
        service=svc,
        payload={"type": "dump.status"},
        status=EventDelivery.STATUS_DELIVERED,
        attempts=1,
    )
    monkeypatch.setattr("orochi.website.event_outbox._dispatch", lambda pks: None)

    assert requeue_delivery(delivered_row.pk) is False
    assert requeue_delivery(failed_row.pk) is True
    failed_row.refresh_from_db()
    assert failed_row.status == EventDelivery.STATUS_PENDING
    assert failed_row.attempts == 0
    assert failed_row.last_error == ""

    failed_row.status = EventDelivery.STATUS_FAILED
    failed_row.save(update_fields=["status"])
    assert requeue_failed(service_filter="siem") == 0
    assert requeue_failed(service_filter="webhook") == 1
    delivered_row.refresh_from_db()
    assert delivered_row.status == EventDelivery.STATUS_DELIVERED


def test_ops1_dead_letter_alerts_superusers_on_permanent_failure(monkeypatch, django_user_model):
    from orochi.website.event_outbox import deliver

    admin = django_user_model.objects.create_superuser(username="ops1_admin_alert", email="a@x.io", password="pw")
    svc = Service.objects.create(name=SERVICE_WEBHOOK, url="https://hooks.example/dl")
    row = EventDelivery.objects.create(
        event_id="evt-ops1-dl",
        event_type="triage.findings",
        service=svc,
        payload={"type": "triage.findings"},
        status=EventDelivery.STATUS_PENDING,
        attempts=4,
    )
    monkeypatch.setattr("orochi.website.event_outbox._send", lambda d: (False, 500))
    notified = []
    monkeypatch.setattr(
        "orochi.website.notifier.notify_users",
        lambda users, msg, **kw: notified.append(([u.pk for u in users], msg, kw)),
    )

    with _on_commit_immediate(monkeypatch):
        status = deliver(row.pk)
    assert status == EventDelivery.STATUS_FAILED
    assert len(notified) == 1
    assert admin.pk in notified[0][0]
    assert "triage.findings" in notified[0][1]
    assert notified[0][2].get("kind") == "error"


class _on_commit_immediate:
    def __init__(self, monkeypatch):
        self.monkeypatch = monkeypatch

    def __enter__(self):
        self.monkeypatch.setattr("django.db.transaction.on_commit", lambda fn, *a, **kw: fn())

    def __exit__(self, *args):
        pass


def test_ops1_operations_view_retry_single_bulk_and_service_filter(client, admin_user, monkeypatch):
    svc_wh = Service.objects.create(name=SERVICE_WEBHOOK, url="https://hooks.example/ui")
    svc_siem = Service.objects.create(name=SERVICE_SIEM, url="https://siem.example/ui")
    d_wh = EventDelivery.objects.create(
        event_id="evt-ui-wh",
        event_type="triage.findings",
        service=svc_wh,
        payload={"type": "triage.findings", "secret": "ok"},
        status=EventDelivery.STATUS_FAILED,
        attempts=5,
        last_error="HTTP 502",
        last_status_code=502,
    )
    d_siem = EventDelivery.objects.create(
        event_id="evt-ui-siem",
        event_type="watchlist.hit",
        service=svc_siem,
        payload={"type": "watchlist.hit"},
        status=EventDelivery.STATUS_FAILED,
        attempts=5,
        last_error="HTTP 503",
        last_status_code=503,
    )
    monkeypatch.setattr("orochi.website.event_outbox._dispatch", lambda pks: None)
    client.force_login(admin_user)

    resp = client.get(reverse("website:operations") + "?ed_service=webhook")
    assert resp.status_code == 200
    body = resp.content.decode()
    assert "evt-ui-wh" in body
    assert "evt-ui-siem" not in body
    assert "Retry All Failed (1)" in body

    post_single = client.post(
        reverse("website:operations"),
        {"action": "retry_delivery", "delivery_id": str(d_wh.pk)},
    )
    assert post_single.status_code == 302
    d_wh.refresh_from_db()
    assert d_wh.status == EventDelivery.STATUS_PENDING

    post_bulk = client.post(
        reverse("website:operations"),
        {"action": "retry_all_failed", "ed_service": "siem"},
    )
    assert post_bulk.status_code == 302
    d_siem.refresh_from_db()
    assert d_siem.status == EventDelivery.STATUS_PENDING

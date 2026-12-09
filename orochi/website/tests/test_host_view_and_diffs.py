"""Host page, automatic diff with the previous dump of the host, notifications and timeline API (audit B4)."""

from datetime import timedelta
from unittest.mock import patch
from uuid import uuid4

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.urls import reverse
from django.utils import timezone
from guardian.shortcuts import assign_perm

from orochi.website.defaults import DUMP_STATUS_COMPLETED, RESULT_STATUS_SUCCESS
from orochi.website.hosts import backfill_host, diff_with_previous, notify_host_diff, previous_completed_dump
from orochi.website.models import Dump, Host, HostDiff, Plugin, Result, Value

pytestmark = pytest.mark.django_db


def _dump(host, owner, name, *, days_ago=0, status=DUMP_STATUS_COMPLETED, risk=0):
    dump = Dump.objects.create(
        operating_system="Windows",
        name=f"{name}_{uuid4().hex[:4]}",
        index=str(uuid4()),
        author=owner,
        host=host,
        upload=SimpleUploadedFile("t.raw", b"x"),
        risk_score=risk,
    )
    Dump.objects.filter(pk=dump.pk).update(created_at=timezone.now() - timedelta(days=days_ago), status=status)
    dump.refresh_from_db()
    assign_perm("can_see", owner, dump)
    return dump


def _pslist(dump, names):
    plugin, _ = Plugin.objects.get_or_create(name="windows.pslist.PsList", defaults={"operating_system": "Windows"})
    result, _ = Result.objects.update_or_create(dump=dump, plugin=plugin, defaults={"result": RESULT_STATUS_SUCCESS})
    Value.objects.filter(result=result).delete()
    Value.objects.bulk_create(
        [Value(result=result, value={"PID": 100 + i, "PPID": 4, "ImageFileName": n}) for i, n in enumerate(names)]
    )


@pytest.fixture
def host(db):
    return Host.objects.create(name=f"ws-{uuid4().hex[:6]}")


def test_previous_dump_skips_newer_incomplete_and_deleted(host, admin):
    old = _dump(host, admin, "old", days_ago=5)
    _dump(host, admin, "processing", days_ago=3, status=2)
    current = _dump(host, admin, "current", days_ago=1)
    _dump(host, admin, "later", days_ago=0)

    assert previous_completed_dump(current) == old
    assert previous_completed_dump(old) is None


def test_diff_with_previous_stores_summary_with_new_processes(host, admin):
    before = _dump(host, admin, "before", days_ago=2)
    after = _dump(host, admin, "after", days_ago=1)
    _pslist(before, ["System", "explorer.exe"])
    _pslist(after, ["System", "explorer.exe", "evil.exe"])

    with patch("orochi.website.hosts.notify_user") as notify:
        host_diff = diff_with_previous(after)

    assert host_diff.dump_before == before and host_diff.dump_after == after
    assert host_diff.summary["new_processes"] == 1
    assert host_diff.summary["new_process_names"] == ["evil.exe"]
    assert host_diff.has_changes
    notify.assert_called_once()
    # recomputing keeps one row per pair
    diff_with_previous(after, notify=False)
    assert HostDiff.objects.filter(dump_before=before, dump_after=after).count() == 1


def test_notification_only_to_users_who_see_both_dumps(host, admin, analyst_user):
    before = _dump(host, admin, "before", days_ago=2)
    after = _dump(host, admin, "after", days_ago=1)
    assign_perm("can_see", analyst_user, after)  # sees only the later dump
    host_diff = HostDiff.objects.create(host=host, dump_before=before, dump_after=after, summary={"new_processes": 2})

    with patch("orochi.website.hosts.notify_user") as notify:
        count = notify_host_diff(host_diff)

    assert count == 1
    assert notify.call_args.args[0] == admin


def test_no_notification_without_changes(host, admin):
    before = _dump(host, admin, "before", days_ago=2)
    after = _dump(host, admin, "after", days_ago=1)
    host_diff = HostDiff.objects.create(host=host, dump_before=before, dump_after=after, summary={"new_processes": 0})
    with patch("orochi.website.hosts.notify_user") as notify:
        assert notify_host_diff(host_diff) == 0
    notify.assert_not_called()


def test_finalize_dump_queues_host_diff_only_for_dumps_with_a_host(host, admin):
    from orochi.utils.volatility_dask_elk import finalize_dump

    with_host = _dump(host, admin, "h", status=2)
    without_host = _dump(None, admin, "nohost", status=2)
    # finalize_dump closes stale connections for the Dask worker: keep the test connection open
    with (
        patch("orochi.utils.volatility_dask_elk.close_old_connections"),
        patch("orochi.website.tasks.compute_host_diff_task") as task,
    ):
        finalize_dump(None, with_host.pk)
        finalize_dump(None, without_host.pk)
    task.enqueue.assert_called_once_with(with_host.pk)
    with_host.refresh_from_db()
    assert with_host.status == DUMP_STATUS_COMPLETED


def test_backfill_command_adds_missing_consecutive_diffs(host, admin):
    a = _dump(host, admin, "a", days_ago=3)
    b = _dump(host, admin, "b", days_ago=2)
    c = _dump(host, admin, "c", days_ago=1)
    HostDiff.objects.create(host=host, dump_before=a, dump_after=b, summary={})

    assert backfill_host(host) == 1
    assert HostDiff.objects.filter(dump_before=b, dump_after=c).exists()
    call_command("backfill_host_diffs", host=host.name)
    assert HostDiff.objects.filter(host=host).count() == 2


def test_host_page_lists_visible_dumps_and_diffs(client, host, admin, analyst_user):
    a = _dump(host, admin, "first", days_ago=2, risk=10)
    b = _dump(host, admin, "second", days_ago=1, risk=70)
    HostDiff.objects.create(host=host, dump_before=a, dump_after=b, summary={"new_processes": 3})

    client.force_login(admin)
    html = client.get(reverse("website:host_detail", kwargs={"pk": host.pk})).content.decode()
    assert a.name in html and b.name in html
    assert "+3 processes" in html
    assert 'id="host-risk-data"' in html  # chart with two dumps

    # a user who sees no dump of the host gets a 404
    client.force_login(analyst_user)
    assert client.get(reverse("website:host_detail", kwargs={"pk": host.pk})).status_code == 404


def test_diff_hidden_when_one_dump_is_not_visible(client, host, admin, analyst_user):
    a = _dump(host, admin, "first", days_ago=2)
    b = _dump(host, admin, "second", days_ago=1)
    assign_perm("can_see", analyst_user, b)
    HostDiff.objects.create(host=host, dump_before=a, dump_after=b, summary={"new_processes": 3})

    client.force_login(analyst_user)
    html = client.get(reverse("website:host_detail", kwargs={"pk": host.pk})).content.decode()
    assert b.name in html and a.name not in html
    assert "+3 processes" not in html


def test_host_update_and_readonly_refused(client, host, admin, readonly_user):
    _dump(host, admin, "only", days_ago=1)
    client.force_login(admin)
    url = reverse("website:host_detail", kwargs={"pk": host.pk})
    resp = client.post(url, {"action": "update", "criticality": "high", "tags": "dc, finance"})
    assert resp.status_code == 302
    host.refresh_from_db()
    assert host.criticality == "high" and host.tags == ["dc", "finance"]

    dump = Dump.objects.filter(host=host).first()
    assign_perm("can_see", readonly_user, dump)
    client.force_login(readonly_user)
    assert client.post(url, {"action": "update", "criticality": "low"}).status_code == 404
    host.refresh_from_db()
    assert host.criticality == "high"


def test_host_by_name_redirects(client, host, admin, analyst_user):
    _dump(host, admin, "only")
    client.force_login(admin)
    resp = client.get(reverse("website:host_by_name"), {"name": host.name})
    assert resp.status_code == 302 and resp.url == reverse("website:host_detail", kwargs={"pk": host.pk})
    assert client.get(reverse("website:host_by_name"), {"name": "nope"}).status_code == 404

    # A user who sees no dump on the host gets 404 rather than leaking host existence/pk
    client.force_login(analyst_user)
    assert client.get(reverse("website:host_by_name"), {"name": host.name}).status_code == 404


def test_timeline_api_filters_by_visibility(client, host, admin, analyst_user):
    a = _dump(host, admin, "first", days_ago=2)
    b = _dump(host, admin, "second", days_ago=1)
    HostDiff.objects.create(host=host, dump_before=a, dump_after=b, summary={"new_connections": 1})

    client.force_login(admin)
    data = client.get(f"/api/hosts/{host.pk}/timeline").json()
    assert [d["index"] for d in data["dumps"]] == [a.index, b.index]
    assert data["diffs"][0]["has_changes"] is True

    client.force_login(analyst_user)
    assert client.get(f"/api/hosts/{host.pk}/timeline").status_code == 404


@pytest.mark.parametrize(
    ("terminated", "expected"), [(0, ">0 terminated<"), (None, ">0 terminated<"), (2, ">-2 processes<")]
)
def test_terminated_badge_has_no_minus_for_zero(client, host, admin, terminated, expected):
    a = _dump(host, admin, "first", days_ago=2)
    b = _dump(host, admin, "second", days_ago=1)
    summary = {"new_processes": 1}
    if terminated is not None:
        summary["terminated_processes"] = terminated
    HostDiff.objects.create(host=host, dump_before=a, dump_after=b, summary=summary)

    client.force_login(admin)
    html = client.get(reverse("website:host_detail", kwargs={"pk": host.pk})).content.decode()
    assert expected in html
    assert "-0 processes" not in html
    assert "+1 processes" in html

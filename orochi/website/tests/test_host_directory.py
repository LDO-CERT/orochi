"""U1: Fleet Host Directory, delete from the UI, high-criticality hosts notified with priority."""

from unittest import mock
from uuid import uuid4

import pytest
from django.urls import reverse
from guardian.shortcuts import assign_perm

from orochi.website.detection.engine import notify_new_serious_findings, notify_severities_for
from orochi.website.hosts import host_directory
from orochi.website.models import Dump, Host

pytestmark = pytest.mark.django_db


def _dump(author, host, risk, name=None):
    d = Dump.objects.create(
        operating_system="Windows", name=name or f"d_{uuid4().hex[:6]}", index=str(uuid4()), author=author, host=host
    )
    Dump.objects.filter(pk=d.pk).update(risk_score=risk)
    assign_perm("can_see", author, d)
    return d


@pytest.fixture
def fleet(admin, analyst_user):
    web = Host.objects.create(name="web01", criticality="high", tags=["dmz", "linux"])
    dc = Host.objects.create(name="dc01", criticality="medium", tags=["ad"])
    _dump(analyst_user, web, 40, "web-mon")
    _dump(admin, web, 90, "web-admin-only")  # not visible to the analyst
    _dump(analyst_user, dc, 10)
    return {"web": web, "dc": dc}


def test_directory_counts_only_visible_dumps_and_sorts_by_criticality(analyst_user, admin, fleet):
    rows = host_directory(analyst_user)
    assert [r["host"].name for r in rows] == ["web01", "dc01"]  # high criticality first
    web = rows[0]
    assert web["dumps"] == 1 and web["max_risk"] == 40 and web["last_name"] == "web-mon"
    assert host_directory(admin)[0]["max_risk"] == 90
    assert [r["host"].name for r in host_directory(analyst_user, tag="ad")] == ["dc01"]
    assert [r["host"].name for r in host_directory(analyst_user, criticality="high")] == ["web01"]


def test_page_filters_and_delete(client, admin, analyst_user, fleet):
    client.force_login(analyst_user)
    page = client.get(reverse("website:hosts_list"), {"q": "web"})
    assert page.status_code == 200 and b"web01" in page.content and b"dc01" not in page.content
    assert b"web-admin-only" not in page.content

    url = reverse("website:hosts_list")
    client.post(url, {"action": "delete", "host": fleet["web"].pk})  # analyst did not author every dump
    assert Host.objects.filter(pk=fleet["web"].pk).exists()
    client.post(url, {"action": "delete", "host": fleet["dc"].pk})
    assert not Host.objects.filter(pk=fleet["dc"].pk).exists()
    assert Dump.objects.filter(host__isnull=True).count() == 1  # dumps stay, without host


def test_high_criticality_host_notifies_medium_findings_with_priority(admin, fleet):
    dump = Dump.objects.filter(host=fleet["web"]).first()
    assert "Medium" in notify_severities_for(dump)
    assert "Medium" not in notify_severities_for(Dump.objects.filter(host=fleet["dc"]).first())

    finding = mock.Mock(severity="Medium", score=10, rule_name="Odd parent", entity="x.exe")
    with (
        mock.patch("orochi.website.notifier.notify_user") as notify,
        mock.patch("orochi.website.signals._safe_async_external_notifications") as external,
    ):
        notify_new_serious_findings(dump, [finding])
    assert notify.called and "[PRIORITY]" in notify.call_args.args[1]
    assert external.call_args.args[1].startswith("[PRIORITY]")

"""Milestone 1 hotfix: IOC enrichment task, host RBAC, watchlist hits after revocation, playbook access, CSV export."""

import hashlib
from unittest.mock import patch
from uuid import uuid4

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from guardian.shortcuts import assign_perm, remove_perm

from orochi.website.defaults import RESULT_STATUS_SUCCESS
from orochi.website.models import DetectionRule, Dump, DumpIOC, Host, Plugin, Result, Value, WatchlistHit

pytestmark = pytest.mark.django_db


def _dump(owner, host=None, *, see=()):
    dump = Dump.objects.create(
        operating_system="Windows",
        name=f"d_{uuid4().hex[:6]}",
        index=str(uuid4()),
        author=owner,
        host=host,
        upload=SimpleUploadedFile("t.raw", b"x"),
        sha256=hashlib.sha256(b"x").hexdigest(),
    )
    for u in (owner, *see):
        assign_perm("can_see", u, dump)
    return dump


def test_enrich_dump_iocs_task_enriches_only_unenriched(admin):
    from orochi.website.tasks import enrich_dump_iocs_task

    dump = _dump(admin)
    fresh = DumpIOC.objects.create(dump=dump, ioc_type="ip", value="10.0.0.1", source_plugin="netscan")
    DumpIOC.objects.create(
        dump=dump, ioc_type="ip", value="10.0.0.2", source_plugin="netscan", enrichment={"vt": {"ok": 1}}
    )
    with patch("orochi.website.ioc.enrich_ioc") as enrich:
        out = enrich_dump_iocs_task.func(dump.pk, admin.pk)
    assert out["enriched"] == 1
    assert [c.args[0].pk for c in enrich.call_args_list] == [fresh.pk]


def test_hosts_api_lists_only_visible_hosts(client, admin, analyst_user):
    mine = Host.objects.create(name=f"mine-{uuid4().hex[:4]}")
    hidden = Host.objects.create(name=f"hidden-{uuid4().hex[:4]}")
    empty = Host.objects.create(name=f"empty-{uuid4().hex[:4]}")
    _dump(analyst_user, mine)
    _dump(admin, hidden)

    client.force_login(analyst_user)
    names = {h["name"] for h in client.get("/api/hosts/").json()}
    assert mine.name in names and empty.name in names
    assert hidden.name not in names

    client.force_login(admin)
    assert hidden.name in {h["name"] for h in client.get("/api/hosts/").json()}


def test_hosts_api_delete_requires_admin_or_exclusive_author(client, admin, analyst_user):
    shared = Host.objects.create(name=f"shared-{uuid4().hex[:4]}")
    _dump(analyst_user, shared)
    _dump(admin, shared, see=[analyst_user])
    hidden = Host.objects.create(name=f"hidden-{uuid4().hex[:4]}")
    _dump(admin, hidden)
    own = Host.objects.create(name=f"own-{uuid4().hex[:4]}")
    _dump(analyst_user, own)

    client.force_login(analyst_user)
    assert client.delete(f"/api/hosts/{shared.name}").status_code == 403
    assert client.delete(f"/api/hosts/{hidden.name}").status_code == 404
    assert client.delete(f"/api/hosts/{own.name}").status_code == 200
    assert Host.objects.filter(pk=shared.pk).exists() and Host.objects.filter(pk=hidden.pk).exists()

    client.force_login(admin)
    assert client.delete(f"/api/hosts/{shared.name}").status_code == 200


def test_host_detail_edit_needs_visibility_on_all_dumps(client, admin, analyst_user):
    host = Host.objects.create(name=f"ws-{uuid4().hex[:4]}", criticality="medium")
    _dump(analyst_user, host)
    other = _dump(admin, host)
    url = f"/host/{host.pk}/"

    client.force_login(analyst_user)
    assert client.get(url).context["can_edit"] is False
    assert client.post(url, {"action": "update", "criticality": "high", "tags": "x"}).status_code == 404
    host.refresh_from_db()
    assert host.criticality == "medium"

    assign_perm("can_see", analyst_user, other)
    assert client.get(url).context["can_edit"] is True
    assert client.post(url, {"action": "update", "criticality": "high", "tags": "x"}).status_code == 302
    host.refresh_from_db()
    assert host.criticality == "high"


def test_watchlist_hits_hidden_after_dump_access_revoked(client, admin, analyst_user):
    dump = _dump(admin, see=[analyst_user])
    plugin, _ = Plugin.objects.get_or_create(name="windows.pslist.PsList", defaults={"operating_system": "Windows"})
    result = Result.objects.create(dump=dump, plugin=plugin, result=RESULT_STATUS_SUCCESS)
    value = Value.objects.create(result=result, value={"ImageFileName": "evil.exe"})
    wl = DetectionRule.objects.create(
        owner=analyst_user,
        mode=DetectionRule.MODE_WATCH,
        engine=DetectionRule.ENGINE_TEXT,
        name="evil",
        definition="evil",
    )
    WatchlistHit.objects.create(watchlist=wl, dump=dump, result=result, value=value, preview="evil.exe")

    client.force_login(analyst_user)
    assert client.get(f"/api/watchlists/{wl.pk}").json()["hit_count"] == 1
    assert client.get(f"/api/watchlists/{wl.pk}/hits").json()["count"] == 1

    remove_perm("can_see", analyst_user, dump)
    assert client.get(f"/api/watchlists/{wl.pk}").json()["hit_count"] == 0
    assert client.get(f"/api/watchlists/{wl.pk}/hits").json()["count"] == 0
    page = client.get(f"/watchlists?watchlist={wl.pk}")
    assert page.status_code == 200
    assert len(page.context["hits_page"].object_list) == 0
    assert page.context["watchlists"][0].hit_count == 0


def test_playbook_launch_denied_without_dump_access(client, admin, analyst_user):
    dump = _dump(admin)
    client.force_login(analyst_user)
    resp = client.post(f"/api/playbooks/win_injection_followup/launch/{dump.index}")
    assert resp.status_code == 403, resp.content
    resp = client.get(f"/api/playbooks/win_injection_followup/status/{dump.index}")
    assert resp.status_code == 403


def test_ioc_csv_export_neutralizes_formulas(client, admin):
    dump = _dump(admin)
    DumpIOC.objects.create(dump=dump, ioc_type="domain", value='=HYPERLINK("x")', source_plugin="+cmd")
    client.force_login(admin)
    resp = client.get(f"/dump/{dump.index}/iocs/export-file?format=csv")
    assert resp.status_code == 200
    body = resp.content.decode()
    assert "'=HYPERLINK" in body and "'+cmd" in body

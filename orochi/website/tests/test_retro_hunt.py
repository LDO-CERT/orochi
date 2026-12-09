"""P2: unified retro-hunt (text, YARA, Sigma) over visible dumps, with progress, cap and actions on hits."""

import json
from uuid import uuid4

import pytest
from django.urls import reverse
from guardian.shortcuts import assign_perm

from orochi.website.defaults import RESULT_STATUS_SUCCESS
from orochi.website.hunting import HuntValidationError, start_hunt, validate_hunt
from orochi.website.models import Case, DetectionRule, Dump, Evidence, HuntRun, Plugin, Result, Value

pytestmark = pytest.mark.django_db

SIGMA = "title: Encoded PowerShell\ndetection:\n  sel:\n    Args|contains: '-enc'\n  condition: sel\n"
YARA = 'rule mimi { strings: $a = "mimikatz" condition: $a }'


@pytest.fixture
def dumps(admin, user):
    cmdline, _ = Plugin.objects.get_or_create(name="windows.cmdline.CmdLine", defaults={"operating_system": "Windows"})
    pslist, _ = Plugin.objects.get_or_create(name="windows.pslist.PsList", defaults={"operating_system": "Windows"})
    created = []
    for name, visible in (("hunt-a", True), ("hunt-b", True), ("zz-not-yours", False)):
        d = Dump.objects.create(operating_system="Windows", name=name, index=str(uuid4()), author=admin)
        if visible:
            assign_perm("can_see", user, d)
        r = Result.objects.create(dump=d, plugin=cmdline, result=RESULT_STATUS_SUCCESS)
        Value.objects.bulk_create(
            [
                Value(result=r, value={"PID": 7, "Process": "powershell.exe", "Args": "powershell -enc AAA"}),
                Value(result=r, value={"PID": 8, "Process": "mimikatz.exe", "Args": "mimikatz sekurlsa"}),
            ]
        )
        r2 = Result.objects.create(dump=d, plugin=pslist, result=RESULT_STATUS_SUCCESS)
        Value.objects.create(result=r2, value={"PID": 7, "ImageFileName": "powershell.exe"})
        created.append(d)
    return created


def test_validation():
    with pytest.raises(HuntValidationError):
        validate_hunt("text", "  ")
    with pytest.raises(HuntValidationError):
        validate_hunt("sigma", "title: x")
    with pytest.raises(HuntValidationError):
        validate_hunt("yara", "rule broken {")


def test_text_hunt_covers_every_visible_dump(user, dumps):
    run = start_hunt(user, kind="text", query="powershell")
    assert run.status == HuntRun.STATUS_DONE
    assert run.dumps_total == 2 and run.dumps_done == 2
    assert run.hits_count == 4  # cmdline + pslist row in each visible dump
    assert run.rows_scanned == 6
    assert "zz-not-yours" not in set(run.hits.values_list("dump__name", flat=True))


def test_yara_and_sigma_hunts(user, dumps):
    yara = start_hunt(user, kind="yara", query=YARA)
    assert yara.hits_count == 2 and yara.hits.first().matches[0]["rule"] == "mimi"
    sigma = start_hunt(user, kind="sigma", query=SIGMA, plugin_filter="cmdline.CmdLine")
    assert sigma.hits_count == 2 and sigma.hits.first().row["PID"] == 7


def test_scope_and_cap(user, dumps, monkeypatch):
    case = Case.objects.create(name="hunt case", user=user)
    Evidence.objects.create(case=case, dump=dumps[0])
    assert start_hunt(user, kind="text", query="powershell", case=case).dumps_total == 1

    monkeypatch.setattr(HuntRun, "MAX_HITS", 3)
    capped = start_hunt(user, kind="text", query="powershell")
    assert capped.truncated and capped.hits_count == 3


def test_console_and_actions(client, user, dumps):
    client.force_login(user)
    resp = client.post(reverse("website:hunt"), {"kind": "sigma", "query": SIGMA, "name": "enc"})
    run = HuntRun.objects.get(owner=user)
    assert resp.status_code == 302 and resp["Location"] == reverse("website:hunt_detail", kwargs={"pk": run.pk})
    page = client.get(resp["Location"])
    assert page.status_code == 200 and b"hunt-a" in page.content
    assert client.get(resp["Location"], {"partial": "progress"}).status_code == 200

    case = Case.objects.create(name="promote here", user=user)
    hit_ids = list(run.hits.values_list("pk", flat=True))
    client.post(resp["Location"], {"action": "promote", "case": case.pk, "hits": hit_ids})
    assert Evidence.objects.filter(case=case).count() == len(hit_ids)

    client.post(resp["Location"], {"action": "create_rule"})
    rule = DetectionRule.objects.get(mode=DetectionRule.MODE_TRIAGE, engine=DetectionRule.ENGINE_SIGMA, owner=user)
    assert rule.enabled is False  # analysts' rules wait for an administrator

    text = start_hunt(user, kind="text", query="mimikatz")
    client.post(reverse("website:hunt_detail", kwargs={"pk": text.pk}), {"action": "save_watchlist"})
    assert DetectionRule.objects.get(mode=DetectionRule.MODE_WATCH, owner=user).query == "mimikatz"


def test_other_users_cannot_open_a_hunt(client, user, analyst_user, dumps):
    run = start_hunt(user, kind="text", query="powershell")
    client.force_login(analyst_user)
    assert client.get(reverse("website:hunt_detail", kwargs={"pk": run.pk})).status_code == 404


def test_api(client, user, dumps):
    client.force_login(user)
    resp = client.post(
        "/api/hunts/", data=json.dumps({"kind": "text", "query": "mimikatz"}), content_type="application/json"
    )
    assert resp.status_code == 201, resp.content
    run_id = resp.json()["id"]
    assert client.get(f"/api/hunts/{run_id}").json()["status"] == "done"
    hits = client.get(f"/api/hunts/{run_id}/hits").json()
    assert {h["dump_name"] for h in hits} == {"hunt-a", "hunt-b"}
    bad = client.post(
        "/api/hunts/", data=json.dumps({"kind": "yara", "query": "rule x {"}), content_type="application/json"
    )
    assert bad.status_code == 400

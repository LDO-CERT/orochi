"""Tests for unified DetectionRule model, rules_engine/, resilient WatchlistHit, /rules-hub/, /api/detection-rules/ & pack v2."""

import pytest
from django.urls import reverse

from orochi.website.automation_pack import PACK_FORMAT_V2, export_pack, import_pack
from orochi.website.defaults import DUMP_STATUS_COMPLETED, RESULT_STATUS_SUCCESS
from orochi.website.models import (
    DetectionRule,
    Dump,
    Plugin,
    Result,
    TriageFinding,
    Value,
    WatchlistHit,
)
from orochi.website.rules_engine import (
    RuleValidationError,
    launch_hunt_from_rule,
    match_result,
    rule_matches_finding,
    validate_rule_payload,
)
from orochi.website.tests.test_csp_d3 import _assert_no_inline_js
from orochi.website.watchlists import run_watchlist_on_result

pytestmark = pytest.mark.django_db

VALID_SIGMA = """
title: Encoded PowerShell
detection:
  selection:
    ImageFileName|contains: powershell
  condition: selection
"""


def test_detection_rule_compatibility_properties_and_fks(admin_user):
    plugin, _ = Plugin.objects.get_or_create(name="windows.pslist.PsList", defaults={"operating_system": "Windows"})
    hr = DetectionRule.objects.create(
        name="Unified Sigma",
        slug="unified-sigma-compat",
        mode=DetectionRule.MODE_TRIAGE,
        engine=DetectionRule.ENGINE_SIGMA,
        visibility=DetectionRule.VISIBILITY_GLOBAL,
        definition=VALID_SIGMA,
        owner=admin_user,
        config={"severity": "Critical", "score": 45, "mitre_technique": "T1059"},
    )
    assert hr.yaml_content == VALID_SIGMA
    assert hr.severity == "Critical" and hr.score == 45 and hr.mitre_technique == "T1059"
    assert hr.author == admin_user

    wl = DetectionRule.objects.create(
        owner=admin_user,
        mode=DetectionRule.MODE_WATCH,
        engine=DetectionRule.ENGINE_TEXT,
        name="Unified WL",
        definition="mimikatz",
        config={"notify": False},
    )
    wl.plugins.add(plugin)
    assert wl.kind == DetectionRule.ENGINE_TEXT and wl.query == "mimikatz" and wl.notify is False
    assert wl.get_kind_display() == "Text"

    sr = DetectionRule.objects.create(
        name="Unified Sup",
        mode=DetectionRule.MODE_SUPPRESS,
        engine=DetectionRule.ENGINE_SUPPRESSION,
        definition="WIN_TEST_1",
        scope=DetectionRule.SCOPE_GLOBAL,
        owner=admin_user,
        config={"entity_pattern": "svchost*"},
    )
    assert sr.rule_id == "WIN_TEST_1" and sr.entity_pattern == "svchost*" and sr.created_by == admin_user
    assert sr.matches("WIN_TEST_1", "svchost.exe") is True
    assert sr.matches("WIN_OTHER", "svchost.exe") is False

    dump = Dump.objects.create(
        name="compat_dump",
        index="compat-dump-001",
        operating_system="Windows",
        author=admin_user,
        status=DUMP_STATUS_COMPLETED,
    )
    finding = TriageFinding.objects.create(
        dump=dump,
        rule_id="WIN_TEST_1",
        rule_name="Test",
        category="Process",
        severity="Medium",
        description="desc",
        entity="svchost.exe",
        status=TriageFinding.STATUS_FALSE_POSITIVE,
        suppressed_by_rule=sr,
    )
    assert sr.suppressed_findings.filter(pk=finding.pk).exists()


def test_rules_engine_validator_and_rbac(django_user_model, admin_user):
    analyst = django_user_model.objects.create_user(username="dr_analyst", password="pw")

    with pytest.raises(RuleValidationError, match="global"):
        validate_rule_payload(
            engine=DetectionRule.ENGINE_TEXT,
            mode=DetectionRule.MODE_WATCH,
            definition="powershell",
            owner=analyst,
            visibility=DetectionRule.VISIBILITY_GLOBAL,
        )

    with pytest.raises(RuleValidationError, match="Invalid YARA"):
        validate_rule_payload(
            engine=DetectionRule.ENGINE_YARA,
            mode=DetectionRule.MODE_WATCH,
            definition="rule broken { condition: ",
            owner=admin_user,
        )

    res = validate_rule_payload(
        engine=DetectionRule.ENGINE_SIGMA,
        mode=DetectionRule.MODE_TRIAGE,
        definition=VALID_SIGMA,
        owner=admin_user,
        visibility=DetectionRule.VISIBILITY_GLOBAL,
    )
    assert res["engine"] == "sigma"


def test_rules_engine_matchers_and_resilient_watchlist_hit(admin_user):
    dump = Dump.objects.create(
        name="dr_dump", index="dr-dump-001", operating_system="Windows", author=admin_user, status=DUMP_STATUS_COMPLETED
    )
    plugin, _ = Plugin.objects.get_or_create(name="windows.pslist.PsList", defaults={"operating_system": "Windows"})
    result = Result.objects.create(dump=dump, plugin=plugin, result=RESULT_STATUS_SUCCESS)
    val = Value.objects.create(result=result, value={"PID": 512, "ImageFileName": "powershell.exe"})

    wl = DetectionRule.objects.create(
        owner=admin_user,
        mode=DetectionRule.MODE_WATCH,
        engine=DetectionRule.ENGINE_TEXT,
        name="PS Watch",
        definition="powershell",
    )
    assert run_watchlist_on_result(wl, result, notify=False) == 1
    hit = WatchlistHit.objects.get(watchlist=wl)
    assert hit.row_sha256 and hit.row.get("ImageFileName") == "powershell.exe"
    # Hit survives Value deletion (plugin re-run)
    val.delete()
    hit.refresh_from_db()
    assert hit.value_id is None
    assert hit.row["PID"] == 512

    # Recreate value and test DetectionRule Sigma matcher + 1-click hunt
    Value.objects.create(result=result, value={"PID": 512, "ImageFileName": "powershell.exe"})
    dr = DetectionRule.objects.create(
        name="Sigma PS",
        slug="sigma-ps-test",
        engine=DetectionRule.ENGINE_SIGMA,
        mode=DetectionRule.MODE_TRIAGE,
        owner=admin_user,
        visibility=DetectionRule.VISIBILITY_GLOBAL,
        definition=VALID_SIGMA,
    )
    hits = match_result(dr, result)
    assert len(hits) == 1 and hits[0]["row"]["PID"] == 512

    hunt_run = launch_hunt_from_rule(admin_user, dr)
    assert hunt_run.rule_id == dr.pk
    assert hunt_run.hits_count >= 1

    sup = DetectionRule.objects.create(
        name="Sup PS",
        slug="sup-ps-test",
        engine=DetectionRule.ENGINE_SUPPRESSION,
        mode=DetectionRule.MODE_SUPPRESS,
        owner=admin_user,
        definition="WIN_PS_1",
        config={"entity_pattern": "powershell*"},
    )
    assert rule_matches_finding(sup, "WIN_PS_1", "powershell.exe") is True
    assert rule_matches_finding(sup, "WIN_OTHER", "powershell.exe") is False


def test_rules_hub_ui_csp_and_api_crud_and_pack_v2(client, admin_user):
    client.force_login(admin_user)

    # UI GET + CSP enforce + zero inline JS
    resp = client.get(reverse("website:rules_hub"))
    assert resp.status_code == 200
    assert "Content-Security-Policy" in resp
    _assert_no_inline_js(resp.content.decode())

    # API validate + create + list + patch + hunt + delete
    val_resp = client.post(
        "/api/detection-rules/validate",
        data={"engine": "text", "mode": "watch", "definition": "mimikatz"},
        content_type="application/json",
    )
    assert val_resp.status_code == 200 and val_resp.json()["valid"] is True

    create_resp = client.post(
        "/api/detection-rules/",
        data={"name": "API Mimikatz", "engine": "text", "mode": "watch", "definition": "mimikatz"},
        content_type="application/json",
    )
    assert create_resp.status_code == 201
    rule_id = create_resp.json()["id"]

    list_resp = client.get("/api/detection-rules/?mode=watch")
    assert list_resp.status_code == 200
    assert any(r["id"] == rule_id for r in list_resp.json())

    patch_resp = client.patch(
        f"/api/detection-rules/{rule_id}",
        data={"enabled": False},
        content_type="application/json",
    )
    assert patch_resp.status_code == 200 and patch_resp.json()["enabled"] is False

    hunt_resp = client.post(f"/api/detection-rules/{rule_id}/hunt")
    assert hunt_resp.status_code == 201 and "hunt_id" in hunt_resp.json()

    # Automation pack v2 roundtrip
    pack = export_pack(admin_user)
    pack["format"] = PACK_FORMAT_V2
    assert any(r["name"] == "API Mimikatz" for r in pack["detection_rules"])
    DetectionRule.objects.filter(pk=rule_id).delete()
    imp = import_pack(pack, admin_user)
    assert imp["created"]["detection_rules"] >= 1
    assert DetectionRule.objects.filter(name="API Mimikatz").exists()

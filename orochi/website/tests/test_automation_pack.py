"""P4: playbook visibility (private/team/global) and orochi-automation-pack/v1 export and import."""

import json

import pytest

from orochi.website.automation_pack import PACK_FORMAT, AutomationPackError, export_pack, import_pack
from orochi.website.models import DetectionRule, Playbook, Plugin
from orochi.website.playbooks import create_custom_playbook, get_available_playbooks, get_playbook

pytestmark = pytest.mark.django_db

SIGMA = "title: enc\nlevel: high\ndetection:\n  sel:\n    Args|contains: '-enc'\n  condition: sel\n"


@pytest.fixture
def pslist(db):
    return Plugin.objects.get_or_create(name="windows.pslist.PsList", defaults={"operating_system": "Windows"})[0]


def _ids(user):
    return {p["id"] for p in get_available_playbooks(user=user) if p["is_custom"]}


def test_visibility_controls_who_sees_a_playbook(user, analyst_user, admin, pslist):
    private = create_custom_playbook("mine", "Windows", [pslist.name], user=user)
    team = create_custom_playbook("shared", "Windows", [pslist.name], user=user, visibility="team")
    assert private["visibility"] == "private"
    assert _ids(analyst_user) == {team["id"]}
    assert get_playbook(private["id"], user=analyst_user) is None
    assert get_playbook(team["id"], user=analyst_user)["can_delete"] is False
    with pytest.raises(ValueError, match="administrators"):
        create_custom_playbook("lib", "Windows", [pslist.name], user=user, visibility="global")
    assert create_custom_playbook("lib", "Windows", [pslist.name], user=admin, visibility="global")["visibility"] == (
        "global"
    )


def test_export_then_import_round_trip(user, analyst_user, pslist):
    create_custom_playbook("baseline", "Windows", [pslist.name], user=user, tags=["ir"])
    DetectionRule.objects.create(
        owner=user,
        mode=DetectionRule.MODE_WATCH,
        engine=DetectionRule.ENGINE_TEXT,
        name="ps",
        definition="powershell",
    )
    pack = export_pack(user)
    assert pack["format"] == PACK_FORMAT
    assert [p["name"] for p in pack["playbooks"]] == ["baseline"]
    assert pack["hunting_rules"] == []  # rules travel only in packs exported by administrators

    report = import_pack(json.loads(json.dumps(pack)), analyst_user)
    assert report["created"]["playbooks"] == 1 and report["created"]["watchlists"] == 1
    imported = Playbook.objects.get(user=analyst_user)
    assert imported.visibility == "private" and imported.plugin_names == [pslist.name]

    again = import_pack(pack, analyst_user)
    assert again["created"]["playbooks"] == 0 and len(again["skipped"]) == 2


def test_dry_run_saves_nothing_and_invalid_items_are_reported(user, pslist):
    pack = {
        "format": PACK_FORMAT,
        "playbooks": [{"name": "ok", "operating_system": "Windows", "plugins": [pslist.name]}, {"name": ""}],
        "watchlists": [{"name": "empty", "kind": "text", "query": ""}],
    }
    report = import_pack(pack, user, dry_run=True)
    assert report["created"]["playbooks"] == 1 and len(report["errors"]) == 2
    assert not Playbook.objects.exists()


def test_rules_need_an_administrator(user, admin):
    pack = {
        "format": PACK_FORMAT,
        "hunting_rules": [{"slug": "enc", "name": "enc", "yaml_content": SIGMA}, {"slug": "bad", "yaml_content": "x"}],
        "suppressions": [{"rule_id": "PROC_X", "entity_pattern": "svchost*"}],
    }
    with pytest.raises(AutomationPackError):
        import_pack(pack, user)
    report = import_pack(pack, admin)
    assert report["created"]["hunting_rules"] == 1 and report["created"]["suppressions"] == 1
    assert DetectionRule.objects.filter(
        mode=DetectionRule.MODE_TRIAGE, engine=DetectionRule.ENGINE_SIGMA, slug="enc"
    ).exists()
    assert (
        DetectionRule.objects.get(
            mode=DetectionRule.MODE_SUPPRESS, engine=DetectionRule.ENGINE_SUPPRESSION, definition="PROC_X"
        ).scope
        == "global"
    )
    assert any("bad" in e for e in report["errors"])
    exported = export_pack(admin)
    assert [r["slug"] for r in exported["hunting_rules"]] == ["enc"]


def test_api_export_and_import(client, user, pslist):
    create_custom_playbook("api pb", "Windows", [pslist.name], user=user)
    client.force_login(user)
    resp = client.get("/api/playbooks/pack/export")
    assert resp.status_code == 200 and "attachment" in resp["Content-Disposition"]
    pack = resp.json()
    pack["playbooks"][0]["name"] = "api pb copy"
    resp = client.post("/api/playbooks/pack/import", data=json.dumps({"pack": pack}), content_type="application/json")
    assert resp.status_code == 200 and resp.json()["created"]["playbooks"] == 1
    bad = client.post(
        "/api/playbooks/pack/import", data=json.dumps({"pack": {"format": "x"}}), content_type="application/json"
    )
    assert bad.status_code == 400

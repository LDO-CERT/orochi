"""G4: TLP 2.0 / PAP marking of cases and dumps, carried by exports, and blocking of restricted external exports."""

import json
from unittest import mock

import pytest
from django.urls import reverse

from orochi.website.case_reporting import export_case_to_markdown, export_case_to_stix
from orochi.website.integrations import build_thehive_case_payload, export_case_to_thehive, forward_case_to_siem
from orochi.website.ioc import export_iocs_to_stix
from orochi.website.models import Case, DumpIOC, Evidence, TaskLog
from orochi.website.tlp import (
    TLPExportBlocked,
    effective_case_tlp,
    guard_external_export,
    most_restrictive_tlp,
)

pytestmark = pytest.mark.django_db


@pytest.fixture
def case_with_dump(admin, dump):
    case = Case.objects.create(name="tlp case", user=admin)
    Evidence.objects.create(case=case, dump=dump)
    return case


def test_defaults_and_ordering(dump):
    assert dump.tlp == "green" and dump.pap == "green"
    assert most_restrictive_tlp(["green", "amber+strict", "amber"]) == "amber+strict"
    assert most_restrictive_tlp([None, "bogus"]) == "green"


def test_case_inherits_most_restrictive_dump_marking(case_with_dump, dump):
    assert effective_case_tlp(case_with_dump) == "green"
    dump.tlp = "red"
    dump.save()
    assert case_with_dump.effective_tlp == "red"


def test_exports_carry_marking(case_with_dump, dump):
    dump.tlp, dump.pap = "amber", "red"
    dump.save()
    DumpIOC.objects.create(dump=dump, ioc_type="ip", value="185.220.101.7", source_plugin="netscan")

    bundle = export_iocs_to_stix(dump, list(dump.iocs.all()))
    marking = bundle["objects"][0]
    assert marking["type"] == "marking-definition" and marking["definition"] == {"tlp": "amber"}
    assert all(o["object_marking_refs"] == [marking["id"]] for o in bundle["objects"][1:])

    case_bundle = json.loads(export_case_to_stix(case_with_dump))
    assert case_bundle["objects"][0]["name"] == "TLP:AMBER"

    payload = build_thehive_case_payload(case_with_dump)
    assert payload["tlp"] == 2 and payload["pap"] == 3
    assert "tlp:amber" in payload["tags"]
    assert export_case_to_markdown(case_with_dump).startswith("**TLP:AMBER · PAP:RED**")


def test_red_external_exports_are_blocked_and_audited(case_with_dump, dump, admin):
    dump.tlp = "red"
    dump.save()
    with pytest.raises(TLPExportBlocked):
        forward_case_to_siem(case_with_dump, user=admin)
    with pytest.raises(TLPExportBlocked):
        export_case_to_thehive(case_with_dump, push=True, user=admin)
    # Building the payload locally (no push) is a download, not an external export
    assert export_case_to_thehive(case_with_dump, push=False)["pushed"] is False
    assert TaskLog.objects.filter(name="audit:tlp_export_blocked").count() == 2


def test_amber_external_export_is_allowed_and_audited(admin):
    guard_external_export("amber", "MISP", user=admin, target="dump:x")
    entry = TaskLog.objects.get(name="audit:tlp_export")
    assert json.loads(entry.result)["destination"] == "MISP"


def test_red_dump_narrative_refuses_remote_llm(dump, settings):
    from orochi.website.ai_narrative import generate_dump_narrative

    dump.tlp = "red"
    dump.save()
    with (
        mock.patch(
            "orochi.website.ai_narrative.get_local_ollama_config",
            return_value=("https://llm.example.com", "m", None),
        ),
        pytest.raises(TLPExportBlocked),
    ):
        generate_dump_narrative(dump)


def test_api_updates_case_and_dump_marking(client, admin, dump, case_with_dump):
    client.force_login(admin)
    resp = client.patch(
        f"/api/cases/{case_with_dump.pk}",
        data=json.dumps({"tlp": "TLP:AMBER+STRICT", "pap": "amber"}),
        content_type="application/json",
    )
    assert resp.status_code == 200, resp.content
    case_with_dump.refresh_from_db()
    assert (case_with_dump.tlp, case_with_dump.pap) == ("amber+strict", "amber")

    bad = client.patch(
        f"/api/cases/{case_with_dump.pk}", data=json.dumps({"tlp": "purple"}), content_type="application/json"
    )
    assert bad.status_code == 422

    resp = client.patch(
        reverse("api:edit_index", kwargs={"pk": dump.index}),
        data=json.dumps({"tlp": "red"}),
        content_type="application/json",
    )
    assert resp.status_code == 200, resp.content
    dump.refresh_from_db()
    assert dump.tlp == "red"


def test_case_detail_shows_badge(client, admin, case_with_dump):
    client.force_login(admin)
    resp = client.get(reverse("website:case_detail", args=[case_with_dump.pk]))
    assert resp.status_code == 200
    assert b'data-tlp="green"' in resp.content

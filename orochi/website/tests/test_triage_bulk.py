"""U2: bulk triage dispositions with one risk recalculation, promotion to a case with the "In case" badge."""

import json
from unittest import mock

import pytest
from django.urls import reverse

from orochi.website.models import Case, Finding, TriageFinding

pytestmark = pytest.mark.django_db


def _finding(dump, n, severity="High"):
    return TriageFinding.objects.create(
        dump=dump,
        rule_id=f"RULE_{n}",
        rule_name=f"Rule {n}",
        category="process",
        severity=severity,
        score=20,
        description=f"finding {n}",
        entity=f"proc{n}.exe",
        raw_data={"PID": n},
    )


@pytest.fixture
def findings(dump):
    return [_finding(dump, n) for n in range(3)]


def test_bulk_false_positive_recalculates_risk_once(client, admin, dump, findings):
    client.force_login(admin)
    with mock.patch("orochi.website.detection.engine.recalculate_dump_risk_score", return_value=0) as recalc:
        resp = client.post(
            reverse("website:triage_bulk", args=[dump.index]),
            {"finding": [findings[0].pk, findings[1].pk], "bulk_action": "false_positive", "disposition_note": "lab"},
            HTTP_HX_REQUEST="true",
        )
    assert resp.status_code == 200 and "2 finding(s) updated" in resp["HX-Trigger"]
    recalc.assert_called_once()
    statuses = dict(TriageFinding.objects.values_list("rule_id", "status"))
    assert statuses == {"RULE_0": "false_positive", "RULE_1": "false_positive", "RULE_2": "open"}
    assert TriageFinding.objects.get(rule_id="RULE_0").disposition_note == "lab"


def test_bulk_promote_links_case_finding_and_shows_badge(client, admin, dump, findings):
    case = Case.objects.create(name="IR-42", user=admin)
    client.force_login(admin)
    url = reverse("website:triage_bulk", args=[dump.index])
    resp = client.post(url, {"finding": [f.pk for f in findings[:2]], "bulk_action": "promote", "case_id": case.pk})
    assert resp.status_code == 200
    promoted = TriageFinding.objects.get(pk=findings[0].pk)
    assert promoted.case_finding.case == case and promoted.status == "escalated"
    assert Finding.objects.filter(case=case).count() == 2
    page = client.get(reverse("website:dump_triage", args=[dump.index]))
    assert b"In case IR-42" in page.content and b"triage-bulk-form" in page.content

    again = client.post(url, {"finding": [findings[0].pk], "bulk_action": "promote", "case_id": case.pk})
    assert "already in a case" in again["HX-Trigger"] and Finding.objects.filter(case=case).count() == 2


def test_bulk_rejects_bad_input_and_readonly(client, admin, user, dump, findings):
    client.force_login(admin)
    url = reverse("website:triage_bulk", args=[dump.index])
    assert client.post(url, {"bulk_action": "false_positive"}).status_code == 400
    assert client.post(url, {"finding": [findings[0].pk], "bulk_action": "nope"}).status_code == 400
    assert client.post(url, {"finding": [findings[0].pk], "bulk_action": "promote"}).status_code == 400
    client.force_login(user)  # cannot see the dump
    assert client.post(url, {"finding": [findings[0].pk], "bulk_action": "open"}).status_code == 403


def test_api_bulk_by_fingerprint_and_single_returns_fingerprint(client, admin, dump, findings):
    client.force_login(admin)
    resp = client.post(
        f"/api/dumps/{dump.index}/triage/bulk",
        data=json.dumps({"fingerprints": [findings[2].fingerprint], "action": "accepted"}),
        content_type="application/json",
    )
    assert resp.status_code == 200 and resp.json()["updated"] == 1
    assert TriageFinding.objects.get(pk=findings[2].pk).status == "accepted"
    single = client.patch(f"/api/dumps/{dump.index}/triage/{findings[0].pk}/disposition?status=escalated")
    assert single.status_code == 200 and single.json()["fingerprint"] == findings[0].fingerprint


def test_single_promote_view_links_back(client, admin, dump, findings):
    case = Case.objects.create(name="IR-7", user=admin)
    client.force_login(admin)
    resp = client.post(
        reverse("website:promote_to_finding"),
        {"item_type": "triage", "item_id": findings[1].pk, "case_id": case.pk, "severity": "Critical"},
    )
    assert resp.status_code == 200
    tf = TriageFinding.objects.get(pk=findings[1].pk)
    assert tf.case_finding.severity == "Critical" and tf.case_finding.case == case


def test_case_scoped_suppression_needs_a_linked_case(client, admin, dump, findings):
    from orochi.website.detection.engine import active_suppression_rules_for_dump
    from orochi.website.models import DetectionRule, Evidence

    linked = Case.objects.create(name="IR-linked", user=admin)
    Evidence.objects.create(case=linked, dump=dump, name="dump")
    other = Case.objects.create(name="IR-other", user=admin)
    client.force_login(admin)
    url = reverse("website:triage_bulk", args=[dump.index])
    base = {"finding": [findings[0].pk], "bulk_action": "false_positive", "suppression_scope": "case"}

    assert client.post(url, base).status_code == 400  # no case chosen
    resp = client.post(url, {**base, "case_id": other.pk})
    assert resp.status_code == 400 and b"not linked" in resp.content
    assert client.post(url, {**base, "case_id": linked.pk}).status_code == 200

    rule = DetectionRule.objects.get(mode=DetectionRule.MODE_SUPPRESS)
    assert rule.scope == "case" and rule.case == linked and rule.host is None
    assert rule in active_suppression_rules_for_dump(dump)
    assert TriageFinding.objects.get(pk=findings[0].pk).suppressed_by_rule == rule

    # Without a suppression scope the bulk action creates no rule.
    client.post(url, {"finding": [findings[1].pk], "bulk_action": "false_positive"})
    assert DetectionRule.objects.filter(mode=DetectionRule.MODE_SUPPRESS).count() == 1


def test_api_single_disposition_with_case_scope(client, admin, dump, findings):
    from orochi.website.models import DetectionRule, Evidence

    case = Case.objects.create(name="IR-api", user=admin)
    Evidence.objects.create(case=case, dump=dump, name="dump")
    client.force_login(admin)
    url = f"/api/dumps/{dump.index}/triage/{findings[0].pk}/disposition"
    query = "status=false_positive&create_suppression=true&suppression_scope=case"
    assert client.patch(f"{url}?{query}").status_code == 400
    resp = client.patch(f"{url}?{query}&suppression_case_id={case.pk}")
    assert resp.status_code == 200
    assert DetectionRule.objects.get(pk=resp.json()["suppression_rule_id"]).case == case

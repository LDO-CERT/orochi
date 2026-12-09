"""G2: governance of triage suppression rules (scopes per role, default expiry, page, API, re-application)."""

import json
from datetime import timedelta
from uuid import uuid4

import pytest
from django.urls import reverse
from django.utils import timezone
from guardian.shortcuts import assign_perm

from orochi.website.detection.disposition import DispositionError, set_disposition
from orochi.website.detection.suppressions import (
    can_manage_rule,
    reapply_rule,
    release_expired_rules,
    update_rule,
    visible_rules,
)
from orochi.website.models import DetectionRule, Dump, Host, TriageFinding

pytestmark = pytest.mark.django_db


def _finding(dump, rule_id="PROC_X", entity="evil.exe"):
    return TriageFinding.objects.create(
        dump=dump,
        rule_id=rule_id,
        rule_name=rule_id,
        category="process",
        severity="High",
        score=20,
        description="d",
        entity=entity,
        raw_data={"entity": entity, "n": str(uuid4())},
    )


@pytest.fixture
def host(db):
    return Host.objects.create(name="WS-01")


@pytest.fixture
def host_dumps(admin, analyst_user, host):
    dumps = []
    for n in range(2):
        d = Dump.objects.create(name=f"ws01-{n}", index=str(uuid4()), author=admin, host=host)
        assign_perm("website.can_see", analyst_user, d)
        dumps.append(d)
    return dumps


def test_global_scope_is_reserved_to_admins(analyst_user, reviewer_user, admin, dump):
    f = _finding(dump)
    for user in (analyst_user, reviewer_user):
        with pytest.raises(DispositionError, match="administrators"):
            set_disposition(dump, [f], status="false_positive", user=user, create_suppression=True)
    report = set_disposition(dump, [f], status="false_positive", user=admin, create_suppression=True)
    rule = DetectionRule.objects.get(pk=report["suppression_rule_ids"][0])
    assert rule.scope == "global" and rule.expires_at is not None
    assert timedelta(days=89) < rule.expires_at - timezone.now() <= timedelta(days=90)


def test_new_rule_is_applied_to_the_other_dumps_of_its_scope(
    analyst_user, host_dumps, django_capture_on_commit_callbacks
):
    first, second = host_dumps
    f1, f2 = _finding(first), _finding(second)
    other = _finding(second, rule_id="OTHER")
    with django_capture_on_commit_callbacks(execute=True):
        set_disposition(
            first, [f1], status="false_positive", user=analyst_user, create_suppression=True, suppression_scope="host"
        )
    f2.refresh_from_db()
    other.refresh_from_db()
    rule = DetectionRule.objects.get(mode=DetectionRule.MODE_SUPPRESS)
    assert f2.status == "false_positive" and f2.suppressed_by_rule == rule
    assert other.status == "open"

    # Same finding, same scope: the existing rule is reused.
    f3 = _finding(first)
    set_disposition(
        first, [f3], status="false_positive", user=analyst_user, create_suppression=True, suppression_scope="host"
    )
    assert DetectionRule.objects.filter(mode=DetectionRule.MODE_SUPPRESS).count() == 1


def test_revoke_and_expiry_release_the_findings(analyst_user, user, host_dumps, django_capture_on_commit_callbacks):
    first, second = host_dumps
    f1, f2 = _finding(first), _finding(second)
    with django_capture_on_commit_callbacks(execute=True):
        set_disposition(
            first, [f1], status="false_positive", user=analyst_user, create_suppression=True, suppression_scope="host"
        )
    rule = DetectionRule.objects.get(mode=DetectionRule.MODE_SUPPRESS)

    assert not can_manage_rule(user, rule)
    with pytest.raises(PermissionError):
        update_rule(rule, user, action="revoke")
    with django_capture_on_commit_callbacks(execute=True):
        update_rule(rule, analyst_user, action="revoke")
    assert set(TriageFinding.objects.values_list("status", flat=True)) == {"open"}

    with django_capture_on_commit_callbacks(execute=True):
        update_rule(rule, analyst_user, action="reactivate")
    assert set(TriageFinding.objects.values_list("status", flat=True)) == {"false_positive"}

    with pytest.raises(ValueError):
        update_rule(rule, analyst_user, action="set_expiry", expires_at=timezone.now() - timedelta(days=1))
    DetectionRule.objects.filter(pk=rule.pk).update(expires_at=timezone.now() - timedelta(minutes=1))
    assert release_expired_rules() == 1
    f2.refresh_from_db()
    assert f2.status == "open" and f2.suppressed_by_rule is None


def test_released_finding_moves_to_another_matching_rule(admin, host_dumps):
    first, _ = host_dumps
    f = _finding(first)
    host_rule = DetectionRule.objects.create(
        name="h",
        mode=DetectionRule.MODE_SUPPRESS,
        engine=DetectionRule.ENGINE_SUPPRESSION,
        definition="PROC_X",
        scope="host",
        host=first.host,
        owner=admin,
    )
    global_rule = DetectionRule.objects.create(
        name="g",
        mode=DetectionRule.MODE_SUPPRESS,
        engine=DetectionRule.ENGINE_SUPPRESSION,
        definition="*",
        scope="global",
        visibility=DetectionRule.VISIBILITY_GLOBAL,
        owner=admin,
    )
    reapply_rule(host_rule.pk)
    f.refresh_from_db()
    assert f.suppressed_by_rule == host_rule
    DetectionRule.objects.filter(pk=host_rule.pk).update(enabled=False)
    reapply_rule(host_rule.pk)
    f.refresh_from_db()
    assert f.status == "false_positive" and f.suppressed_by_rule == global_rule


def test_visibility_of_rules(admin, analyst_user, user, host_dumps):
    h2 = Host.objects.create(name="H2")
    Dump.objects.create(name="h2-dump", index=str(uuid4()), author=admin, host=h2)  # not shared with the analyst
    host_rule = DetectionRule.objects.create(
        name="h",
        mode=DetectionRule.MODE_SUPPRESS,
        engine=DetectionRule.ENGINE_SUPPRESSION,
        definition="X",
        scope="host",
        host=host_dumps[0].host,
    )
    hidden = DetectionRule.objects.create(
        name="other",
        mode=DetectionRule.MODE_SUPPRESS,
        engine=DetectionRule.ENGINE_SUPPRESSION,
        definition="X",
        scope="host",
        host=h2,
    )
    glob = DetectionRule.objects.create(
        name="g",
        mode=DetectionRule.MODE_SUPPRESS,
        engine=DetectionRule.ENGINE_SUPPRESSION,
        definition="X",
        scope="global",
        visibility=DetectionRule.VISIBILITY_GLOBAL,
    )
    assert set(visible_rules(analyst_user)) == {host_rule, glob}
    assert set(visible_rules(user)) == {glob}
    assert set(visible_rules(admin)) == {host_rule, hidden, glob}


def test_page_lists_and_revokes(client, analyst_user, host_dumps):
    first, _ = host_dumps
    f = _finding(first)
    set_disposition(
        first, [f], status="false_positive", user=analyst_user, create_suppression=True, suppression_scope="host"
    )
    rule = DetectionRule.objects.get(mode=DetectionRule.MODE_SUPPRESS)
    client.force_login(analyst_user)
    url = reverse("website:triage_suppressions")
    page = client.get(url)
    assert page.status_code == 200 and b"suppressions-table" in page.content and b"Revoke" in page.content
    resp = client.post(url, {"rule": rule.pk, "action": "set_expiry", "expires_at": "2099-01-31"})
    assert resp.status_code == 302
    rule.refresh_from_db()
    assert rule.expires_at.date().isoformat() == "2099-01-31"
    client.post(url, {"rule": rule.pk, "action": "revoke"})
    rule.refresh_from_db()
    assert rule.is_active is False
    assert b"No suppression rule matches" in client.get(url).content
    assert b"Reactivate" in client.get(url + "?state=revoked").content


def test_triage_page_hides_global_scope_for_analysts(client, analyst_user, admin, host_dumps, dump):
    _finding(host_dumps[0])
    _finding(dump)
    client.force_login(analyst_user)
    page = client.get(reverse("website:dump_triage", args=[host_dumps[0].index])).content
    assert b"Suppress everywhere" not in page and b'value="host"' in page
    client.force_login(admin)
    assert b"Suppress everywhere" in client.get(reverse("website:dump_triage", args=[dump.index])).content


def test_api_list_and_update(client, analyst_user, host_dumps):
    first, _ = host_dumps
    f = _finding(first)
    set_disposition(
        first, [f], status="false_positive", user=analyst_user, create_suppression=True, suppression_scope="host"
    )
    rule = DetectionRule.objects.get(mode=DetectionRule.MODE_SUPPRESS)
    client.force_login(analyst_user)
    listed = client.get("/api/triage/suppressions/").json()
    assert [r["id"] for r in listed] == [rule.pk] and listed[0]["can_manage"] and listed[0]["findings"] == 1
    resp = client.post(
        f"/api/triage/suppressions/{rule.pk}", data=json.dumps({"action": "revoke"}), content_type="application/json"
    )
    assert resp.status_code == 200 and resp.json()["state"] == "revoked"
    bad = client.post(
        f"/api/triage/suppressions/{rule.pk}", data=json.dumps({"action": "nope"}), content_type="application/json"
    )
    assert bad.status_code == 400


def test_misp_distribution_is_capped_by_tlp():
    from unittest import mock

    from orochi.website.tlp import misp_distribution

    assert misp_distribution("clear") == 0  # default: organisation only
    with mock.patch("orochi.website.settings_registry.get_runtime_setting", return_value=3):
        assert misp_distribution("clear") == 3
        assert misp_distribution("green") == 1
        assert misp_distribution("amber") == 0 and misp_distribution("red") == 0

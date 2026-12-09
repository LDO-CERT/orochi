"""Tests for B1 (Triage disposition & suppression rules) and B2 (Global Indicator archive, TTL cache & correlation)."""

from datetime import timedelta
from unittest.mock import MagicMock, patch

import pytest
from django.urls import reverse
from django.utils import timezone
from guardian.shortcuts import assign_perm

from orochi.users.models import APIToken
from orochi.website.defaults import SERVICE_ABUSEIPDB
from orochi.website.detection.engine import active_suppression_rules_for_dump, evaluate_dump_triage
from orochi.website.ioc import compute_ioc_cross_correlations, enrich_ioc
from orochi.website.models import (
    Case,
    DetectionRule,
    Dump,
    DumpIOC,
    Evidence,
    Host,
    Indicator,
    Service,
    TriageFinding,
)
from orochi.website.roles import ROLE_ANALYST, ROLE_READONLY, set_user_role

pytestmark = pytest.mark.django_db


def test_b1_triage_disposition_recalculates_risk_and_blocks_readonly(client, django_user_model):
    """B1: Marking a finding FP via UI/API recalculates risk_score; ReadOnly users get 403."""
    analyst = django_user_model.objects.create_user(username="b1_analyst", password="pw")
    ro = django_user_model.objects.create_user(username="b1_ro", password="pw")
    set_user_role(analyst, ROLE_ANALYST)
    set_user_role(ro, ROLE_READONLY)

    host = Host.objects.create(name="ws-b1")
    dump = Dump.objects.create(
        name="b1_dump", index="b1-dump-idx", author=analyst, host=host, operating_system="Windows", risk_score=40
    )
    assign_perm("website.can_see", analyst, dump)
    assign_perm("website.can_see", ro, dump)

    finding = TriageFinding.objects.create(
        dump=dump,
        rule_id="PROC_SUSPICIOUS",
        rule_name="Suspicious PowerShell",
        category="Process",
        severity="High",
        score=40,
        description="Encoded command",
        entity="powershell.exe (PID 1337)",
    )

    # ReadOnly blocked
    client.force_login(ro)
    assert (
        client.post(
            reverse("website:triage_finding_disposition", args=[dump.index, finding.pk]),
            {"status": "false_positive"},
        ).status_code
        == 403
    )

    # Analyst marks FP + creates host-scoped suppression rule
    client.force_login(analyst)
    resp = client.post(
        reverse("website:triage_finding_disposition", args=[dump.index, finding.pk]),
        {"status": "false_positive", "create_suppression": "1", "suppression_scope": "host"},
        HTTP_HX_REQUEST="true",
    )
    assert resp.status_code == 200
    dump.refresh_from_db()
    finding.refresh_from_db()
    assert dump.risk_score == 0
    assert finding.status == TriageFinding.STATUS_FALSE_POSITIVE
    assert finding.suppressed_by_rule is not None
    assert finding.suppressed_by_rule.scope == DetectionRule.SCOPE_HOST
    assert finding.suppressed_by_rule.host == host

    # Reopen via API restores risk_score
    _, raw_token = APIToken.generate_token(user=analyst, name="b1-tok")
    resp_api = client.patch(
        f"/api/dumps/{dump.index}/triage/{finding.pk}/disposition?status=open",
        HTTP_AUTHORIZATION=f"Bearer {raw_token}",
    )
    assert resp_api.status_code == 200
    assert resp_api.json()["risk_score"] == 40
    dump.refresh_from_db()
    assert dump.risk_score == 40


def test_b1_suppression_rules_scope_and_expiration(admin):
    """B1: Active suppression rules match global/host/case scopes and ignore expired rules."""
    host = Host.objects.create(name="ws-supp")
    dump = Dump.objects.create(name="supp_dump", index="supp-idx", author=admin, host=host, operating_system="Windows")

    r_active = DetectionRule.objects.create(
        name="Active host rule",
        mode=DetectionRule.MODE_SUPPRESS,
        engine=DetectionRule.ENGINE_SUPPRESSION,
        definition="RULE_X",
        scope=DetectionRule.SCOPE_HOST,
        host=host,
        enabled=True,
        config={"entity_pattern": "svchost"},
    )
    r_expired = DetectionRule.objects.create(
        name="Expired global rule",
        mode=DetectionRule.MODE_SUPPRESS,
        engine=DetectionRule.ENGINE_SUPPRESSION,
        definition="RULE_Y",
        scope=DetectionRule.SCOPE_GLOBAL,
        visibility=DetectionRule.VISIBILITY_GLOBAL,
        expires_at=timezone.now() - timedelta(hours=1),
        enabled=True,
    )

    rules = active_suppression_rules_for_dump(dump)
    assert r_active in rules
    assert r_expired not in rules
    assert r_active.matches("RULE_X", "svchost.exe (PID 400)") is True
    assert r_active.matches("RULE_X", "cmd.exe (PID 400)") is False
    assert r_expired.matches("RULE_Y", "anything") is False

    # Re-evaluating empty dump yields 0 risk cleanly
    report = evaluate_dump_triage(dump)
    assert report["risk_score"] == 0


def test_b2_global_indicator_ttl_cache_and_cross_correlation(client, django_user_model):
    """B2: Global Indicator caches enrichment across dumps and correlates only user-visible dumps/cases."""
    analyst = django_user_model.objects.create_user(username="b2_analyst", password="pw")
    other = django_user_model.objects.create_user(username="b2_other", password="pw")
    set_user_role(analyst, ROLE_ANALYST)

    d1 = Dump.objects.create(name="b2_d1", index="b2-d1-idx", author=analyst, operating_system="Windows")
    d2 = Dump.objects.create(name="b2_d2", index="b2-d2-idx", author=analyst, operating_system="Windows")
    d_hidden = Dump.objects.create(name="b2_hidden", index="b2-hidden-idx", author=other, operating_system="Windows")
    assign_perm("website.can_see", analyst, d1)
    assign_perm("website.can_see", analyst, d2)
    assign_perm("website.can_see", other, d_hidden)

    case = Case.objects.create(name="Case B2", user=analyst)
    Evidence.objects.create(case=case, dump=d1, plugin="windows.netscan.NetScan", description="c2")

    ioc1 = DumpIOC.objects.create(dump=d1, ioc_type="ip", value="198.51.100.42", source_plugin="netscan")
    ioc2 = DumpIOC.objects.create(dump=d2, ioc_type="ip", value="198.51.100.42", source_plugin="netscan")
    DumpIOC.objects.create(dump=d_hidden, ioc_type="ip", value="198.51.100.42", source_plugin="netscan")

    Service.objects.update_or_create(name=SERVICE_ABUSEIPDB, defaults={"url": "https://abuseipdb", "key": "k"})
    fake_resp = MagicMock(status_code=200)
    fake_resp.json.return_value = {"data": {"abuseConfidenceScore": 85, "countryCode": "US", "totalReports": 12}}

    with patch("orochi.website.ioc._get_with_rate_limit_retry", return_value=fake_resp) as mock_get:
        res1 = enrich_ioc(ioc1)
        assert res1["abuseipdb"]["abuse_score"] == 85
        assert mock_get.call_count == 1

        # Second dump's DumpIOC with same IP hits global Indicator cache (0 extra HTTP calls!)
        res2 = enrich_ioc(ioc2)
        assert res2["abuseipdb"]["abuse_score"] == 85
        assert mock_get.call_count == 1

    ioc2.refresh_from_db()
    assert ioc2.is_malicious is True
    assert ioc2.threat_score == 85
    assert Indicator.objects.filter(ioc_type="ip", value="198.51.100.42", is_malicious=True).exists()

    # Cross-dump / cross-case correlation respects website.can_see (2 visible dumps, NOT 3!)
    corrs = compute_ioc_cross_correlations(analyst, [ioc1])
    assert corrs[ioc1.pk] == {"dump_count": 2, "case_count": 1}

    client.force_login(analyst)
    resp = client.get(reverse("website:dump_iocs", args=[d1.index]), HTTP_HX_REQUEST="true")
    assert resp.status_code == 200
    html = resp.content.decode("utf-8")
    assert "2 dumps" in html
    assert "1 case" in html

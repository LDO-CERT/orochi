"""PR-1: Threat Intelligence IOC Watchlists (MISP / STIX 2.1 / CSV), aging, and TLP propagation."""

import json
from datetime import timedelta

import pytest
from django.utils import timezone

from orochi.website.defaults import DUMP_STATUS_COMPLETED, RESULT_STATUS_SUCCESS
from orochi.website.ioc import extract_result_iocs
from orochi.website.ioc_feeds import (
    ingest_ioc_indicators,
    match_ioc_watchlists_on_dump,
    parse_ioc_feed,
    pull_all_ioc_feeds,
    pull_ioc_feed_for_rule,
)
from orochi.website.models import DetectionRule, Dump, Indicator, Plugin, Result, Value, WatchlistHit

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _public_feed_dns(monkeypatch):
    """Resolve feed hostnames to a public address so the SSRF guard does not depend on the local resolver."""
    import socket

    monkeypatch.setattr(
        "orochi.api.security.socket.getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )


def test_parse_ioc_feed_supports_stix_misp_and_csv():
    stix_bundle = json.dumps(
        {
            "type": "bundle",
            "id": "bundle--1",
            "objects": [
                {
                    "type": "indicator",
                    "pattern": "[ipv4-addr:value = '185.220.101.99']",
                    "object_marking_refs": ["marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed"],
                    "valid_until": "2030-01-01T00:00:00Z",
                }
            ],
        }
    )
    stix_items = parse_ioc_feed(stix_bundle, default_source="stix_feed")
    assert len(stix_items) == 1
    assert stix_items[0]["ioc_type"] == "ip"
    assert stix_items[0]["value"] == "185.220.101.99"
    assert stix_items[0]["tlp"] == "red"

    misp_doc = json.dumps(
        {
            "response": {
                "Attribute": [
                    {
                        "type": "domain",
                        "value": "c2.badactor.example",
                        "Tag": [{"name": "tlp:amber+strict"}],
                    }
                ]
            }
        }
    )
    misp_items = parse_ioc_feed(misp_doc, default_source="misp_feed")
    assert len(misp_items) == 1
    assert misp_items[0]["ioc_type"] == "domain"
    assert misp_items[0]["tlp"] == "amber+strict"

    csv_text = "type,value,tlp\nip,185.220.101.77,amber\nhttps://dropper.example/p.exe,red\n"
    csv_items = parse_ioc_feed(csv_text, default_source="csv_feed")
    assert len(csv_items) == 2
    assert csv_items[0]["ioc_type"] == "ip" and csv_items[0]["tlp"] == "amber"
    assert csv_items[1]["ioc_type"] == "url" and csv_items[1]["tlp"] == "red"


def test_ioc_watchlist_matches_extracted_iocs_propagates_tlp_and_respects_aging(admin_user):
    dump = Dump.objects.create(
        name="pr1_dump",
        index="pr1-dump-001",
        operating_system="Windows",
        author=admin_user,
        status=DUMP_STATUS_COMPLETED,
        tlp="green",
    )
    plugin, _ = Plugin.objects.get_or_create(name="windows.netscan.NetScan", defaults={"operating_system": "Windows"})
    result = Result.objects.create(dump=dump, plugin=plugin, result=RESULT_STATUS_SUCCESS)
    Value.objects.create(result=result, value={"ForeignAddr": "185.220.101.88", "PID": 400, "Owner": "beacon.exe"})
    Value.objects.create(result=result, value={"ForeignAddr": "185.220.101.89", "PID": 401, "Owner": "old.exe"})

    rule = DetectionRule.objects.create(
        name="CERT High-Confidence Feed",
        slug="cert-high-feed",
        engine=DetectionRule.ENGINE_IOC,
        mode=DetectionRule.MODE_WATCH,
        owner=admin_user,
        visibility=DetectionRule.VISIBILITY_GLOBAL,
        definition="ip,185.220.101.88,red\n",
        config={"source": "cert_feed", "tlp": "red", "ttl_days": 30, "notify": False},
    )
    res_pull = pull_ioc_feed_for_rule(rule)
    assert res_pull["ingested"] == 1

    # Add an expired indicator for .89 — must NOT trigger a hit
    ingest_ioc_indicators(
        [
            {
                "ioc_type": "ip",
                "value": "185.220.101.89",
                "source": "cert_feed",
                "tlp": "red",
                "valid_until": timezone.now() - timedelta(days=1),
            }
        ],
        source="cert_feed",
    )

    saved = extract_result_iocs(result)
    assert len(saved) == 2

    hits = list(WatchlistHit.objects.filter(watchlist=rule, dump=dump))
    assert len(hits) == 1
    assert hits[0].row["value"] == "185.220.101.88"
    assert hits[0].row["tlp"] == "red"

    dump.refresh_from_db()
    assert dump.tlp == "red"

    # Re-running matching is idempotent (no duplicate hits)
    again = match_ioc_watchlists_on_dump(dump, result=result, notify=False)
    assert again["hits"] == 0


def test_pull_all_ioc_feeds_fetches_remote_url_and_redacts_errors(admin_user, monkeypatch):
    DetectionRule.objects.create(
        name="Remote CSV Feed",
        slug="remote-csv-feed",
        engine=DetectionRule.ENGINE_IOC,
        mode=DetectionRule.MODE_WATCH,
        owner=admin_user,
        config={"feed_url": "https://ti.example/feed.csv?token=SECRET123", "source": "remote_ti", "tlp": "amber"},
    )
    calls = []

    def fake_get(url, **kw):
        calls.append(kw)
        return _FakeFeedResponse(b"185.220.101.55\n")

    monkeypatch.setattr("requests.get", fake_get)

    summary = pull_all_ioc_feeds()
    assert summary["rules"] == 1
    assert summary["ingested"] == 1
    assert summary["errors"] == 0
    ind = Indicator.objects.get(ioc_type="ip", value="185.220.101.55")
    assert ind.source == "remote_ti" and ind.tlp == "amber"
    assert calls[0]["allow_redirects"] is False and calls[0]["stream"] is True


class _FakeFeedResponse:
    def __init__(self, body: bytes, status_code: int = 200, is_redirect: bool = False):
        self.body, self.status_code, self.is_redirect, self.encoding = body, status_code, is_redirect, "utf-8"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def raise_for_status(self):
        return None

    def iter_content(self, chunk_size=65536):
        for i in range(0, len(self.body), chunk_size):
            yield self.body[i : i + chunk_size]


@pytest.mark.parametrize(
    "url",
    [
        "http://ti.example/feed.csv",
        "https://127.0.0.1/feed",
        "https://169.254.169.254/latest/meta-data/",
        "https://localhost/x",
    ],
)
def test_ioc_rule_rejects_internal_or_plain_http_feed_url(url):
    from orochi.website.rules_engine import RuleValidationError, validate_rule_payload

    with pytest.raises(RuleValidationError, match="Invalid feed URL"):
        validate_rule_payload(engine=DetectionRule.ENGINE_IOC, mode=DetectionRule.MODE_WATCH, config={"feed_url": url})


def test_feed_pull_refuses_internal_url_saved_before_validation(admin_user, monkeypatch):
    rule = DetectionRule.objects.create(
        name="Legacy internal feed",
        slug="legacy-internal-feed",
        engine=DetectionRule.ENGINE_IOC,
        mode=DetectionRule.MODE_WATCH,
        owner=admin_user,
        config={"feed_url": "https://10.0.0.5/feed"},
    )
    monkeypatch.setattr("requests.get", lambda *a, **kw: pytest.fail("internal URL must not be fetched"))
    result = pull_ioc_feed_for_rule(rule)
    assert result["ingested"] == 0 and "not allowed" in result["error"]


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (_FakeFeedResponse(b"", status_code=302, is_redirect=True), "redirects"),
        (_FakeFeedResponse(b"1.2.3.4\n" * 10), "larger than"),
    ],
)
def test_feed_pull_does_not_follow_redirects_and_caps_size(admin_user, monkeypatch, response, expected):
    rule = DetectionRule.objects.create(
        name="Remote feed",
        slug="remote-feed-guard",
        engine=DetectionRule.ENGINE_IOC,
        mode=DetectionRule.MODE_WATCH,
        owner=admin_user,
        config={"feed_url": "https://ti.example/feed.csv"},
    )
    monkeypatch.setattr("orochi.website.ioc_feeds.MAX_FEED_BYTES", 16)
    monkeypatch.setattr("requests.get", lambda *a, **kw: response)
    result = pull_ioc_feed_for_rule(rule)
    assert result["ingested"] == 0 and expected in result["error"]

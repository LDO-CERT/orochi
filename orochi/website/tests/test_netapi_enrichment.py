"""NetAPI enrichment (#1684): informational lookups, privacy filtering, rate limits, honest failures.

Every test mocks ``requests.get``; nothing reaches the network.
"""

from unittest.mock import MagicMock, patch

import pytest
import requests
from django.core.cache import cache

from orochi.website.defaults import SERVICE_GREYNOISE, SERVICE_NETAPI
from orochi.website.ioc import (
    NETAPI_PER_DAY,
    NETAPI_PER_MINUTE,
    enrich_ioc,
    enrich_iocs,
    netapi_query_value,
)
from orochi.website.models import DumpIOC, Service

pytestmark = pytest.mark.django_db

IP_NOW = {
    "value": "113.175.98.206",
    "type": "ip",
    "listed_now": True,
    "listed_ever": True,
    "matched_value": "113.175.98.206",
    "first_seen": "2026-12-10",
    "last_seen": "2026-12-10 06:47:46 UTC",
    "block_reason": "NetAPI network sensors: service exploit",
    "threat_type": None,
    "note": "Seen in the compromised feed within the last 48 hours.",
}
IP_PAST = {
    **IP_NOW,
    "listed_now": False,
    "last_seen": "2026-11-22 10:00:00 UTC",
    "note": "Listed in the past but not seen in the last 48 hours.",
}
NOT_LISTED = {
    "value": "8.8.8.8",
    "type": "ip",
    "listed_now": False,
    "listed_ever": False,
    "matched_value": None,
    "first_seen": None,
    "last_seen": None,
    "block_reason": None,
    "threat_type": None,
    "note": "Not in the compromised IP feed (live list or the last 30 days).",
}
DOMAIN_PARENT = {
    "value": "cdn.bad-example.info",
    "type": "domain",
    "listed_now": True,
    "listed_ever": True,
    "matched_value": "bad-example.info",
    "first_seen": "2026-11-21",
    "last_seen": "2026-12-10 16:00:13 UTC",
    "block_reason": "NetAPI: sinkholed malware domain",
    "threat_type": "sinkhole-ns",
}


def _resp(status, body=None, headers=None):
    r = MagicMock(status_code=status, headers=headers or {}, text=str(body))
    if isinstance(body, Exception):
        r.json.side_effect = body
    else:
        r.json.return_value = body if body is not None else {}
    return r


@pytest.fixture(autouse=True)
def _clear_cache():
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def netapi(db):
    return Service.objects.create(name=SERVICE_NETAPI, url="https://netapi.com/api-json/", key="")


def _ioc(dump, ioc_type, value):
    return DumpIOC.objects.create(dump=dump, ioc_type=ioc_type, value=value, source_plugin="netscan", context={})


# What may be sent


@pytest.mark.parametrize(
    "ioc_type,value,expected",
    [
        ("ip", "113.175.98.206", ("113.175.98.206", "ip")),
        ("domain", "Bad-Example.INFO.", ("bad-example.info", "domain")),
        ("url", "https://user:pass@cdn.bad-example.info:8443/a/b?token=x#f", ("cdn.bad-example.info", "domain")),
        ("url", "http://113.175.98.206/payload.sh", ("113.175.98.206", "ip")),
        ("ip", "10.1.2.3", None),
        ("ip", "192.168.0.10", None),
        ("ip", "127.0.0.1", None),
        ("ip", "203.0.113.9", None),
        ("ip", "2001:4860:4860::8888", None),
        ("url", "http://[2001:db8::1]/x", None),
        ("url", "http://10.0.0.5/admin", None),
        ("domain", "localhost", None),
        ("domain", "fileserver", None),
        ("domain", "printer.local", None),
        ("domain", "dc01.corp.internal", None),
        ("url", "http://intranet/", None),
        ("url", "not a url", None),
        ("hash_sha256", "a" * 64, None),
        ("yara", "Some_Rule", None),
    ],
)
def test_only_public_ipv4_and_public_hosts_are_sent(ioc_type, value, expected):
    assert netapi_query_value(ioc_type, value) == expected


def test_url_lookup_sends_the_host_only(dump, netapi):
    ioc = _ioc(dump, "url", "https://user:pass@cdn.bad-example.info/a/b?token=secret")
    with patch("orochi.website.ioc.requests.get", return_value=_resp(200, DOMAIN_PARENT)) as get:
        enrich_ioc(ioc)
    params = get.call_args.kwargs["params"]
    assert params == {"method": "compromised-check", "value": "cdn.bad-example.info"}
    sent = repr(get.call_args)
    assert "secret" not in sent and "pass" not in sent and "/a/b" not in sent


@pytest.mark.parametrize(
    "ioc_type,value",
    [("ip", "10.0.0.8"), ("ip", "2001:4860:4860::8888"), ("domain", "host.local"), ("url", "http://x/")],
)
def test_filtered_indicators_make_no_request_and_no_entry(dump, netapi, ioc_type, value):
    ioc = _ioc(dump, ioc_type, value)
    with patch("orochi.website.ioc.requests.get") as get:
        results = enrich_ioc(ioc)
    assert get.call_count == 0 and "netapi" not in results


def test_no_service_row_means_no_request(dump):
    ioc = _ioc(dump, "ip", "113.175.98.206")
    with patch("orochi.website.ioc.requests.get") as get:
        enrich_ioc(ioc)
    assert get.call_count == 0


# Results


def test_current_listing_is_informational_only(dump, netapi):
    ioc = _ioc(dump, "ip", "113.175.98.206")
    with patch("orochi.website.ioc.requests.get", return_value=_resp(200, IP_NOW)) as get:
        enrich_ioc(ioc)
    ioc.refresh_from_db()
    e = ioc.enrichment["netapi"]
    assert e["listed_now"] is True and e["listed_ever"] is True and e["found"] is True
    assert e["block_reason"] == "NetAPI network sensors: service exploit"
    assert e["first_seen"] == "2026-12-10" and e["parent_match"] is False
    assert e["permalink"] == "https://netapi.com/compromised-ips/" and e["attribution"] == "Data: NetAPI, CC BY 4.0"
    assert ioc.is_malicious is False and ioc.threat_score == 0
    assert get.call_args.kwargs["verify"] is True and get.call_args.kwargs["timeout"] == 8


def test_historical_listing_stays_apart_from_a_current_one(dump, netapi):
    ioc = _ioc(dump, "ip", "113.175.98.206")
    with patch("orochi.website.ioc.requests.get", return_value=_resp(200, IP_PAST)):
        enrich_ioc(ioc)
    ioc.refresh_from_db()
    e = ioc.enrichment["netapi"]
    assert e["listed_now"] is False and e["listed_ever"] is True and e["found"] is True
    assert e["last_seen"] == "2026-11-22 10:00:00 UTC"


def test_parent_domain_match_is_marked(dump, netapi):
    ioc = _ioc(dump, "domain", "cdn.bad-example.info")
    with patch("orochi.website.ioc.requests.get", return_value=_resp(200, DOMAIN_PARENT)):
        enrich_ioc(ioc)
    ioc.refresh_from_db()
    e = ioc.enrichment["netapi"]
    assert e["parent_match"] is True and e["matched_value"] == "bad-example.info"
    assert e["threat_type"] == "sinkhole-ns" and e["permalink"] == "https://netapi.com/compromised-urls/"


def test_negative_lookup_is_not_found_not_a_failure(dump, netapi):
    ioc = _ioc(dump, "ip", "8.8.8.8")
    with patch("orochi.website.ioc.requests.get", return_value=_resp(200, NOT_LISTED)):
        summary = enrich_iocs([ioc])
    ioc.refresh_from_db()
    e = ioc.enrichment["netapi"]
    assert e["found"] is False and e["listed_now"] is False and "error" not in e
    assert (summary["answered"], summary["not_found"], summary["failed"]) == (0, 1, 0)
    assert ioc.is_malicious is False


def test_netapi_does_not_change_the_scores_of_other_providers(dump, netapi):
    Service.objects.create(name=SERVICE_GREYNOISE, url="-", key="k")
    ioc = _ioc(dump, "ip", "113.175.98.206")

    def get(url, **kw):
        if "greynoise" in url:
            return _resp(200, {"classification": "benign", "riot": True})
        return _resp(200, IP_NOW)

    with patch("orochi.website.ioc.requests.get", side_effect=get):
        enrich_ioc(ioc)
    ioc.refresh_from_db()
    assert ioc.enrichment["netapi"]["listed_now"] is True and ioc.enrichment["greynoise"]["riot"] is True
    assert ioc.is_malicious is False and ioc.threat_score == 0


# Failures


@pytest.mark.parametrize(
    "body",
    [
        ["not", "an", "object"],
        {"value": "113.175.98.206"},
        {"listed_now": "yes", "listed_ever": True},
        ValueError("Expecting value"),
    ],
)
def test_unexpected_answers_are_failures(dump, netapi, body):
    ioc = _ioc(dump, "ip", "113.175.98.206")
    with patch("orochi.website.ioc.requests.get", return_value=_resp(200, body)):
        summary = enrich_iocs([ioc])
    ioc.refresh_from_db()
    assert "error" in ioc.enrichment["netapi"] and summary["failed"] == 1


def test_invalid_value_answer_is_a_failure(dump, netapi):
    ioc = _ioc(dump, "domain", "bad-example.info")
    body = {"error": {"code": "invalid_value", "message": "Not a valid domain name or IP address."}}
    with patch("orochi.website.ioc.requests.get", return_value=_resp(400, body)):
        enrich_ioc(ioc)
    ioc.refresh_from_db()
    assert ioc.enrichment["netapi"]["error"].startswith("HTTP 400")


def test_transient_errors_are_retried_once(dump, netapi):
    ioc = _ioc(dump, "ip", "113.175.98.206")
    with (
        patch("orochi.website.ioc.requests.get", side_effect=[_resp(503, "busy"), _resp(200, IP_NOW)]) as get,
        patch("orochi.website.ioc.time.sleep"),
    ):
        enrich_ioc(ioc)
    ioc.refresh_from_db()
    assert get.call_count == 2 and ioc.enrichment["netapi"]["listed_now"] is True


def test_timeouts_are_bounded_and_recorded(dump, netapi):
    ioc = _ioc(dump, "ip", "113.175.98.206")
    with (
        patch("orochi.website.ioc.requests.get", side_effect=requests.Timeout("read timed out")) as get,
        patch("orochi.website.ioc.time.sleep"),
    ):
        summary = enrich_iocs([ioc])
    ioc.refresh_from_db()
    assert get.call_count == 2 and "Timeout" in ioc.enrichment["netapi"]["error"]
    assert summary["failed"] == 1


def test_persistent_server_errors_stop_after_one_retry(dump, netapi):
    ioc = _ioc(dump, "ip", "113.175.98.206")
    with (
        patch("orochi.website.ioc.requests.get", return_value=_resp(502, "bad gateway")) as get,
        patch("orochi.website.ioc.time.sleep"),
    ):
        enrich_ioc(ioc)
    ioc.refresh_from_db()
    assert get.call_count == 2 and ioc.enrichment["netapi"]["error"].startswith("HTTP 502")


# Rate limits


def test_429_pauses_netapi_only_until_retry_after(dump, netapi):
    Service.objects.create(name=SERVICE_GREYNOISE, url="-", key="k")
    first, second = _ioc(dump, "ip", "113.175.98.206"), _ioc(dump, "ip", "45.95.147.10")
    calls = []

    def get(url, **kw):
        calls.append(url)
        if "greynoise" in url:
            return _resp(404, {"message": "IP not observed scanning the internet."})
        return _resp(429, {"error": {"code": "rate_limited", "retry_after": 60}}, {"Retry-After": "60"})

    with patch("orochi.website.ioc.requests.get", side_effect=get), patch("orochi.website.ioc.time.sleep") as sleep:
        enrich_ioc(first)
        enrich_ioc(second)
    first.refresh_from_db()
    second.refresh_from_db()
    assert first.enrichment["netapi"]["error"].startswith("HTTP 429")
    assert "paused until" in second.enrichment["netapi"]["error"]
    assert sum("netapi" in u for u in calls) == 1, "no retry of the 429 and no request during the pause"
    assert sum("greynoise" in u for u in calls) == 2, "other providers keep running"
    assert second.enrichment["greynoise"]["found"] is False
    sleep.assert_not_called()


def test_cooldown_ends_after_retry_after(dump, netapi):
    ioc = _ioc(dump, "ip", "113.175.98.206")
    with (
        patch(
            "orochi.website.ioc.requests.get", side_effect=[_resp(429, {}, {"Retry-After": "5"}), _resp(200, IP_NOW)]
        ),
        patch("orochi.website.ioc.time.time", return_value=1_000_000.0),
    ):
        enrich_ioc(ioc)
    with (
        patch("orochi.website.ioc.requests.get", return_value=_resp(200, IP_NOW)),
        patch("orochi.website.ioc.time.time", return_value=1_000_006.0),
    ):
        enrich_ioc(ioc, force_refresh=True)
    ioc.refresh_from_db()
    assert ioc.enrichment["netapi"]["listed_now"] is True


def test_minute_limit_is_kept_locally(dump, netapi):
    iocs = [_ioc(dump, "ip", f"45.95.147.{n}") for n in range(1, NETAPI_PER_MINUTE + 2)]
    with (
        patch("orochi.website.ioc.requests.get", return_value=_resp(200, NOT_LISTED)) as get,
        patch("orochi.website.ioc.time.time", return_value=2_000_010.0),
    ):
        for ioc in iocs:
            enrich_ioc(ioc)
    last = DumpIOC.objects.get(pk=iocs[-1].pk)
    assert get.call_count == NETAPI_PER_MINUTE
    assert "lookups in this minute" in last.enrichment["netapi"]["error"]


def test_daily_limit_is_kept_locally(dump, netapi):
    cache.set("orochi:netapi:day:1970-01-24", NETAPI_PER_DAY, 600)
    ioc = _ioc(dump, "ip", "113.175.98.206")
    with (
        patch("orochi.website.ioc.requests.get") as get,
        patch("orochi.website.ioc.time.time", return_value=2_000_010.0),
    ):
        enrich_ioc(ioc)
    ioc.refresh_from_db()
    assert get.call_count == 0 and "resets at 00:00 UTC" in ioc.enrichment["netapi"]["error"]


# Cache


def test_answers_are_reused_from_the_indicator_cache(dump, netapi):
    with patch("orochi.website.ioc.requests.get", return_value=_resp(200, IP_NOW)) as get:
        enrich_ioc(_ioc(dump, "ip", "113.175.98.206"))
        DumpIOC.objects.filter(dump=dump).delete()
        second = _ioc(dump, "ip", "113.175.98.206")
        enrich_ioc(second)
    second.refresh_from_db()
    assert get.call_count == 1 and second.enrichment["netapi"]["listed_now"] is True


def test_failures_are_not_cached(dump, netapi):
    with (
        patch("orochi.website.ioc.requests.get", side_effect=[_resp(502), _resp(502), _resp(200, IP_NOW)]) as get,
        patch("orochi.website.ioc.time.sleep"),
    ):
        enrich_ioc(_ioc(dump, "ip", "113.175.98.206"))
        DumpIOC.objects.filter(dump=dump).delete()
        second = _ioc(dump, "ip", "113.175.98.206")
        enrich_ioc(second)
    second.refresh_from_db()
    assert get.call_count == 3 and second.enrichment["netapi"]["listed_now"] is True


# Configuration and UI


def test_admin_form_needs_no_key_and_prefills_the_url():
    from orochi.website.admin import ServiceAdminForm

    form = ServiceAdminForm(
        data={"name": SERVICE_NETAPI, "url": "", "key": "", "verify_ssl": True, "event_types": "[]"}
    )
    assert form.is_valid(), form.errors
    service = form.save()
    assert service.url == "https://netapi.com/api-json/" and service.key == ""


def test_admin_form_still_requires_a_key_for_other_services():
    form = __import__("orochi.website.admin", fromlist=["ServiceAdminForm"]).ServiceAdminForm(
        data={"name": SERVICE_GREYNOISE, "url": "-", "key": "", "verify_ssl": True, "event_types": "[]"}
    )
    assert not form.is_valid() and "key" in form.errors


def test_admin_shows_the_privacy_notice(client, admin):
    client.force_login(admin)
    resp = client.post(
        "/admin/website/service/add/",
        {"name": SERVICE_NETAPI, "url": "", "key": "", "verify_ssl": "on", "event_types": "[]"},
        follow=True,
    )
    text = resp.content.decode()
    assert Service.objects.filter(name=SERVICE_NETAPI).exists()
    assert "for 30 days" in text and "Cloudflare" in text


def test_hub_renders_netapi_states_and_attribution(client, admin, dump, netapi):
    from django.urls import reverse

    rows = {
        "113.175.98.206": {"listed_now": True, "listed_ever": True, "found": True, "block_reason": "x"},
        "45.95.147.10": {"listed_now": False, "listed_ever": True, "found": True},
        "8.8.8.8": {"listed_now": False, "listed_ever": False, "found": False},
        "1.1.1.1": {"error": "HTTP 429: too many"},
    }
    for value, e in rows.items():
        base = {"permalink": "https://netapi.com/compromised-ips/", "attribution": "Data: NetAPI, CC BY 4.0"}
        DumpIOC.objects.create(
            dump=dump,
            ioc_type="ip",
            value=value,
            source_plugin="netscan",
            context={},
            enrichment={"netapi": {**base, **e}},
        )
    client.force_login(admin)
    html = client.get(
        reverse("website:dump_iocs", kwargs={"index": dump.index}), HTTP_HX_REQUEST="true"
    ).content.decode()
    for text in ("NetAPI: listed now", "NetAPI: listed before", "NetAPI: not listed", "NetAPI: error"):
        assert text in html
    assert "does not mean the indicator is benign" in html
    assert "CC BY 4.0" in html and "https://creativecommons.org/licenses/by/4.0/" in html


def test_connection_test_checks_the_answer_shape(client, admin, netapi):
    client.force_login(admin)
    with patch("orochi.website.views.iocs.requests.get", return_value=_resp(200, NOT_LISTED)) as get:
        resp = client.post("/service/test-connection", {"service": "netapi"})
    assert resp.json()["success"] is True
    assert get.call_args.kwargs["params"] == {"method": "compromised-check", "value": "8.8.8.8"}

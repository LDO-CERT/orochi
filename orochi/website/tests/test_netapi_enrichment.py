"""NetAPI enrichment (#1684): informational lookups, privacy filtering, rate limits, honest failures.

Every test mocks ``requests.get``; nothing reaches the network.
"""

import logging
from unittest.mock import MagicMock, patch

import pytest
import requests
from django.core.cache import cache

from orochi.website.defaults import SERVICE_GREYNOISE, SERVICE_NETAPI
from orochi.website.ioc import (
    NETAPI_PER_DAY,
    NETAPI_PER_MINUTE,
    _netapi_local_state,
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


def _echo_not_listed(url, **kw):
    return _resp(200, {**NOT_LISTED, "value": kw["params"]["value"]})


def _resp(status, body=None, headers=None):
    r = MagicMock(status_code=status, headers=headers or {}, text=str(body))
    if isinstance(body, Exception):
        r.json.side_effect = body
    else:
        r.json.return_value = body if body is not None else {}
    return r


@pytest.fixture(autouse=True)
def _clear_cache(monkeypatch):
    cache.clear()
    monkeypatch.setitem(_netapi_local_state, "cooldown_until", 0.0)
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
        patch("orochi.website.ioc.requests.get", side_effect=_echo_not_listed) as get,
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
    with patch("orochi.website.ioc.requests.get", return_value=_resp(200, NOT_LISTED)) as get:
        resp = client.post("/service/test-connection", {"service": "netapi"})
    assert resp.json()["success"] is True
    assert get.call_args.kwargs["params"] == {"method": "compromised-check", "value": "8.8.8.8"}


# Review of PR 1688: every outbound request counted, NetAPI retried apart from the global cache, fixed endpoint
# without redirects, cache failures isolated, nothing sensitive in the logs, consistent answers only


def _again(dump, ioc_type, value):
    """The same indicator found in a new analysis (one DumpIOC per dump and value), linked to the same Indicator."""
    DumpIOC.objects.filter(dump=dump, ioc_type=ioc_type, value=value).delete()
    return _ioc(dump, ioc_type, value)


def _greynoise_ok_netapi(netapi_answer):
    """requests.get stand-in: GreyNoise answers, NetAPI gives ``netapi_answer`` (a response or a list of them)."""
    calls = {"greynoise": 0, "netapi": 0}
    answers = list(netapi_answer) if isinstance(netapi_answer, list) else None

    def get(url, **kw):
        if "greynoise" in url:
            calls["greynoise"] += 1
            return _resp(200, {"classification": "benign", "riot": True})
        calls["netapi"] += 1
        return answers.pop(0) if answers is not None else netapi_answer

    return get, calls


def test_a_retry_is_counted_against_the_minute_limit(dump, netapi):
    with patch("orochi.website.ioc.time.time", return_value=2_000_010.0):
        cache.set("orochi:netapi:minute:33333", NETAPI_PER_MINUTE - 1, 600)
        ioc = _again(dump, "ip", "113.175.98.206")
        with (
            patch("orochi.website.ioc.requests.get", side_effect=[_resp(503, "busy"), _resp(200, IP_NOW)]) as get,
            patch("orochi.website.ioc.time.sleep"),
        ):
            enrich_ioc(ioc)
    ioc.refresh_from_db()
    assert get.call_count == 1, "the retry would have been request 31 of the minute"
    assert "lookups in this minute" in ioc.enrichment["netapi"]["error"]


def test_every_attempt_increments_the_counters(dump, netapi):
    with (
        patch("orochi.website.ioc.time.time", return_value=2_000_010.0),
        patch("orochi.website.ioc.requests.get", side_effect=[requests.ConnectionError("reset"), _resp(200, IP_NOW)]),
        patch("orochi.website.ioc.time.sleep"),
    ):
        enrich_ioc(_again(dump, "ip", "113.175.98.206"))
        # read under the same clock: the cache expires its keys by time.time()
        assert cache.get("orochi:netapi:minute:33333") == 2 and cache.get("orochi:netapi:day:1970-01-24") == 2


def test_connection_test_is_counted_and_respects_the_cooldown(client, admin, netapi):
    client.force_login(admin)
    with (
        patch("orochi.website.ioc.time.time", return_value=2_000_010.0),
        patch("orochi.website.ioc.requests.get", return_value=_resp(200, NOT_LISTED)) as get,
    ):
        assert client.post("/service/test-connection", {"service": "netapi"}).json()["success"] is True
        assert cache.get("orochi:netapi:minute:33333") == 1
        cache.set("orochi:netapi:cooldown_until", 2_000_100.0, 600)
        resp = client.post("/service/test-connection", {"service": "netapi"})
    assert resp.status_code == 400 and "paused until" in resp.json()["detail"]
    assert get.call_count == 1


def test_connection_test_keeps_the_minute_limit(client, admin, netapi):
    client.force_login(admin)
    with (
        patch("orochi.website.ioc.time.time", return_value=2_000_010.0),
        patch("orochi.website.ioc.requests.get", return_value=_resp(200, NOT_LISTED)) as get,
    ):
        cache.set("orochi:netapi:minute:33333", NETAPI_PER_MINUTE, 600)
        resp = client.post("/service/test-connection", {"service": "netapi"})
    assert get.call_count == 0 and "lookups in this minute" in resp.json()["detail"]


def test_netapi_failure_is_retried_alone_after_another_provider_filled_the_cache(dump, netapi):
    Service.objects.create(name=SERVICE_GREYNOISE, url="-", key="k")
    get, calls = _greynoise_ok_netapi([_resp(502), _resp(502), _resp(200, IP_NOW)])
    with patch("orochi.website.ioc.requests.get", side_effect=get), patch("orochi.website.ioc.time.sleep"):
        first = _again(dump, "ip", "113.175.98.206")
        enrich_ioc(first)
        first.refresh_from_db()
        assert first.indicator.enrichment.keys() == {"greynoise"}, "a NetAPI failure is not cached"
        enriched_at, greynoise = first.indicator.enriched_at, dict(first.indicator.enrichment["greynoise"])
        second = _again(dump, "ip", "113.175.98.206")
        results = enrich_ioc(second)
    second.refresh_from_db()
    second.indicator.refresh_from_db()
    assert second.indicator.enriched_at == enriched_at, "the other providers' TTL is not extended"
    assert second.indicator.enrichment["greynoise"] == greynoise
    assert calls == {"greynoise": 1, "netapi": 3}, "GreyNoise from the cache, NetAPI asked again"
    assert results["netapi"]["listed_now"] is True and second.enrichment["netapi"]["listed_now"] is True
    assert second.indicator.enrichment["netapi"]["listed_now"] is True


def test_netapi_recovers_after_the_cooldown_while_the_cache_is_fresh(dump, netapi):
    Service.objects.create(name=SERVICE_GREYNOISE, url="-", key="k")
    get, calls = _greynoise_ok_netapi([_resp(429, {}, {"Retry-After": "30"}), _resp(200, IP_NOW)])
    with patch("orochi.website.ioc.requests.get", side_effect=get):
        with patch("orochi.website.ioc.time.time", return_value=1_000_000.0):
            enrich_ioc(_again(dump, "ip", "113.175.98.206"))
            during = enrich_ioc(_again(dump, "ip", "113.175.98.206"))
        with patch("orochi.website.ioc.time.time", return_value=1_000_031.0):
            after = enrich_ioc(_again(dump, "ip", "113.175.98.206"))
    assert "paused until" in during["netapi"]["error"]
    assert after["netapi"]["listed_now"] is True
    assert calls == {"greynoise": 1, "netapi": 2}, "no request during the pause, one after it"


def test_enabling_netapi_after_the_cache_was_filled(dump):
    Service.objects.create(name=SERVICE_GREYNOISE, url="-", key="k")
    get, calls = _greynoise_ok_netapi(_resp(200, IP_NOW))
    from orochi.website.models import Indicator

    with patch("orochi.website.ioc.requests.get", side_effect=get):
        enrich_ioc(_again(dump, "ip", "113.175.98.206"))
        enriched_at = Indicator.objects.get(ioc_type="ip", value="113.175.98.206").enriched_at
        Service.objects.create(name=SERVICE_NETAPI, url="", key="")
        later = _again(dump, "ip", "113.175.98.206")
        enrich_ioc(later)
        again = _again(dump, "ip", "113.175.98.206")
        enrich_ioc(again)
    again.refresh_from_db()
    assert calls == {"greynoise": 1, "netapi": 1}, "NetAPI asked once, then served from the cache"
    assert Indicator.objects.get(ioc_type="ip", value="113.175.98.206").enriched_at == enriched_at
    assert again.enrichment["netapi"]["listed_now"] is True and again.enrichment["greynoise"]["riot"] is True


def test_cached_netapi_answer_is_not_asked_again(dump, netapi):
    get, calls = _greynoise_ok_netapi(_resp(200, IP_NOW))
    with patch("orochi.website.ioc.requests.get", side_effect=get):
        enrich_ioc(_again(dump, "ip", "113.175.98.206"))
        enrich_ioc(_again(dump, "ip", "113.175.98.206"))
    assert calls["netapi"] == 1


@pytest.mark.parametrize("broken", ["get", "add", "incr"])
def test_cache_failure_skips_netapi_and_keeps_other_providers(dump, netapi, broken):
    Service.objects.create(name=SERVICE_GREYNOISE, url="-", key="k")
    get, calls = _greynoise_ok_netapi(_resp(200, IP_NOW))
    ioc = _again(dump, "ip", "113.175.98.206")
    with (
        patch("orochi.website.ioc.requests.get", side_effect=get),
        patch(f"django.core.cache.cache.{broken}", side_effect=ConnectionError("redis down")),
    ):
        results = enrich_ioc(ioc)
    assert calls == {"greynoise": 1, "netapi": 0}
    assert results["netapi"]["error"] == "rate-limit state unavailable (cache error), NetAPI lookup skipped"
    assert results["greynoise"]["riot"] is True


def test_cooldown_that_cannot_be_stored_still_pauses_netapi(dump, netapi):
    Service.objects.create(name=SERVICE_GREYNOISE, url="-", key="k")
    get, calls = _greynoise_ok_netapi(_resp(429, {}, {"Retry-After": "60"}))
    with patch("orochi.website.ioc.requests.get", side_effect=get):
        with patch("django.core.cache.cache.set", side_effect=ConnectionError("redis down")):
            first = enrich_ioc(_ioc(dump, "ip", "113.175.98.206"))
        # the cache works again, but the Retry-After pause is still kept in this process
        second = enrich_ioc(_ioc(dump, "ip", "45.95.147.10"))
    assert first["netapi"]["error"].startswith("HTTP 429")
    assert "paused until" in second["netapi"]["error"] and second["greynoise"]["riot"] is True
    assert calls == {"greynoise": 2, "netapi": 1}


def test_connection_test_with_an_unusable_cache(client, admin, netapi):
    client.force_login(admin)
    with (
        patch("orochi.website.ioc.requests.get") as get,
        patch("django.core.cache.cache.get", side_effect=ConnectionError("redis down")),
    ):
        resp = client.post("/service/test-connection", {"service": "netapi"})
    assert get.call_count == 0 and "rate-limit state unavailable" in resp.json()["detail"]


def test_redirects_are_not_followed_and_tls_is_always_verified(dump, netapi):
    netapi.verify_ssl = False
    netapi.save()
    ioc = _again(dump, "ip", "113.175.98.206")
    moved = _resp(301, "", {"Location": "https://elsewhere.example/api"})
    with patch("orochi.website.ioc.requests.get", return_value=moved) as get:
        summary = enrich_iocs([ioc])
    ioc.refresh_from_db()
    assert get.call_count == 1
    assert get.call_args.kwargs["allow_redirects"] is False and get.call_args.kwargs["verify"] is True
    assert "redirect" in ioc.enrichment["netapi"]["error"] and summary["failed"] == 1


@pytest.mark.parametrize("url", ["https://netapi.example/api-json/", "https://netapi.com/api2/", "http://netapi.com/"])
def test_another_endpoint_receives_nothing(dump, netapi, url):
    Service.objects.filter(pk=netapi.pk).update(url=url)
    ioc = _ioc(dump, "domain", "bad-example.info")
    with patch("orochi.website.ioc.requests.get") as get:
        results = enrich_ioc(ioc)
    assert get.call_count == 0 and "endpoint must be https://netapi.com/api-json/" in results["netapi"]["error"]


@pytest.mark.parametrize("url", ["", "https://netapi.com/api-json/", "https://netapi.com/api-json"])
def test_the_default_endpoint_is_used(dump, netapi, url):
    Service.objects.filter(pk=netapi.pk).update(url=url)
    with patch("orochi.website.ioc.requests.get", return_value=_resp(200, IP_NOW)) as get:
        enrich_ioc(_again(dump, "ip", "113.175.98.206"))
    assert get.call_args.args[0] == "https://netapi.com/api-json/"


def test_admin_form_refuses_another_netapi_url():
    from orochi.website.admin import ServiceAdminForm

    form = ServiceAdminForm(
        data={"name": SERVICE_NETAPI, "url": "https://proxy.example/api-json/", "key": "", "event_types": "[]"}
    )
    assert not form.is_valid() and "url" in form.errors


def test_connection_test_does_not_follow_redirects(client, admin, netapi):
    client.force_login(admin)
    with patch(
        "orochi.website.ioc.requests.get", return_value=_resp(302, "", {"Location": "https://x.example/"})
    ) as get:
        resp = client.post("/service/test-connection", {"service": "netapi"})
    assert resp.json()["success"] is False and get.call_args.kwargs["allow_redirects"] is False


def test_sensitive_url_parts_stay_out_of_logs_and_errors(dump, netapi, caplog):
    ioc = _ioc(dump, "url", "https://admin:hunter2@cdn.bad-example.info/reset?token=s3cr3t")
    error = requests.ConnectionError(
        "HTTPSConnectionPool(host='netapi.com'): /api-json/?method=compromised-check&value=cdn.bad-example.info"
    )
    with (
        caplog.at_level(logging.WARNING, logger="orochi.website.ioc"),
        patch("orochi.website.ioc.requests.get", side_effect=error),
        patch("orochi.website.ioc.time.sleep"),
    ):
        results = enrich_ioc(ioc)
    stored = results["netapi"]["error"]
    assert stored == "ConnectionError: NetAPI request failed"
    for secret in ("hunter2", "admin:", "s3cr3t", "/reset", "api-json/?"):
        assert secret not in caplog.text and secret not in stored
    assert "cdn.bad-example.info" in caplog.text, "the sanitized host is enough to trace the lookup"


@pytest.mark.parametrize("status", [400, 403, 502])
def test_error_page_bodies_are_not_stored(dump, netapi, caplog, status):
    ioc = _ioc(dump, "url", "https://admin:hunter2@cdn.bad-example.info/reset?token=s3cr3t")
    page = "<html>GET https://netapi.com/api-json/?method=compromised-check&value=cdn.bad-example.info token=s3cr3t"
    with (
        caplog.at_level(logging.WARNING, logger="orochi.website.ioc"),
        patch("orochi.website.ioc.requests.get", return_value=_resp(status, page)),
        patch("orochi.website.ioc.time.sleep"),
    ):
        results = enrich_ioc(ioc)
    stored = results["netapi"]["error"]
    assert stored == f"HTTP {status}: NetAPI request failed"
    for secret in ("hunter2", "s3cr3t", "api-json/?", "<html>"):
        assert secret not in caplog.text and secret not in stored


def test_netapi_error_code_is_kept_when_it_is_a_plain_token(dump, netapi):
    body = {"error": {"code": "invalid_value", "message": "echo https://x/?value=secret"}}
    with patch("orochi.website.ioc.requests.get", return_value=_resp(400, body)):
        results = enrich_ioc(_ioc(dump, "domain", "bad-example.info"))
    assert results["netapi"]["error"] == "HTTP 400: NetAPI error invalid_value"


@pytest.mark.parametrize(
    "ioc_type,value,body",
    [
        ("ip", "113.175.98.206", {**IP_NOW, "value": "113.175.98.207", "matched_value": "113.175.98.207"}),
        ("ip", "113.175.98.206", {**IP_NOW, "type": "domain"}),
        ("ip", "113.175.98.206", {**IP_NOW, "listed_ever": False}),
        ("ip", "113.175.98.206", {**IP_NOW, "matched_value": None}),
        ("ip", "113.175.98.206", {**IP_NOW, "matched_value": "113.175.98.0"}),
        ("ip", "113.175.98.206", {**IP_NOW, "block_reason": ["list"]}),
        ("ip", "8.8.8.8", {**NOT_LISTED, "matched_value": "8.8.8.8"}),
        ("ip", "8.8.8.8", {**NOT_LISTED, "value": None}),
        ("domain", "cdn.bad-example.info", {**DOMAIN_PARENT, "matched_value": "d-example.info"}),
        ("domain", "cdn.bad-example.info", {**DOMAIN_PARENT, "matched_value": "other.info"}),
        ("domain", "cdn.bad-example.info", {**DOMAIN_PARENT, "matched_value": "www.cdn.bad-example.info"}),
        ("domain", "cdn.bad-example.info", {**DOMAIN_PARENT, "value": "bad-example.info"}),
    ],
)
def test_inconsistent_answers_are_failures(dump, netapi, ioc_type, value, body):
    ioc = _ioc(dump, ioc_type, value)
    with patch("orochi.website.ioc.requests.get", return_value=_resp(200, body)):
        summary = enrich_iocs([ioc])
    ioc.refresh_from_db()
    error = ioc.enrichment["netapi"]["error"]
    assert error.startswith("unexpected NetAPI response") and summary["failed"] == 1
    assert value not in error
    assert ioc.indicator.enrichment.get("netapi") is None, "an inconsistent answer is never cached"


def test_parent_match_accepts_the_host_itself_and_its_parents(dump, netapi):
    for matched in ("cdn.bad-example.info", "bad-example.info", "BAD-EXAMPLE.INFO."):
        cache.clear()
        DumpIOC.objects.filter(dump=dump).delete()
        from orochi.website.models import Indicator

        Indicator.objects.all().delete()
        ioc = _ioc(dump, "domain", "cdn.bad-example.info")
        with patch(
            "orochi.website.ioc.requests.get", return_value=_resp(200, {**DOMAIN_PARENT, "matched_value": matched})
        ):
            results = enrich_ioc(ioc)
        assert results["netapi"]["listed_now"] is True, matched
        assert results["netapi"]["parent_match"] is (matched.lower().rstrip(".") != "cdn.bad-example.info")


@pytest.mark.parametrize(
    "body",
    [
        {**NOT_LISTED, "value": "1.1.1.1"},
        {**NOT_LISTED, "type": "domain"},
        {**NOT_LISTED, "listed_now": True},
        {**NOT_LISTED, "listed_ever": True, "matched_value": "8.8.4.4"},
        {**NOT_LISTED, "note": 42},
        ["not", "an", "object"],
    ],
)
def test_connection_test_validates_the_answer_like_enrichment(client, admin, netapi, body):
    client.force_login(admin)
    with patch("orochi.website.ioc.requests.get", return_value=_resp(200, body)):
        resp = client.post("/service/test-connection", {"service": "netapi"})
    assert resp.status_code == 400 and resp.json()["detail"].startswith("unexpected NetAPI response")


# Second review of PR 1688: a failed NetAPI refresh must not leave the old NetAPI answer in the cache, and a cache
# that drops operations silently (django-redis with IGNORE_EXCEPTIONS) must not look like a working one


def _indicator(value="113.175.98.206"):
    from orochi.website.models import Indicator

    return Indicator.objects.get(ioc_type="ip", value=value)


def test_failed_netapi_refresh_drops_the_old_netapi_answer(dump, netapi):
    Service.objects.create(name=SERVICE_GREYNOISE, url="-", key="k")
    later = {**IP_PAST}
    get, calls = _greynoise_ok_netapi([_resp(200, IP_NOW), _resp(429, {}, {"Retry-After": "30"}), _resp(200, later)])
    with patch("orochi.website.ioc.requests.get", side_effect=get):
        with patch("orochi.website.ioc.time.time", return_value=1_000_000.0):
            enrich_ioc(_again(dump, "ip", "113.175.98.206"))
            assert _indicator().enrichment["netapi"]["listed_now"] is True
            enriched_at = _indicator().enriched_at
            refreshed = enrich_ioc(_again(dump, "ip", "113.175.98.206"), force_refresh=True)
            assert refreshed["netapi"]["error"].startswith("HTTP 429")
            cached = _indicator()
            assert "netapi" not in cached.enrichment, "the old listed_now answer is gone"
            assert cached.enrichment["greynoise"]["riot"] is True, "the other provider keeps its fresh answer"
            assert cached.enriched_at > enriched_at
        with patch("orochi.website.ioc.time.time", return_value=1_000_031.0):
            after = enrich_ioc(_again(dump, "ip", "113.175.98.206"))
    assert after["netapi"]["listed_now"] is False and after["netapi"]["listed_ever"] is True
    assert _indicator().enrichment["netapi"]["listed_now"] is False
    assert calls == {"greynoise": 2, "netapi": 3}, "NetAPI asked again alone once the pause ended"


def test_failed_netapi_refresh_drops_the_old_answer_when_nothing_else_answered(dump, netapi):
    with patch("orochi.website.ioc.requests.get", side_effect=[_resp(200, IP_NOW), _resp(403, {})]):
        enrich_ioc(_again(dump, "ip", "113.175.98.206"))
        enriched_at = _indicator().enriched_at
        refreshed = enrich_ioc(_again(dump, "ip", "113.175.98.206"), force_refresh=True)
    cached = _indicator()
    assert refreshed["netapi"]["error"].startswith("HTTP 403")
    assert "netapi" not in cached.enrichment and cached.enriched_at == enriched_at


def test_counter_add_dropped_silently_refuses_the_lookup(dump, netapi):
    Service.objects.create(name=SERVICE_GREYNOISE, url="-", key="k")
    get, calls = _greynoise_ok_netapi(_resp(200, IP_NOW))
    with (
        patch("orochi.website.ioc.requests.get", side_effect=get),
        patch("django.core.cache.cache.add", return_value=False),
        patch("django.core.cache.cache.incr", side_effect=ValueError("Key not found")),
    ):
        results = enrich_ioc(_again(dump, "ip", "113.175.98.206"))
    assert calls == {"greynoise": 1, "netapi": 0}, "no counter, no request"
    assert results["netapi"]["error"] == "rate-limit state unavailable (cache error), NetAPI lookup skipped"
    assert results["greynoise"]["riot"] is True


@pytest.mark.parametrize("answer", [None, False])
def test_counter_read_dropped_silently_refuses_the_lookup(dump, netapi, answer):
    with (
        patch("orochi.website.ioc.requests.get", return_value=_resp(200, IP_NOW)) as get,
        patch("django.core.cache.cache.incr", return_value=answer),
    ):
        results = enrich_ioc(_again(dump, "ip", "113.175.98.206"))
    assert get.call_count == 0
    assert "rate-limit state unavailable" in results["netapi"]["error"]


def test_counter_that_expired_between_add_and_incr_starts_again_at_one(dump, netapi):
    real_incr = cache.incr

    def expire_then_incr(key, *a, **kw):
        cache.delete(key)
        return real_incr(key, *a, **kw)

    with (
        patch("orochi.website.ioc.time.time", return_value=2_000_010.0),
        patch("orochi.website.ioc.requests.get", return_value=_resp(200, IP_NOW)) as get,
        patch("django.core.cache.cache.incr", side_effect=expire_then_incr),
    ):
        results = enrich_ioc(_again(dump, "ip", "113.175.98.206"))
        assert cache.get("orochi:netapi:minute:33333") == 1
    assert get.call_count == 1 and results["netapi"]["listed_now"] is True


def test_cooldown_write_dropped_silently_is_logged_and_still_pauses(dump, netapi, caplog):
    Service.objects.create(name=SERVICE_GREYNOISE, url="-", key="k")
    get, calls = _greynoise_ok_netapi(_resp(429, {}, {"Retry-After": "60"}))
    with patch("orochi.website.ioc.requests.get", side_effect=get):
        with (
            patch("django.core.cache.cache.set", return_value=None),
            caplog.at_level(logging.WARNING, logger="orochi.website.ioc"),
        ):
            first = enrich_ioc(_ioc(dump, "ip", "113.175.98.206"))
        second = enrich_ioc(_ioc(dump, "ip", "45.95.147.10"))
    assert first["netapi"]["error"].startswith("HTTP 429")
    assert "NetAPI cooldown not stored in the cache: the write did not persist" in caplog.text
    assert cache.get("orochi:netapi:cooldown_until") is None
    assert "paused until" in second["netapi"]["error"] and calls == {"greynoise": 2, "netapi": 1}


def _age_netapi_entry(hours, value="113.175.98.206"):
    from datetime import timedelta

    from django.utils import timezone

    ind = _indicator(value)
    entry = dict(ind.enrichment["netapi"])
    entry["checked_at"] = (timezone.now() - timedelta(hours=hours)).isoformat()
    ind.enrichment = {**ind.enrichment, "netapi": entry}
    ind.save(update_fields=["enrichment"])


def test_refresh_of_another_provider_does_not_make_an_old_netapi_answer_fresh(dump, netapi):
    Service.objects.create(name=SERVICE_GREYNOISE, url="-", key="k")
    get, calls = _greynoise_ok_netapi([_resp(200, IP_NOW), _resp(200, IP_PAST)])
    with patch("orochi.website.ioc.requests.get", side_effect=get):
        enrich_ioc(_again(dump, "ip", "113.175.98.206"))
        _age_netapi_entry(25)
        enrich_ioc(_again(dump, "ip", "113.175.98.206"), service_type=SERVICE_GREYNOISE)
        assert _indicator().enrichment["netapi"]["listed_now"] is True, "GreyNoise alone was refreshed"
        after = enrich_ioc(_again(dump, "ip", "113.175.98.206"))
    assert calls == {"greynoise": 2, "netapi": 2}, "the expired NetAPI answer is asked again"
    assert after["netapi"]["listed_now"] is False and _indicator().enrichment["netapi"]["listed_now"] is False


def test_an_answer_within_its_own_ttl_is_still_reused(dump, netapi):
    get, calls = _greynoise_ok_netapi(_resp(200, IP_NOW))
    with patch("orochi.website.ioc.requests.get", side_effect=get):
        enrich_ioc(_again(dump, "ip", "113.175.98.206"))
        _age_netapi_entry(23)
        enrich_ioc(_again(dump, "ip", "113.175.98.206"))
    assert calls["netapi"] == 1


def test_an_answer_without_its_own_timestamp_is_asked_again(dump, netapi):
    get, calls = _greynoise_ok_netapi(_resp(200, IP_NOW))
    with patch("orochi.website.ioc.requests.get", side_effect=get):
        enrich_ioc(_again(dump, "ip", "113.175.98.206"))
        ind = _indicator()
        ind.enrichment = {
            **ind.enrichment,
            "netapi": {k: v for k, v in ind.enrichment["netapi"].items() if k != "checked_at"},
        }
        ind.save(update_fields=["enrichment"])
        enrich_ioc(_again(dump, "ip", "113.175.98.206"))
    assert calls["netapi"] == 2


def test_an_expired_answer_is_dropped_when_its_new_lookup_fails(dump, netapi):
    Service.objects.create(name=SERVICE_GREYNOISE, url="-", key="k")
    get, _calls = _greynoise_ok_netapi([_resp(200, IP_NOW), _resp(403, {})])
    with patch("orochi.website.ioc.requests.get", side_effect=get):
        enrich_ioc(_again(dump, "ip", "113.175.98.206"))
        _age_netapi_entry(25)
        result = enrich_ioc(_again(dump, "ip", "113.175.98.206"))
    assert result["netapi"]["error"].startswith("HTTP 403")
    assert "netapi" not in _indicator().enrichment and _indicator().enrichment["greynoise"]["riot"] is True


# Review of 4bb3959: an unexpected exception in the NetAPI connection test reaches the view's generic handler, which
# must not return its text; the expected NetAPI errors stay informative and the request rules are unchanged

_LEAKY = "HTTPSConnectionPool(host='proxy.corp.internal'): https://svc:Pr0xyP4ss@10.9.8.7:3128 /etc/orochi/token.txt"


def _assert_no_leak(resp, caplog):
    for fragment in ("proxy.corp.internal", "Pr0xyP4ss", "10.9.8.7", "/etc/orochi", "token.txt"):
        assert fragment not in resp.content.decode() and fragment not in caplog.text


def test_connection_test_unexpected_error_returns_a_fixed_message(client, admin, netapi, caplog):
    client.force_login(admin)
    with (
        caplog.at_level(logging.WARNING),
        patch("orochi.website.ioc.requests.get", side_effect=RuntimeError(_LEAKY)),
    ):
        resp = client.post("/service/test-connection", {"service": "netapi"})
    assert resp.status_code == 500 and resp.json()["success"] is False
    assert resp.json()["detail"] == "Connection test failed with an unexpected error (see the server log)."
    assert "RuntimeError" in caplog.text
    _assert_no_leak(resp, caplog)


@pytest.mark.parametrize("error", [requests.ConnectionError(_LEAKY), requests.Timeout(_LEAKY)])
def test_connection_test_request_failure_is_informative_without_details(client, admin, netapi, caplog, error):
    client.force_login(admin)
    with caplog.at_level(logging.WARNING), patch("orochi.website.ioc.requests.get", side_effect=error):
        resp = client.post("/service/test-connection", {"service": "netapi"})
    assert resp.status_code == 400
    assert resp.json()["detail"] == "NetAPI request failed (connection error or timeout)"
    assert type(error).__name__ in caplog.text
    _assert_no_leak(resp, caplog)


def test_connection_test_keeps_the_endpoint_restriction(client, admin, netapi):
    Service.objects.filter(pk=netapi.pk).update(url="https://netapi.example/api-json/")
    client.force_login(admin)
    with patch("orochi.website.ioc.requests.get") as get:
        resp = client.post("/service/test-connection", {"service": "netapi"})
    assert get.call_count == 0 and resp.status_code == 400
    assert "endpoint must be https://netapi.com/api-json/" in resp.json()["detail"]


def test_connection_test_keeps_tls_proxy_and_endpoint(client, admin, netapi):
    proxy = {"https": "http://proxy.example:3128"}
    Service.objects.filter(pk=netapi.pk).update(proxy=proxy, verify_ssl=False)
    client.force_login(admin)
    with patch("orochi.website.ioc.requests.get", return_value=_resp(200, NOT_LISTED)) as get:
        resp = client.post("/service/test-connection", {"service": "netapi"})
    assert resp.json()["success"] is True
    assert get.call_args.args[0] == "https://netapi.com/api-json/"
    kw = get.call_args.kwargs
    assert kw["proxies"] == proxy and kw["verify"] is True and kw["allow_redirects"] is False and kw["timeout"] == 8


def test_connection_test_429_starts_the_cooldown_and_reports_the_code(client, admin, netapi):
    client.force_login(admin)
    limited = _resp(429, {"error": {"code": "rate_limited", "retry_after": 120}}, {"Retry-After": "120"})
    with patch("orochi.website.ioc.requests.get", return_value=limited) as get:
        first = client.post("/service/test-connection", {"service": "netapi"})
        second = client.post("/service/test-connection", {"service": "netapi"})
    assert first.json()["detail"] == "HTTP 429: NetAPI error rate_limited"
    assert "paused until" in second.json()["detail"] and get.call_count == 1


def test_connection_test_reports_an_answer_that_is_not_json(client, admin, netapi):
    client.force_login(admin)
    with patch("orochi.website.ioc.requests.get", return_value=_resp(200, ValueError("<html>oops</html>"))):
        resp = client.post("/service/test-connection", {"service": "netapi"})
    assert resp.status_code == 400 and resp.json()["detail"] == "unexpected NetAPI response (not JSON)"

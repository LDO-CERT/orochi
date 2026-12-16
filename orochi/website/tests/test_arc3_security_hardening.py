"""ARC-3: Private OpenAPI/docs, atomic rate limiter, per-route CSP enforce ratchet, UpdatesMiddleware skip."""

import time

import pytest
from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse

from orochi.website.tests.test_csp_d3 import _assert_no_inline_js

pytestmark = pytest.mark.django_db


def test_openapi_and_docs_require_auth_by_default(client, admin_user):
    with override_settings(API_PUBLIC_SCHEMA=False):
        assert client.get("/api/docs").status_code == 401
        assert client.get("/api/openapi.json").status_code == 401

        client.force_login(admin_user)
        assert client.get("/api/docs").status_code == 200
        assert client.get("/api/openapi.json").status_code == 200

    client.logout()
    with override_settings(API_PUBLIC_SCHEMA=True):
        assert client.get("/api/docs").status_code == 200
        assert client.get("/api/openapi.json").status_code == 200


def test_openapi_accepts_bearer_token(client, admin_user):
    from orochi.users.models import APIToken

    _token, raw = APIToken.generate_token(user=admin_user, name="arc3-schema", scopes=["read"])
    with override_settings(API_PUBLIC_SCHEMA=False):
        resp = client.get("/api/openapi.json", HTTP_AUTHORIZATION=f"Bearer {raw}")
        assert resp.status_code == 200


def test_rate_limiter_is_atomic_and_respects_trusted_proxy(client, monkeypatch):
    monkeypatch.setattr(time, "time", lambda: 1_800_000_000)
    cache.clear()
    with override_settings(API_RATE_LIMIT_PER_MINUTE=2, API_RATE_LIMIT_TRUSTED_PROXY=True, API_PUBLIC_SCHEMA=True):
        r1 = client.get("/api/openapi.json", HTTP_X_FORWARDED_FOR="203.0.113.10, 10.0.0.1")
        r2 = client.get("/api/openapi.json", HTTP_X_FORWARDED_FOR="203.0.113.10, 10.0.0.1")
        r3 = client.get("/api/openapi.json", HTTP_X_FORWARDED_FOR="203.0.113.10, 10.0.0.1")
        other_ip = client.get("/api/openapi.json", HTTP_X_FORWARDED_FOR="203.0.113.11")

        assert r1.status_code == 200 and r1["X-RateLimit-Remaining"] == "1"
        assert r2.status_code == 200 and r2["X-RateLimit-Remaining"] == "0"
        assert r3.status_code == 429 and r3["X-RateLimit-Remaining"] == "0"
        assert other_ip.status_code == 200


@pytest.mark.parametrize(
    "url_name",
    [
        "website:hosts_list",
        "website:hunt",
        "website:triage_suppressions",
        "website:operations",
        "website:audit_log",
    ],
)
def test_csp_enforce_paths_ratchet_enforces_header_and_zero_inline_js(client, admin_user, url_name):
    client.force_login(admin_user)
    with override_settings(CSP_MODE="report-only"):
        resp = client.get(reverse(url_name))
        assert resp.status_code == 200
        assert "Content-Security-Policy" in resp
        assert "Content-Security-Policy-Report-Only" not in resp
        _assert_no_inline_js(resp.content.decode())


def test_updates_middleware_skips_news_on_htmx_requests(client, admin_user):
    client.force_login(admin_user)
    resp = client.get(reverse("website:operations"), HTTP_HX_REQUEST="true")
    assert resp.status_code == 200
    assert "news" not in (resp.context or {})

import json
from datetime import timedelta

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from guardian.shortcuts import assign_perm

from orochi.users.models import APIToken
from orochi.website.models import Case, Dump, Evidence, Finding
from orochi.website.search import execute_vector_search

pytestmark = pytest.mark.django_db


def test_u1_api_create_token_with_scopes_and_expiry(client, user, admin):
    """U1: POST /api/auth/tokens/ supports scopes & expires_at and blocks admin scope for non-staff."""
    client.force_login(user)
    future_exp = (timezone.now() + timedelta(days=14)).isoformat()

    resp = client.post(
        "/api/auth/tokens/",
        data=json.dumps({"name": "CI Reader", "scopes": ["read"], "expires_at": future_exp}),
        content_type="application/json",
    )
    assert resp.status_code == 201
    payload = resp.json()
    assert payload["scopes"] == ["read"]
    assert payload["expires_at"] is not None
    assert payload["token"].startswith("oro_")

    # Non-staff user cannot mint an admin-scoped token
    bad_scope = client.post(
        "/api/auth/tokens/",
        data=json.dumps({"name": "Escalation", "scopes": ["admin"]}),
        content_type="application/json",
    )
    assert bad_scope.status_code == 400

    # Past expiration is rejected
    past_exp = (timezone.now() - timedelta(hours=1)).isoformat()
    bad_exp = client.post(
        "/api/auth/tokens/",
        data=json.dumps({"name": "Expired", "expires_at": past_exp}),
        content_type="application/json",
    )
    assert bad_exp.status_code == 400

    # Admin can mint an admin-scoped token
    client.force_login(admin)
    admin_resp = client.post(
        "/api/auth/tokens/",
        data=json.dumps({"name": "Admin Automation", "scopes": ["read", "write", "admin"]}),
        content_type="application/json",
    )
    assert admin_resp.status_code == 201
    assert admin_resp.json()["scopes"] == ["read", "write", "admin"]


def test_u1_user_tokens_ui_create_and_revoke(client, user):
    """U1: /users/tokens/ allows self-service creation (one-time secret) and revocation."""
    url = reverse("users:tokens")
    assert client.get(url).status_code == 302  # requires login

    client.force_login(user)
    get_resp = client.get(url)
    assert get_resp.status_code == 200
    assert "Generate New API Token" in get_resp.content.decode("utf-8")

    # Create token with read scope and 30-day expiry
    post_resp = client.post(url, {"action": "create", "name": "My CLI Token", "scopes": ["read"], "expires_days": "30"})
    assert post_resp.status_code == 200
    html = post_resp.content.decode("utf-8")
    assert "My CLI Token" in html
    assert "oro_" in html
    token = APIToken.objects.get(user=user, name="My CLI Token")
    assert token.scopes == ["read"]
    assert token.expires_at is not None

    # Non-admin cannot request admin scope via UI
    client.post(url, {"action": "create", "name": "Bad Admin", "scopes": ["admin"], "expires_days": "never"})
    assert not APIToken.objects.filter(user=user, name="Bad Admin").exists()

    # Revoke token
    revoke_resp = client.post(url, {"action": "revoke", "token_id": token.pk})
    assert revoke_resp.status_code == 302
    assert not APIToken.objects.filter(pk=token.pk).exists()


def test_d5_1_global_search_constant_query_count(admin):
    """D5.1: execute_vector_search does not issue N+1 queries as Cases and Dumps grow."""
    marker = "d51nplusone"

    def _create_pair(idx: int):
        case = Case.objects.create(name=f"Case {marker} {idx}", description=f"desc {marker}", user=admin)
        dump = Dump.objects.create(
            name=f"Dump {marker} {idx}",
            index=f"d51-idx-{idx}",
            author=admin,
            operating_system="Windows",
            comment=f"comment {marker}",
        )
        assign_perm("website.can_see", admin, dump)
        Evidence.objects.create(case=case, dump=dump, plugin="pslist", name=f"ev {idx}")
        Finding.objects.create(case=case, note=f"find {idx}")

    _create_pair(1)
    with CaptureQueriesContext(connection) as ctx_small:
        res_small = execute_vector_search(admin, marker, scope="all", limit=50)
    assert res_small["cases_count"] == 1
    assert res_small["dumps_count"] == 1
    assert res_small["cases"][0]["evidences_count"] == 1
    assert res_small["cases"][0]["findings_count"] == 1

    for i in range(2, 7):
        _create_pair(i)

    with CaptureQueriesContext(connection) as ctx_large:
        res_large = execute_vector_search(admin, marker, scope="all", limit=50)
    assert res_large["cases_count"] == 6
    assert res_large["dumps_count"] == 6
    assert len(ctx_large) == len(ctx_small)


def test_d6_csp_report_only_middleware_and_palette_loading(client, admin, settings):
    """D6: CSP-Report-Only header is emitted only when configured; palette JS loads only for authenticated users."""
    settings.CSP_POLICY = ""
    settings.CSP_MODE = "report-only"
    anon_resp = client.get("/accounts/login/")
    assert anon_resp.status_code == 200
    assert "Content-Security-Policy-Report-Only" not in anon_resp
    assert "orochi_search_palette.js" not in anon_resp.content.decode("utf-8")

    policy = "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'"
    settings.CSP_POLICY = policy
    client.force_login(admin)
    auth_resp = client.get(reverse("website:index"))
    assert auth_resp.status_code == 200
    assert auth_resp["Content-Security-Policy-Report-Only"] == policy
    html = auth_resp.content.decode("utf-8")
    assert "orochi_search_palette.js" in html
    assert reverse("users:tokens") in html

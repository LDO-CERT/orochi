import socket
from unittest.mock import patch

import pytest

from orochi.api.security import validate_public_https_url
from orochi.users.models import APIToken
from orochi.website.models import CustomRule

pytestmark = pytest.mark.django_db


class TestValidatePublicHttpsUrl:
    """Unit tests for SSRF protection in validate_public_https_url."""

    def test_accepts_public_https_url(self):
        fake_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        with patch("orochi.api.security.socket.getaddrinfo", return_value=fake_addrinfo):
            assert validate_public_https_url("  https://example.com/symbols.zip  ") == "https://example.com/symbols.zip"

    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "   ",
            "http://example.com/file.zip",
            "ftp://example.com/file.zip",
            "file:///etc/passwd",
            "https://",
        ],
    )
    def test_rejects_non_https_or_missing_host(self, bad_url):
        with pytest.raises(ValueError, match="Only public https:// URLs are allowed"):
            validate_public_https_url(bad_url)

    @pytest.mark.parametrize(
        "local_url",
        [
            "https://localhost/secret",
            "https://LOCALHOST./secret",
            "https://localhost.localdomain/secret",
            "https://internal.local/secret",
        ],
    )
    def test_rejects_local_hostnames(self, local_url):
        with pytest.raises(ValueError, match="Localhost and internal hostnames are not allowed"):
            validate_public_https_url(local_url)

    @pytest.mark.parametrize(
        "ip_url",
        [
            "https://127.0.0.1/admin",
            "https://10.0.0.1/internal",
            "https://172.16.0.5/internal",
            "https://192.168.1.1/router",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/admin",
        ],
    )
    def test_rejects_private_or_loopback_ip_literals(self, ip_url):
        with pytest.raises(ValueError, match="Private or internal IP addresses are not allowed"):
            validate_public_https_url(ip_url)

    def test_rejects_hostname_resolving_to_private_ip(self):
        fake_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.10.0.5", 443))]
        with patch("orochi.api.security.socket.getaddrinfo", return_value=fake_addrinfo):
            with pytest.raises(ValueError, match="resolves to a private or internal IP address"):
                validate_public_https_url("https://rebind.example.com/payload")


class TestSuperuserDualAuth403:
    """Verify APIKeyBearerSuperuser and SessionAuthSuperuser403 status codes."""

    def test_anonymous_and_invalid_bearer_return_401(self, client):
        assert client.get("/api/admin/rules/update").status_code == 401
        assert (
            client.get(
                "/api/admin/rules/update",
                HTTP_AUTHORIZATION="Bearer oro_invalid_token_xyz",
            ).status_code
            == 401
        )

    def test_non_superuser_session_returns_403(self, client, analyst_user):
        client.force_login(analyst_user)
        resp = client.get("/api/admin/rules/update")
        assert resp.status_code == 403

    def test_non_superuser_bearer_returns_403(self, client, analyst_user):
        _, raw_token = APIToken.generate_token(user=analyst_user, name="Analyst Token")
        resp = client.get(
            "/api/admin/rules/update",
            HTTP_AUTHORIZATION=f"Bearer {raw_token}",
        )
        assert resp.status_code == 403

    def test_superuser_bearer_succeeds(self, client, admin):
        _, raw_token = APIToken.generate_token(user=admin, name="Admin Token")
        with patch("orochi.api.routers.admin.management.call_command"):
            resp = client.get(
                "/api/admin/rules/update",
                HTTP_AUTHORIZATION=f"Bearer {raw_token}",
            )
        assert resp.status_code == 200

    @pytest.mark.parametrize("scopes", [[APIToken.SCOPE_READ], [APIToken.SCOPE_WRITE]])
    def test_superuser_token_without_admin_scope_returns_403(self, client, admin, scopes):
        _, raw_token = APIToken.generate_token(user=admin, name="Limited Admin Token", scopes=scopes)
        with patch("orochi.api.routers.admin.management.call_command") as call_command:
            resp = client.get(
                "/api/admin/rules/update",
                HTTP_AUTHORIZATION=f"Bearer {raw_token}",
            )
        assert resp.status_code == 403
        assert "admin" in resp.json()["detail"]
        call_command.assert_not_called()

    @pytest.mark.parametrize("scopes", [[APIToken.SCOPE_ADMIN], [APIToken.SCOPE_READ, APIToken.SCOPE_ADMIN], []])
    def test_superuser_token_with_admin_or_full_scope_succeeds(self, client, admin, scopes):
        _, raw_token = APIToken.generate_token(user=admin, name="Admin Scoped Token", scopes=scopes)
        with patch("orochi.api.routers.admin.management.call_command"):
            resp = client.get(
                "/api/admin/rules/update",
                HTTP_AUTHORIZATION=f"Bearer {raw_token}",
            )
        assert resp.status_code == 200

    def test_write_scoped_superuser_token_cannot_delete_user(self, client, admin, analyst_user):
        _, raw_token = APIToken.generate_token(user=admin, name="Write Token", scopes=[APIToken.SCOPE_WRITE])
        resp = client.delete(
            f"/api/users/{analyst_user.username}",
            HTTP_AUTHORIZATION=f"Bearer {raw_token}",
        )
        assert resp.status_code == 403
        assert type(analyst_user).objects.filter(pk=analyst_user.pk).exists()

    def test_superuser_session_still_succeeds(self, client, admin):
        client.force_login(admin)
        with patch("orochi.api.routers.admin.management.call_command"):
            resp = client.get("/api/admin/rules/update")
        assert resp.status_code == 200


class TestAPITokenAllowsAdmin:
    """Unit tests for APIToken.allows_admin."""

    @pytest.mark.parametrize(
        ("scopes", "expected"),
        [
            ([], True),
            (["admin"], True),
            (["read", "admin"], True),
            (["read"], False),
            (["write"], False),
            (["read", "write"], False),
        ],
    )
    def test_allows_admin(self, scopes, expected):
        assert APIToken(scopes=scopes).allows_admin() is expected


class TestCustomRuleIsolation:
    """Verify cross-user isolation on custom YARA rules API."""

    def test_cannot_set_other_users_private_rule_as_default(self, client, admin, analyst_user):
        private_rule = CustomRule.objects.create(
            user=admin,
            name="Admin Private Rule",
            path="/tmp/admin_private.yar",
            public=False,
        )
        client.force_login(analyst_user)
        resp = client.post(f"/api/customrules/{private_rule.pk}/default")
        assert resp.status_code == 403

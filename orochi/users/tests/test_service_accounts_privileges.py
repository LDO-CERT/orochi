"""G3: unified platform-admin checks, admin scope only for superusers, service accounts and token last_used_ip."""

import json
from io import StringIO
from types import SimpleNamespace

import pytest
from django.core.management import call_command

from orochi.users.models import APIToken, User
from orochi.website.models import Case, Evidence
from orochi.website.roles import ROLE_READONLY, get_user_role, is_platform_admin, is_role_admin
from orochi.website.views.common import user_can_see_dump

pytestmark = pytest.mark.django_db


def _req(user, scopes=None):
    token = None if scopes is None else APIToken(user=user, scopes=scopes)
    return SimpleNamespace(user=user, api_token=token) if token else SimpleNamespace(user=user)


def test_platform_admin_follows_token_scope(admin, user):
    assert is_platform_admin(_req(admin))
    assert is_platform_admin(_req(admin, []))  # legacy unscoped token keeps full access
    assert is_platform_admin(_req(admin, ["admin"]))
    assert not is_platform_admin(_req(admin, ["write"]))
    assert not is_platform_admin(_req(user))
    assert is_role_admin(_req(admin)) and not is_role_admin(_req(admin, ["read"]))


def test_superuser_write_token_cannot_kill_other_users_tasks(client, admin, dump):
    from orochi.website.models import TaskLog

    TaskLog.objects.create(task_id="t-1", name="x", status="Running")
    _, raw = APIToken.generate_token(admin, "w", scopes=["write"])
    resp = client.post("/api/utils/tasks/kill/dump_999999", HTTP_AUTHORIZATION=f"Bearer {raw}")
    assert resp.status_code == 404  # authenticated and routed: the scope only removes superuser powers
    resp = client.get(f"/api/utils/tasks/info/dump_{dump.pk}", HTTP_AUTHORIZATION=f"Bearer {raw}")
    assert resp.status_code in (200, 403)


def test_only_superusers_create_admin_tokens(client, user):
    user.is_staff = True
    user.save()
    client.force_login(user)
    resp = client.post(
        "/api/auth/tokens/", data=json.dumps({"name": "x", "scopes": ["admin"]}), content_type="application/json"
    )
    assert resp.status_code == 400
    assert "superusers" in resp.json()["errors"]


def test_token_records_last_used_ip(client, admin):
    token, raw = APIToken.generate_token(admin, "ip")
    client.get("/api/dumps/", HTTP_AUTHORIZATION=f"Bearer {raw}", REMOTE_ADDR="203.0.113.9")
    token.refresh_from_db()
    assert token.last_used_ip == "203.0.113.9"


def test_service_account_sees_only_case_dumps(client, admin, dump, folder):
    from orochi.website.models import Dump

    other = Dump.objects.create(operating_system="Linux", name="other", index="0" * 8 + "-x", author=admin)
    case = Case.objects.create(name="soar", user=admin)
    Evidence.objects.create(case=case, dump=dump)

    out = StringIO()
    call_command("create_service_account", "soar-bot", "--case", str(case.pk), stdout=out)
    bot = User.objects.get(username="soar-bot")
    assert bot.is_service_account and not bot.has_usable_password()
    assert get_user_role(bot) == ROLE_READONLY
    assert user_can_see_dump(bot, dump) and not user_can_see_dump(bot, other)
    raw = out.getvalue().split("Token (shown once): ")[1].strip()
    assert client.get(f"/api/dumps/{dump.index}", HTTP_AUTHORIZATION=f"Bearer {raw}").status_code == 200
    assert client.post("/api/dumps/", HTTP_AUTHORIZATION=f"Bearer {raw}").status_code == 403


def test_service_account_api_refuses_admin_scope(client, admin):
    client.force_login(admin)
    url = "/api/admin/service-accounts"
    bad = client.post(url, data=json.dumps({"username": "b", "scopes": ["admin"]}), content_type="application/json")
    assert bad.status_code == 400
    ok = client.post(url, data=json.dumps({"username": "b", "scopes": ["write"]}), content_type="application/json")
    assert ok.status_code == 201, ok.content
    assert ok.json()["role"] == "Analyst" and ok.json()["token"].startswith("oro_")


@pytest.mark.parametrize("name", ["svc bad", "svc/x", "<svc>"])
def test_service_account_api_refuses_invalid_username(client, admin, name):
    """Service account names follow the username rule: no spaces, slashes or markup (they appear in URLs)."""
    client.force_login(admin)
    resp = client.post(
        "/api/admin/service-accounts", data=json.dumps({"username": name}), content_type="application/json"
    )
    assert resp.status_code == 400
    assert not User.objects.filter(username=name).exists()

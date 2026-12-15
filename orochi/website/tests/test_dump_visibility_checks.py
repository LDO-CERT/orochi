"""Single-dump visibility checks use ``user_can_see_dump`` (one EXISTS query) with the former semantics."""

import hashlib
from uuid import uuid4

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from guardian.shortcuts import assign_perm

from orochi.users.models import APIToken
from orochi.website.models import Dump
from orochi.website.views.common import user_can_see_dump

pytestmark = pytest.mark.django_db


def _dump(owner):
    dump = Dump.objects.create(
        operating_system="Windows",
        name=f"vis_{uuid4().hex[:6]}",
        index=str(uuid4()),
        author=owner,
        upload=SimpleUploadedFile("t.raw", b"x"),
        sha256=hashlib.sha256(b"x").hexdigest(),
    )
    assign_perm("can_see", owner, dump)
    return dump


@pytest.fixture
def owner(django_user_model):
    return django_user_model.objects.create_user("vis_owner", password="pw")


@pytest.fixture
def private_dump(owner):
    return _dump(owner)


class TestUserCanSeeDumpSemantics:
    def test_superuser_sees_dump_without_object_permission(self, admin, private_dump):
        assert user_can_see_dump(admin, private_dump)

    def test_user_without_permission_is_denied(self, analyst_user, private_dump):
        assert not user_can_see_dump(analyst_user, private_dump)

    def test_object_permission_grants_access(self, analyst_user, private_dump):
        assign_perm("can_see", analyst_user, private_dump)
        assert user_can_see_dump(analyst_user, private_dump)

    def test_soft_deleted_dump_is_hidden_even_with_permission(self, owner, private_dump):
        private_dump.soft_delete(owner)
        assert not user_can_see_dump(owner, private_dump)

    def test_matches_former_membership_check(self, admin, owner, analyst_user, private_dump):
        from guardian.shortcuts import get_objects_for_user

        for user in (admin, owner, analyst_user):
            expected = private_dump in get_objects_for_user(user, "website.can_see")
            assert user_can_see_dump(user, private_dump) is expected


class TestConvertedEndpoints:
    def test_api_dump_info_forbidden_for_other_user(self, client, analyst_user, private_dump):
        client.force_login(analyst_user)
        assert client.get(f"/api/dumps/{private_dump.index}").status_code == 403

    def test_api_dump_info_allowed_for_owner_and_superuser(self, client, owner, admin, private_dump):
        client.force_login(owner)
        assert client.get(f"/api/dumps/{private_dump.index}").status_code == 200
        client.force_login(admin)
        assert client.get(f"/api/dumps/{private_dump.index}").status_code == 200

    def test_api_dump_info_with_bearer_token(self, client, analyst_user, private_dump):
        _, raw = APIToken.generate_token(user=analyst_user, name="ro", scopes=[APIToken.SCOPE_READ])
        resp = client.get(f"/api/dumps/{private_dump.index}", HTTP_AUTHORIZATION=f"Bearer {raw}")
        assert resp.status_code == 403

    def test_ioc_page_forbidden_for_other_user_allowed_for_superuser(self, client, analyst_user, admin, private_dump):
        url = reverse("website:dump_iocs", args=[private_dump.index])
        client.force_login(analyst_user)
        assert client.get(url).status_code == 403
        client.force_login(admin)
        assert client.get(url).status_code == 200

    def test_playbooks_page_forbidden_for_other_user(self, client, analyst_user, private_dump):
        client.force_login(analyst_user)
        url = reverse("website:dump_playbooks", args=[private_dump.index])
        assert client.get(url).status_code == 403

    def test_export_forbidden_when_one_dump_is_not_visible(self, client, owner, plugin, private_dump):
        other = _dump(type(owner).objects.create_user("vis_other", password="pw"))
        client.force_login(owner)
        url = reverse("website:export_plugin_result")
        resp = client.get(url, {"indexes[]": [private_dump.index, other.index], "plugin": plugin.name, "format": "csv"})
        assert resp.status_code == 403
        resp = client.get(url, {"indexes[]": [private_dump.index], "plugin": plugin.name, "format": "csv"})
        assert resp.status_code == 200

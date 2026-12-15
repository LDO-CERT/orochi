import pytest
from django.urls import reverse

from orochi.website.defaults import RESULT_STATUS_SUCCESS
from orochi.website.models import Case, Dump, Evidence, IntegrityCheck, Plugin, Result, Value

pytestmark = pytest.mark.django_db


@pytest.mark.parametrize("recycled", [False, True])
def test_user_deletion_cannot_remove_owned_evidence(client, admin, dump, django_user_model, recycled):
    owner = django_user_model.objects.create_user(username="evidence-owner", password="test-password")
    dump.author = owner
    dump.save(update_fields=["author"])
    if recycled:
        dump.soft_delete(admin)

    plugin, _ = Plugin.objects.get_or_create(name="linux.pslist.PsList", defaults={"operating_system": "Linux"})
    result = Result.objects.create(dump=dump, plugin=plugin, result=RESULT_STATUS_SUCCESS)
    value = Value.objects.create(result=result, value={"PID": 42, "COMM": "sshd"})
    case = Case.objects.create(name="Retained evidence", user=admin)
    evidence = Evidence.objects.create(case=case, dump=dump, plugin=plugin.name, result_row=value.value)
    integrity = IntegrityCheck.objects.create(dump=dump, kind="received", ok=True)
    prior_state = (dump.status, dump.deleted_at, dump.deleted_by_id, dump.status_before_delete)

    client.force_login(admin)
    response = client.delete(f"/api/users/{owner.username}")

    assert response.status_code == 409
    assert dump.name in response.json()["errors"]
    assert django_user_model.objects.filter(pk=owner.pk).exists()
    dump.refresh_from_db()
    assert (dump.status, dump.deleted_at, dump.deleted_by_id, dump.status_before_delete) == prior_state
    assert Result.objects.filter(pk=result.pk).exists()
    assert Value.objects.filter(pk=value.pk).exists()
    assert Evidence.objects.filter(pk=evidence.pk).exists()
    assert IntegrityCheck.objects.filter(pk=integrity.pk).exists()
    assert dump.upload.storage.exists(dump.upload.name)


def test_admin_user_deletion_shows_protected_dump(client, admin, dump, django_user_model):
    owner = django_user_model.objects.create_user(username="admin-evidence-owner", password="test-password")
    dump.author = owner
    dump.save(update_fields=["author"])
    client.force_login(admin)
    delete_url = reverse("admin:users_user_delete", args=[owner.pk])

    confirmation = client.get(delete_url)
    assert confirmation.status_code == 200
    assert dump.name in confirmation.content.decode()

    client.post(delete_url, {"post": "yes"})
    assert django_user_model.objects.filter(pk=owner.pk).exists()
    assert Dump.all_objects.filter(pk=dump.pk).exists()

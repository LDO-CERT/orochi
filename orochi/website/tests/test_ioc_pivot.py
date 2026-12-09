"""P3: cross-dump IOC pivot limited to what the user can see, with "Save as watchlist"."""

from uuid import uuid4

import pytest
from django.urls import reverse
from guardian.shortcuts import assign_perm

from orochi.website.ioc import ioc_pivot
from orochi.website.models import Case, DetectionRule, Dump, DumpIOC, Evidence, Host

pytestmark = pytest.mark.django_db
IP = "185.220.101.7"


@pytest.fixture
def sightings(admin, user):
    host = Host.objects.create(name="WIN-PIVOT")
    dumps = []
    for name, visible in (("seen-a", True), ("seen-b", True), ("zz-private-dump", False)):
        d = Dump.objects.create(operating_system="Windows", name=name, index=str(uuid4()), author=admin, host=host)
        if visible:
            assign_perm("can_see", user, d)
        DumpIOC.objects.create(dump=d, ioc_type="ip", value=IP, source_plugin="netscan", context={"pid": 42})
        dumps.append(d)
    case = Case.objects.create(name="pivot case", user=user)
    Evidence.objects.create(case=case, dump=dumps[0])
    return dumps, case


def test_pivot_only_shows_visible_dumps(user, sightings):
    dumps, case = sightings
    result = ioc_pivot(user, "ip", IP)
    assert result["dump_count"] == 2
    assert {s.dump.name for s in result["sightings"]} == {"seen-a", "seen-b"}
    assert result["host_names"] == ["WIN-PIVOT"] and result["cases"] == [case]
    assert next(s for s in result["sightings"] if s.dump == dumps[0]).cases == [case]


def test_pivot_page_and_save_as_watchlist(client, user, sightings):
    client.force_login(user)
    url = reverse("website:ioc_pivot", kwargs={"ioc_type": "ip"})
    resp = client.get(url, {"value": IP})
    assert resp.status_code == 200
    assert b"seen-a" in resp.content and b"zz-private-dump" not in resp.content
    assert client.get(url).status_code == 400
    assert client.get(reverse("website:ioc_pivot", kwargs={"ioc_type": "bogus"}), {"value": IP}).status_code == 400

    resp = client.post(url, {"value": IP})
    assert resp.status_code == 302
    assert DetectionRule.objects.get(mode=DetectionRule.MODE_WATCH, owner=user).query == IP
    client.post(url, {"value": IP})
    assert DetectionRule.objects.filter(mode=DetectionRule.MODE_WATCH, owner=user).count() == 1


def test_readonly_cannot_create_watchlist(client, readonly_user, sightings):
    client.force_login(readonly_user)
    url = reverse("website:ioc_pivot", kwargs={"ioc_type": "ip"})
    assert client.post(url, {"value": IP}).status_code == 403

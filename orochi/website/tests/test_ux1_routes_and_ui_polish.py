import pytest
from django.test import override_settings
from django.urls import reverse

from orochi.website.models import Dump, DumpIOC

pytestmark = pytest.mark.django_db


@pytest.mark.parametrize(
    ("source", "expected_target"),
    [
        ("/operations/", "/operations"),
        ("/operations/?tab=1", "/operations?tab=1"),
        ("/audit/", "/audit"),
        ("/watchlists/", "/watchlists"),
        ("/playbooks/", "/playbooks"),
        ("/playbooks/workflow/", "/playbooks/workflow"),
        ("/triage/suppressions/", "/triage/suppressions"),
        ("/symbols", "/list_symbols"),
        ("/symbols/", "/list_symbols"),
        ("/ctf/", "/ctf/challenges"),
    ],
)
def test_canonical_url_redirects_preserve_query_string(client, admin_user, source, expected_target):
    client.force_login(admin_user)
    resp = client.get(source, follow=False)
    assert resp.status_code == 302
    assert resp["Location"] == expected_target


def test_user_root_url_redirects_to_plugins(client, admin_user):
    client.force_login(admin_user)
    resp = client.get(f"/users/{admin_user.username}/", follow=False)
    assert resp.status_code == 302
    assert resp["Location"] == reverse("users:plugins", kwargs={"username": admin_user.username})


def test_dask_dashboard_url_setting_controls_navbar_link(client, admin_user):
    client.force_login(admin_user)

    with override_settings(DASK_DASHBOARD_URL="/dask/status"):
        html = client.get(reverse("website:operations")).content.decode()
        assert 'href="/dask/status"' in html

    with override_settings(DASK_DASHBOARD_URL=""):
        html = client.get(reverse("website:operations")).content.decode()
        assert "Dask Status" not in html

    with override_settings(DASK_DASHBOARD_URL="https://dask.internal/status"):
        html = client.get(reverse("website:operations")).content.decode()
        assert 'href="https://dask.internal/status"' in html


def test_ioc_hub_footer_renders_numeric_counts(client, admin_user):
    client.force_login(admin_user)
    dump = Dump.objects.create(
        name="ioc_count_dump",
        index="ioc-count-dump-001",
        operating_system="Windows",
        author=admin_user,
    )
    DumpIOC.objects.create(dump=dump, ioc_type="ip", value="198.51.100.10")
    DumpIOC.objects.create(dump=dump, ioc_type="domain", value="evil.example")

    resp = client.get(reverse("website:dump_iocs", kwargs={"index": dump.index}))
    assert resp.status_code == 200
    body = resp.content.decode()
    assert 'id="ioc-visible-count"' in body
    assert '>2</strong> of <span class="font-mono">2</span> extracted indicators' in body


def test_unauthorized_dump_triage_renders_styled_403_for_browser_and_plain_for_htmx(client, django_user_model):
    owner = django_user_model.objects.create_user(username="dump_owner_403", password="pw")
    other = django_user_model.objects.create_user(username="dump_other_403", password="pw")
    dump = Dump.objects.create(
        name="private_dump_403",
        index="private-dump-403-idx",
        operating_system="Windows",
        author=owner,
    )
    client.force_login(other)
    url = reverse("website:dump_triage", kwargs={"index": dump.index})

    browser_resp = client.get(url)
    assert browser_resp.status_code == 403
    browser_html = browser_resp.content.decode()
    assert "Access Forbidden" in browser_html
    assert "Unauthorized to view this dump." in browser_html

    htmx_resp = client.get(url, HTTP_HX_REQUEST="true")
    assert htmx_resp.status_code == 403
    assert htmx_resp.content.decode() == "Unauthorized to view this dump."

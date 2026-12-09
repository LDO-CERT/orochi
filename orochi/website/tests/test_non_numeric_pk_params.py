"""A non-numeric ``pk``/id parameter must give 404/400 (or a form error), never an HTTP 500 from ``ValueError``."""

import pytest
from django.urls import reverse

from orochi.website.models import HuntRun
from orochi.website.views.common import pk_param

pytestmark = pytest.mark.django_db


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("12", 12), (" 7 ", 7), ("", 0), (None, 0), ("abc", 0), ("-1", 0), ("\u00b2", 0), ("\u0663", 0)],
)
def test_pk_param(raw, expected):
    assert pk_param(raw) == expected


def test_non_numeric_ids_do_not_crash_views(client, admin, dump):
    client.force_login(admin)
    assert client.post(reverse("website:triage_suppressions"), {"rule": "abc", "action": "revoke"}).status_code == 404
    assert client.get(reverse("website:case_edit"), {"pk": "abc"}).status_code == 404
    assert client.get(reverse("website:edit_bookmark"), {"pk": "abc"}).status_code == 404
    assert client.post(reverse("website:hosts_list"), {"host": "abc", "action": "delete"}).status_code == 404

    run = HuntRun.objects.create(owner=admin, query="powershell", status=HuntRun.STATUS_DONE)
    resp = client.post(reverse("website:hunt_detail", args=[run.pk]), {"action": "promote", "case": "abc"})
    assert resp.status_code == 302


def test_unicode_digit_ids_do_not_crash_views(client, admin, dump):
    """``"²".isdigit()`` is True but ``int("²")`` fails: such ids must not reach ``int()`` (E2E 2A)."""
    client.force_login(admin)
    assert client.get(reverse("website:edit_bookmark"), {"pk": "\u00b2"}).status_code == 404
    assert client.get(reverse("website:case_edit"), {"pk": "\u00b2"}).status_code == 404
    assert client.get(reverse("website:watchlists"), {"watchlist": "\u00b2"}).status_code == 200
    resp = client.post(reverse("website:watchlists"), {"action": "delete", "id": "\u00b2"})
    assert resp.status_code == 404
    assert (
        client.post(
            reverse("website:hunt"), {"kind": "text", "query": "", "host": "\u00b2", "case": "\u00b2"}
        ).status_code
        == 200
    )
    assert client.post(reverse("website:triage_bulk", args=[dump.index]), {"finding": ["\u00b2"]}).status_code == 400
    assert client.post(reverse("ctf:ctf_discovery_modal"), {"case": "\u00b2"}).status_code == 200
    assert client.post("/api/tasks/dump_\u00b2/retry").status_code == 404


@pytest.mark.parametrize(
    ("url_name", "params"),
    [
        ("website:global_search", {"q": "a\x00b"}),
        ("website:ioc_pivot", {"value": "\x00"}),
        ("website:hosts_list", {"tag": "\x00"}),
        ("website:host_by_name", {"name": "\x00"}),
    ],
)
def test_nul_character_in_query_string_is_rejected(client, admin, url_name, params):
    """PostgreSQL cannot store NUL: the middleware answers 400 instead of letting the lookup raise (HTTP 500)."""
    client.force_login(admin)
    kwargs = {"ioc_type": "ip"} if url_name == "website:ioc_pivot" else {}
    assert client.get(reverse(url_name, kwargs=kwargs), params).status_code == 400


def test_nul_character_in_form_post_is_rejected(client, admin):
    client.force_login(admin)
    """URL-encoded bodies (HTMX, jQuery) are checked too; multipart is left to the forms (upload handlers)."""
    url = reverse("website:watchlists")
    form = "application/x-www-form-urlencoded"
    assert client.post(url, "name=x%00&kind=text", content_type=form).status_code == 400
    assert client.post(url, {"name": "x\x00", "kind": "text"}).status_code == 200  # multipart: form error


def test_parameters_without_dump_or_with_bad_values_is_400(client, admin, dump, plugin):
    client.force_login(admin)
    url = reverse("website:parameters")
    assert client.get(url, {"selected_plugin": plugin.name}).status_code == 400
    assert client.get(url, {"selected_plugin": "a/b", "selected_indexes[]": str(dump.index)}).status_code == 400
    assert client.get(url, {"selected_plugin": plugin.name, "selected_indexes[]": "a b"}).status_code == 400

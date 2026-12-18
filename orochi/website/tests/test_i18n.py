"""Internationalization tests: language switcher, JavaScriptCatalog, Hosts UI, and PO completeness."""

import ast
from pathlib import Path
from uuid import uuid4

import pytest
from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from guardian.shortcuts import assign_perm

from orochi.website.defaults import DUMP_STATUS_COMPLETED
from orochi.website.models import Dump, Host, HostDiff

pytestmark = pytest.mark.django_db

LOCALE_DIR = Path(settings.ROOT_DIR) / "locale" / "it" / "LC_MESSAGES"


def _parse_po_entries(path: Path) -> list[dict]:
    """Parse gettext entries from a .po file without external dependencies."""
    entries: list[dict] = []
    current: dict | None = None
    active_key: str | None = None

    def flush():
        nonlocal current, active_key
        if current is not None and "msgid" in current:
            entries.append(current)
        current = None
        active_key = None

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            flush()
            continue
        if current is None:
            current = {"fuzzy": False, "msgstrs": {}}
        if line.startswith("#,") and "fuzzy" in line:
            current["fuzzy"] = True
            continue
        if line.startswith("#"):
            continue
        if line.startswith("msgid "):
            active_key = "msgid"
            current["msgid"] = ast.literal_eval(line[6:].strip())
        elif line.startswith("msgid_plural "):
            active_key = "msgid_plural"
            current["msgid_plural"] = ast.literal_eval(line[13:].strip())
        elif line.startswith("msgstr["):
            idx, rest = line.split("]", 1)
            active_key = idx[7:]
            current["msgstrs"][active_key] = ast.literal_eval(rest.strip())
        elif line.startswith("msgstr "):
            active_key = "0"
            current["msgstrs"]["0"] = ast.literal_eval(line[7:].strip())
        elif line.startswith('"') and active_key is not None:
            fragment = ast.literal_eval(line)
            if active_key in ("msgid", "msgid_plural"):
                current[active_key] += fragment
            else:
                current["msgstrs"][active_key] += fragment

    flush()
    return entries


def _dump(host: Host, owner, name: str, *, risk: int = 20) -> Dump:
    dump = Dump.objects.create(
        operating_system="Windows",
        name=f"{name}_{uuid4().hex[:4]}",
        index=str(uuid4()),
        author=owner,
        host=host,
        upload=SimpleUploadedFile("mem.raw", b"x"),
        risk_score=risk,
    )
    Dump.objects.filter(pk=dump.pk).update(status=DUMP_STATUS_COMPLETED)
    dump.refresh_from_db()
    assign_perm("can_see", owner, dump)
    return dump


def test_language_switcher_cookie_and_html_lang(client, admin):
    url = reverse("website:hosts_list")
    client.force_login(admin)

    en_resp = client.get(url)
    assert en_resp.status_code == 200
    assert '<html lang="en">' in en_resp.content.decode()

    switch_resp = client.post(reverse("set_language"), {"language": "it", "next": url})
    assert switch_resp.status_code == 302
    assert switch_resp.url == url
    assert client.cookies[settings.LANGUAGE_COOKIE_NAME].value == "it"

    it_html = client.get(url).content.decode()
    assert '<html lang="it">' in it_html
    assert "Modalità scura" in it_html
    assert "Segnalibri" in it_html
    assert "Nessun host trovato." in it_html or "Criticità" in it_html

    client.post(reverse("set_language"), {"language": "en", "next": url})
    assert client.cookies[settings.LANGUAGE_COOKIE_NAME].value == "en"
    en_again = client.get(url).content.decode()
    assert '<html lang="en">' in en_again
    assert "Dark Mode" in en_again


def test_accept_language_header_and_fallback(client, admin):
    url = reverse("website:hosts_list")
    client.force_login(admin)

    it_resp = client.get(url, HTTP_ACCEPT_LANGUAGE="it")
    assert it_resp.status_code == 200
    assert '<html lang="it">' in it_resp.content.decode()

    fr_resp = client.get(url, HTTP_ACCEPT_LANGUAGE="fr")
    assert fr_resp.status_code == 200
    assert '<html lang="en">' in fr_resp.content.decode()


def test_unauthenticated_login_page_has_language_switcher(client):
    login_url = reverse("account_login")
    en_html = client.get(login_url).content.decode()
    assert reverse("set_language") in en_html
    assert '<html lang="en">' in en_html

    client.cookies[settings.LANGUAGE_COOKIE_NAME] = "it"
    it_html = client.get(login_url).content.decode()
    assert '<html lang="it">' in it_html
    assert "Modalità scura" in it_html


def test_javascript_catalog_serves_italian_translations(client):
    client.cookies[settings.LANGUAGE_COOKIE_NAME] = "it"
    resp = client.get(reverse("javascript-catalog"))
    assert resp.status_code == 200
    body = resp.content.decode()
    assert "django.gettext" in body
    assert "Modalit\\u00e0 scura" in body or "Modalità scura" in body
    assert "Punteggio di rischio" in body


def test_host_detail_translated_in_italian(client, admin):
    host = Host.objects.create(name=f"ws-{uuid4().hex[:6]}", criticality="high")
    before = _dump(host, admin, "before", risk=15)
    after = _dump(host, admin, "after", risk=85)
    HostDiff.objects.create(host=host, dump_before=before, dump_after=after, summary={"new_processes": 2})

    client.force_login(admin)
    client.cookies[settings.LANGUAGE_COOKIE_NAME] = "it"

    detail_url = reverse("website:host_detail", kwargs={"pk": host.pk})
    html = client.get(detail_url).content.decode()
    assert "2 dump visibili" in html
    assert "Alta" in html
    assert "Punteggio di rischio nel tempo" in html
    assert "+2 processi" in html
    assert "Imposta come Baseline" in html

    post_resp = client.post(detail_url, {"action": "update", "criticality": "medium", "tags": "prod"}, follow=True)
    assert "Host aggiornato." in post_resp.content.decode()


@pytest.mark.parametrize("filename", ["django.po", "djangojs.po"])
def test_italian_po_catalog_has_no_fuzzy_or_empty_translations(filename):
    entries = _parse_po_entries(LOCALE_DIR / filename)
    msgids = [e for e in entries if e["msgid"] != ""]
    assert msgids, f"{filename} has no message entries"
    fuzzy = [e["msgid"] for e in msgids if e["fuzzy"]]
    untranslated = [
        e["msgid"] for e in msgids if not e["msgstrs"] or any(not val.strip() for val in e["msgstrs"].values())
    ]
    assert not fuzzy, f"Fuzzy entries in {filename}: {fuzzy}"
    assert not untranslated, f"Untranslated entries in {filename}: {untranslated}"

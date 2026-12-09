"""D3: pages ready for an enforcing ``script-src 'self'`` CSP, and escaped playbook / MaxMind output."""

import json
import re
import shutil
import subprocess
from datetime import timedelta
from html.parser import HTMLParser
from pathlib import Path
from uuid import uuid4

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from django.utils import timezone
from guardian.shortcuts import assign_perm

from orochi.website.defaults import DUMP_STATUS_COMPLETED
from orochi.website.models import Dump, Host, Plugin

pytestmark = pytest.mark.django_db

SAFE_HTML_JS = Path(__file__).resolve().parents[2] / "static" / "js" / "orochi_safe_html.js"
XSS = "\"'><img src=x onerror=alert(1)></script><script>alert(2)</script>"


class _InlineJsFinder(HTMLParser):
    """Collect inline <script> blocks (no src, not a JSON data island) and on*= handler attributes."""

    def __init__(self):
        super().__init__()
        self.inline_scripts = []
        self.handlers = []

    def handle_starttag(self, tag, attrs):
        names = dict(attrs)
        if tag == "script" and "src" not in names and names.get("type") != "application/json":
            self.inline_scripts.append(self.getpos())
        self.handlers += [(tag, k) for k, _ in attrs if k.startswith("on")]


def _assert_no_inline_js(html):
    finder = _InlineJsFinder()
    finder.feed(html)
    assert not finder.inline_scripts, finder.inline_scripts
    assert not finder.handlers, finder.handlers


@pytest.fixture
def xss_plugin(db):
    plugin, _ = Plugin.objects.get_or_create(
        name="windows.xsstest.XssTest", defaults={"operating_system": "Windows", "comment": XSS}
    )
    Plugin.objects.filter(pk=plugin.pk).update(comment=XSS, disabled=False)
    return plugin


def test_playbooks_plugin_data_is_a_json_island_not_inline_code(client, admin, xss_plugin):
    client.force_login(admin)
    html = client.get(reverse("website:list_playbooks")).content.decode()

    match = re.search(r'<script id="playbook-plugins-by-os" type="application/json">(.*?)</script>', html, re.S)
    assert match, "plugins must be passed with json_script"
    island = match.group(1)
    # json_script escapes <, > and & so the payload cannot close the data island
    assert "<" not in island and ">" not in island
    data = json.loads(island)
    assert any(p["comment"] == XSS for p in data["Windows"])
    assert XSS not in html
    assert "orochi_playbooks.js" in html
    _assert_no_inline_js(html)


def test_playbooks_script_builds_the_checklist_without_innerhtml():
    js = (SAFE_HTML_JS.parent / "orochi_playbooks.js").read_text()
    assert "innerHTML" not in js
    assert "textContent = p.comment" in js and "textContent = p.name" in js


def test_playbook_name_is_escaped_in_the_delete_confirmation(client, admin):
    from orochi.website.playbooks import create_custom_playbook

    Plugin.objects.get_or_create(name="windows.pslist.PsList", defaults={"operating_system": "Windows"})
    create_custom_playbook(
        name=XSS, operating_system="Windows", plugin_names=["windows.pslist.PsList"], user=admin, description=XSS
    )
    client.force_login(admin)
    html = client.get(reverse("website:list_playbooks")).content.decode()
    assert XSS not in html
    assert "data-confirm=\"Are you sure you want to delete playbook '&quot;&#x27;&gt;&lt;img" in html
    _assert_no_inline_js(html)


def test_watchlists_page_has_no_inline_js(client, admin):
    client.force_login(admin)
    html = client.get(reverse("website:watchlists")).content.decode()
    assert "orochi_watchlists.js" in html
    _assert_no_inline_js(html)


def test_host_page_has_no_inline_js(client, admin):
    host = Host.objects.create(name=f"ws-{uuid4().hex[:6]}")
    for days in (2, 1):
        dump = Dump.objects.create(
            operating_system="Windows",
            name=f"d{days}_{uuid4().hex[:4]}",
            index=str(uuid4()),
            author=admin,
            host=host,
            upload=SimpleUploadedFile("t.raw", b"x"),
        )
        Dump.objects.filter(pk=dump.pk).update(
            created_at=timezone.now() - timedelta(days=days), status=DUMP_STATUS_COMPLETED
        )
        assign_perm("can_see", admin, dump)
    client.force_login(admin)
    html = client.get(reverse("website:host_detail", kwargs={"pk": host.pk})).content.decode()
    assert 'id="host-diff-form"' in html and "data-diff-url=" in html
    assert "orochi_host_detail.js" in html
    _assert_no_inline_js(html)


def test_base_layout_passes_server_values_as_data_attributes(client, admin):
    client.force_login(admin)
    html = client.get(reverse("website:watchlists")).content.decode()
    assert '<meta name="csrf-token" content="' in html
    assert f'data-user-pk="{admin.pk}"' in html
    assert f'data-dask-status-url="{reverse("api:dask_status")}"' in html
    js = (SAFE_HTML_JS.parent / "orochi_base.js").read_text()
    assert "{%" not in js and "{{" not in js
    assert "onclick" not in js


def _run_node(script):
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    out = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=30, check=True)
    return json.loads(out.stdout)


def test_maxmind_renderer_escapes_cell_and_lookup_address():
    script = f"""
      const s = require({json.dumps(str(SAFE_HTML_JS))});
      console.log(JSON.stringify({{
        evil: s.maxmindCell({json.dumps(XSS)}, "display"),
        evilIp: s.maxmindCell('1.2.3.4" onmouseover="alert(1):80', "display"),
        ip: s.maxmindCell("8.8.8.8:53", "display"),
        sort: s.maxmindCell("<b>", "sort"),
        empty: s.maxmindCell("-", "display"),
      }}));
    """
    res = _run_node(script)
    for key in ("evil", "evilIp"):
        assert "<img" not in res[key] and "<script" not in res[key]
        assert 'onmouseover="' not in res[key]
    assert res["evil"].startswith("&quot;&#39;&gt;&lt;img src=x onerror=alert(1)&gt;")
    assert 'data-ip="1.2.3.4&quot; onmouseover=&quot;alert(1)"' in res["evilIp"]
    assert res["ip"].startswith("8.8.8.8:53 <a ") and 'data-ip="8.8.8.8"' in res["ip"]
    assert res["sort"] == "<b>"  # non-display types keep the raw value for sorting/filtering
    assert res["empty"] == "-"


def test_workbench_uses_the_escaping_maxmind_renderer():
    js = (SAFE_HTML_JS.parent / "orochi_workbench.js").read_text()
    assert "render: window.OrochiSafe.maxmindCell" in js
    assert "return data + ' <a" not in js


def test_workbench_index_has_no_inline_js(client, admin):
    host = Host.objects.create(name=f"wb-{uuid4().hex[:6]}")
    for status_val in (DUMP_STATUS_COMPLETED, 6):
        dump = Dump.objects.create(
            operating_system="Windows",
            name=f"wb_{uuid4().hex[:6]}",
            index=str(uuid4()),
            author=admin,
            host=host,
            upload=SimpleUploadedFile("wb.raw", b"x"),
            status=status_val,
        )
        assign_perm("can_see", admin, dump)
    client.force_login(admin)
    html = client.get(reverse("website:index")).content.decode()
    assert "orochi_workbench.js" in html
    assert 'id="orochi-workbench-config"' in html
    assert "hx-on:" not in html
    _assert_no_inline_js(html)
    js = (SAFE_HTML_JS.parent / "orochi_workbench.js").read_text()
    assert "{%" not in js and "{{" not in js
    assert "onclick" not in js


def test_list_symbols_has_no_inline_js(client, admin):
    client.force_login(admin)
    html = client.get(reverse("website:list_symbols")).content.decode()
    assert "orochi_symbols.js" in html
    _assert_no_inline_js(html)
    js = (SAFE_HTML_JS.parent / "orochi_symbols.js").read_text()
    assert "{%" not in js and "{{" not in js
    assert "onclick" not in js


def test_user_rules_has_no_inline_js(client, admin):
    client.force_login(admin)
    html = client.get(reverse("users:rules", kwargs={"username": admin.username})).content.decode()
    assert "orochi_rules.js" in html
    assert 'id="orochi-rules-config"' in html
    _assert_no_inline_js(html)
    js = (SAFE_HTML_JS.parent / "orochi_rules.js").read_text()
    assert "{%" not in js and "{{" not in js
    assert "onclick" not in js


@pytest.mark.parametrize(
    ("mode", "header", "absent"),
    [
        ("report-only", "Content-Security-Policy-Report-Only", "Content-Security-Policy"),
        ("enforce", "Content-Security-Policy", "Content-Security-Policy-Report-Only"),
        ("bogus", "Content-Security-Policy-Report-Only", "Content-Security-Policy"),
    ],
)
def test_csp_mode_selects_the_header(client, settings, mode, header, absent):
    settings.CSP_POLICY = "script-src 'self'"
    settings.CSP_MODE = mode
    resp = client.get("/accounts/login/")
    assert resp[header] == "script-src 'self'"
    assert absent not in resp


def test_csp_off_or_empty_policy_sends_no_header(client, settings):
    settings.CSP_POLICY = "script-src 'self'"
    settings.CSP_MODE = "off"
    resp = client.get("/accounts/login/")
    assert "Content-Security-Policy" not in resp and "Content-Security-Policy-Report-Only" not in resp
    settings.CSP_MODE = "enforce"
    settings.CSP_POLICY = ""
    resp = client.get("/accounts/login/")
    assert "Content-Security-Policy" not in resp


def test_csp_defaults_to_report_only_script_src_self():
    from config.settings import base

    assert base.CSP_MODE == "report-only" or base.env("CSP_MODE", default=None)
    assert "script-src 'self'" in base.CSP_DEFAULT_POLICY


def test_error_message_reads_every_server_error_shape():
    ninja_422 = {"detail": [{"type": "missing", "loc": ["file", "files"], "msg": "Field required"}]}
    script = f"""
      const s = require({json.dumps(str(SAFE_HTML_JS))});
      console.log(JSON.stringify({{
        ninja: s.errorMessage({{responseJSON: {json.dumps(ninja_422)}}}, "fb"),
        detail: s.errorMessage({{responseJSON: {{detail: "Not allowed"}}}}, "fb"),
        errors: s.errorMessage({{responseJSON: {{errors: {{name: ["Required"], __all__: ["Bad"]}}}}}}, "fb"),
        message: s.errorMessage({{responseJSON: {{message: "Too big"}}}}, "fb"),
        text: s.errorMessage({{responseText: '{{"errors": "From text"}}'}}, "fb"),
        plain: s.errorMessage({{responseText: "Plain failure"}}, "fb"),
        html: s.errorMessage({{responseText: "<!DOCTYPE html><p>500</p>"}}, "fb"),
        empty: s.errorMessage({{responseJSON: {{}}}}, "fb"),
        none: s.errorMessage(null, "fb"),
      }}));
    """
    res = _run_node(script)
    assert res["ninja"] == "files: Field required"
    assert res["detail"] == "Not allowed"
    assert res["errors"] == "name: Required; Bad"
    assert res["message"] == "Too big"
    assert res["text"] == "From text"
    assert res["plain"] == "Plain failure"
    assert res["html"] == res["empty"] == res["none"] == "fb"


def test_rules_upload_checks_for_a_file_and_shows_the_server_error():
    js = (SAFE_HTML_JS.parent / "orochi_rules.js").read_text()
    assert "files.length === 0" in js and "No file selected" in js
    assert 'errorMessage(data, "Failed to upload rules.")' in js


def test_empty_rules_upload_returns_a_readable_error(client, admin):
    client.force_login(admin)
    resp = client.post("/api/rules/", {})
    assert resp.status_code in (400, 422)
    assert resp.json()["detail"][0]["msg"]


def test_safe_internal_url_and_sanitize_toast_html_with_node():
    script = f"""
      const s = require({json.dumps(str(SAFE_HTML_JS))});
      console.log(JSON.stringify({{
        rel: s.safeInternalUrl("/index?tab=cases#top", ""),
        protoRel: s.safeInternalUrl("//evil.example/pwn", "fb"),
        slashBack: s.safeInternalUrl("/\\\\evil.example", "fb"),
        absUrl: s.safeInternalUrl("https://evil.example/x", "fb"),
        jsUrl: s.safeInternalUrl("javascript:alert(1)", "fb"),
        toastAllowed: s.sanitizeToastHtml("Run <b style='x'>OK</b><br><code>pslist</code>"),
        toastXss: s.sanitizeToastHtml("<img src=x onerror=alert(1)><script>alert(2)</script> a < b"),
        toastUnclosed: s.sanitizeToastHtml("<b>bold"),
      }}));
    """
    res = _run_node(script)
    assert res["rel"] == "/index?tab=cases#top"
    assert res["protoRel"] == res["slashBack"] == res["absUrl"] == res["jsUrl"] == "fb"
    assert res["toastAllowed"] == "Run <b>OK</b><br><code>pslist</code>"
    assert res["toastXss"] == "alert(2) a &lt; b"
    assert "<img" not in res["toastXss"] and "<script" not in res["toastXss"]
    assert res["toastUnclosed"] == "<b>bold</b>"


def test_safe_internal_url_and_toast_html_edge_cases_with_node():
    """Control characters cannot smuggle a protocol-relative URL; real notification markup still renders."""
    script = f"""
      const s = require({json.dumps(str(SAFE_HTML_JS))});
      console.log(JSON.stringify({{
        tabSmuggled: s.safeInternalUrl("/\\t/evil.example", "fb"),
        padded: s.safeInternalUrl("  /watchlists?watchlist=3 ", "fb"),
        notString: s.safeInternalUrl(null, "fb"),
        notification: s.sanitizeToastHtml("Watchlist <b>ps</b>: 2 new<br/><a href='/w?x=1'>Open watchlist</a>"),
        misnested: s.sanitizeToastHtml("<b><i>x</b> y"),
        upper: s.sanitizeToastHtml("<B>Up</B>"),
        text: s.sanitizeToastHtml('PID > 4 & name="a"'),
        spacedText: s.sanitizeToastHtml("a < b > c</b>"),
        spacedClose: s.sanitizeToastHtml("<b>x</b >"),
      }}));
    """
    res = _run_node(script)
    assert res["tabSmuggled"] == res["notString"] == "fb"
    assert res["padded"] == "/watchlists?watchlist=3"
    assert (
        res["notification"]
        == 'Watchlist <b>ps</b>: 2 new<br><a href="/w?x=1" class="underline font-semibold">Open watchlist</a>'
    )
    assert res["misnested"] == "<b><i>x</i></b> y"
    assert res["upper"] == "<b>Up</b>"
    assert res["text"] == "PID &gt; 4 &amp; name=&quot;a&quot;"
    assert res["spacedText"] == "a &lt; b &gt; c"
    assert res["spacedClose"] == "<b>x</b>"


def test_export_unsupported_format_does_not_reflect_payload(client, admin, dump):
    Plugin.objects.get_or_create(name="windows.pslist.PsList", defaults={"operating_system": "Windows"})
    client.force_login(admin)
    resp = client.get(
        reverse("website:export_plugin_result"),
        {"indexes[]": [str(dump.index)], "plugin": "windows.pslist.PsList", "format": "<script>alert(1)</script>"},
    )
    assert resp.status_code == 400
    assert resp["Content-Type"].startswith("text/plain")
    assert b"<script>" not in resp.content


def test_get_hex_invalid_params_hide_exception_text(client, admin, dump):
    client.force_login(admin)
    resp = client.get(reverse("website:get_hex", kwargs={"index": dump.index}), {"start": "notanint"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["status_code"] == 404
    assert body["error"] == "Invalid pagination parameters."


def test_ctf_regex_matcher_guards_nested_quantifiers():
    from orochi.ctf.matcher import matches_objective

    assert matches_objective(
        "process",
        {"regex": r"evil\d+\.exe"},
        "windows.pslist.PsList",
        {"ImageFileName": "evil42.exe"},
    )
    assert not matches_objective(
        "process",
        {"regex": r"^(a+)+$"},
        "windows.pslist.PsList",
        {"ImageFileName": "aaaaaaaaaaaaaaaaaaaaaaaaaaaa!"},
    )
    assert not matches_objective(
        "process",
        {"regex": "a" * 300},
        "windows.pslist.PsList",
        {"ImageFileName": "a" * 300},
    )

"""Tests for Option A (D4 API hardening, C3 HMAC webhooks) & Option C (C2 Audit UI, A3 ResultRun diff, A4/A5 UX)."""

import gzip
import hashlib
import json
from datetime import timedelta
from unittest.mock import MagicMock, patch

import pytest
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from django.utils import timezone
from guardian.shortcuts import assign_perm

from orochi.users.models import APIToken
from orochi.website.audit import record_semantic_audit
from orochi.website.models import Case, Dump, Plugin, Result, ResultRun, TaskLog
from orochi.website.notifications import deliver_webhook_payload, sign_webhook_payload
from orochi.website.roles import ROLE_ANALYST, set_user_role

pytestmark = pytest.mark.django_db


def test_d4_api_token_scopes_expiration_pagination_and_rate_limit(client, admin, settings):
    """D4: Expired tokens -> 401, read-only scope -> 403 on write, limit/offset pagination, and 429 rate limit."""
    # 1. Expired token rejected
    _, expired_raw = APIToken.generate_token(
        user=admin, name="expired-tok", expires_at=timezone.now() - timedelta(minutes=5)
    )
    assert client.get("/api/cases/", HTTP_AUTHORIZATION=f"Bearer {expired_raw}").status_code == 401

    # 2. Read-only scoped token allows GET, blocks POST with 403
    _, ro_tok = APIToken.generate_token(user=admin, name="ro-scope", scopes=[APIToken.SCOPE_READ])
    assert client.get("/api/cases/", HTTP_AUTHORIZATION=f"Bearer {ro_tok}").status_code == 200
    assert (
        client.post(
            "/api/cases/",
            data={"name": "ShouldFail"},
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {ro_tok}",
        ).status_code
        == 403
    )

    # 3. Optional pagination on GET /api/cases/
    Case.objects.create(name="PagCase A", user=admin)
    Case.objects.create(name="PagCase B", user=admin)
    Case.objects.create(name="PagCase C", user=admin)
    resp_page = client.get("/api/cases/?limit=2&offset=1", HTTP_AUTHORIZATION=f"Bearer {ro_tok}")
    assert resp_page.status_code == 200
    assert len(resp_page.json()) == 2

    # 4. Rate limit middleware returns X-RateLimit-* and 429 on excess
    cache.clear()
    settings.API_RATE_LIMIT_PER_MINUTE = 2
    r1 = client.get("/api/cases/", HTTP_AUTHORIZATION=f"Bearer {ro_tok}")
    r2 = client.get("/api/cases/", HTTP_AUTHORIZATION=f"Bearer {ro_tok}")
    r3 = client.get("/api/cases/", HTTP_AUTHORIZATION=f"Bearer {ro_tok}")
    assert r1.status_code == 200 and r1["X-RateLimit-Limit"] == "2" and r1["X-RateLimit-Remaining"] == "1"
    assert r2.status_code == 200 and r2["X-RateLimit-Remaining"] == "0"
    assert r3.status_code == 429 and "Retry-After" in r3


def test_c3_hmac_signed_webhook_retry_and_tasklog():
    """C3: Webhook sends X-Orochi-Signature HMAC, retries 5xx, and records delivery in TaskLog."""
    resp_500 = MagicMock(status_code=500)
    resp_200 = MagicMock(status_code=200)

    with patch("orochi.website.notifications.requests.post", side_effect=[resp_500, resp_200]) as mock_post:
        res = deliver_webhook_payload(
            "https://hooks.example.org/orochi",
            {"event": "finding", "title": "Critical", "message": "Hit", "user": "admin"},
            secret="my-secret",
            event_type="finding",
            max_attempts=3,
            backoff_base=0,
        )

    assert res["ok"] is True
    assert res["attempts"] == 2
    assert mock_post.call_count == 2
    sent_body = mock_post.call_args.kwargs["data"]
    sent_headers = mock_post.call_args.kwargs["headers"]
    assert sent_headers["X-Orochi-Event"] == "finding"
    assert sent_headers["X-Orochi-Signature"] == sign_webhook_payload("my-secret", sent_body)
    assert TaskLog.objects.filter(name="webhook:finding", status="Success").exists()

    # 4xx client errors stop immediately and report actual attempts=1
    resp_400 = MagicMock(status_code=400)
    with patch("orochi.website.notifications.requests.post", return_value=resp_400) as mock_post_400:
        res_400 = deliver_webhook_payload(
            "https://hooks.example.org/orochi",
            {"event": "finding", "title": "Bad", "message": "Req", "user": "admin"},
            secret="my-secret",
            event_type="finding",
            max_attempts=3,
            backoff_base=0,
        )
    assert res_400["ok"] is False
    assert res_400["attempts"] == 1
    assert mock_post_400.call_count == 1


def test_c2_audit_explorer_and_csv_export(client, admin, django_user_model):
    """C2: Semantic audit logs appear in /audit for Admin, export as CSV, and block non-admins."""
    analyst = django_user_model.objects.create_user(username="audit_analyst", password="pw")
    set_user_role(analyst, ROLE_ANALYST)
    client.force_login(analyst)
    assert client.get(reverse("website:audit_log")).status_code == 403

    record_semantic_audit(admin, "dump_download", "win11.dmp", {"size": 1024})
    client.force_login(admin)
    resp = client.get(reverse("website:audit_log"), {"source": "semantic", "days": 7})
    assert resp.status_code == 200
    assert "dump_download" in resp.content.decode("utf-8")

    resp_csv = client.get(reverse("website:audit_log"), {"source": "semantic", "export": "csv"})
    assert resp_csv.status_code == 200
    assert resp_csv["Content-Type"].startswith("text/csv")
    assert "dump_download" in resp_csv.content.decode("utf-8")


def test_a3_result_run_diff_and_a4_a5_ux_markup(client, admin, tmp_path):
    """A3: ResultRun diff renders jsondiffpatch; A4/A5 markup present in base.html."""
    dump = Dump.objects.create(name="diff_dump", index="diff-run-idx", author=admin, operating_system="Windows")
    assign_perm("website.can_see", admin, dump)
    plugin, _ = Plugin.objects.get_or_create(name="windows.pslist.PsList", defaults={"operating_system": "Windows"})
    result = Result.objects.create(dump=dump, plugin=plugin, result=2)

    snap_a = tmp_path / "run1.jsonl.gz"
    snap_b = tmp_path / "run2.jsonl.gz"
    with gzip.open(snap_a, "wt", encoding="utf-8") as fh:
        fh.write(json.dumps({"PID": 4, "ImageFileName": "System"}) + "\n")
    with gzip.open(snap_b, "wt", encoding="utf-8") as fh:
        fh.write(json.dumps({"PID": 4, "ImageFileName": "System"}) + "\n")
        fh.write(json.dumps({"PID": 1337, "ImageFileName": "powershell.exe"}) + "\n")

    run_a = ResultRun.objects.create(result=result, number=1, status=2, snapshot_path=str(snap_a))
    run_b = ResultRun.objects.create(result=result, number=2, status=2, snapshot_path=str(snap_b))

    client.force_login(admin)
    resp = client.get(reverse("website:result_run_diff", args=[run_a.pk, run_b.pk]))
    assert resp.status_code == 200
    html = resp.content.decode("utf-8")
    assert "jsondiffpatch.umd.min.js" in html
    assert "powershell.exe" in html
    assert "orochi_search_palette.js" in html
    assert 'id="orochi-palette-config"' in html

    from pathlib import Path

    palette_js = Path("orochi/static/js/orochi_search_palette.js").read_text(encoding="utf-8")
    assert "COMMAND_PALETTE_ACTIONS" in palette_js
    assert "orochi-kbd-row" in palette_js
    assert 'attr("aria-hidden", "false")' in palette_js
    assert 'attr("aria-hidden", "true")' in palette_js


def test_c2_semantic_audit_wired_on_download_and_case_export(client, admin, tmp_path, settings):
    """C2: Real dump download and case export views record semantic audit events in TaskLog."""
    settings.MEDIA_ROOT = str(tmp_path)
    image = b"ELF"
    dump = Dump.objects.create(
        name="audit_dump",
        index="audit-dl-idx",
        author=admin,
        operating_system="Windows",
        upload=SimpleUploadedFile("audit.raw", image),
        sha256=hashlib.sha256(image).hexdigest(),
    )
    assign_perm("website.can_see", admin, dump)
    dump_dir = tmp_path / str(dump.index)
    dump_dir.mkdir(parents=True, exist_ok=True)
    artifact = dump_dir / "sample.bin"
    artifact.write_bytes(b"ELF")

    case = Case.objects.create(name="Audit Export Case", user=admin)
    client.force_login(admin)

    dl_resp = client.get(reverse("website:download"), {"path": f"{dump.index}/sample.bin"})
    assert dl_resp.status_code == 200
    assert TaskLog.objects.filter(name="audit:dump_download", result__contains="sample.bin").exists()

    exp_resp = client.get(reverse("website:case_export", args=[case.pk]))
    assert exp_resp.status_code == 200
    assert TaskLog.objects.filter(name="audit:case_export", result__contains=f"case:{case.pk}").exists()


def test_a3_result_run_diff_escapes_script_tag(client, admin, tmp_path):
    """A3: ResultRun diff uses json_script so </script> in plugin rows cannot break out of script tags."""
    dump = Dump.objects.create(name="xss_dump", index="xss-run-idx", author=admin, operating_system="Windows")
    assign_perm("website.can_see", admin, dump)
    plugin, _ = Plugin.objects.get_or_create(name="windows.cmdline.CmdLine", defaults={"operating_system": "Windows"})
    result = Result.objects.create(dump=dump, plugin=plugin, result=2)

    snap_a = tmp_path / "xss1.jsonl.gz"
    snap_b = tmp_path / "xss2.jsonl.gz"
    with gzip.open(snap_a, "wt", encoding="utf-8") as fh:
        fh.write(json.dumps({"Args": "safe"}) + "\n")
    with gzip.open(snap_b, "wt", encoding="utf-8") as fh:
        fh.write(json.dumps({"Args": "</script><script>alert(1)</script>"}) + "\n")

    run_a = ResultRun.objects.create(result=result, number=1, status=2, snapshot_path=str(snap_a))
    run_b = ResultRun.objects.create(result=result, number=2, status=2, snapshot_path=str(snap_b))

    client.force_login(admin)
    resp = client.get(reverse("website:result_run_diff", args=[run_a.pk, run_b.pk]))
    assert resp.status_code == 200
    html = resp.content.decode("utf-8")
    assert "</script><script>alert(1)</script>" not in html
    assert 'id="run-b-rows"' in html

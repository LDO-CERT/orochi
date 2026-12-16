"""Evidence integrity: hash on receipt, kept original, verification on demand (#1674 FR-1, FR-2)."""

import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse

from orochi.utils.volatility_dask_elk import manage_upload, run_plugin
from orochi.website.defaults import RESULT_STATUS_ERROR, RESULT_STATUS_SUCCESS
from orochi.website.integrity import DumpIntegrityError, sha256_of, verify_dump
from orochi.website.models import Case, Dump, Evidence, IntegrityCheck, Result, ResultRun, Value
from orochi.website.playbooks import launch_plugins

pytestmark = pytest.mark.django_db


@pytest.fixture
def uploaded_dump(admin, folder, synthetic_zip, settings, tmp_path):
    settings.MEDIA_ROOT = str(tmp_path)
    dump = Dump.objects.create(
        operating_system="Windows",
        name="evidence",
        index="evid_idx",
        author=admin,
        folder=folder,
        upload=SimpleUploadedFile("evidence.zip", synthetic_zip.read_bytes()),
    )
    received = sha256_of(dump.upload.path)
    with (
        patch("orochi.utils.volatility_dask_elk.close_old_connections"),
        patch("orochi.utils.volatility_dask_elk.get_client", return_value=SimpleNamespace()),  # unzip runs inline
        patch("orochi.utils.volatility_dask_elk.check_runnable", return_value=True),
        patch("orochi.utils.volatility_dask_elk.dispatch_automatic_plugins"),
        patch("orochi.utils.volatility_dask_elk.trigger_auto_playbooks"),
    ):
        manage_upload(dump.pk, admin.pk, password=None, restart=None, move=True)
    dump.refresh_from_db()
    return dump, received


def test_upload_is_hashed_as_received_and_kept(uploaded_dump):
    dump, received = uploaded_dump
    assert dump.received_sha256 == received and dump.received_name == "evidence.zip"
    assert Path(dump.original_path).is_file() and sha256_of(dump.original_path) == received
    kinds = list(dump.integrity_checks.order_by("checked_at").values_list("kind", flat=True))
    assert kinds == ["received", "image"]
    assert all(check.user == dump.author for check in dump.integrity_checks.all())
    assert dump.integrity_checks.get(kind="image").actual_sha256 == dump.sha256


def test_verification_passes_then_detects_tampering(uploaded_dump, admin):
    dump, _ = uploaded_dump
    assert verify_dump(dump, user=admin).ok is True

    with open(dump.upload.path, "ab") as fh:
        fh.write(b"tampered")
    with patch("orochi.website.notifier.notify_dump_users") as notify:
        check = verify_dump(dump, user=admin)
    assert check.ok is False and "memory image hash" in check.detail
    notify.assert_called_once()
    assert IntegrityCheck.objects.filter(dump=dump, kind="verify").count() == 2


def test_verification_fails_closed_without_reference_hash(dump, admin):
    dump.sha256 = ""
    dump.save(update_fields=["sha256"])

    check = verify_dump(dump, user=admin)

    assert not check.ok
    assert "no reference SHA-256" in check.detail


def test_tampered_dump_blocks_analysis_without_discarding_previous_rows(dump, plugin, admin):
    result = Result.objects.create(dump=dump, plugin=plugin, result=RESULT_STATUS_SUCCESS)
    previous_value = Value.objects.create(result=result, value={"existing": "evidence"})
    with open(dump.upload.path, "ab") as fh:
        fh.write(b"tampered")

    with (
        patch("orochi.utils.volatility_dask_elk.close_old_connections"),
        patch("orochi.website.notifier.notify_dump_users"),
        patch("orochi.utils.volatility_dask_elk._apply_runtime_isf_url") as apply_symbols,
    ):
        run_plugin(dump, plugin, user_pk=admin.pk)

    result.refresh_from_db()
    assert result.result == RESULT_STATUS_ERROR
    assert "Integrity verification failed" in result.description
    assert Value.objects.filter(pk=previous_value.pk).exists()
    assert not ResultRun.objects.filter(result=result).exists()
    check = IntegrityCheck.objects.get(dump=dump, kind="verify")
    assert not check.ok and check.user == admin
    apply_symbols.assert_not_called()


def test_tampered_dump_blocks_playbook_before_archiving_previous_rows(dump, plugin, admin):
    result = Result.objects.create(dump=dump, plugin=plugin, result=RESULT_STATUS_SUCCESS)
    previous_value = Value.objects.create(result=result, value={"existing": "evidence"})
    with open(dump.upload.path, "ab") as fh:
        fh.write(b"tampered")

    with (
        patch("orochi.website.notifier.notify_dump_users"),
        patch("orochi.api.routers.dumps.plugin_f_and_f") as enqueue,
        pytest.raises(DumpIntegrityError, match="Evidence integrity verification failed"),
    ):
        launch_plugins(dump, [plugin], admin.pk, force=True, reason="playbook")

    result.refresh_from_db()
    assert result.result == RESULT_STATUS_SUCCESS
    assert Value.objects.filter(pk=previous_value.pk).exists()
    enqueue.assert_not_called()
    check = IntegrityCheck.objects.get(dump=dump, kind="verify")
    assert not check.ok and check.user == admin


def test_tampered_dump_rejects_plugin_request_before_archiving(client, admin, dump, plugin):
    from orochi.website.models import UserPlugin

    result = Result.objects.create(dump=dump, plugin=plugin, result=RESULT_STATUS_SUCCESS)
    previous_value = Value.objects.create(result=result, value={"existing": "evidence"})
    UserPlugin.objects.create(user=admin, plugin=plugin)
    with open(dump.upload.path, "ab") as fh:
        fh.write(b"tampered")
    client.force_login(admin)

    with (
        patch("orochi.website.notifier.notify_dump_users"),
        patch("orochi.api.routers.dumps.plugin_f_and_f") as enqueue,
    ):
        response = client.post(
            f"/api/dumps/{dump.index}/plugin/{plugin.name}/execute",
            data={"payload": "{}"},
        )

    result.refresh_from_db()
    assert response.status_code == 409
    assert "memory image hash" in response.json()["errors"]
    assert result.result == RESULT_STATUS_SUCCESS
    assert Value.objects.filter(pk=previous_value.pk).exists()
    enqueue.assert_not_called()
    check = IntegrityCheck.objects.get(dump=dump, kind="verify")
    assert not check.ok and check.user == admin


def test_case_export_rejects_tampered_dump_and_records_actor(client, admin, dump):
    case = Case.objects.create(name="Integrity Export", user=admin)
    Evidence.objects.create(case=case, dump=dump)
    with open(dump.upload.path, "ab") as fh:
        fh.write(b"tampered")
    client.force_login(admin)

    response = client.get(f"/api/cases/{case.pk}/bundle")

    assert response.status_code == 409
    assert b"Evidence integrity verification failed" in response.content
    check = IntegrityCheck.objects.get(dump=dump, kind="verify")
    assert not check.ok and check.user == admin


def test_integrity_history_labels_background_checks_as_system(client, admin, dump):
    check = IntegrityCheck.objects.create(dump=dump, kind="verify", ok=True)
    client.force_login(admin)

    response = client.get(f"/api/dumps/{dump.index}/integrity")

    assert response.status_code == 200
    entry = next(item for item in response.json() if item["kind"] == check.kind)
    assert entry["user"] == "system"


def test_verify_api_and_history(client, admin, uploaded_dump):
    dump, _ = uploaded_dump
    client.force_login(admin)
    with patch("orochi.website.tasks.verify_dump_integrity_task") as task:
        resp = client.post(f"/api/dumps/{dump.index}/verify")
    assert resp.status_code == 200
    task.enqueue.assert_called_once_with(dump_pk=dump.pk, user_pk=admin.pk)
    checks = client.get(f"/api/dumps/{dump.index}/integrity").json()
    assert {c["kind"] for c in checks} == {"received", "image"}


def test_verification_is_reused_only_while_the_evidence_is_untouched(dump, admin):
    """#1674 FR-2: one read of the image per batch, but any change to the file is found at the next use."""
    from orochi.website.integrity import verify_dump_for_use

    with patch("orochi.website.integrity.sha256_of", wraps=sha256_of) as hashed:
        first = verify_dump_for_use(dump, user=admin)
        second = verify_dump_for_use(dump, user=admin)
        assert hashed.call_count == 1
        assert second.pk != first.pk and second.ok and f"#{first.pk}" in second.detail
        verify_dump(dump, user=admin)  # Verify Integrity and the sweep always read the file
        assert hashed.call_count == 2

    path = Path(dump.upload.path)
    before = path.stat()
    content = path.read_bytes()
    path.write_bytes(bytes([content[0] ^ 1]) + content[1:])
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))  # same size, modification time restored

    with pytest.raises(DumpIntegrityError):
        verify_dump_for_use(dump, user=admin)
    assert dump.integrity_checks.filter(ok=False).count() == 1


def test_verification_reuse_can_be_disabled(dump, settings):
    from orochi.website.integrity import verify_dump_for_use

    with (
        patch("orochi.website.integrity.reuse_seconds", return_value=0),
        patch("orochi.website.integrity.sha256_of", wraps=sha256_of) as hashed,
    ):
        verify_dump_for_use(dump)
        verify_dump_for_use(dump)
    assert hashed.call_count == 2


def test_archived_rows_download_from_the_ui_is_blocked_on_a_tampered_image(client, admin, dump, plugin, tmp_path):

    snapshot = tmp_path / "rows.jsonl.gz"
    snapshot.write_bytes(b"rows")
    result = Result.objects.create(dump=dump, plugin=plugin, result=2)
    run = ResultRun.objects.create(result=result, number=1, status=2, snapshot_path=str(snapshot))
    client.force_login(admin)
    url = reverse("website:result_run_snapshot", args=[run.pk])
    assert client.get(url).status_code == 200

    Path(dump.upload.path).write_bytes(b"tampered")
    assert client.get(url).status_code == 409
    assert dump.integrity_checks.filter(ok=False).exists()


def test_integrity_error_response_never_exposes_server_paths(client, admin, dump):
    image = Path(dump.upload.path)
    image.unlink()
    case = Case.objects.create(name="Missing image", user=admin)
    Evidence.objects.create(case=case, dump=dump)
    client.force_login(admin)

    response = client.get(reverse("website:case_mitre_export", kwargs={"pk": case.pk}))

    assert response.status_code == 409
    body = response.content.decode()
    assert dump.name in body and "memory image not readable" in body
    assert str(image.parent) not in body
    assert str(image.parent) not in dump.integrity_checks.get(ok=False).detail

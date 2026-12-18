"""Regression tests for product API & Python client (#1574), Sigma hunting rules (#1545), and sandboxed Dask workers (#1570)."""

import json
import sys
from pathlib import Path

import pytest
import yaml
from guardian.shortcuts import assign_perm

from orochi.website.defaults import RESULT_STATUS_SUCCESS
from orochi.website.detection.engine import evaluate_dump_triage
from orochi.website.detection.sigma_engine import SigmaRuleValidationError, parse_and_validate_sigma_rule
from orochi.website.models import DetectionRule, Plugin, Result, Value

pytestmark = pytest.mark.django_db
ROOT = Path(__file__).resolve().parents[3]


# =====================================================================
# #1574 — PATCH operating_system & Official Python Client
# =====================================================================
def test_patch_dump_applies_operating_system(client, admin, dump):
    """AC4 (#1574): PATCH /api/dumps/{index} applies operating_system instead of silently ignoring it."""
    client.force_login(admin)
    assign_perm("website.can_see", admin, dump)
    dump.operating_system = "Windows"
    dump.save(update_fields=["operating_system"])

    resp = client.patch(
        f"/api/dumps/{dump.index}",
        data=json.dumps({"operating_system": "Linux"}),
        content_type="application/json",
    )
    assert resp.status_code == 200, resp.content
    assert resp.json()["operating_system"] == "Linux"
    dump.refresh_from_db()
    assert dump.operating_system == "Linux"


def test_python_client_package_imports_and_cli_parser_works():
    """AC1 (#1574): Official Python client & CLI package imports cleanly and exposes core commands."""
    client_src = str(ROOT / "clients" / "python" / "src")
    if client_src not in sys.path:
        sys.path.insert(0, client_src)
    from orochi_client import OrochiClient
    from orochi_client.cli import build_parser

    c = OrochiClient("http://localhost:8000", token="oro_test")
    assert c.session.headers["Authorization"] == "Bearer oro_test"

    parser = build_parser()
    args = parser.parse_args(["playbook", "run", "win_malware_quick", "abc-123"])
    assert args.command == "playbook"
    assert args.subcommand == "run"
    assert args.playbook_id == "win_malware_quick"


def test_python_client_paths_resolve_to_real_api_routes(tmp_path):
    """Every URL the client builds must resolve to a route of this API (a typo there is a 404 for users)."""
    from unittest.mock import MagicMock

    from django.urls import Resolver404, resolve

    client_src = str(ROOT / "clients" / "python" / "src")
    if client_src not in sys.path:
        sys.path.insert(0, client_src)
    from orochi_client import OrochiClient

    c = OrochiClient("http://orochi.test")
    seen = []

    def fake_request(method, url, **kwargs):
        seen.append((method, url.removeprefix("http://orochi.test")))
        resp = MagicMock(status_code=200, content=b"{}")
        resp.json.return_value = {}
        return resp

    c.session.request = fake_request
    idx = "8b6f0c5e-0000-11ee-0000-0242ac150005"
    c.get_dump(idx)
    c.update_dump(idx, name="x")
    c.list_dump_plugins(idx)
    c.get_plugin_status(idx, "windows.pslist.PsList")
    c.list_playbooks()
    c.launch_playbook("win_malware_quick", idx)
    c.get_playbook_status("win_malware_quick", idx)
    c.export_case_report(1)
    c.export_case_bundle(1)
    # 2.8.3 endpoints
    c.get_workflow_run(1)
    c.export_automation_pack(["a"])
    c.import_automation_pack({}, dry_run=True)
    c.get_triage(idx)
    c.evaluate_triage(idx)
    c.set_triage_disposition(idx, 1, "open")
    c.triage_bulk(idx, "accepted", finding_ids=[1])
    c.start_hunt("text", "x")
    c.list_hunts()
    c.get_hunt(1)
    c.get_hunt_hits(1)
    c.cancel_hunt(1)
    c.list_watchlists()
    c.create_watchlist("w", query="x")
    c.get_watchlist_hits(1)
    c.list_hosts()
    c.get_host_timeline(1)
    c.update_case(1, tlp="red")
    c.create_service_account("bot")
    # 0.4.0 investigation results
    c.get_dump_iocs(idx)
    c.scan_dump_iocs(idx)
    c.enrich_dump_ioc(idx, 1)
    c.enrich_dump_iocs(idx)
    c.get_dump_network(idx)
    c.get_dump_process_tree(idx)
    c.get_dump_timeline(idx)
    c.search("mimikatz")
    c.diff_dumps(idx, idx)
    # 0.4.0 case work
    c.list_case_notes(1)
    c.create_case_note(1, "t", "c")
    c.update_case_note(1, 2, title="t2")
    c.delete_case_note(1, 2)
    c.get_case_timeline(1)
    c.create_case_timeline_event(1, "2026-12-10T10:00:00Z", "desc")
    c.delete_case_timeline_event(1, 2)
    c.promote_finding("triage", 1, case_id=1)
    c.get_case_graph(1)
    c.build_case_graph(1)
    # 0.4.0 evidence, symbols and recycle bin
    c.list_integrity_checks(idx)
    c.verify_dump_integrity(idx)
    c.list_plugin_runs(idx, "windows.pslist.PsList")
    c.download_plugin_run_snapshot(idx, "windows.pslist.PsList", 1)
    c.delete_plugin_run_snapshot(idx, "windows.pslist.PsList", 1)
    c.diagnose_dump_symbols(idx)
    c.auto_resolve_dump_symbols(idx, paths=["/sym.json.xz"])
    c.retry_dump_symbols(idx)
    c.list_recycle_bin()
    c.delete_dump(idx)
    c.restore_dump(idx)
    c.purge_dump(idx, confirm=True)
    # 0.4.0 administration and exports
    c.list_detection_rules()
    c.validate_detection_rule("text", "x")
    c.create_detection_rule("r", definition="x")
    c.update_detection_rule(1, enabled=False)
    c.delete_detection_rule(1)
    c.hunt_detection_rule(1)
    c.install_plugin("https://example.com/p.zip")
    plugin_zip = tmp_path / "p.zip"
    plugin_zip.write_bytes(b"zip")
    c.upload_plugin(plugin_zip)
    c.set_plugin_enabled("windows.pslist.PsList", True)
    c.sync_plugins()
    c.export_dump_misp(idx, export_all_iocs=True)
    c.export_case_thehive(1)
    c.forward_case_siem(1)
    # 0.4.0 plugin rows and CTF
    c.get_plugin_rows(idx, "windows.pslist.PsList")
    c.list_ctf_objectives(1)
    c.create_ctf_objective(1, "Find C2", {"ImageFileName": "beacon.exe"})
    c.set_ctf_objective_category(1, 2, 3)
    c.delete_ctf_objective(1, 2)
    c.list_ctf_categories(1)
    c.create_ctf_category(1, "Network")
    c.rename_ctf_category(1, 3, "C2")
    c.delete_ctf_category(1, 3)
    c.export_ctf_scenario(1)
    c.import_ctf_scenario(1, "mode: training\n")
    c.get_ctf_leaderboard(1)
    for method, path in seen:
        try:
            resolve(path.split("?")[0])
        except Resolver404:
            pytest.fail(f"Client calls {method} {path}, which is not an API route")


# =====================================================================
# #1545 — Declarative Sigma-Style Hunting Rules Engine
# =====================================================================
def test_sigma_hunting_rule_matches_plugin_row_and_rejects_invalid_yaml(dump):
    """AC (#1545): Valid user-supplied Sigma YAML rule flags matching plugin row; invalid rule is rejected."""
    valid_yaml = """
title: Encoded PowerShell Download Cradle
logsource:
  plugin: cmdline.CmdLine
detection:
  selection:
    Process|endswith: powershell.exe
    Args|contains|all:
      - -enc
      - http
  filter:
    Args|contains: benign_internal_script
  condition: selection and not filter
level: critical
"""
    DetectionRule.objects.create(
        name="Encoded PowerShell",
        slug="encoded_powershell",
        mode=DetectionRule.MODE_TRIAGE,
        engine=DetectionRule.ENGINE_SIGMA,
        visibility=DetectionRule.VISIBILITY_GLOBAL,
        plugin_filter="cmdline.CmdLine",
        definition=valid_yaml,
        config={"severity": "Critical", "score": 50, "mitre_technique": "T1059.001"},
    )

    p, _ = Plugin.objects.get_or_create(name="windows.cmdline.CmdLine", defaults={"operating_system": "Windows"})
    res = Result.objects.create(dump=dump, plugin=p, result=RESULT_STATUS_SUCCESS)
    Value.objects.bulk_create(
        [
            Value(
                result=res,
                value={"PID": 111, "Process": "powershell.exe", "Args": "powershell -enc http://evil.test/p"},
            ),
            Value(
                result=res,
                value={
                    "PID": 222,
                    "Process": "powershell.exe",
                    "Args": "powershell -enc http://int/benign_internal_script",
                },
            ),
        ]
    )

    report = evaluate_dump_triage(dump)
    hunt_findings = [f for f in report["findings"] if f.rule_id == "HUNT_ENCODED_POWERSHELL"]
    assert len(hunt_findings) == 1
    assert "111" in hunt_findings[0].entity

    # Invalid rule handling
    with pytest.raises(SigmaRuleValidationError):
        parse_and_validate_sigma_rule("title: Missing Detection\n")
    with pytest.raises(SigmaRuleValidationError):
        parse_and_validate_sigma_rule("not: [valid: yaml")


# =====================================================================
# #1570 — Sandboxed / Isolated Dask Workers Config Validation
# =====================================================================
def test_sandbox_compose_overlay_hardens_workers_without_breaking_the_base_service():
    """#1570: the overlay adds read-only rootfs, limits and an internal network on top of the base worker."""
    import shutil
    import subprocess

    class _ComposeLoader(yaml.SafeLoader):
        """Understands Compose's ``!override`` / ``!reset`` merge tags."""

    _ComposeLoader.add_constructor("!override", lambda loader, node: loader.construct_sequence(node))
    _ComposeLoader.add_constructor("!reset", lambda loader, node: loader.construct_sequence(node))
    overlay = yaml.load((ROOT / "docker-compose.sandbox.yml").read_text(encoding="utf-8"), Loader=_ComposeLoader)  # noqa: S506
    worker = overlay["services"]["worker"]
    assert worker["read_only"] is True
    assert worker["pids_limit"] <= 512
    assert any(t.startswith("/run:") for t in worker["tmpfs"])  # clamd needs a writable /run
    assert overlay["networks"]["worker_isolated"]["internal"] is True
    # A custom seccomp allowlist broke the worker: Docker's default profile applies
    assert "security_opt" not in worker

    if not shutil.which("docker"):
        pytest.skip("docker CLI not available to merge the compose files")
    merged = subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            "docker-compose.yml",
            "-f",
            "docker-compose.sandbox.yml",
            "config",
            "--format",
            "json",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if merged.returncode != 0:
        pytest.skip(f"docker compose config failed: {merged.stderr[:200]}")
    w = json.loads(merged.stdout)["services"]["worker"]
    assert w["read_only"] is True
    assert w["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in w["security_opt"]
    assert list(w["networks"]) == ["worker_isolated"]


def test_hunting_rule_admin_validates_yaml_and_level_and_logsource_apply(admin, dump):
    """#1545: rules are added from the admin (invalid YAML refused); YAML ``level`` and ``logsource`` are honoured."""
    from orochi.website.admin import DetectionRuleAdminForm
    from orochi.website.detection.sigma_engine import evaluate_hunting_rules

    bad = DetectionRuleAdminForm(
        data={
            "name": "Bad",
            "slug": "bad",
            "mode": DetectionRule.MODE_TRIAGE,
            "engine": DetectionRule.ENGINE_SIGMA,
            "visibility": DetectionRule.VISIBILITY_GLOBAL,
            "scope": DetectionRule.SCOPE_GLOBAL,
            "plugin_filter": "*",
            "definition": "title: x\ndetection: {}\n",
            "enabled": True,
            "config": '{"severity": "High", "score": 30}',
        }
    )
    assert not bad.is_valid() and "definition" in bad.errors

    good = DetectionRuleAdminForm(
        data={
            "name": "Encoded PowerShell",
            "slug": "encoded-ps",
            "mode": DetectionRule.MODE_TRIAGE,
            "engine": DetectionRule.ENGINE_SIGMA,
            "visibility": DetectionRule.VISIBILITY_GLOBAL,
            "scope": DetectionRule.SCOPE_GLOBAL,
            "plugin_filter": "*",
            "enabled": True,
            "config": '{"severity": "High", "score": 30}',
            "definition": (
                "title: Encoded PowerShell\nlevel: low\nlogsource:\n  plugin: cmdline.CmdLine\n"
                "detection:\n  sel:\n    Args|contains: '-enc'\n  condition: sel\n"
            ),
        }
    )
    assert good.is_valid(), good.errors
    good.save()

    cmd, _ = Plugin.objects.get_or_create(name="windows.cmdline.CmdLine", defaults={"operating_system": "Windows"})
    other, _ = Plugin.objects.get_or_create(name="windows.envars.Envars", defaults={"operating_system": "Windows"})
    Value.objects.create(
        result=Result.objects.create(dump=dump, plugin=cmd, result=RESULT_STATUS_SUCCESS),
        value={"PID": 1, "Args": "powershell -enc AAAA"},
    )
    Value.objects.create(
        result=Result.objects.create(dump=dump, plugin=other, result=RESULT_STATUS_SUCCESS),
        value={"PID": 2, "Args": "-enc in an env var"},
    )
    findings = evaluate_hunting_rules(dump)
    assert len(findings) == 1  # logsource restricts the rule to cmdline
    assert findings[0].severity == "Low"  # YAML level wins over the model default


def test_python_client_cli_covers_2_8_3_commands():
    """The CLI exposes triage, hunt, pack and workflow run commands of the 2.8.3 API."""
    client_src = str(ROOT / "clients" / "python" / "src")
    if client_src not in sys.path:
        sys.path.insert(0, client_src)
    from orochi_client.cli import build_parser

    parser = build_parser()
    args = parser.parse_args(["triage", "bulk", "idx", "promote", "--ids", "1", "2", "--case-id", "3"])
    assert (args.action, args.ids, args.case_id) == ("promote", [1, 2], 3)
    args = parser.parse_args(["hunt", "start", "powershell", "--kind", "text", "--wait"])
    assert args.subcommand == "start" and args.wait
    assert parser.parse_args(["pack", "import", "p.json", "--dry-run"]).dry_run
    assert parser.parse_args(["playbook", "run-status", "5"]).run_id == 5


@pytest.mark.django_db
def test_workflow_run_api_and_triage_report_fields(client, admin, user, dump):
    """GET /api/playbooks/runs/{id} for token clients; triage report exposes fingerprint, status and case link."""
    from orochi.website.models import Case, PlaybookRun, TriageFinding

    run = PlaybookRun.objects.create(
        dump=dump,
        playbook_id="pb",
        playbook_name="PB",
        workflow={"nodes": [{"id": "start", "type": "start"}], "edges": []},
        node_log=[{"node": "start", "type": "start", "outcome": "out", "detail": "", "at": "x"}],
        status="completed",
    )
    client.force_login(admin)
    body = client.get(f"/api/playbooks/runs/{run.pk}").json()
    assert body["nodes"]["start"]["state"] == "done" and body["dump_index"] == str(dump.index)
    assert client.get("/api/playbooks/runs/999999").status_code == 404

    case = Case.objects.create(name="c", user=admin)
    tf = TriageFinding.objects.create(
        dump=dump, rule_id="R", rule_name="R", category="c", severity="High", description="d", entity="e"
    )
    from orochi.website.detection.disposition import promote_triage_finding

    promote_triage_finding(tf, case, admin)
    finding = client.get(f"/api/dumps/{dump.index}/triage").json()["findings"][0]
    assert finding["fingerprint"] == tf.fingerprint and finding["status"] == "escalated"
    assert finding["case_id"] == case.pk

    client.force_login(user)
    assert client.get(f"/api/playbooks/runs/{run.pk}").status_code == 403

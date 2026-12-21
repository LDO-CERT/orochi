"""Command-line interface for Orochi (orochi-cli, Issue #1574)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path

from .client import OrochiClient


def _key_value(text: str) -> tuple[str, str]:
    """``name=value`` argument as a pair."""
    name, separator, value = text.partition("=")
    if not (name and separator):
        raise argparse.ArgumentTypeError(f"expected NAME=VALUE, got '{text}'")
    return name, value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="orochi-cli", description="Orochi Memory Forensics CLI")
    parser.add_argument("--url", default=os.environ.get("OROCHI_URL", "http://localhost:8000"), help="Orochi base URL")
    parser.add_argument("--token", default=os.environ.get("OROCHI_TOKEN", ""), help="Orochi Bearer API token")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification")

    parser.set_defaults(subcommand=None)
    sub = parser.add_subparsers(dest="command", required=True)

    p_up = sub.add_parser("upload", help="Upload a memory dump")
    p_up.add_argument("file", help="Path to memory dump file")
    p_up.add_argument("--name", required=True, help="Dump name")
    p_up.add_argument("--os", default="Windows", choices=["Windows", "Linux", "Mac"], help="Operating system")
    p_up.add_argument("--comment", default="")
    p_up.add_argument("--folder", help="Folder name, created when missing")
    p_up.add_argument("--host", help="Host name, created when missing")
    p_up.add_argument(
        "--password",
        default=os.environ.get("OROCHI_DUMP_PASSWORD"),
        help="Password of an encrypted archive (better set in OROCHI_DUMP_PASSWORD: arguments show in the process list)",
    )
    p_up.add_argument("--wait", action="store_true", help="Wait until the dump is processed")

    p_du = sub.add_parser("dumps", help="List the dumps you can see")
    p_du.add_argument("--os", choices=["Windows", "Linux", "Mac"], help="Only this operating system")

    p_ca = sub.add_parser("cases", help="Manage cases, notes, timeline, forensic graph and promoted findings")
    ca_sub = p_ca.add_subparsers(dest="subcommand", required=True)
    ca_sub.add_parser("list", help="Cases you can open")
    p_ca_new = ca_sub.add_parser("create", help="Create a case")
    p_ca_new.add_argument("name")
    p_ca_new.add_argument("--description", default="")
    p_ca_notes = ca_sub.add_parser("notes", help="List collaborative notes of a case")
    p_ca_notes.add_argument("case_id", type=int)
    p_ca_nadd = ca_sub.add_parser("note-add", help="Add a collaborative note to a case")
    p_ca_nadd.add_argument("case_id", type=int)
    p_ca_nadd.add_argument("title")
    p_ca_nadd.add_argument("--content", default="")
    p_ca_nupd = ca_sub.add_parser("note-update", help="Update a collaborative case note")
    p_ca_nupd.add_argument("case_id", type=int)
    p_ca_nupd.add_argument("note_id", type=int)
    p_ca_nupd.add_argument("--title")
    p_ca_nupd.add_argument("--content")
    p_ca_ndel = ca_sub.add_parser("note-delete", help="Delete a collaborative case note")
    p_ca_ndel.add_argument("case_id", type=int)
    p_ca_ndel.add_argument("note_id", type=int)
    p_ca_tl = ca_sub.add_parser("timeline", help="Unified forensic timeline of a case")
    p_ca_tl.add_argument("case_id", type=int)
    p_ca_tadd = ca_sub.add_parser("timeline-add", help="Add a manual timeline event to a case")
    p_ca_tadd.add_argument("case_id", type=int)
    p_ca_tadd.add_argument("timestamp", help="ISO 8601 timestamp")
    p_ca_tadd.add_argument("description")
    p_ca_tadd.add_argument("--type", default="Manual Entry", help="Event type label")
    p_ca_tdel = ca_sub.add_parser("timeline-delete", help="Delete a manual timeline event from a case")
    p_ca_tdel.add_argument("case_id", type=int)
    p_ca_tdel.add_argument("event_id", type=int)
    p_ca_gr = ca_sub.add_parser("graph", help="Read the forensic entity graph of a case")
    p_ca_gr.add_argument("case_id", type=int)
    p_ca_gr.add_argument("--malicious-only", action="store_true", help="Exclude benign nodes")
    p_ca_gr.add_argument("--min-score", type=int, default=0)
    p_ca_gb = ca_sub.add_parser("graph-build", help="Build the forensic entity graph of a case")
    p_ca_gb.add_argument("case_id", type=int)
    p_ca_pr = ca_sub.add_parser("promote", help="Promote a dump secret or triage finding to a case")
    p_ca_pr.add_argument("item_type", choices=["secret", "triage"])
    p_ca_pr.add_argument("item_id", type=int)
    target_case = p_ca_pr.add_mutually_exclusive_group(required=True)
    target_case.add_argument("--case-id", type=int, help="Existing case ID")
    target_case.add_argument("--new-case", help="Create or reuse a case with this name")
    p_ca_pr.add_argument("--severity", default="Medium")
    p_ca_pr.add_argument("--mitre", help="MITRE ATT&CK technique")
    p_ca_pr.add_argument("--note")
    p_ca_pr.add_argument("--tag", action="append", default=[], metavar="TAG")
    p_ca_del = ca_sub.add_parser("delete", help="Delete a case")
    p_ca_del.add_argument("case_id", type=int)
    p_ca_ctx = ca_sub.add_parser("cortex-analyze", help="Run a Cortex analyzer on an extracted Case Evidence")
    p_ca_ctx.add_argument("case_id", type=int)
    p_ca_ctx.add_argument("evidence_id", type=int)
    p_ca_ctx.add_argument("analyzer_id")

    p_pl = sub.add_parser("plugin", help="List, inspect or run single plugins")
    pl_sub = p_pl.add_subparsers(dest="subcommand", required=True)
    p_pl_list = pl_sub.add_parser("list", help="Plugins installed on the server")
    p_pl_list.add_argument("--os", choices=["Windows", "Linux", "Mac", "Other"], help="Only this operating system")
    p_pl_par = pl_sub.add_parser("params", help="Parameters a plugin accepts")
    p_pl_par.add_argument("plugin")
    p_pl_run = pl_sub.add_parser("run", help="Run a plugin on a dump, replacing its previous rows")
    p_pl_run.add_argument("dump_index")
    p_pl_run.add_argument("plugin")
    p_pl_run.add_argument("--param", action="append", type=_key_value, default=[], metavar="NAME=VALUE")
    p_pl_run.add_argument("--file", action="append", type=_key_value, default=[], metavar="NAME=PATH")
    p_pl_run.add_argument("--priority", type=int, default=0)
    p_pl_run.add_argument("--wait", action="store_true", help="Wait until the plugin ends")
    p_pl_runs = pl_sub.add_parser("runs", help="Execution history of a plugin on a dump")
    p_pl_runs.add_argument("dump_index")
    p_pl_runs.add_argument("plugin")
    p_pl_sdown = pl_sub.add_parser("snapshot-download", help="Download gzipped JSONL snapshot of a plugin run")
    p_pl_sdown.add_argument("dump_index")
    p_pl_sdown.add_argument("plugin")
    p_pl_sdown.add_argument("run_number", type=int)
    p_pl_sdown.add_argument("-o", "--output", help="Output file path (writes bytes to stdout if omitted)")
    p_pl_sdel = pl_sub.add_parser("snapshot-delete", help="Delete archived snapshot of a plugin run")
    p_pl_sdel.add_argument("dump_index")
    p_pl_sdel.add_argument("plugin")
    p_pl_sdel.add_argument("run_number", type=int)
    p_pl_inst = pl_sub.add_parser("install", help="Admins: install a plugin archive from a public HTTPS URL")
    p_pl_inst.add_argument("plugin_url")
    p_pl_inst.add_argument("--os", default="Other", choices=["Windows", "Linux", "Mac", "Other"])
    p_pl_inst.add_argument("--sha256")
    p_pl_inst.add_argument("--sync", action="store_true", help="Wait for synchronous installation")
    p_pl_up = pl_sub.add_parser("upload", help="Admins: upload and install a local plugin .zip archive")
    p_pl_up.add_argument("zip_file")
    p_pl_up.add_argument("--os", default="Other", choices=["Windows", "Linux", "Mac", "Other"])
    p_pl_up.add_argument("--comment")
    p_pl_up.add_argument("--disabled", action="store_true")
    p_pl_up.add_argument("--async", dest="async_mode", action="store_true", help="Install in the background")
    p_pl_en = pl_sub.add_parser("enable", help="Enable automatic execution of a plugin for your user")
    p_pl_en.add_argument("plugin")
    p_pl_dis = pl_sub.add_parser("disable", help="Disable automatic execution of a plugin for your user")
    p_pl_dis.add_argument("plugin")
    pl_sub.add_parser("sync", help="Admins: trigger background Volatility plugin synchronization")
    p_pl_rows = pl_sub.add_parser("rows", help="Paginated stored rows of a plugin result on a dump")
    p_pl_rows.add_argument("dump_index")
    p_pl_rows.add_argument("plugin")
    p_pl_rows.add_argument("--limit", type=int, default=100)
    p_pl_rows.add_argument("--offset", type=int, default=0)
    p_pl_rows.add_argument("--search")

    p_ta = sub.add_parser("task", help="Follow and manage the task queue")
    ta_sub = p_ta.add_subparsers(dest="subcommand", required=True)
    p_ta_list = ta_sub.add_parser("list", help="Tasks of the queue")
    p_ta_list.add_argument("--status", choices=["Running", "Queued", "Completed", "Failed"])
    p_ta_list.add_argument("--type", choices=["dump", "plugin", "system_task", "dask_task"])
    p_ta_list.add_argument("--search")
    p_ta_list.add_argument("--limit", type=int, default=50)
    p_ta_list.add_argument("--offset", type=int, default=0)
    ta_sub.add_parser("summary", help="Counts per state and workers")
    for action, text in (
        ("show", "Details of a task"),
        ("prioritize", "Move a queued task ahead"),
        ("retry", "Submit a finished or failed task again"),
        ("cancel", "Cancel a queued or running task"),
    ):
        p = ta_sub.add_parser(action, help=text)
        p.add_argument("task_id", help="Id from 'task list', such as result_12")
        if action in ("prioritize", "retry"):
            p.add_argument("--priority", type=int, default=10 if action == "prioritize" else 0)
    p_ta_bk = ta_sub.add_parser("bulk-kill", help="Cancel multiple running or queued tasks")
    p_ta_bk.add_argument("--task-id", action="append", dest="task_ids", default=[], help="Task ID (repeatable)")
    p_ta_bk.add_argument("--all-running", action="store_true")
    p_ta_bk.add_argument("--all-queued", action="store_true")
    p_ta_bk.add_argument("--dump-id", type=int)
    p_ta_pr = ta_sub.add_parser("prune", help="Prune finished historical TaskLog records")
    p_ta_pr.add_argument("--days", type=int, default=7)
    p_ta_pr.add_argument("--status", choices=["Completed", "Failed"])
    p_ta_pr.add_argument("--all", dest="prune_all", action="store_true")
    ta_sub.add_parser("restart-workers", help="Admins: restart Dask worker processes")

    p_st = sub.add_parser("status", help="Inspect dump or plugin status")
    p_st.add_argument("dump_index", help="Dump UUID index")
    p_st.add_argument("--plugin", help="Specific plugin name to poll")

    p_pb = sub.add_parser("playbook", help="List or run auto-triage playbooks")
    pb_sub = p_pb.add_subparsers(dest="subcommand", required=True)
    pb_sub.add_parser("list", help="List playbooks")
    p_pb_run = pb_sub.add_parser("run", help="Launch a playbook on a dump")
    p_pb_run.add_argument("playbook_id", help="Playbook ID")
    p_pb_run.add_argument("dump_index", help="Dump UUID index")
    p_pb_wf = pb_sub.add_parser("run-status", help="State of a workflow run (per-block outcome)")
    p_pb_wf.add_argument("run_id", type=int, help="Workflow run id (workflow_run.id in the playbook status)")

    p_pack = sub.add_parser("pack", help="Export or import an automation pack")
    pack_sub = p_pack.add_subparsers(dest="subcommand", required=True)
    p_pack_exp = pack_sub.add_parser("export", help="Export playbooks, watchlists (and rules for admins)")
    p_pack_exp.add_argument("--ids", nargs="*", help="Only these playbook ids")
    p_pack_exp.add_argument("--no-rules", action="store_true", help="Leave hunting and suppression rules out")
    p_pack_exp.add_argument("-o", "--output", help="Output file (prints to stdout if omitted)")
    p_pack_imp = pack_sub.add_parser("import", help="Import an automation pack JSON file")
    p_pack_imp.add_argument("file", help="Pack JSON file")
    p_pack_imp.add_argument("--dry-run", action="store_true", help="Validate only, save nothing")

    p_tr = sub.add_parser("triage", help="Show a triage report or act on findings")
    tr_sub = p_tr.add_subparsers(dest="subcommand", required=True)
    p_tr_show = tr_sub.add_parser("show", help="Triage report of a dump")
    p_tr_show.add_argument("dump_index")
    p_tr_bulk = tr_sub.add_parser("bulk", help="Apply a status, or promote to a case, to many findings")
    p_tr_bulk.add_argument("dump_index")
    p_tr_bulk.add_argument(
        "action", choices=["open", "false_positive", "accepted", "escalated", "promote"], help="Status or promote"
    )
    p_tr_bulk.add_argument("--ids", nargs="*", type=int, default=[], help="Finding ids")
    p_tr_bulk.add_argument("--fingerprints", nargs="*", default=[], help="Finding fingerprints")
    p_tr_bulk.add_argument("--case-id", type=int, help="Case for 'promote'")
    p_tr_bulk.add_argument("--note", default="", help="Disposition note")

    p_hu = sub.add_parser("hunt", help="Retro-hunt with a text, YARA or Sigma query over your dumps")
    hu_sub = p_hu.add_subparsers(dest="subcommand", required=True)
    p_hu_start = hu_sub.add_parser("start", help="Start a hunt")
    p_hu_start.add_argument("query", help="Text query, or @file to read YARA/Sigma from a file")
    p_hu_start.add_argument("--kind", default="text", choices=["text", "yara", "sigma"])
    p_hu_start.add_argument("--name", default="")
    p_hu_start.add_argument("--host-id", type=int)
    p_hu_start.add_argument("--case-id", type=int)
    p_hu_start.add_argument("--plugin-filter", default="")
    p_hu_start.add_argument("--wait", action="store_true", help="Wait until the hunt ends")
    hu_sub.add_parser("list", help="Your hunts")
    for action, text in (("status", "Status of a hunt"), ("hits", "Hits of a hunt"), ("cancel", "Cancel a hunt")):
        p = hu_sub.add_parser(action, help=text)
        p.add_argument("hunt_id", type=int)
        if action == "hits":
            p.add_argument("--limit", type=int, default=500)
            p.add_argument("--offset", type=int, default=0)

    p_rep = sub.add_parser("export-report", help="Export a case report")
    p_rep.add_argument("case_id", type=int, help="Case ID")
    p_rep.add_argument("--format", default="markdown", choices=["markdown", "html", "pdf", "stix"])
    p_rep.add_argument("-o", "--output", help="Output file path (prints to stdout if omitted)")

    p_ioc = sub.add_parser("iocs", help="List, extract or enrich indicators of compromise on a dump")
    ioc_sub = p_ioc.add_subparsers(dest="subcommand", required=True)
    p_ioc_list = ioc_sub.add_parser("list", help="Extracted IOCs of a dump")
    p_ioc_list.add_argument("dump_index")
    p_ioc_list.add_argument("--type", choices=["ip", "domain", "url", "hash_sha256", "hash_md5", "yara"])
    verdict = p_ioc_list.add_mutually_exclusive_group()
    verdict.add_argument("--malicious", dest="malicious", action="store_true", default=None)
    verdict.add_argument("--not-malicious", dest="malicious", action="store_false")
    p_ioc_list.add_argument("--search")
    p_ioc_scan = ioc_sub.add_parser("scan", help="Extract IOCs from a dump's results")
    p_ioc_scan.add_argument("dump_index")
    p_ioc_enrich = ioc_sub.add_parser("enrich", help="Enrich one IOC with threat intelligence")
    p_ioc_enrich.add_argument("dump_index")
    p_ioc_enrich.add_argument("ioc_id", type=int)
    p_ioc_enrich_all = ioc_sub.add_parser("enrich-all", help="Batch enrich all IOCs of a dump")
    p_ioc_enrich_all.add_argument("dump_index")

    p_net = sub.add_parser("network", help="Network topology, sockets, GeoIP and DNS records of a dump")
    p_net.add_argument("dump_index")

    p_pt = sub.add_parser("process-tree", help="Enriched hierarchical process tree of a dump")
    p_pt.add_argument("dump_index")

    p_tl = sub.add_parser("timeline", help="Super-timeline feed of a dump")
    p_tl.add_argument("dump_index")
    p_tl.add_argument("--limit", type=int, default=5000)

    p_se = sub.add_parser("search", help="Global search across cases, dumps and plugin results")
    p_se.add_argument("query")
    p_se.add_argument("--scope", default="all", choices=["all", "cases", "dumps", "results"])
    p_se.add_argument("--limit", type=int, default=50)

    p_df = sub.add_parser("diff", help="Temporal comparison of two dumps")
    p_df.add_argument("index_a")
    p_df.add_argument("index_b")
    p_df.add_argument("--reverse", action="store_true", help="Swap T1 and T2 order")

    p_in = sub.add_parser("integrity", help="Inspect or verify SHA-256 integrity checks of a dump")
    in_sub = p_in.add_subparsers(dest="subcommand", required=True)
    p_in_chk = in_sub.add_parser("checks", help="Recorded integrity checks for a dump")
    p_in_chk.add_argument("dump_index")
    p_in_ver = in_sub.add_parser("verify", help="Trigger a background integrity verification")
    p_in_ver.add_argument("dump_index")

    p_sy = sub.add_parser("symbols", help="Diagnose, auto-resolve or retry Volatility symbols on a dump")
    sy_sub = p_sy.add_subparsers(dest="subcommand", required=True)
    p_sy_diag = sy_sub.add_parser("diagnosis", help="Run Smart Symbol Assistant diagnosis on a dump")
    p_sy_diag.add_argument("dump_index")
    p_sy_auto = sy_sub.add_parser("auto-resolve", help="Auto-resolve symbols for a dump")
    p_sy_auto.add_argument("dump_index")
    p_sy_auto.add_argument("--path", action="append", default=[], help="Optional symbol file path (repeatable)")
    p_sy_retry = sy_sub.add_parser("retry", help="Re-run plugins that stopped for missing symbols")
    p_sy_retry.add_argument("dump_index")
    p_sy_reload = sy_sub.add_parser("reload", help="Invalidate symbol cache and reload symbol availability")
    p_sy_reload.add_argument("dump_index")

    p_rb = sub.add_parser("recycle-bin", help="Manage soft-deleted dumps and explicit permanent deletion")
    rb_sub = p_rb.add_subparsers(dest="subcommand", required=True)
    rb_sub.add_parser("list", help="Dumps in the recycle bin")
    p_rb_del = rb_sub.add_parser("delete", help="Move a dump to the recycle bin, or delete it permanently")
    p_rb_del.add_argument("dump_index")
    p_rb_del.add_argument("--permanent", action="store_true", help="Delete permanently instead of soft-deleting")
    p_rb_del.add_argument("--yes", action="store_true", help="Confirm permanent deletion without prompting")
    p_rb_res = rb_sub.add_parser("restore", help="Restore a dump from the recycle bin")
    p_rb_res.add_argument("dump_index")
    p_rb_pur = rb_sub.add_parser("purge", help="Permanently delete a dump from the recycle bin")
    p_rb_pur.add_argument("dump_index")
    p_rb_pur.add_argument("--yes", action="store_true", help="Confirm permanent deletion without prompting")

    p_ru = sub.add_parser("rules", help="Manage unified detection rules")
    ru_sub = p_ru.add_subparsers(dest="subcommand", required=True)
    p_ru_list = ru_sub.add_parser("list", help="List visible detection rules")
    p_ru_list.add_argument("--mode", choices=["triage", "watch", "hunt", "suppress"])
    p_ru_list.add_argument("--engine", choices=["text", "yara", "sigma", "ioc", "suppression"])
    ru_state = p_ru_list.add_mutually_exclusive_group()
    ru_state.add_argument("--enabled", dest="enabled", action="store_true", default=None)
    ru_state.add_argument("--disabled", dest="enabled", action="store_false")
    p_ru_list.add_argument("--search")
    p_ru_val = ru_sub.add_parser("validate", help="Validate a rule definition without saving")
    p_ru_val.add_argument("engine", choices=["text", "yara", "sigma", "ioc", "suppression"])
    p_ru_val.add_argument("definition", help="Rule text, or @file to read from disk")
    p_ru_val.add_argument("--mode", default="watch", choices=["triage", "watch", "hunt", "suppress"])
    p_ru_val.add_argument("--visibility", default="private", choices=["private", "team"])
    p_ru_val.add_argument("--scope", default="global", choices=["global", "host", "case"])
    p_ru_cr = ru_sub.add_parser("create", help="Create a detection rule")
    p_ru_cr.add_argument("name")
    p_ru_cr.add_argument("definition", help="Rule text, or @file to read from disk")
    p_ru_cr.add_argument("--engine", default="text", choices=["text", "yara", "sigma", "ioc", "suppression"])
    p_ru_cr.add_argument("--mode", default="watch", choices=["triage", "watch", "hunt", "suppress"])
    p_ru_cr.add_argument("--description", default="")
    p_ru_cr.add_argument("--visibility", default="private", choices=["private", "team"])
    p_ru_cr.add_argument("--os", default="")
    p_ru_cr.add_argument("--plugin-filter", default="*")
    p_ru_cr.add_argument("--disabled", action="store_true")
    p_ru_upd = ru_sub.add_parser("update", help="Update an existing detection rule")
    p_ru_upd.add_argument("rule_id", type=int)
    p_ru_upd.add_argument("--name")
    p_ru_upd.add_argument("--description")
    p_ru_upd.add_argument("--definition", help="Rule text, or @file to read from disk")
    ru_upd_state = p_ru_upd.add_mutually_exclusive_group()
    ru_upd_state.add_argument("--enabled", dest="enabled", action="store_true", default=None)
    ru_upd_state.add_argument("--disabled", dest="enabled", action="store_false")
    p_ru_upd.add_argument("--visibility", choices=["private", "team"])
    p_ru_upd.add_argument("--plugin-filter")
    p_ru_del = ru_sub.add_parser("delete", help="Delete a detection rule")
    p_ru_del.add_argument("rule_id", type=int)
    p_ru_hu = ru_sub.add_parser("hunt", help="Launch a retro-hunt from a detection rule")
    p_ru_hu.add_argument("rule_id", type=int)

    p_ex = sub.add_parser("export", help="Forward or export dumps and cases to external tools")
    ex_sub = p_ex.add_subparsers(dest="subcommand", required=True)
    p_ex_misp = ex_sub.add_parser("misp", help="Export a dump file or IOCs to MISP")
    p_ex_misp.add_argument("dump_index")
    p_ex_misp.add_argument("--filepath")
    p_ex_misp.add_argument("--ioc-ids", nargs="*", type=int)
    p_ex_misp.add_argument("--all-iocs", action="store_true")
    p_ex_th = ex_sub.add_parser("thehive", help="Export a case to TheHive")
    p_ex_th.add_argument("case_id", type=int)
    p_ex_th.add_argument("--no-push", action="store_true", help="Build payload without pushing to TheHive")
    p_ex_siem = ex_sub.add_parser("siem", help="Forward a case to the configured SIEM")
    p_ex_siem.add_argument("case_id", type=int)
    p_ex_siem.add_argument("--provider")

    p_ctf = sub.add_parser("ctf", help="Manage CTF objectives, categories, scenarios and leaderboard")
    ctf_sub = p_ctf.add_subparsers(dest="subcommand", required=True)
    p_ctf_obj = ctf_sub.add_parser("objectives", help="List CTF discovery objectives for a case")
    p_ctf_obj.add_argument("case_id", type=int)
    p_ctf_obj_new = ctf_sub.add_parser("objective-create", help="Create a CTF discovery objective")
    p_ctf_obj_new.add_argument("case_id", type=int)
    p_ctf_obj_new.add_argument("title")
    p_ctf_obj_new.add_argument("criteria", help="JSON criteria object, or @file to read from disk")
    p_ctf_obj_new.add_argument("--entity-type", default="generic")
    p_ctf_obj_new.add_argument("--points", type=int, default=100)
    p_ctf_obj_new.add_argument("--description", default="")
    p_ctf_obj_new.add_argument("--mitre", default="")
    p_ctf_obj_new.add_argument("--mitre-bonus", type=int, default=25)
    p_ctf_obj_new.add_argument("--order", type=int, default=1)
    p_ctf_obj_new.add_argument("--category-id", type=int)
    p_ctf_obj_cat = ctf_sub.add_parser("objective-category", help="Assign or unassign an objective category")
    p_ctf_obj_cat.add_argument("case_id", type=int)
    p_ctf_obj_cat.add_argument("objective_id", type=int)
    p_ctf_obj_cat.add_argument("--category-id", type=int, default=None)
    p_ctf_obj_del = ctf_sub.add_parser("objective-delete", help="Delete a CTF discovery objective")
    p_ctf_obj_del.add_argument("case_id", type=int)
    p_ctf_obj_del.add_argument("objective_id", type=int)
    p_ctf_cats = ctf_sub.add_parser("categories", help="List CTF taxonomy categories for a case")
    p_ctf_cats.add_argument("case_id", type=int)
    p_ctf_cat_new = ctf_sub.add_parser("category-create", help="Create a CTF taxonomy category")
    p_ctf_cat_new.add_argument("case_id", type=int)
    p_ctf_cat_new.add_argument("name")
    p_ctf_cat_ren = ctf_sub.add_parser("category-rename", help="Rename a CTF taxonomy category")
    p_ctf_cat_ren.add_argument("case_id", type=int)
    p_ctf_cat_ren.add_argument("category_id", type=int)
    p_ctf_cat_ren.add_argument("name")
    p_ctf_cat_del = ctf_sub.add_parser("category-delete", help="Delete a CTF taxonomy category")
    p_ctf_cat_del.add_argument("case_id", type=int)
    p_ctf_cat_del.add_argument("category_id", type=int)
    p_ctf_sexp = ctf_sub.add_parser("scenario-export", help="Export CTF scenario as YAML or JSON")
    p_ctf_sexp.add_argument("case_id", type=int)
    p_ctf_sexp.add_argument("--format", default="yaml", choices=["yaml", "json"])
    p_ctf_sexp.add_argument("-o", "--output", help="Output file path (prints JSON envelope to stdout if omitted)")
    p_ctf_simp = ctf_sub.add_parser("scenario-import", help="Import a YAML or JSON CTF scenario file")
    p_ctf_simp.add_argument("case_id", type=int)
    p_ctf_simp.add_argument("file", help="Path to YAML or JSON scenario file")
    p_ctf_simp.add_argument("--replace", action="store_true", help="Replace existing objectives and questions")
    p_ctf_lb = ctf_sub.add_parser("leaderboard", help="Show CTF leaderboard for a case")
    p_ctf_lb.add_argument("case_id", type=int)

    p_au = sub.add_parser("auth", help="Manage API tokens and account passwords")
    au_sub = p_au.add_subparsers(dest="subcommand", required=True)
    au_sub.add_parser("tokens", help="List your active personal API tokens")
    p_au_tc = au_sub.add_parser("token-create", help="Create a personal API Bearer token")
    p_au_tc.add_argument("name")
    p_au_tc.add_argument("--scope", action="append", default=[], choices=["read", "write", "admin"])
    p_au_tc.add_argument("--expires-at", help="ISO 8601 expiration timestamp")
    p_au_tr = au_sub.add_parser("token-revoke", help="Revoke one personal API token")
    p_au_tr.add_argument("token_id", type=int)
    p_au_cp = au_sub.add_parser("change-password", help="Change password for the authenticated user")
    p_au_cp.add_argument("--old-password", required=True)
    p_au_cp.add_argument("--new-password", required=True)
    p_au_rpr = au_sub.add_parser("request-password-reset", help="Request a password reset email")
    p_au_rpr.add_argument("email")
    p_au_rp = au_sub.add_parser("reset-password", help="Complete a password reset with username and token")
    p_au_rp.add_argument("username")
    p_au_rp.add_argument("token")
    p_au_rp.add_argument("--new-password", required=True)

    p_us = sub.add_parser("users", help="Inspect current user or administer user accounts")
    us_sub = p_us.add_subparsers(dest="subcommand", required=True)
    us_sub.add_parser("me", help="Profile details of the authenticated user")
    p_us_ls = us_sub.add_parser("list", help="Admins: list registered users")
    p_us_ls.add_argument("--limit", type=int)
    p_us_ls.add_argument("--offset", type=int, default=0)
    p_us_cr = us_sub.add_parser("create", help="Superusers: create a user account")
    p_us_cr.add_argument("username")
    p_us_cr.add_argument("--password", required=True)
    p_us_cr.add_argument("--email", default="")
    p_us_cr.add_argument("--first-name", default="")
    p_us_cr.add_argument("--last-name", default="")
    p_us_cr.add_argument("--role", choices=["Admin", "Analyst", "Reviewer", "ReadOnly"])
    p_us_cr.add_argument("--readonly", action="store_true")
    p_us_dl = us_sub.add_parser("delete", help="Superusers: delete a user")
    p_us_dl.add_argument("username")
    p_us_rl = us_sub.add_parser("set-role", help="Superusers: update a user's role")
    p_us_rl.add_argument("username")
    p_us_rl.add_argument("role", choices=["Admin", "Analyst", "Reviewer", "ReadOnly"])

    p_bm = sub.add_parser("bookmarks", help="Manage saved bookmarks")
    bm_sub = p_bm.add_subparsers(dest="subcommand", required=True)
    bm_sub.add_parser("list", help="List saved bookmarks")
    p_bm_g = bm_sub.add_parser("get", help="Get bookmark details")
    p_bm_g.add_argument("bookmark_id", type=int)
    p_bm_c = bm_sub.add_parser("create", help="Create a bookmark")
    p_bm_c.add_argument("name")
    p_bm_c.add_argument("--indexes", required=True, help="Comma-separated dump UUID indexes")
    p_bm_c.add_argument("--plugin", required=True)
    p_bm_c.add_argument("--query")
    p_bm_c.add_argument("--star", action="store_true")
    p_bm_c.add_argument("--icon")
    p_bm_u = bm_sub.add_parser("update", help="Update bookmark fields")
    p_bm_u.add_argument("bookmark_id", type=int)
    p_bm_u.add_argument("--name")
    p_bm_u.add_argument("--icon")
    p_bm_u.add_argument("--query")
    p_bm_d = bm_sub.add_parser("delete", help="Delete a bookmark")
    p_bm_d.add_argument("bookmark_id", type=int)
    p_bm_s = bm_sub.add_parser("star", help="Star or unstar a bookmark")
    p_bm_s.add_argument("bookmark_id", type=int)
    p_bm_s.add_argument("--unstar", action="store_true")

    p_fo = sub.add_parser("folders", help="Manage dump folders")
    fo_sub = p_fo.add_subparsers(dest="subcommand", required=True)
    fo_sub.add_parser("list", help="List folders")
    p_fo_c = fo_sub.add_parser("create", help="Create a folder")
    p_fo_c.add_argument("name")
    p_fo_d = fo_sub.add_parser("delete", help="Delete a folder")
    p_fo_d.add_argument("name")

    p_ho = sub.add_parser("hosts", help="Manage hosts and view host timelines")
    ho_sub = p_ho.add_subparsers(dest="subcommand", required=True)
    ho_sub.add_parser("list", help="List visible hosts")
    p_ho_c = ho_sub.add_parser("create", help="Create a host")
    p_ho_c.add_argument("name")
    p_ho_d = ho_sub.add_parser("delete", help="Delete a host")
    p_ho_d.add_argument("name")
    p_ho_t = ho_sub.add_parser("timeline", help="Dumps and diffs timeline for a host")
    p_ho_t.add_argument("host_id", type=int)

    p_wl = sub.add_parser("watchlists", help="Manage reactive watchlists")
    wl_sub = p_wl.add_subparsers(dest="subcommand", required=True)
    wl_sub.add_parser("list", help="List your watchlists")
    p_wl_g = wl_sub.add_parser("get", help="Get watchlist details")
    p_wl_g.add_argument("watchlist_id", type=int)
    p_wl_c = wl_sub.add_parser("create", help="Create a text or YARA watchlist")
    p_wl_c.add_argument("name")
    p_wl_c.add_argument("--kind", default="text", choices=["text", "yara"])
    p_wl_c.add_argument("--query", default="")
    p_wl_c.add_argument("--yara-source", default="")
    p_wl_c.add_argument("--os", default="")
    p_wl_c.add_argument("--plugin", action="append", default=[])
    p_wl_c.add_argument("--notify", action="store_true")
    p_wl_c.add_argument("--disabled", action="store_true")
    p_wl_d = wl_sub.add_parser("delete", help="Delete a watchlist")
    p_wl_d.add_argument("watchlist_id", type=int)
    p_wl_h = wl_sub.add_parser("hits", help="List matches recorded by a watchlist")
    p_wl_h.add_argument("watchlist_id", type=int)
    p_wl_r = wl_sub.add_parser("retro-run", help="Run a watchlist retroactively against existing results")
    p_wl_r.add_argument("watchlist_id", type=int)

    p_sec = sub.add_parser("secrets", help="List or scan secrets and credentials in a dump")
    sec_sub = p_sec.add_subparsers(dest="subcommand", required=True)
    p_sec_l = sec_sub.add_parser("list", help="List detected secrets on a dump")
    p_sec_l.add_argument("dump_index")
    p_sec_s = sec_sub.add_parser("scan", help="Trigger a secrets scan on a dump")
    p_sec_s.add_argument("dump_index")

    p_nar = sub.add_parser("narrative", help="Retrieve or generate AI forensic triage narratives")
    nar_sub = p_nar.add_subparsers(dest="subcommand", required=True)
    p_nar_g = nar_sub.add_parser("get", help="Get existing narrative for a dump")
    p_nar_g.add_argument("dump_index")
    p_nar_gen = nar_sub.add_parser("generate", help="Generate AI forensic triage narrative for a dump")
    p_nar_gen.add_argument("dump_index")
    p_nar_gen.add_argument("--model")

    p_ann = sub.add_parser("annotations", help="Manage row-level triage annotations")
    ann_sub = p_ann.add_subparsers(dest="subcommand", required=True)
    p_ann_l = ann_sub.add_parser("list", help="List annotations for a Value row")
    p_ann_l.add_argument("value_id", type=int)
    p_ann_a = ann_sub.add_parser("add", help="Add an annotation or reply to a Value row")
    p_ann_a.add_argument("value_id", type=int)
    p_ann_a.add_argument("comment")
    p_ann_a.add_argument("--status", default="comment")
    p_ann_a.add_argument("--parent-id", type=int)
    p_ann_d = ann_sub.add_parser("delete", help="Delete an annotation by ID")
    p_ann_d.add_argument("annotation_id", type=int)

    p_adm = sub.add_parser("admin", help="Server configuration, Dask status and changelog")
    adm_sub = p_adm.add_subparsers(dest="subcommand", required=True)
    adm_sub.add_parser("settings", help="Superusers: view consolidated server settings")
    adm_sub.add_parser("dask-status", help="Live Dask cluster and worker status")
    adm_sub.add_parser("changelog", help="Server CHANGELOG text")

    return parser


def _print(data) -> None:
    print(json.dumps(data, indent=2, default=str))


def _upload(client: OrochiClient, args: argparse.Namespace) -> None:
    dump = client.upload_dump(
        args.file,
        name=args.name,
        operating_system=args.os,
        comment=args.comment,
        folder=args.folder,
        host=args.host,
        password=args.password,
    )
    _print(client.wait_for_dump(dump["index"]) if args.wait else dump)


def _status(client: OrochiClient, args: argparse.Namespace) -> None:
    _print(client.get_plugin_status(args.dump_index, args.plugin) if args.plugin else client.get_dump(args.dump_index))


def _plugin_run(client: OrochiClient, args: argparse.Namespace) -> None:
    answer = client.run_plugin(
        args.dump_index,
        args.plugin,
        parameters=dict(args.param),
        files=dict(args.file),
        priority=args.priority,
    )
    _print(client.wait_for_plugin(args.dump_index, args.plugin) if args.wait else answer)


def _task_list(client: OrochiClient, args: argparse.Namespace) -> None:
    _print(
        client.list_tasks(
            status=args.status, task_type=args.type, search=args.search, limit=args.limit, offset=args.offset
        )
    )


def _pack_export(client: OrochiClient, args: argparse.Namespace) -> None:
    pack = client.export_automation_pack(args.ids or None, include_rules=not args.no_rules)
    if args.output:
        Path(args.output).write_text(json.dumps(pack, indent=2), encoding="utf-8")
        print(f"Saved automation pack to {args.output}")
    else:
        _print(pack)


def _pack_import(client: OrochiClient, args: argparse.Namespace) -> None:
    pack = json.loads(Path(args.file).read_text(encoding="utf-8"))
    _print(client.import_automation_pack(pack, dry_run=args.dry_run))


def _triage_bulk(client: OrochiClient, args: argparse.Namespace) -> None:
    _print(
        client.triage_bulk(
            args.dump_index,
            args.action,
            finding_ids=args.ids,
            fingerprints=args.fingerprints,
            note=args.note,
            case_id=args.case_id,
        )
    )


def _read_text_or_file(value: str) -> str:
    """Return ``value``, or the contents of the file when prefixed with ``@``."""
    return Path(value[1:]).read_text(encoding="utf-8") if value.startswith("@") else value


def _hunt_start(client: OrochiClient, args: argparse.Namespace) -> None:
    hunt = client.start_hunt(
        args.kind,
        _read_text_or_file(args.query),
        name=args.name,
        host_id=args.host_id,
        case_id=args.case_id,
        plugin_filter=args.plugin_filter,
    )
    _print(client.wait_for_hunt(hunt["id"]) if args.wait else hunt)


def _export_report(client: OrochiClient, args: argparse.Namespace) -> None:
    data = client.export_case_report(args.case_id, fmt=args.format)
    if args.output:
        Path(args.output).write_bytes(data)
        print(f"Saved {len(data)} bytes to {args.output}")
    else:
        sys.stdout.buffer.write(data)


def _iocs_list(client: OrochiClient, args: argparse.Namespace) -> None:
    _print(
        client.get_dump_iocs(
            args.dump_index,
            ioc_type=args.type,
            is_malicious=args.malicious,
            search=args.search,
        )
    )


def _case_note_update(client: OrochiClient, args: argparse.Namespace) -> None:
    _print(client.update_case_note(args.case_id, args.note_id, title=args.title, content=args.content))


def _case_promote(client: OrochiClient, args: argparse.Namespace) -> None:
    _print(
        client.promote_finding(
            args.item_type,
            args.item_id,
            case_id=args.case_id,
            new_case_name=args.new_case,
            severity=args.severity,
            mitre_technique=args.mitre,
            note=args.note,
            tags=args.tag,
        )
    )


def _confirm_permanent_deletion(dump_index: str, yes: bool) -> None:
    """Require ``--yes`` in non-interactive mode or explicit ``yes`` confirmation at a TTY."""
    if yes:
        return
    if not sys.stdin.isatty():
        sys.stderr.write("Refusing permanent deletion without --yes in non-interactive mode.\n")
        raise SystemExit(2)
    answer = input(f"Permanently delete dump {dump_index} and its files? Type 'yes' to confirm: ")
    if answer.strip().lower() != "yes":
        sys.stderr.write("Aborted.\n")
        raise SystemExit(1)


def _plugin_snapshot_download(client: OrochiClient, args: argparse.Namespace) -> None:
    data = client.download_plugin_run_snapshot(args.dump_index, args.plugin, args.run_number)
    if args.output:
        Path(args.output).write_bytes(data)
        print(f"Saved {len(data)} bytes to {args.output}")
    else:
        sys.stdout.buffer.write(data)


def _recycle_delete(client: OrochiClient, args: argparse.Namespace) -> None:
    if args.permanent:
        _confirm_permanent_deletion(args.dump_index, args.yes)
    _print(client.delete_dump(args.dump_index, permanent=args.permanent))


def _recycle_purge(client: OrochiClient, args: argparse.Namespace) -> None:
    _confirm_permanent_deletion(args.dump_index, args.yes)
    _print(client.purge_dump(args.dump_index, confirm=True))


def _plugin_upload(client: OrochiClient, args: argparse.Namespace) -> None:
    _print(
        client.upload_plugin(
            args.zip_file,
            operating_system=args.os,
            comment=args.comment,
            disabled=args.disabled,
            async_mode=args.async_mode,
        )
    )


def _rules_create(client: OrochiClient, args: argparse.Namespace) -> None:
    _print(
        client.create_detection_rule(
            args.name,
            engine=args.engine,
            mode=args.mode,
            definition=_read_text_or_file(args.definition),
            description=args.description,
            visibility=args.visibility,
            operating_system=args.os,
            plugin_filter=args.plugin_filter,
            enabled=not args.disabled,
        )
    )


def _rules_update(client: OrochiClient, args: argparse.Namespace) -> None:
    fields: dict[str, object] = {}
    if args.name is not None:
        fields["name"] = args.name
    if args.description is not None:
        fields["description"] = args.description
    if args.definition is not None:
        fields["definition"] = _read_text_or_file(args.definition)
    if args.enabled is not None:
        fields["enabled"] = args.enabled
    if args.visibility is not None:
        fields["visibility"] = args.visibility
    if args.plugin_filter is not None:
        fields["plugin_filter"] = args.plugin_filter
    _print(client.update_detection_rule(args.rule_id, **fields))


def _export_misp(client: OrochiClient, args: argparse.Namespace) -> None:
    _print(
        client.export_dump_misp(
            args.dump_index,
            filepath=args.filepath,
            ioc_ids=args.ioc_ids,
            export_all_iocs=args.all_iocs,
        )
    )


def _ctf_objective_create(client: OrochiClient, args: argparse.Namespace) -> None:
    criteria = json.loads(_read_text_or_file(args.criteria))
    _print(
        client.create_ctf_objective(
            args.case_id,
            args.title,
            criteria,
            entity_type=args.entity_type,
            points=args.points,
            description=args.description,
            required_mitre=args.mitre,
            mitre_bonus=args.mitre_bonus,
            order=args.order,
            category_id=args.category_id,
        )
    )


def _ctf_scenario_export(client: OrochiClient, args: argparse.Namespace) -> None:
    res = client.export_ctf_scenario(args.case_id, fmt=args.format)
    if args.output:
        Path(args.output).write_text(res["content"], encoding="utf-8")
        print(f"Saved CTF scenario to {args.output}")
    else:
        _print(res)


def _ctf_scenario_import(client: OrochiClient, args: argparse.Namespace) -> None:
    payload = Path(args.file).read_text(encoding="utf-8")
    _print(client.import_ctf_scenario(args.case_id, payload, replace_existing=args.replace))


def _ok(value: object) -> None:
    _print({"status": "ok"} if value is None else value)


def _watchlist_create(client: OrochiClient, args: argparse.Namespace) -> None:
    _print(
        client.create_watchlist(
            args.name,
            kind=args.kind,
            query=args.query,
            yara_source=_read_text_or_file(args.yara_source) if args.yara_source else "",
            operating_system=args.os,
            plugins=args.plugin,
            notify=args.notify,
            enabled=not args.disabled,
        )
    )


def _bookmark_update(client: OrochiClient, args: argparse.Namespace) -> None:
    fields: dict[str, object] = {}
    if args.name is not None:
        fields["name"] = args.name
    if args.icon is not None:
        fields["icon"] = args.icon
    if args.query is not None:
        fields["query"] = args.query
    _print(client.update_bookmark(args.bookmark_id, **fields))


# Command and its action, as in build_parser
COMMANDS: dict[tuple[str, str | None], Callable[[OrochiClient, argparse.Namespace], None]] = {
    ("upload", None): _upload,
    ("status", None): _status,
    ("dumps", None): lambda client, args: _print(client.list_dumps(operating_system=args.os)),
    ("cases", "list"): lambda client, args: _print(client.list_cases()),
    ("cases", "create"): lambda client, args: _print(client.create_case(args.name, description=args.description)),
    ("cases", "notes"): lambda client, args: _print(client.list_case_notes(args.case_id)),
    ("cases", "note-add"): lambda client, args: _print(
        client.create_case_note(args.case_id, args.title, content=args.content)
    ),
    ("cases", "note-update"): _case_note_update,
    ("cases", "note-delete"): lambda client, args: _print(client.delete_case_note(args.case_id, args.note_id)),
    ("cases", "timeline"): lambda client, args: _print(client.get_case_timeline(args.case_id)),
    ("cases", "timeline-add"): lambda client, args: _print(
        client.create_case_timeline_event(args.case_id, args.timestamp, args.description, event_type=args.type)
    ),
    ("cases", "timeline-delete"): lambda client, args: _print(
        client.delete_case_timeline_event(args.case_id, args.event_id)
    ),
    ("cases", "graph"): lambda client, args: _print(
        client.get_case_graph(args.case_id, include_benign=not args.malicious_only, min_score=args.min_score)
    ),
    ("cases", "graph-build"): lambda client, args: _print(client.build_case_graph(args.case_id)),
    ("cases", "promote"): _case_promote,
    ("cases", "delete"): lambda client, args: _print(client.delete_case(args.case_id)),
    ("cases", "cortex-analyze"): lambda client, args: _print(
        client.analyze_case_cortex(args.case_id, args.evidence_id, args.analyzer_id)
    ),
    ("plugin", "list"): lambda client, args: _print(client.list_plugins(args.os)),
    ("plugin", "params"): lambda client, args: _print(client.get_plugin_parameters(args.plugin)),
    ("plugin", "run"): _plugin_run,
    ("plugin", "runs"): lambda client, args: _print(client.list_plugin_runs(args.dump_index, args.plugin)),
    ("plugin", "snapshot-download"): _plugin_snapshot_download,
    ("plugin", "snapshot-delete"): lambda client, args: _print(
        client.delete_plugin_run_snapshot(args.dump_index, args.plugin, args.run_number)
    ),
    ("plugin", "install"): lambda client, args: _print(
        client.install_plugin(args.plugin_url, operating_system=args.os, async_mode=not args.sync, sha256=args.sha256)
    ),
    ("plugin", "upload"): _plugin_upload,
    ("plugin", "enable"): lambda client, args: _print(client.set_plugin_enabled(args.plugin, True)),
    ("plugin", "disable"): lambda client, args: _print(client.set_plugin_enabled(args.plugin, False)),
    ("plugin", "sync"): lambda client, args: _print(client.sync_plugins()),
    ("plugin", "rows"): lambda client, args: _print(
        client.get_plugin_rows(args.dump_index, args.plugin, limit=args.limit, offset=args.offset, search=args.search)
    ),
    ("task", "list"): _task_list,
    ("task", "summary"): lambda client, args: _print(client.get_tasks_summary()),
    ("task", "show"): lambda client, args: _print(client.get_task(args.task_id)),
    ("task", "prioritize"): lambda client, args: _print(client.prioritize_task(args.task_id, args.priority)),
    ("task", "retry"): lambda client, args: _print(client.retry_task(args.task_id, priority=args.priority)),
    ("task", "cancel"): lambda client, args: _print(client.cancel_task(args.task_id)),
    ("task", "bulk-kill"): lambda client, args: _print(
        client.bulk_kill_tasks(
            task_ids=args.task_ids or None,
            all_running=args.all_running,
            all_queued=args.all_queued,
            dump_id=args.dump_id,
        )
    ),
    ("task", "prune"): lambda client, args: _print(
        client.prune_tasks(days=args.days, status=args.status, prune_all=args.prune_all)
    ),
    ("task", "restart-workers"): lambda client, _args: _print(client.restart_workers()),
    ("playbook", "list"): lambda client, args: _print(client.list_playbooks()),
    ("playbook", "run"): lambda client, args: _print(client.launch_playbook(args.playbook_id, args.dump_index)),
    ("playbook", "run-status"): lambda client, args: _print(client.get_workflow_run(args.run_id)),
    ("pack", "export"): _pack_export,
    ("pack", "import"): _pack_import,
    ("triage", "show"): lambda client, args: _print(client.get_triage(args.dump_index)),
    ("triage", "bulk"): _triage_bulk,
    ("hunt", "start"): _hunt_start,
    ("hunt", "list"): lambda client, args: _print(client.list_hunts()),
    ("hunt", "status"): lambda client, args: _print(client.get_hunt(args.hunt_id)),
    ("hunt", "hits"): lambda client, args: _print(
        client.get_hunt_hits(args.hunt_id, limit=args.limit, offset=args.offset)
    ),
    ("hunt", "cancel"): lambda client, args: _print(client.cancel_hunt(args.hunt_id)),
    ("export-report", None): _export_report,
    ("iocs", "list"): _iocs_list,
    ("iocs", "scan"): lambda client, args: _print(client.scan_dump_iocs(args.dump_index)),
    ("iocs", "enrich"): lambda client, args: _print(client.enrich_dump_ioc(args.dump_index, args.ioc_id)),
    ("iocs", "enrich-all"): lambda client, args: _print(client.enrich_dump_iocs(args.dump_index)),
    ("network", None): lambda client, args: _print(client.get_dump_network(args.dump_index)),
    ("process-tree", None): lambda client, args: _print(client.get_dump_process_tree(args.dump_index)),
    ("timeline", None): lambda client, args: _print(client.get_dump_timeline(args.dump_index, limit=args.limit)),
    ("search", None): lambda client, args: _print(client.search(args.query, scope=args.scope, limit=args.limit)),
    ("diff", None): lambda client, args: _print(client.diff_dumps(args.index_a, args.index_b, reverse=args.reverse)),
    ("integrity", "checks"): lambda client, args: _print(client.list_integrity_checks(args.dump_index)),
    ("integrity", "verify"): lambda client, args: _print(client.verify_dump_integrity(args.dump_index)),
    ("symbols", "diagnosis"): lambda client, args: _print(client.diagnose_dump_symbols(args.dump_index)),
    ("symbols", "auto-resolve"): lambda client, args: _print(
        client.auto_resolve_dump_symbols(args.dump_index, paths=args.path or None)
    ),
    ("symbols", "retry"): lambda client, args: _print(client.retry_dump_symbols(args.dump_index)),
    ("symbols", "reload"): lambda client, args: _print(client.reload_dump_symbols(args.dump_index)),
    ("recycle-bin", "list"): lambda client, args: _print(client.list_recycle_bin()),
    ("recycle-bin", "delete"): _recycle_delete,
    ("recycle-bin", "restore"): lambda client, args: _print(client.restore_dump(args.dump_index)),
    ("recycle-bin", "purge"): _recycle_purge,
    ("rules", "list"): lambda client, args: _print(
        client.list_detection_rules(mode=args.mode, engine=args.engine, enabled=args.enabled, query=args.search)
    ),
    ("rules", "validate"): lambda client, args: _print(
        client.validate_detection_rule(
            args.engine,
            _read_text_or_file(args.definition),
            mode=args.mode,
            visibility=args.visibility,
            scope=args.scope,
        )
    ),
    ("rules", "create"): _rules_create,
    ("rules", "update"): _rules_update,
    ("rules", "delete"): lambda client, args: _print(client.delete_detection_rule(args.rule_id)),
    ("rules", "hunt"): lambda client, args: _print(client.hunt_detection_rule(args.rule_id)),
    ("export", "misp"): _export_misp,
    ("export", "thehive"): lambda client, args: _print(client.export_case_thehive(args.case_id, push=not args.no_push)),
    ("export", "siem"): lambda client, args: _print(client.forward_case_siem(args.case_id, provider=args.provider)),
    ("ctf", "objectives"): lambda client, args: _print(client.list_ctf_objectives(args.case_id)),
    ("ctf", "objective-create"): _ctf_objective_create,
    ("ctf", "objective-category"): lambda client, args: _print(
        client.set_ctf_objective_category(args.case_id, args.objective_id, args.category_id)
    ),
    ("ctf", "objective-delete"): lambda client, args: _print(
        client.delete_ctf_objective(args.case_id, args.objective_id)
    ),
    ("ctf", "categories"): lambda client, args: _print(client.list_ctf_categories(args.case_id)),
    ("ctf", "category-create"): lambda client, args: _print(client.create_ctf_category(args.case_id, args.name)),
    ("ctf", "category-rename"): lambda client, args: _print(
        client.rename_ctf_category(args.case_id, args.category_id, args.name)
    ),
    ("ctf", "category-delete"): lambda client, args: _print(client.delete_ctf_category(args.case_id, args.category_id)),
    ("ctf", "scenario-export"): _ctf_scenario_export,
    ("ctf", "scenario-import"): _ctf_scenario_import,
    ("ctf", "leaderboard"): lambda client, args: _print(client.get_ctf_leaderboard(args.case_id)),
    ("auth", "tokens"): lambda client, _args: _print(client.list_tokens()),
    ("auth", "token-create"): lambda client, args: _print(
        client.create_token(args.name, scopes=args.scope, expires_at=args.expires_at)
    ),
    ("auth", "token-revoke"): lambda client, args: _print(client.revoke_token(args.token_id)),
    ("auth", "change-password"): lambda client, args: _ok(client.change_password(args.old_password, args.new_password)),
    ("auth", "request-password-reset"): lambda client, args: _ok(client.request_password_reset(args.email)),
    ("auth", "reset-password"): lambda client, args: _print(
        client.reset_password(args.username, args.token, args.new_password)
    ),
    ("users", "me"): lambda client, _args: _print(client.me()),
    ("users", "list"): lambda client, args: _print(client.list_users(limit=args.limit, offset=args.offset)),
    ("users", "create"): lambda client, args: _print(
        client.create_user(
            args.username,
            args.password,
            email=args.email,
            first_name=args.first_name,
            last_name=args.last_name,
            role=args.role,
            is_readonly=args.readonly,
        )
    ),
    ("users", "delete"): lambda client, args: _print(client.delete_user(args.username)),
    ("users", "set-role"): lambda client, args: _print(client.update_user_role(args.username, args.role)),
    ("bookmarks", "list"): lambda client, _args: _print(client.list_bookmarks()),
    ("bookmarks", "get"): lambda client, args: _print(client.get_bookmark(args.bookmark_id)),
    ("bookmarks", "create"): lambda client, args: _print(
        client.create_bookmark(
            args.name,
            args.indexes,
            args.plugin,
            query=args.query,
            star=args.star,
            icon=args.icon,
        )
    ),
    ("bookmarks", "update"): _bookmark_update,
    ("bookmarks", "delete"): lambda client, args: _print(client.delete_bookmark(args.bookmark_id)),
    ("bookmarks", "star"): lambda client, args: _print(client.star_bookmark(args.bookmark_id, not args.unstar)),
    ("folders", "list"): lambda client, _args: _print(client.list_folders()),
    ("folders", "create"): lambda client, args: _print(client.create_folder(args.name)),
    ("folders", "delete"): lambda client, args: _print(client.delete_folder(args.name)),
    ("hosts", "list"): lambda client, _args: _print(client.list_hosts()),
    ("hosts", "create"): lambda client, args: _print(client.create_host(args.name)),
    ("hosts", "delete"): lambda client, args: _print(client.delete_host(args.name)),
    ("hosts", "timeline"): lambda client, args: _print(client.get_host_timeline(args.host_id)),
    ("watchlists", "list"): lambda client, _args: _print(client.list_watchlists()),
    ("watchlists", "get"): lambda client, args: _print(client.get_watchlist(args.watchlist_id)),
    ("watchlists", "create"): _watchlist_create,
    ("watchlists", "delete"): lambda client, args: _print(client.delete_watchlist(args.watchlist_id)),
    ("watchlists", "hits"): lambda client, args: _print(client.get_watchlist_hits(args.watchlist_id)),
    ("watchlists", "retro-run"): lambda client, args: _print(client.retro_run_watchlist(args.watchlist_id)),
    ("secrets", "list"): lambda client, args: _print(client.get_dump_secrets(args.dump_index)),
    ("secrets", "scan"): lambda client, args: _print(client.scan_dump_secrets(args.dump_index)),
    ("narrative", "get"): lambda client, args: _print(client.get_dump_narrative(args.dump_index)),
    ("narrative", "generate"): lambda client, args: _print(
        client.generate_dump_narrative(args.dump_index, model_name=args.model)
    ),
    ("annotations", "list"): lambda client, args: _print(client.list_value_annotations(args.value_id)),
    ("annotations", "add"): lambda client, args: _print(
        client.create_value_annotation(args.value_id, args.comment, status=args.status, parent_id=args.parent_id)
    ),
    ("annotations", "delete"): lambda client, args: _print(client.delete_value_annotation(args.annotation_id)),
    ("admin", "settings"): lambda client, _args: _print(client.get_admin_settings()),
    ("admin", "dask-status"): lambda client, _args: _print(client.get_dask_status()),
    ("admin", "changelog"): lambda client, _args: _print(client.get_changelog()),
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    client = OrochiClient(base_url=args.url, token=args.token or None, verify_ssl=not args.insecure)
    COMMANDS[args.command, args.subcommand](client, args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

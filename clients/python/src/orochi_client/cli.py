"""Command-line interface for Orochi (orochi-cli, Issue #1574)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .client import OrochiClient


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="orochi-cli", description="Orochi Memory Forensics CLI")
    parser.add_argument("--url", default=os.environ.get("OROCHI_URL", "http://localhost:8000"), help="Orochi base URL")
    parser.add_argument("--token", default=os.environ.get("OROCHI_TOKEN", ""), help="Orochi Bearer API token")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification")

    sub = parser.add_subparsers(dest="command", required=True)

    p_up = sub.add_parser("upload", help="Upload a memory dump")
    p_up.add_argument("file", help="Path to memory dump file")
    p_up.add_argument("--name", required=True, help="Dump name")
    p_up.add_argument("--os", default="Windows", choices=["Windows", "Linux", "Mac"], help="Operating system")

    p_st = sub.add_parser("status", help="Inspect dump or plugin status")
    p_st.add_argument("dump_index", help="Dump UUID index")
    p_st.add_argument("--plugin", help="Specific plugin name to poll")

    p_pb = sub.add_parser("playbook", help="List or run auto-triage playbooks")
    pb_sub = p_pb.add_subparsers(dest="pb_action", required=True)
    pb_sub.add_parser("list", help="List playbooks")
    p_pb_run = pb_sub.add_parser("run", help="Launch a playbook on a dump")
    p_pb_run.add_argument("playbook_id", help="Playbook ID")
    p_pb_run.add_argument("dump_index", help="Dump UUID index")
    p_pb_wf = pb_sub.add_parser("run-status", help="State of a workflow run (per-block outcome)")
    p_pb_wf.add_argument("run_id", type=int, help="Workflow run id (workflow_run.id in the playbook status)")

    p_pack = sub.add_parser("pack", help="Export or import an automation pack")
    pack_sub = p_pack.add_subparsers(dest="pack_action", required=True)
    p_pack_exp = pack_sub.add_parser("export", help="Export playbooks, watchlists (and rules for admins)")
    p_pack_exp.add_argument("--ids", nargs="*", help="Only these playbook ids")
    p_pack_exp.add_argument("--no-rules", action="store_true", help="Leave hunting and suppression rules out")
    p_pack_exp.add_argument("-o", "--output", help="Output file (prints to stdout if omitted)")
    p_pack_imp = pack_sub.add_parser("import", help="Import an automation pack JSON file")
    p_pack_imp.add_argument("file", help="Pack JSON file")
    p_pack_imp.add_argument("--dry-run", action="store_true", help="Validate only, save nothing")

    p_tr = sub.add_parser("triage", help="Show a triage report or act on findings")
    tr_sub = p_tr.add_subparsers(dest="triage_action", required=True)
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
    hu_sub = p_hu.add_subparsers(dest="hunt_action", required=True)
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

    return parser


def _print(data) -> None:
    print(json.dumps(data, indent=2, default=str))


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    client = OrochiClient(base_url=args.url, token=args.token or None, verify_ssl=not args.insecure)

    if args.command == "upload":
        res = client.upload_dump(args.file, name=args.name, operating_system=args.os)
        print(json.dumps(res, indent=2))
    elif args.command == "status":
        res = (
            client.get_plugin_status(args.dump_index, args.plugin) if args.plugin else client.get_dump(args.dump_index)
        )
        print(json.dumps(res, indent=2))
    elif args.command == "playbook":
        if args.pb_action == "list":
            _print(client.list_playbooks())
        elif args.pb_action == "run-status":
            _print(client.get_workflow_run(args.run_id))
        else:
            _print(client.launch_playbook(args.playbook_id, args.dump_index))
    elif args.command == "pack":
        if args.pack_action == "export":
            pack = client.export_automation_pack(args.ids or None, include_rules=not args.no_rules)
            if args.output:
                Path(args.output).write_text(json.dumps(pack, indent=2), encoding="utf-8")
                print(f"Saved automation pack to {args.output}")
            else:
                _print(pack)
        else:
            pack = json.loads(Path(args.file).read_text(encoding="utf-8"))
            _print(client.import_automation_pack(pack, dry_run=args.dry_run))
    elif args.command == "triage":
        if args.triage_action == "show":
            _print(client.get_triage(args.dump_index))
        else:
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
    elif args.command == "hunt":
        if args.hunt_action == "start":
            query = Path(args.query[1:]).read_text(encoding="utf-8") if args.query.startswith("@") else args.query
            hunt = client.start_hunt(
                args.kind,
                query,
                name=args.name,
                host_id=args.host_id,
                case_id=args.case_id,
                plugin_filter=args.plugin_filter,
            )
            _print(client.wait_for_hunt(hunt["id"]) if args.wait else hunt)
        elif args.hunt_action == "list":
            _print(client.list_hunts())
        elif args.hunt_action == "status":
            _print(client.get_hunt(args.hunt_id))
        elif args.hunt_action == "hits":
            _print(client.get_hunt_hits(args.hunt_id, limit=args.limit, offset=args.offset))
        else:
            _print(client.cancel_hunt(args.hunt_id))
    elif args.command == "export-report":
        data = client.export_case_report(args.case_id, fmt=args.format)
        if args.output:
            Path(args.output).write_bytes(data)
            print(f"Saved {len(data)} bytes to {args.output}")
        else:
            sys.stdout.buffer.write(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

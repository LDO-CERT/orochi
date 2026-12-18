# Orochi Python Client & CLI (`orochi-client`)

Official Python SDK and CLI for automating memory dump uploads, playbook execution, progress polling, and report/IOC exports against Orochi.

## Build & Install with `uv`

```bash
cd clients/python
uv build
uv pip install .
```

## Quick Start (Python)

```python
from orochi_client import OrochiClient

client = OrochiClient(base_url="https://orochi.local", token="oro_...")
dump = client.upload_dump("memory.raw", name="Workstation-01", operating_system="Windows")
client.launch_playbook("win_malware_quick", dump["index"])
status = client.wait_for_plugin(dump["index"], "windows.pslist.PsList", timeout=600)
report_md = client.export_case_report(case_id=1, fmt="markdown")
```

## Quick Start (CLI)

```bash
export OROCHI_URL="https://orochi.local"
export OROCHI_TOKEN="oro_..."

orochi-cli upload memory.raw --name Workstation-01 --os Windows
orochi-cli playbook run win_malware_quick <dump_index>
orochi-cli status <dump_index> --plugin windows.pslist.PsList
orochi-cli export-report 1 --format markdown -o report.md
```

## Investigation results, case work, evidence, admin and exports (0.4.0)

See also the end-to-end walkthrough in [examples/orochi_client.ipynb](../../examples/orochi_client.ipynb).

```python
# IOCs: extract, filter and enrich with configured threat intel services
iocs = client.scan_dump_iocs(dump["index"])
malicious = client.get_dump_iocs(dump["index"], ioc_type="ip", is_malicious=True)
client.enrich_dump_ioc(dump["index"], malicious["iocs"][0]["id"])
client.enrich_dump_iocs(dump["index"])

# Network, process tree, super-timeline, global search and dump diff
net = client.get_dump_network(dump["index"])
tree = client.get_dump_process_tree(dump["index"])
tl = client.get_dump_timeline(dump["index"], limit=1000)
hits = client.search("powershell", scope="results", limit=20)
diff = client.diff_dumps(dump_t1["index"], dump_t2["index"])

# Case work: notes, timeline events, forensic graph and promoted findings
note = client.create_case_note(case["id"], "Initial triage", "Confirmed C2 beacon")
client.update_case_note(case["id"], note["id"], content="Confirmed C2 beacon to 93.184.216.34")
client.create_case_timeline_event(case["id"], "2026-12-10T10:00:00Z", "Beacon started", event_type="C2")
client.promote_finding("triage", finding_id, case_id=case["id"], severity="High", mitre_technique="T1071")
graph = client.build_case_graph(case["id"])
mal_graph = client.get_case_graph(case["id"], include_benign=False)

# Evidence custody, run history, symbols and recycle bin
checks = client.list_integrity_checks(dump["index"])
client.verify_dump_integrity(dump["index"])
runs = client.list_plugin_runs(dump["index"], "windows.pslist.PsList")
rows = client.get_plugin_rows(dump["index"], "windows.pslist.PsList", limit=50, offset=0)
snap_gz = client.download_plugin_run_snapshot(dump["index"], "windows.pslist.PsList", runs[0]["number"])
client.diagnose_dump_symbols(dump["index"])
client.retry_dump_symbols(dump["index"])

# Soft delete, restore, and explicit permanent purge
client.delete_dump(dump["index"])
client.list_recycle_bin()
client.restore_dump(dump["index"])
# Permanent deletion must be explicit:
# client.purge_dump(dump["index"], confirm=True)
# client.delete_dump(dump["index"], permanent=True)

# Detection rules, plugin administration and external exports
client.validate_detection_rule("text", "powershell -enc")
rule = client.create_detection_rule("PS Watch", engine="text", mode="watch", definition="powershell -enc")
client.hunt_detection_rule(rule["id"])
client.set_plugin_enabled("windows.pslist.PsList", True)
client.export_dump_misp(dump["index"], export_all_iocs=True)
client.export_case_thehive(case["id"], push=False)
client.forward_case_siem(case["id"])

# CTF exercises: categories, objectives, scenario import/export and leaderboard
cat = client.create_ctf_category(case["id"], "Processes")
obj = client.create_ctf_objective(case["id"], "Find C2", {"ImageFileName": "beacon.exe"}, category_id=cat["id"])
scenario = client.export_ctf_scenario(case["id"], fmt="yaml")
client.get_ctf_leaderboard(case["id"])
```

Other helpers: `list_case_notes`, `delete_case_note`, `get_case_timeline`, `delete_case_timeline_event`, `delete_case`, `analyze_case_cortex`, `delete_plugin_run_snapshot`, `auto_resolve_dump_symbols`, `reload_dump_symbols`, `list_value_annotations`, `create_value_annotation`, `delete_value_annotation`, `get_dump_secrets`, `scan_dump_secrets`, `get_dump_narrative`, `generate_dump_narrative`, `submit_dump_sandbox`, `list_detection_rules`, `update_detection_rule`, `delete_detection_rule`, `install_plugin`, `upload_plugin`, `sync_plugins`, `list_ctf_objectives`, `set_ctf_objective_category`, `delete_ctf_objective`, `list_ctf_categories`, `rename_ctf_category`, `delete_ctf_category`, `import_ctf_scenario`.

### Auth, Users, Bookmarks, Folders, Watchlists & Cluster Ops

```python
# Session authentication, password management & personal API tokens
client.login("analyst", "password")
me = client.me()
tok = client.create_token("automation", scopes=["read", "write"])
client.list_tokens()
client.revoke_token(tok["id"])
client.change_password("old", "new")
client.logout()

# Users & roles (superusers)
users = client.list_users(limit=50, offset=0)
client.create_user("alice", "S3cretPass!", email="alice@example.org", role="Analyst")
client.update_user_role("alice", "Reviewer")
client.delete_user("alice")

# Bookmarks, folders, hosts, watchlists & cluster ops
folder = client.create_folder("IR-2026")
host = client.create_host("ws-finance-01")
bm = client.create_bookmark("lsass-view", [dump["index"]], "windows.pslist.PsList", query="lsass")
client.star_bookmark(bm["id"], True)
client.update_watchlist(wl["id"], wl["name"], kind="text", query="mimikatz")
client.retro_run_watchlist(wl["id"])
client.get_admin_settings()
client.get_dask_status()
client.prune_tasks(days=14)
```

```bash
orochi-cli auth token-create automation --scope read --scope write
orochi-cli auth tokens
orochi-cli users me
orochi-cli users create alice --password "S3cretPass!" --role Analyst
orochi-cli bookmarks create lsass-view --indexes <dump_index> --plugin windows.pslist.PsList
orochi-cli folders create IR-2026
orochi-cli hosts create ws-finance-01
orochi-cli watchlists retro-run 1
orochi-cli secrets scan <dump_index>
orochi-cli narrative generate <dump_index>
orochi-cli annotations add 42 "Verified C2 process" --status verified_threat
orochi-cli admin dask-status
```

```bash
orochi-cli iocs scan <dump_index>
orochi-cli iocs list <dump_index> --type ip --malicious
orochi-cli iocs enrich <dump_index> 12
orochi-cli iocs enrich-all <dump_index>
orochi-cli network <dump_index>
orochi-cli process-tree <dump_index>
orochi-cli timeline <dump_index> --limit 1000
orochi-cli search "powershell" --scope results --limit 20
orochi-cli diff <index_a> <index_b>
orochi-cli cases notes 1
orochi-cli cases note-add 1 "Initial triage" --content "Confirmed C2 beacon"
orochi-cli cases timeline-add 1 2026-12-10T10:00:00Z "Beacon started" --type C2
orochi-cli cases promote triage 42 --case-id 1 --severity High --mitre T1071
orochi-cli cases graph-build 1
orochi-cli cases graph 1 --malicious-only
orochi-cli integrity checks <dump_index>
orochi-cli integrity verify <dump_index>
orochi-cli plugin runs <dump_index> windows.pslist.PsList
orochi-cli plugin rows <dump_index> windows.pslist.PsList --limit 50 --offset 0
orochi-cli plugin snapshot-download <dump_index> windows.pslist.PsList 1 -o run1.jsonl.gz
orochi-cli plugin enable windows.pslist.PsList
orochi-cli plugin sync
orochi-cli symbols diagnosis <dump_index>
orochi-cli symbols auto-resolve <dump_index>
orochi-cli symbols retry <dump_index>
orochi-cli recycle-bin list
orochi-cli recycle-bin delete <dump_index>
orochi-cli recycle-bin restore <dump_index>
orochi-cli recycle-bin purge <dump_index> --yes
orochi-cli rules validate text "powershell -enc"
orochi-cli rules create "PS Watch" "powershell -enc"
orochi-cli rules hunt 1
orochi-cli export misp <dump_index> --all-iocs
orochi-cli export thehive 1 --no-push
orochi-cli export siem 1
orochi-cli ctf categories 1
orochi-cli ctf objectives 1
orochi-cli ctf scenario-export 1 -o scenario.yaml
orochi-cli ctf leaderboard 1
```

## Dumps, cases, plugins and the task queue (0.3.0)

```python
# Upload into a folder, linked to a host; the password opens an encrypted archive
dump = client.upload_dump("memory.zip", name="WS-02", folder="IR-7", host="ws-02", password="...")
client.wait_for_dump(dump["index"])                          # until the dump is processed

client.list_dumps(operating_system="Windows")
client.list_dumps(limit=100, offset=100)                     # one page; without limit, all of them
case = client.create_case("IR-7", description="Phishing")    # returns yours if the name is taken
client.list_cases()

# One plugin, with its parameters
client.get_plugin_parameters("windows.pslist.PsList")
client.run_plugin(dump["index"], "windows.pslist.PsList", parameters={"pid": [4, 8]}, priority=20)
client.run_plugin(dump["index"], "yarascan.YaraScan", files={"yara_file": "rules.yar"})
client.wait_for_plugin(dump["index"], "windows.pslist.PsList")

# Task queue
queue = client.list_tasks(status="Queued", task_type="plugin")["tasks"]
client.prioritize_task(queue[0]["task_id"], 50)
client.cancel_task(queue[-1]["task_id"])
```

Uploads are read from disk while they are sent, so an image can be larger than the RAM.

Other helpers: `list_folders`, `list_plugins`, `get_tasks_summary`, `get_task`, `retry_task`. Running a plugin again replaces its rows. The server caps the priority of users who are not administrators (`PLUGIN_MAX_USER_PRIORITY`), and Read-only users cannot change the queue.

```bash
export OROCHI_DUMP_PASSWORD="..."      # instead of --password, which shows in the process list
orochi-cli upload memory.zip --name WS-02 --folder IR-7 --host ws-02 --wait
orochi-cli dumps --os Windows
orochi-cli cases create IR-7 --description "Phishing"
orochi-cli plugin params windows.pslist.PsList
orochi-cli plugin run <dump_index> windows.pslist.PsList --param pid=4,8 --priority 20 --wait
orochi-cli plugin run <dump_index> yarascan.YaraScan --file yara_file=rules.yar
orochi-cli task list --status Queued
orochi-cli task prioritize result_12 --priority 50
orochi-cli task cancel result_12
```

## Triage, Retro-Hunt and automation (0.2.0, Orochi 2.8.3)

```python
# Triage: findings keep their id and fingerprint across re-evaluations
report = client.get_triage(dump["index"])
noisy = [f["id"] for f in report["findings"] if f["rule_id"] == "PROC_X"]
client.triage_bulk(dump["index"], "false_positive", finding_ids=noisy, note="lab tool")
client.triage_bulk(dump["index"], "promote", finding_ids=[report["findings"][0]["id"]], case_id=1)
rules = client.list_suppressions(state="active")
client.update_suppression(rules[0]["id"], "revoke")

# Retro-hunt over every dump you can see (text, yara or sigma)
hunt = client.start_hunt("text", "powershell -enc", name="encoded PS")
hunt = client.wait_for_hunt(hunt["id"])
hits = client.get_hunt_hits(hunt["id"], limit=100)          # hunt["truncated"] says if the hit cap was reached

# Workflow playbooks: per-block state of the latest run
status = client.get_playbook_status("win_injection_followup", dump["index"])
run = client.get_workflow_run(status["workflow_run"]["id"])  # run["nodes"]["scan"]["state"] == "waiting"

# Automation packs between instances
pack = client.export_automation_pack()
other.import_automation_pack(pack, dry_run=True)

# TLP / PAP marking
client.update_dump(dump["index"], tlp="amber", pap="green")
client.update_case(1, tlp="red")
```

Other helpers: `evaluate_triage`, `set_triage_disposition`, `list_hunts`, `cancel_hunt`, `list_watchlists`, `create_watchlist`, `get_watchlist_hits`, `list_hosts`, `get_host_timeline`, `create_service_account` (superusers; the token is returned once).

```bash
orochi-cli triage show <dump_index>
orochi-cli triage bulk <dump_index> false_positive --ids 12 13 --note "lab tool"
orochi-cli triage bulk <dump_index> promote --ids 12 --case-id 1
orochi-cli hunt start "powershell -enc" --wait
orochi-cli hunt start @rule.yar --kind yara --name "beacon"
orochi-cli hunt hits 7 --limit 50
orochi-cli playbook run-status 42
orochi-cli pack export -o team-pack.json
orochi-cli pack import team-pack.json --dry-run
```

Blocked exports (TLP levels in `OROCHI_TLP_BLOCK_EXTERNAL`) and other API errors raise `OrochiAPIError` with the HTTP status and the server message.

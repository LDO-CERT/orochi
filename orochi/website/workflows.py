"""Workflow playbooks: a graph of blocks run on a dump as its plugins finish (audit B3).

A workflow is stored in a normalised format, independent of the editor::

    {"version": 1,
     "nodes": [{"id": "n1", "type": "start"},
               {"id": "n2", "type": "run_plugins", "config": {"plugins": ["windows.malfind.Malfind"]}},
               {"id": "n3", "type": "has_result", "config": {"plugin": "windows.malfind.Malfind", "min_rows": 1}}],
     "edges": [{"from": "n1", "port": "out", "to": "n2"}, {"from": "n2", "port": "out", "to": "n3"}]}

Condition blocks (``has_result``, ``filter``, ``if``) have the ports ``yes`` and ``no``; the others ``out``.
A ``run_plugins`` block launches its plugins and continues when all of them reach a final status; a condition on
a plugin that is still running waits for it. Progress is kept on a :class:`PlaybookRun`, advanced by
:func:`advance_runs_for_result` when a plugin result finishes.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from django.db import transaction
from django.urls import reverse
from django.utils import timezone

from orochi.website.defaults import RESULT_STATUS_RUNNING, RESULT_STATUS_SUCCESS
from orochi.website.models import Dump, PlaybookRun, Plugin, Result, Value

logger = logging.getLogger(__name__)

MAX_NODES = 40
MAX_STEPS = 100
MAX_FILTER_ROWS = 1000
MAX_PASSED_VALUES = 20

CONDITION_TYPES = {"has_result", "filter", "if"}
ACTION_TYPES = {"run_plugins", "triage", "enrich_iocs", "notify"}
NODE_TYPES = {"start"} | CONDITION_TYPES | ACTION_TYPES
FILTER_OPERATORS = ("equals", "not_equals", "contains", "regex", "gt", "lt")
IF_METRICS = ("risk_score", "triage_high_critical", "malicious_iocs", "os")
IF_OPERATORS = ("gte", "gt", "lte", "lt", "eq", "neq")
_FIELD_RE = re.compile(r"^[A-Za-z0-9_ .\-()]{1,100}$")

# Which blocks the editor offers, with their ports, for the UI and the API documentation
BLOCKS: dict[str, dict[str, Any]] = {
    "start": {"label": "Start", "ports": ["out"], "inputs": 0},
    "run_plugins": {"label": "Run plugins", "ports": ["out"], "inputs": 1},
    "has_result": {"label": "Has result", "ports": ["yes", "no"], "inputs": 1},
    "filter": {"label": "Filter rows", "ports": ["yes", "no"], "inputs": 1},
    "if": {"label": "If", "ports": ["yes", "no"], "inputs": 1},
    "triage": {"label": "Run triage", "ports": ["out"], "inputs": 1},
    "enrich_iocs": {"label": "Enrich IOCs", "ports": ["out"], "inputs": 1},
    "notify": {"label": "Notify", "ports": ["out"], "inputs": 1},
}


# ---------------------------------------------------------------------------------------------------------------
# Plugins
# ---------------------------------------------------------------------------------------------------------------


def resolve_plugin(operating_system: str, name: str) -> Plugin | None:
    """Installed plugin for the OS by full name, else by short name (same rules as the playbook plugin lists)."""
    name = str(name or "").strip()
    if not name:
        return None
    plugin = Plugin.objects.filter(operating_system=operating_system, name=name).first()
    if plugin:
        return plugin
    short = name.split(".")[-1].lower()
    return (
        Plugin.objects.filter(operating_system=operating_system, name__iendswith=f".{short}").first()
        or Plugin.objects.filter(operating_system=operating_system, name__icontains=short).first()
    )


def workflow_plugin_names(graph: dict[str, Any]) -> list[str]:
    """Plugin names referenced by the blocks of a workflow, in order, without duplicates."""
    names: list[str] = []
    for node in graph.get("nodes", []):
        cfg = node.get("config") or {}
        for name in list(cfg.get("plugins") or []) + ([cfg["plugin"]] if cfg.get("plugin") else []):
            if name not in names:
                names.append(name)
    return names


# ---------------------------------------------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------------------------------------------


def _ports(node_type: str) -> list[str]:
    return BLOCKS.get(node_type, {}).get("ports", [])


def validate_workflow(graph: Any, operating_system: str) -> list[str]:
    """Readable errors that make the workflow unusable; an empty list means it can be saved and run."""
    if not isinstance(graph, dict):
        return ["The workflow must be an object with nodes and edges."]
    nodes = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes, list) or not isinstance(edges, list):
        return ["The workflow must have a list of nodes and a list of edges."]
    errors: list[str] = []
    if len(nodes) > MAX_NODES:
        errors.append(f"A workflow has at most {MAX_NODES} blocks.")

    by_id: dict[str, dict] = {}
    for node in nodes:
        if not isinstance(node, dict) or not node.get("id"):
            errors.append("Every block needs an id.")
            continue
        node_id = str(node["id"])
        if node_id in by_id:
            errors.append(f"Block id '{node_id}' is used twice.")
        by_id[node_id] = node
        errors.extend(_validate_node(node_id, node, operating_system))

    starts = [n for n in by_id.values() if n.get("type") == "start"]
    if len(starts) != 1:
        errors.append("A workflow needs exactly one Start block.")

    succ: dict[str, list[str]] = {nid: [] for nid in by_id}
    for edge in edges:
        if not isinstance(edge, dict):
            errors.append("Every connection must be an object.")
            continue
        src, dst, port = str(edge.get("from", "")), str(edge.get("to", "")), edge.get("port", "out")
        if src not in by_id or dst not in by_id:
            errors.append(f"Connection {src or '?'} -> {dst or '?'} refers to a missing block.")
            continue
        if port not in _ports(by_id[src].get("type")):
            errors.append(f"Block '{src}' has no '{port}' output.")
        if by_id[dst].get("type") == "start":
            errors.append("Nothing can connect into the Start block.")
        succ[src].append(dst)

    if _has_cycle(succ):
        errors.append("The workflow has a loop: connections must not lead back to an earlier block.")
    return errors


def _validate_node(node_id: str, node: dict, operating_system: str) -> list[str]:
    node_type = node.get("type")
    cfg = node.get("config") or {}
    label = f"Block '{node_id}' ({BLOCKS.get(node_type, {}).get('label', node_type)})"
    if node_type not in NODE_TYPES:
        return [f"Block '{node_id}' has an unknown type '{node_type}'."]
    errors = []
    if node_type == "run_plugins":
        plugins = cfg.get("plugins") or []
        if not plugins:
            errors.append(f"{label}: choose at least one plugin.")
        errors.extend(
            f"{label}: plugin '{p}' is not installed for {operating_system}."
            for p in plugins
            if not resolve_plugin(operating_system, p)
        )
        if cfg.get("params") is not None and not isinstance(cfg.get("params"), dict):
            errors.append(f"{label}: parameters must be an object.")
        if cfg.get("param_from") and not _FIELD_RE.match(str(cfg["param_from"])):
            errors.append(f"{label}: invalid parameter name.")
    if node_type in ("has_result", "filter"):
        if not cfg.get("plugin"):
            errors.append(f"{label}: choose a plugin.")
        elif not resolve_plugin(operating_system, cfg["plugin"]):
            errors.append(f"{label}: plugin '{cfg['plugin']}' is not installed for {operating_system}.")
    if node_type == "has_result":
        try:
            if int(cfg.get("min_rows", 1)) < 0:
                raise ValueError
        except (TypeError, ValueError):
            errors.append(f"{label}: minimum rows must be a number of 0 or more.")
    if node_type == "filter":
        if not _FIELD_RE.match(str(cfg.get("field", ""))):
            errors.append(f"{label}: enter the column to filter on.")
        if cfg.get("operator", "equals") not in FILTER_OPERATORS:
            errors.append(f"{label}: unknown operator.")
        if cfg.get("operator") == "regex":
            try:
                re.compile(str(cfg.get("value", "")))
            except re.error as exc:
                errors.append(f"{label}: invalid regular expression ({exc}).")
    if node_type == "if":
        if cfg.get("metric") not in IF_METRICS:
            errors.append(f"{label}: choose what to compare.")
        if cfg.get("operator", "gte") not in IF_OPERATORS:
            errors.append(f"{label}: unknown operator.")
    return errors


def _has_cycle(succ: dict[str, list[str]]) -> bool:
    state: dict[str, int] = {}

    def visit(node: str) -> bool:
        state[node] = 1
        for nxt in succ.get(node, []):
            if state.get(nxt) == 1 or (state.get(nxt) is None and visit(nxt)):
                return True
        state[node] = 2
        return False

    return any(state.get(n) is None and visit(n) for n in succ)


# ---------------------------------------------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------------------------------------------


def start_run(dump: Dump, playbook: dict[str, Any], user=None) -> PlaybookRun:
    """Create the run of a workflow playbook on a dump and execute the blocks after Start."""
    graph = playbook["workflow"]
    run = PlaybookRun.objects.create(
        dump=dump,
        playbook_id=playbook["id"],
        playbook_name=playbook.get("name", ""),
        version=playbook.get("version", 1),
        user=user,
        workflow=graph,
    )
    start = next(n for n in graph["nodes"] if n.get("type") == "start")
    with transaction.atomic():
        run = PlaybookRun.objects.select_for_update().get(pk=run.pk)
        _activate(run, str(start["id"]), [])
        _finish_if_idle(run)
        run.save()
    return run


def advance_runs_for_result(result: Result) -> int:
    """Resume the running workflows of the result's dump that wait for its plugin; returns how many advanced."""
    name = result.plugin.name
    advanced = 0
    for run_pk in PlaybookRun.objects.filter(dump_id=result.dump_id, status=PlaybookRun.STATUS_RUNNING).values_list(
        "pk", flat=True
    ):
        with transaction.atomic():
            run = PlaybookRun.objects.select_for_update().get(pk=run_pk)
            if run.status != PlaybookRun.STATUS_RUNNING:
                continue
            ready = []
            changed = False
            for node_id, plugins in list(run.waiting.items()):
                if name in plugins:
                    changed = True
                    remaining = [p for p in plugins if p != name]
                    if remaining:
                        run.waiting[node_id] = remaining
                    else:
                        del run.waiting[node_id]
                        ready.append(node_id)
            if not changed:
                continue
            for node_id in ready:
                _resume(run, node_id)
            _finish_if_idle(run)
            run.save()
            advanced += 1
    return advanced


def _nodes(run: PlaybookRun) -> dict[str, dict]:
    return {str(n["id"]): n for n in run.workflow.get("nodes", [])}


def _done(run: PlaybookRun) -> set[str]:
    return {entry["node"] for entry in run.node_log if entry.get("outcome") != "waiting"}


def _log(run: PlaybookRun, node: dict, outcome: str, detail: str = "") -> None:
    run.node_log.append(
        {
            "node": str(node["id"]),
            "type": node.get("type"),
            "outcome": outcome,
            "detail": detail[:300],
            "at": timezone.now().isoformat(),
        }
    )


def _follow(run: PlaybookRun, node_id: str, port: str, values: list) -> None:
    for edge in run.workflow.get("edges", []):
        if str(edge.get("from")) == node_id and edge.get("port", "out") == port:
            _activate(run, str(edge["to"]), values)


def _activate(run: PlaybookRun, node_id: str, values: list) -> None:
    """Execute a block that has just been reached, then follow the output it chose."""
    if run.status != PlaybookRun.STATUS_RUNNING or node_id in _done(run) or node_id in run.waiting:
        return
    run.steps += 1
    if run.steps > MAX_STEPS:
        run.status = PlaybookRun.STATUS_ABORTED
        run.waiting = {}
        _log(run, {"id": node_id, "type": "limit"}, "aborted", f"more than {MAX_STEPS} steps")
        return
    node = _nodes(run).get(node_id)
    if node is None:
        return
    run.context[node_id] = values
    try:
        port, values_out = _execute(run, node, values)
    except Exception as exc:
        logger.warning("Workflow %s node %s failed: %s", run.pk, node_id, exc)
        _log(run, node, "error", str(exc))
        return
    if port is None:  # waiting for plugins
        return
    _follow(run, node_id, port, values_out)


def _resume(run: PlaybookRun, node_id: str) -> None:
    """Continue a block whose plugins have all finished."""
    node = _nodes(run).get(node_id)
    if node is None:
        return
    values = run.context.get(node_id, [])
    if node.get("type") == "run_plugins":
        _log(run, node, "out", "plugins finished")
        _follow(run, node_id, "out", values)
        return
    # a condition that waited for a running plugin is evaluated now
    run.node_log = [e for e in run.node_log if not (e["node"] == node_id and e["outcome"] == "waiting")]
    run.steps -= 1  # the first activation already counted
    _activate(run, node_id, values)


def _finish_if_idle(run: PlaybookRun) -> None:
    if run.status == PlaybookRun.STATUS_RUNNING and not run.waiting:
        run.status = PlaybookRun.STATUS_COMPLETED


def _result_for(run: PlaybookRun, plugin_name: str) -> tuple[Plugin | None, Result | None]:
    plugin = resolve_plugin(run.dump.operating_system, plugin_name)
    if plugin is None:
        return None, None
    return plugin, Result.objects.filter(dump=run.dump, plugin=plugin).first()


def _wait_if_running(run: PlaybookRun, node: dict, plugin: Plugin, result: Result | None) -> bool:
    if result is not None and result.result == RESULT_STATUS_RUNNING:
        run.waiting[str(node["id"])] = [plugin.name]
        _log(run, node, "waiting", f"waiting for {plugin.name}")
        return True
    return False


def _execute(run: PlaybookRun, node: dict, values: list) -> tuple[str | None, list]:
    """Run one block: returns the output port to follow (None while waiting) and the values passed on."""
    node_type = node.get("type")
    cfg = node.get("config") or {}
    dump = run.dump

    if node_type == "start":
        _log(run, node, "out")
        return "out", values

    if node_type == "run_plugins":
        return _run_plugins(run, node, cfg, values)

    if node_type == "has_result":
        plugin, result = _result_for(run, cfg.get("plugin"))
        if plugin and _wait_if_running(run, node, plugin, result):
            return None, values
        rows = Value.objects.filter(result=result).count() if result and result.result == RESULT_STATUS_SUCCESS else 0
        port = "yes" if rows >= int(cfg.get("min_rows", 1)) else "no"
        _log(run, node, port, f"{rows} row(s)")
        return port, values

    if node_type == "filter":
        plugin, result = _result_for(run, cfg.get("plugin"))
        if plugin and _wait_if_running(run, node, plugin, result):
            return None, values
        matched = _filter_values(result, cfg) if result and result.result == RESULT_STATUS_SUCCESS else []
        port = "yes" if matched else "no"
        _log(run, node, port, f"{len(matched)} distinct value(s)")
        return port, matched

    if node_type == "if":
        actual = _metric(dump, cfg.get("metric"))
        port = "yes" if _compare(actual, cfg.get("operator", "gte"), cfg.get("value")) else "no"
        _log(run, node, port, f"{cfg.get('metric')} = {actual}")
        return port, values

    if node_type == "triage":
        from orochi.website.detection.engine import evaluate_dump_triage

        evaluate_dump_triage(dump)
        _log(run, node, "out")
        return "out", values

    if node_type == "enrich_iocs":
        from orochi.website.tasks import enqueue_hub_task, enrich_dump_iocs_task

        enqueue_hub_task("iocs", enrich_dump_iocs_task, dump, run.user_id)
        _log(run, node, "out", "IOC enrichment queued")
        return "out", values

    if node_type == "notify":
        _notify(run, cfg, values)
        _log(run, node, "out")
        return "out", values

    raise ValueError(f"unknown block type {node_type}")


def _run_plugins(run: PlaybookRun, node: dict, cfg: dict, values: list) -> tuple[str | None, list]:
    from orochi.website.playbooks import launch_plugins

    plugins = [p for p in (resolve_plugin(run.dump.operating_system, n) for n in cfg.get("plugins") or []) if p]
    params = dict(cfg.get("params") or {})
    if cfg.get("param_from") and values:
        params[str(cfg["param_from"])] = [_as_param(v) for v in values]
    force = bool(cfg.get("force")) or bool(params)
    # Mark the plugins as awaited before launching them, so a plugin that finishes at once is not missed
    pending = [
        p.name
        for p in plugins
        if force or not Result.objects.filter(dump=run.dump, plugin=p, result=RESULT_STATUS_SUCCESS).exists()
    ]
    if pending:
        run.waiting[str(node["id"])] = pending
        run.save(update_fields=["waiting", "steps", "context", "node_log", "updated_at"])
    launched, kept, running = launch_plugins(
        run.dump,
        plugins,
        run.user_id,
        force=force,
        reason=f"workflow {run.playbook_id}",
        params=params or None,
    )
    failed = [p for p in pending if p not in launched and p not in running]
    if failed:
        still = [p for p in run.waiting.get(str(node["id"]), []) if p not in failed]
        if still:
            run.waiting[str(node["id"])] = still
        else:
            run.waiting.pop(str(node["id"]), None)
    detail = (
        f"launched {', '.join(launched) or 'none'}"
        + (f"; kept {', '.join(kept)}" if kept else "")
        + (f"; already running {', '.join(running)}" if running else "")
    )
    if str(node["id"]) in run.waiting:
        _log(run, node, "waiting", detail)
        return None, values
    _log(run, node, "out", detail)
    return "out", values


def _as_param(value):
    text = str(value)
    return int(text) if text.lstrip("-").isdigit() else text


def _filter_values(result: Result, cfg: dict) -> list:
    field = str(cfg.get("field"))
    operator = cfg.get("operator", "equals")
    expected = cfg.get("value", "")
    rows = Value.objects.filter(result=result).values_list("value", flat=True)[:MAX_FILTER_ROWS]
    out: list = []
    for row in rows:
        if not isinstance(row, dict) or field not in row:
            continue
        actual = row[field]
        if _row_matches(actual, operator, expected) and actual not in out:
            out.append(actual)
            if len(out) >= MAX_PASSED_VALUES:
                break
    return out


def _row_matches(actual, operator: str, expected) -> bool:
    text, wanted = str(actual), str(expected)
    if operator == "equals":
        return text.lower() == wanted.lower()
    if operator == "not_equals":
        return text.lower() != wanted.lower()
    if operator == "contains":
        return wanted.lower() in text.lower()
    if operator == "regex":
        return re.search(wanted, text) is not None
    try:
        a, b = float(actual), float(expected)
    except (TypeError, ValueError):
        return False
    return a > b if operator == "gt" else a < b


def _metric(dump: Dump, metric: str):
    dump.refresh_from_db(fields=["risk_score"])
    if metric == "risk_score":
        return dump.risk_score
    if metric == "triage_high_critical":
        return dump.triage_findings.filter(severity__in=["High", "Critical"], status__in=["open", "escalated"]).count()
    if metric == "malicious_iocs":
        return dump.iocs.filter(is_malicious=True).count()
    if metric == "os":
        return dump.operating_system
    return None


def _compare(actual, operator: str, expected) -> bool:
    if isinstance(actual, str) or actual is None:
        same = str(actual).lower() == str(expected).lower()
        return same if operator in ("eq", "gte", "lte") else (not same if operator == "neq" else False)
    try:
        b = float(expected)
    except (TypeError, ValueError):
        return False
    return {
        "gte": actual >= b,
        "gt": actual > b,
        "lte": actual <= b,
        "lt": actual < b,
        "eq": actual == b,
        "neq": actual != b,
    }[operator]


def _notify(run: PlaybookRun, cfg: dict, values: list) -> None:
    from orochi.website.notifications import send_external_notifications
    from orochi.website.notifier import bold, notify_user

    if run.user is None:
        return
    text = str(cfg.get("message") or "Workflow step reached")[:300]
    message = f"Playbook {bold(run.playbook_name or run.playbook_id)} on {bold(run.dump.name)}: {bold(text)}"
    if values:
        message += f"<br>Values: {bold(', '.join(str(v) for v in values[:MAX_PASSED_VALUES]))}"
    notify_user(run.user, message, html=True, kind="playbook")
    try:
        from django.urls import reverse

        from orochi.website.events import build_event, emit_event

        event = emit_event(
            build_event(
                "workflow.notify",
                title=f"Playbook workflow: {run.playbook_name or run.playbook_id}",
                message=message,
                severity=str(cfg.get("severity") or "Info"),
                actor=run.user,
                dump=run.dump,
                url=reverse("website:workflow_run", args=[run.pk]),
                data={
                    "run": run.pk,
                    "playbook": run.playbook_id,
                    "text": text,
                    "values": [str(v) for v in values[:MAX_PASSED_VALUES]],
                },
            )
        )
        send_external_notifications(run.user, "Playbook workflow", message, event_type="finding", event=event)
    except Exception as exc:
        logger.warning("External notification of workflow %s not sent: %s", run.pk, exc)


def latest_run_status(dump: Dump, playbook_id: str) -> dict[str, Any] | None:
    """Status of the latest run of a workflow playbook on a dump, for the dump's Playbooks page."""
    run = PlaybookRun.objects.filter(dump=dump, playbook_id=playbook_id).first()
    if run is None:
        return None
    return {
        "id": run.pk,
        "url": reverse("website:workflow_run", kwargs={"pk": run.pk}),
        "status": run.status,
        "steps": run.steps,
        "waiting": run.waiting,
        "node_log": run.node_log,
        "created_at": run.created_at.isoformat(),
    }


def run_node_states(run: PlaybookRun) -> dict[str, dict[str, Any]]:
    """State of every node of a run for the live visualizer (U4): the last log entry of each node wins.

    ``state`` is ``pending`` (not reached), ``waiting`` (waiting for plugins), ``done`` (single output taken),
    ``yes``/``no`` (condition branch taken), ``error`` or ``aborted``.
    """
    states: dict[str, dict[str, Any]] = {
        str(n["id"]): {"state": "pending", "detail": "", "at": None} for n in run.workflow.get("nodes", [])
    }
    for entry in run.node_log:
        outcome = entry.get("outcome") or ""
        state = "done" if outcome == "out" else outcome
        states[str(entry.get("node"))] = {"state": state, "detail": entry.get("detail", ""), "at": entry.get("at")}
    for node_id, plugins in (run.waiting or {}).items():
        states[str(node_id)] = {"state": "waiting", "detail": "waiting for " + ", ".join(plugins), "at": None}
    return states


def run_snapshot(run: PlaybookRun) -> dict[str, Any]:
    """JSON payload of the run page and of its polling endpoint."""
    return {
        "id": run.pk,
        "status": run.status,
        "steps": run.steps,
        "nodes": run_node_states(run),
        "log": run.node_log,
        "updated_at": run.updated_at.isoformat() if run.updated_at else None,
    }


__all__ = [
    "BLOCKS",
    "FILTER_OPERATORS",
    "IF_METRICS",
    "IF_OPERATORS",
    "advance_runs_for_result",
    "latest_run_status",
    "resolve_plugin",
    "run_node_states",
    "run_snapshot",
    "start_run",
    "validate_workflow",
    "workflow_plugin_names",
]

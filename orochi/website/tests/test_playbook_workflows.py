"""Workflow playbooks: validation, block execution as plugins finish, compatibility and API (audit B3)."""

import copy
import hashlib
import json
from unittest.mock import patch
from uuid import uuid4

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from guardian.shortcuts import assign_perm

from orochi.website.defaults import RESULT_STATUS_RUNNING, RESULT_STATUS_SUCCESS
from orochi.website.models import Dump, PlaybookRun, Plugin, Result, Value
from orochi.website.playbooks import PLAYBOOKS, get_playbook
from orochi.website.workflows import advance_runs_for_result, start_run, validate_workflow, workflow_plugin_names

pytestmark = pytest.mark.django_db

PSLIST = "windows.pslist.PsList"
MALFIND = "windows.malfind.Malfind"
DUMPFILES = "windows.dumpfiles.DumpFiles"


@pytest.fixture
def plugins(db):
    return {
        n: Plugin.objects.get_or_create(name=n, defaults={"operating_system": "Windows"})[0]
        for n in (PSLIST, MALFIND, DUMPFILES)
    }


@pytest.fixture
def dump(admin, plugins):
    d = Dump.objects.create(
        operating_system="Windows",
        name=f"wf_{uuid4().hex[:6]}",
        index=str(uuid4()),
        author=admin,
        upload=SimpleUploadedFile("t.raw", b"x"),
        sha256=hashlib.sha256(b"x").hexdigest(),
    )
    assign_perm("can_see", admin, d)
    return d


@pytest.fixture
def launched():
    """plugin_f_and_f replaced: records (plugin name, params) instead of submitting to Dask."""
    calls = []
    with patch(
        "orochi.api.routers.dumps.plugin_f_and_f", side_effect=lambda d, p, params, u: calls.append((p.name, params))
    ):
        yield calls


@pytest.fixture(autouse=True)
def quiet():
    with (
        patch("orochi.website.notifier.notify_user") as notify,
        patch("orochi.website.notifications.send_external_notifications"),
        patch("orochi.website.detection.engine.evaluate_dump_triage") as triage,
    ):
        yield {"notify": notify, "triage": triage}


def _set_status(dump, name, status):
    result, _ = Result.objects.get_or_create(dump=dump, plugin=Plugin.objects.get(name=name))
    result.result = status
    result.save()
    return result


def _finish(dump, name, rows):
    result, _ = Result.objects.get_or_create(dump=dump, plugin=Plugin.objects.get(name=name))
    Value.objects.filter(result=result).delete()
    Value.objects.bulk_create([Value(result=result, value=r) for r in rows])
    result.result = RESULT_STATUS_SUCCESS
    result.save()
    return result


def _builtin():
    return copy.deepcopy(PLAYBOOKS["win_injection_followup"])


def _run(dump, admin, playbook=None):
    return start_run(dump, playbook or _builtin(), admin)


def test_builtin_workflow_is_valid(plugins):
    pb = _builtin()
    assert validate_workflow(pb["workflow"], "Windows") == []
    assert workflow_plugin_names(pb["workflow"]) == [PSLIST, MALFIND, DUMPFILES]


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda g: g["edges"].append({"from": "triage", "port": "out", "to": "scan"}), "loop"),
        (lambda g: g["nodes"].append({"id": "x", "type": "teleport"}), "unknown type"),
        (lambda g: g["nodes"].append({"id": "s2", "type": "start"}), "exactly one Start"),
        (lambda g: g["edges"].append({"from": "scan", "port": "yes", "to": "triage"}), "no 'yes' output"),
        (lambda g: g["nodes"][1]["config"].update(plugins=["windows.nothere.Nope"]), "not installed"),
        (lambda g: g["nodes"][3]["config"].update(operator="regex", value="("), "Invalid regex"),
        (lambda g: g["nodes"][3]["config"].update(operator="regex", value="(a+)+$"), "nests quantifiers"),
        (lambda g: g["edges"].append({"from": "scan", "port": "out", "to": "start"}), "into the Start"),
    ],
)
def test_validation_errors(plugins, mutate, message):
    graph = _builtin()["workflow"]
    mutate(graph)
    assert any(message in e for e in validate_workflow(graph, "Windows")), validate_workflow(graph, "Windows")


def test_injected_branch_runs_dumpfiles_with_pids_then_triage_and_notify(dump, admin, launched, quiet):
    run = _run(dump, admin)
    assert run.status == PlaybookRun.STATUS_RUNNING
    assert sorted(run.waiting["scan"]) == sorted([PSLIST, MALFIND])
    assert {name for name, _ in launched} == {PSLIST, MALFIND}

    _finish(dump, PSLIST, [{"PID": 4}])
    advance_runs_for_result(Result.objects.get(dump=dump, plugin__name=PSLIST))
    run.refresh_from_db()
    assert run.waiting["scan"] == [MALFIND]  # still waits for malfind

    advance_runs_for_result(_finish(dump, MALFIND, [{"PID": 666, "Process": "evil.exe"}, {"PID": 666}, {"PID": 777}]))
    run.refresh_from_db()
    assert launched[-1] == (DUMPFILES, {"pid": [666, 777]})
    assert run.waiting == {"dump_files": [DUMPFILES]}

    advance_runs_for_result(_finish(dump, DUMPFILES, [{"FileName": "a.dll"}]))
    run.refresh_from_db()
    assert run.status == PlaybookRun.STATUS_COMPLETED
    outcomes = {e["node"]: e["outcome"] for e in run.node_log}
    assert outcomes["injected"] == "yes" and outcomes["pids"] == "yes" and "clean" not in outcomes
    quiet["triage"].assert_called_once()
    quiet["notify"].assert_called_once()
    assert "Injected code found" in quiet["notify"].call_args.args[1]


def test_clean_branch_when_malfind_is_empty(dump, admin, launched, quiet):
    run = _run(dump, admin)
    _finish(dump, PSLIST, [{"PID": 4}])
    advance_runs_for_result(Result.objects.get(dump=dump, plugin__name=PSLIST))
    advance_runs_for_result(_finish(dump, MALFIND, []))
    run.refresh_from_db()
    assert run.status == PlaybookRun.STATUS_COMPLETED
    assert {e["node"]: e["outcome"] for e in run.node_log}["injected"] == "no"
    assert DUMPFILES not in {name for name, _ in launched}
    assert "No injected code" in quiet["notify"].call_args.args[1]


def test_completed_results_are_kept_and_the_workflow_continues_at_once(dump, admin, launched):
    _finish(dump, PSLIST, [{"PID": 4}])
    _finish(dump, MALFIND, [])
    run = _run(dump, admin)
    assert launched == []
    assert run.status == PlaybookRun.STATUS_COMPLETED


def test_condition_waits_for_a_running_plugin(dump, admin, launched):
    _set_status(dump, MALFIND, RESULT_STATUS_RUNNING)
    graph = {
        "version": 1,
        "nodes": [
            {"id": "s", "type": "start"},
            {"id": "c", "type": "has_result", "config": {"plugin": MALFIND, "min_rows": 1}},
            {"id": "n", "type": "notify", "config": {"message": "hit"}},
        ],
        "edges": [{"from": "s", "port": "out", "to": "c"}, {"from": "c", "port": "yes", "to": "n"}],
    }
    run = _run(dump, admin, {"id": "custom_wait", "name": "wait", "workflow": graph})
    assert run.waiting == {"c": [MALFIND]}

    advance_runs_for_result(_finish(dump, MALFIND, [{"PID": 1}]))
    run.refresh_from_db()
    assert run.status == PlaybookRun.STATUS_COMPLETED
    assert [e["outcome"] for e in run.node_log if e["node"] == "c"] == ["yes"]


def test_a_block_reached_twice_runs_once(dump, admin, launched, quiet):
    _finish(dump, MALFIND, [{"PID": 1}])
    graph = {
        "version": 1,
        "nodes": [
            {"id": "s", "type": "start"},
            {"id": "a", "type": "has_result", "config": {"plugin": MALFIND}},
            {"id": "b", "type": "if", "config": {"metric": "os", "operator": "eq", "value": "Windows"}},
            {"id": "n", "type": "notify", "config": {"message": "once"}},
        ],
        "edges": [
            {"from": "s", "port": "out", "to": "a"},
            {"from": "s", "port": "out", "to": "b"},
            {"from": "a", "port": "yes", "to": "n"},
            {"from": "b", "port": "yes", "to": "n"},
        ],
    }
    run = _run(dump, admin, {"id": "custom_diamond", "name": "diamond", "workflow": graph})
    assert run.status == PlaybookRun.STATUS_COMPLETED
    assert [e["node"] for e in run.node_log].count("n") == 1
    quiet["notify"].assert_called_once()


def test_if_on_risk_score(dump, admin, launched, quiet):
    Dump.objects.filter(pk=dump.pk).update(risk_score=80)
    graph = {
        "version": 1,
        "nodes": [
            {"id": "s", "type": "start"},
            {"id": "i", "type": "if", "config": {"metric": "risk_score", "operator": "gte", "value": 70}},
            {"id": "hi", "type": "notify", "config": {"message": "high"}},
            {"id": "lo", "type": "notify", "config": {"message": "low"}},
        ],
        "edges": [
            {"from": "s", "port": "out", "to": "i"},
            {"from": "i", "port": "yes", "to": "hi"},
            {"from": "i", "port": "no", "to": "lo"},
        ],
    }
    _run(dump, admin, {"id": "custom_if", "name": "if", "workflow": graph})
    assert "high" in quiet["notify"].call_args.args[1]


def test_run_playbook_task_starts_a_workflow_run(dump, admin, launched):
    from orochi.website.tasks import run_playbook_task

    out = run_playbook_task.func(dump.pk, "win_injection_followup", admin.pk)
    assert PlaybookRun.objects.filter(pk=out["run_id"], dump=dump).exists()


def test_plain_playbook_does_not_relaunch_a_running_plugin(dump, admin, launched):
    from orochi.website.tasks import run_playbook_task

    _set_status(dump, MALFIND, RESULT_STATUS_RUNNING)
    out = run_playbook_task.func(dump.pk, "win_malware_quick", admin.pk)
    assert MALFIND not in out["launched_plugins"]
    assert not PlaybookRun.objects.exists()


def test_api_create_with_workflow_derives_plugins_and_rejects_invalid(client, admin, plugins):
    client.force_login(admin)
    graph = _builtin()["workflow"]
    resp = client.post(
        "/api/playbooks/",
        data=json.dumps({"name": "My flow", "operating_system": "Windows", "workflow": graph}),
        content_type="application/json",
    )
    assert resp.status_code == 200, resp.content
    body = resp.json()
    assert body["workflow"]["nodes"] and set(body["plugins"]) == {PSLIST, MALFIND, DUMPFILES}
    assert get_playbook(body["id"])["workflow"] == graph

    graph["edges"].append({"from": "triage", "port": "out", "to": "scan"})
    bad = client.post(
        "/api/playbooks/",
        data=json.dumps({"name": "Loop", "operating_system": "Windows", "workflow": graph}),
        content_type="application/json",
    )
    assert bad.status_code == 400 and "loop" in bad.json()["errors"]

    # removing the workflow makes it a plain plugin list again
    resp = client.put(
        f"/api/playbooks/{body['id']}", data=json.dumps({"workflow": {}}), content_type="application/json"
    )
    assert resp.status_code == 200 and resp.json()["workflow"] is None


def test_api_blocks_and_validate(client, admin, plugins):
    client.force_login(admin)
    blocks = client.get("/api/playbooks/workflow/blocks").json()
    assert blocks["blocks"]["has_result"]["ports"] == ["yes", "no"]
    resp = client.post(
        "/api/playbooks/workflow/validate",
        data=json.dumps({"operating_system": "windows", "workflow": {"nodes": [], "edges": []}}),
        content_type="application/json",
    )
    assert "exactly one Start" in " ".join(resp.json()["errors"])


def _editor_data(html):
    import re

    raw = re.search(r'<script id="workflow-editor-data" type="application/json">(.*?)</script>', html, re.S).group(1)
    return json.loads(raw)


def test_editor_new_and_builtin_read_only(client, admin, plugins):
    from django.urls import reverse

    client.force_login(admin)
    html = client.get(reverse("website:workflow_editor_new")).content.decode()
    data = _editor_data(html)
    assert data["can_edit"] is True and data["workflow"] is None
    assert MALFIND in data["plugins_by_os"]["Windows"]
    assert "drawflow.min.js" in html and "orochi_workflow_editor.js" in html

    data = _editor_data(
        client.get(reverse("website:workflow_editor", args=["win_injection_followup"])).content.decode()
    )
    assert data["can_edit"] is False and data["playbook_id"] is None
    assert data["workflow"]["nodes"][0]["type"] == "start"


def test_editor_opens_plain_playbook_as_graph_and_hides_others(client, admin, analyst_user, plugins):
    from django.urls import reverse

    from orochi.website.playbooks import create_custom_playbook

    pb = create_custom_playbook("Plain", "Windows", [PSLIST, MALFIND], user=admin)
    client.force_login(admin)
    data = _editor_data(client.get(reverse("website:workflow_editor", args=[pb["id"]])).content.decode())
    assert data["can_edit"] is True and data["playbook_id"] == pb["id"]
    assert [n["type"] for n in data["workflow"]["nodes"]] == ["start", "run_plugins"]
    assert set(data["workflow"]["nodes"][1]["config"]["plugins"]) == {PSLIST, MALFIND}

    client.force_login(analyst_user)
    assert client.get(reverse("website:workflow_editor", args=[pb["id"]])).status_code == 404


def test_playbook_list_links_to_the_editor(client, admin, plugins):
    from django.urls import reverse

    client.force_login(admin)
    html = client.get(reverse("website:list_playbooks")).content.decode()
    assert 'id="btn-new-workflow"' in html
    assert reverse("website:workflow_editor", args=["win_injection_followup"]) in html
    assert 'fa-diagram-project"></i> Workflow</span>' in html


def test_private_custom_playbook_isolated_across_endpoints(client, admin, analyst_user, dump, plugins):
    from django.urls import reverse

    from orochi.website.playbooks import create_custom_playbook

    pb = create_custom_playbook("Admin Secret Flow", "Windows", [PSLIST], user=admin)
    assign_perm("website.can_see", analyst_user, dump)

    client.force_login(analyst_user)
    assert client.get(f"/api/playbooks/{pb['id']}").status_code == 404
    assert client.post(f"/api/playbooks/{pb['id']}/auto_run?auto_run=true").status_code == 404
    assert client.get(f"/api/playbooks/{pb['id']}/status/{dump.index}").status_code == 404
    assert client.post(f"/api/playbooks/{pb['id']}/launch/{dump.index}").status_code == 404
    assert (
        client.post(reverse("website:dump_playbooks", args=[dump.index]), {"playbook_id": pb["id"]}).status_code == 400
    )

    client.force_login(admin)
    assert client.get(f"/api/playbooks/{pb['id']}").status_code == 200
    assert client.get(f"/api/playbooks/{pb['id']}/status/{dump.index}").status_code == 200


def test_pluginless_triage_workflow_validates_and_saves(client, admin):
    graph = {
        "version": 1,
        "nodes": [
            {"id": "start", "type": "start", "position": {"x": 60, "y": 160}},
            {"id": "triage", "type": "triage", "position": {"x": 320, "y": 160}},
        ],
        "edges": [{"from": "start", "port": "out", "to": "triage"}],
    }
    assert validate_workflow(graph, "Windows") == []

    client.force_login(admin)
    resp = client.post(
        "/api/playbooks/",
        data=json.dumps({"name": "Triage Only Flow", "operating_system": "Windows", "workflow": graph}),
        content_type="application/json",
    )
    assert resp.status_code == 200, resp.content
    body = resp.json()
    assert body["plugins"] == []
    assert body["workflow"] == graph

    upd = client.put(
        f"/api/playbooks/{body['id']}",
        data=json.dumps({"name": "Triage Only Flow V2", "plugin_names": [], "workflow": graph}),
        content_type="application/json",
    )
    assert upd.status_code == 200, upd.content
    assert upd.json()["name"] == "Triage Only Flow V2"


def test_run_visualizer_states_and_polling(client, admin, analyst_user, dump, launched, quiet):
    """U4: the run page draws the snapshot; the JSON endpoint gives each node's state for live refresh."""
    from orochi.website.workflows import run_node_states

    run = _run(dump, admin)
    states = run_node_states(run)
    assert states["scan"]["state"] == "waiting" and states["start"]["state"] == "done"
    assert states["injected"]["state"] == "pending"

    client.force_login(admin)
    page = client.get(f"/playbooks/run/{run.pk}")
    assert page.status_code == 200 and b"workflow-run-data" in page.content
    snap = client.get(f"/playbooks/run/{run.pk}?format=json").json()
    assert snap["status"] == "running" and snap["nodes"]["scan"]["state"] == "waiting"

    _finish(dump, PSLIST, [{"PID": 4}])
    advance_runs_for_result(Result.objects.get(dump=dump, plugin__name=PSLIST))
    advance_runs_for_result(_finish(dump, MALFIND, []))
    snap = client.get(f"/playbooks/run/{run.pk}?format=json").json()
    assert snap["status"] == "completed" and snap["nodes"]["injected"]["state"] == "no"
    assert snap["nodes"]["dump_files"]["state"] == "pending"

    playbooks_page = client.get(f"/dump/{dump.index}/playbooks")
    assert f"/playbooks/run/{run.pk}".encode() in playbooks_page.content

    client.force_login(analyst_user)  # cannot see the dump
    assert client.get(f"/playbooks/run/{run.pk}?format=json").status_code == 403

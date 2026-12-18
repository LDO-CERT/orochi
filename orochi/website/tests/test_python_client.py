"""The official Python client and CLI against the real API: each request goes through Django, encoding included."""

import argparse
import gzip
import hashlib
import io
import json
import sys
import tracemalloc
import zipfile
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from urllib.request import pathname2url
from uuid import uuid4

import pytest
import requests
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client as DjangoTestClient
from django.utils import timezone
from guardian.shortcuts import assign_perm

from orochi.website.defaults import (
    DUMP_STATUS_COMPLETED,
    DUMP_STATUS_CREATED,
    RESULT_STATUS_NOT_STARTED,
    RESULT_STATUS_RUNNING,
    RESULT_STATUS_SUCCESS,
)
from orochi.website.models import (
    Case,
    Dump,
    DumpIOC,
    DumpSecret,
    Evidence,
    Finding,
    IntegrityCheck,
    Plugin,
    Result,
    ResultRun,
    TriageFinding,
    UserPlugin,
    Value,
)

pytestmark = pytest.mark.django_db

CLIENT_SRC = str(Path(__file__).resolve().parents[3] / "clients" / "python" / "src")
if CLIENT_SRC not in sys.path:
    sys.path.insert(0, CLIENT_SRC)

from orochi_client import OrochiAPIError, OrochiClient  # noqa: E402
from orochi_client import cli as orochi_cli  # noqa: E402

PLUGIN = "windows.pslist.PsList"


class DjangoAdapter(requests.adapters.BaseAdapter):
    """Serve the prepared requests of ``requests`` with the Django test client."""

    def __init__(self, django_client):
        super().__init__()
        self.django_client = django_client

    def send(self, request, **kwargs):
        """Answer one prepared request."""
        body = request.body.read() if hasattr(request.body, "read") else request.body or b""
        assert int(request.headers.get("Content-Length", 0)) == len(body)
        headers = {}
        if "Authorization" in request.headers:
            headers["HTTP_AUTHORIZATION"] = request.headers["Authorization"]
        answer = self.django_client.generic(
            request.method,
            request.path_url,
            body,
            content_type=request.headers.get("Content-Type", "application/octet-stream"),
            **headers,
        )
        response = requests.Response()
        response.status_code = answer.status_code
        if getattr(answer, "streaming", False):
            payload_bytes = b"".join(answer.streaming_content)
            if getattr(answer, "file_to_stream", None) is not None:
                answer.file_to_stream.close()
        else:
            payload_bytes = answer.content
        response.raw = io.BytesIO(payload_bytes)
        response.request, response.url = request, request.url
        return response

    def close(self):
        """Nothing to release."""


@pytest.fixture
def api(client, user, monkeypatch):
    """Client of an Analyst; nothing is submitted to Dask."""
    client.force_login(user)
    monkeypatch.setattr("orochi.api.routers.dumps.index_f_and_f", lambda *args, **kwargs: None)
    session = requests.Session()
    session.mount("http://", DjangoAdapter(client))
    return OrochiClient("http://orochi.test", session=session)


@pytest.fixture
def admin_api(admin, monkeypatch):
    """Client of an Administrator with its own Django test session."""
    dj_client = DjangoTestClient()
    dj_client.force_login(admin)
    monkeypatch.setattr("orochi.api.routers.dumps.index_f_and_f", lambda *args, **kwargs: None)
    session = requests.Session()
    session.mount("http://", DjangoAdapter(dj_client))
    return OrochiClient("http://orochi.test", session=session)


@pytest.fixture
def runs(monkeypatch):
    """Plugin runs submitted through the API, as ``(params, priority)``."""
    submitted = []
    monkeypatch.setattr(
        "orochi.api.routers.dumps.plugin_f_and_f",
        lambda dump, plugin, params, user_pk=None, priority=0: submitted.append((params, priority)),
    )
    monkeypatch.setattr(
        "orochi.api.routers.dumps.get_parameters",
        lambda name: [
            {"name": "pid", "mode": "list", "type": "int"},
            {"name": "physical", "mode": "single", "type": "bool"},
            {"name": "rules", "mode": "single", "type": "file"},
        ],
    )
    monkeypatch.setattr("orochi.website.integrity.verify_dumps", lambda dumps, user=None: None)
    return submitted


@pytest.fixture
def result(dump, user):
    """Result of a plugin the Analyst may run on a dump they can see."""
    plugin, _ = Plugin.objects.get_or_create(name=PLUGIN, defaults={"operating_system": "Windows"})
    UserPlugin.objects.get_or_create(user=user, plugin=plugin)
    assign_perm("website.can_see", user, dump)
    return Result.objects.create(dump=dump, plugin=plugin, result=RESULT_STATUS_NOT_STARTED)


def test_upload_sends_folder_host_and_password(
    api, user, tmp_path, settings, monkeypatch, django_capture_on_commit_callbacks
):
    """Folder and host are created by name and the archive password reaches the unpacking step."""
    settings.MEDIA_ROOT = str(tmp_path / "media")
    indexed = []
    monkeypatch.setattr("orochi.api.routers.dumps.index_f_and_f", lambda *args, **kwargs: indexed.append(kwargs))
    image = tmp_path / "memory.zip"
    image.write_bytes(b"memory")

    with django_capture_on_commit_callbacks(execute=True):
        created = api.upload_dump(
            image, name="host-01", operating_system="Linux", folder="IR-7", host="web01", password="s3cret"
        )

    dump = Dump.objects.get(index=created["index"])
    assert (dump.folder.name, dump.folder.user, dump.host.name) == ("IR-7", user, "web01")
    assert dump.operating_system == "Linux"
    assert indexed[0]["password"] == "s3cret"
    assert [folder["name"] for folder in api.list_folders()] == ["IR-7"]


def test_upload_without_the_new_fields(api, tmp_path, settings):
    """The calls written for the previous client still work."""
    settings.MEDIA_ROOT = str(tmp_path / "media")
    image = tmp_path / "memory.raw"
    image.write_bytes(b"memory")
    dump = Dump.objects.get(index=api.upload_dump(image, name="plain")["index"])
    assert (dump.folder, dump.host) == (None, None)


class DrainAdapter(requests.adapters.BaseAdapter):
    """Read the body in blocks, as a connection does, and keep only its size."""

    def send(self, request, **kwargs):
        """Consume the body."""
        self.headers, self.sent = request.headers, 0
        if hasattr(request.body, "read"):
            while block := request.body.read(16384):
                self.sent += len(block)
        else:
            self.sent = len(request.body)
        response = requests.Response()
        response.status_code, response.raw = 200, io.BytesIO(b"{}")
        return response

    def close(self):
        """Nothing to release."""


def test_upload_does_not_load_the_image_in_memory(tmp_path):
    """A memory image can be larger than the RAM of the machine that uploads it."""
    size = 64 * 1024 * 1024
    image = tmp_path / "memory.raw"
    with image.open("wb") as handle:
        handle.truncate(size)
    session, adapter = requests.Session(), DrainAdapter()
    session.mount("http://", adapter)

    tracemalloc.start()
    try:
        OrochiClient("http://orochi.test", session=session).upload_dump(image, name="big")
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert adapter.sent == int(adapter.headers["Content-Length"]) > size
    assert peak < 4 * 1024 * 1024


def test_list_dumps_shows_only_visible_ones_and_filters(api, user, dump):
    """The list follows the permissions of the user, the operating system and the page."""
    assert api.list_dumps() == []
    assign_perm("website.can_see", user, dump)
    assert [item["index"] for item in api.list_dumps()] == [str(dump.index)]
    other = "Linux" if dump.operating_system == "Windows" else "Windows"
    assert api.list_dumps(operating_system=other) == []
    assert api.list_dumps(limit=1, offset=1) == []


def test_wait_for_dump(api, user, dump):
    """Waits while the dump is processing, returns it afterwards."""
    assign_perm("website.can_see", user, dump)
    Dump.objects.filter(pk=dump.pk).update(status=DUMP_STATUS_CREATED)
    with pytest.raises(TimeoutError):
        api.wait_for_dump(dump.index, poll_interval=0, timeout=0)
    Dump.objects.filter(pk=dump.pk).update(status=DUMP_STATUS_COMPLETED)
    assert api.wait_for_dump(dump.index)["status_display"] == "Completed"


def test_cases_are_created_and_listed(api):
    """A case is created once and found in the list."""
    case = api.create_case("IR-7", description="phishing")
    assert case["description"] == "phishing"
    assert api.create_case("IR-7")["id"] == case["id"]
    assert [item["id"] for item in api.list_cases()] == [case["id"]]
    assert api.list_cases(limit=1, offset=1) == []


def test_run_plugin_sends_parameters_and_priority(api, dump, result, runs):
    """Parameters keep their type, text ones are converted by the server, and the priority is applied."""
    api.run_plugin(dump.index, PLUGIN, parameters={"pid": [4, 8], "physical": True}, priority=20)
    assert runs == [({"pid": [4, 8], "physical": True}, 20)]
    result.refresh_from_db()
    assert result.result == RESULT_STATUS_RUNNING

    with pytest.raises(OrochiAPIError) as error:
        api.run_plugin(dump.index, PLUGIN)
    assert error.value.status_code == 409


def test_run_plugin_uploads_files(api, dump, result, runs, tmp_path, monkeypatch):
    """A file parameter is uploaded next to the other parameters."""
    received = {}

    def fake_store(index, plugin, upload):
        """Keep the uploaded file."""
        received[upload.name] = upload.read()
        return "/media/rules.yar"

    monkeypatch.setattr("orochi.api.routers.dumps.handle_uploaded_file", fake_store)
    rules = tmp_path / "rules.yar"
    rules.write_bytes(b"rule x { condition: true }")
    api.run_plugin(dump.index, PLUGIN, parameters={"physical": False}, files={"rules": rules}, priority=5)
    assert received == {"rules.yar": b"rule x { condition: true }"}
    assert runs == [({"physical": False, "rules": f"file:{pathname2url('/media/rules.yar')}"}, 5)]


def test_plugins_and_their_parameters(api, result, monkeypatch):
    """Installed plugins are listed, also by operating system."""
    monkeypatch.setattr(
        "orochi.api.routers.plugins.get_parameters",
        lambda name: [{"name": "pid", "mode": "list", "type": "int", "optional": True, "default": None}],
    )
    assert PLUGIN in [plugin["name"] for plugin in api.list_plugins("Windows")]
    assert PLUGIN not in [plugin["name"] for plugin in api.list_plugins("Linux")]
    assert api.get_plugin_parameters(PLUGIN)[0]["name"] == "pid"


def test_task_queue(api, dump, result, monkeypatch):
    """A running plugin is found in the queue, moved ahead and refused for a retry."""
    cluster = ([], {}, {}, 0)
    moved = []
    monkeypatch.setattr("orochi.api.routers.tasks.get_dask_cluster_state", lambda: cluster)
    monkeypatch.setattr("orochi.api.routers.tasks._get_dask_client", lambda timeout="2s": None)
    monkeypatch.setattr(
        "orochi.api.routers.tasks.reprioritize_queued",
        lambda client, priority, **kwargs: moved.append((priority, kwargs)) or 1,
    )
    Result.objects.filter(pk=result.pk).update(result=RESULT_STATUS_RUNNING)
    task_id = f"result_{result.pk}"

    page = api.list_tasks(task_type="plugin", dump_id=dump.pk, search="pslist")
    assert [task["task_id"] for task in page["tasks"]] == [task_id]
    assert api.list_tasks(search="no-such-task")["tasks"] == []
    assert api.get_tasks_summary()["workers_count"] == 0
    assert api.get_task(task_id)["task_id"] == task_id

    api.prioritize_task(task_id, 30)
    assert moved == [(30, {"prefix": f"run_plugin-{result.pk}-"})]
    with pytest.raises(OrochiAPIError) as error:
        api.retry_task(task_id, priority=5)
    assert error.value.status_code == 400 and "already queued or running" in str(error.value)


def test_cancel_task(api, result, monkeypatch):
    """A running plugin is cancelled."""
    monkeypatch.setattr("orochi.api.routers.utils._get_dask_client", lambda timeout="2s": None)
    monkeypatch.setattr("orochi.api.routers.utils.cancel_plugin_tasks", lambda *args, **kwargs: None)
    Result.objects.filter(pk=result.pk).update(result=RESULT_STATUS_RUNNING)
    api.cancel_task(f"result_{result.pk}")
    result.refresh_from_db()
    assert result.result != RESULT_STATUS_RUNNING


def test_task_ids_are_escaped():
    """Ids of raw scheduler tasks may hold any character."""
    assert OrochiClient._task_path("a/b c?", "/kill") == "/api/tasks/a%2Fb%20c%3F/kill"


@pytest.fixture
def cli(api, monkeypatch, capsys):
    """Run ``orochi-cli`` against the API and return the JSON it prints."""
    monkeypatch.setattr(orochi_cli, "OrochiClient", lambda **kwargs: api)

    def run(*argv):
        """Run one command."""
        assert orochi_cli.main(list(argv)) == 0
        return json.loads(capsys.readouterr().out)

    return run


def test_cli_runs_a_plugin_and_waits(cli, api, dump, result, runs, monkeypatch):
    """``plugin run`` turns NAME=VALUE pairs into parameters and can wait for the end."""
    waited = []
    monkeypatch.setattr(api, "wait_for_plugin", lambda *args: waited.append(args) or {"result": RESULT_STATUS_SUCCESS})
    printed = cli(
        "plugin", "run", str(dump.index), PLUGIN, "--param", "pid=4,8", "--param", "physical=true",
        "--priority", "20", "--wait",
    )  # fmt: skip
    assert printed == {"result": RESULT_STATUS_SUCCESS}
    assert runs == [({"pid": [4, 8], "physical": True}, 20)]
    assert waited == [(str(dump.index), PLUGIN)]


def test_cli_uploads_lists_and_manages_cases(cli, tmp_path, settings, monkeypatch):
    """Upload options, dump list and cases from the command line."""
    settings.MEDIA_ROOT = str(tmp_path / "media")
    image = tmp_path / "memory.raw"
    image.write_bytes(b"memory")
    index = cli("upload", str(image), "--name", "n", "--folder", "IR-7", "--host", "web01")["index"]
    assert [(dump["index"], dump["folder"]["name"]) for dump in cli("dumps", "--os", "Windows")] == [(index, "IR-7")]
    case = cli("cases", "create", "IR-7")
    assert [item["id"] for item in cli("cases", "list")] == [case["id"]]


def test_cli_takes_the_archive_password_from_the_environment(monkeypatch):
    """The password does not have to be written on the command line."""
    monkeypatch.setenv("OROCHI_DUMP_PASSWORD", "s3cret")
    assert orochi_cli.build_parser().parse_args(["upload", "x", "--name", "n"]).password == "s3cret"


def test_cli_manages_tasks(cli, api, monkeypatch):
    """Every task command reaches its client method."""
    calls = []
    for name in ("list_tasks", "get_tasks_summary", "get_task", "prioritize_task", "retry_task", "cancel_task"):
        monkeypatch.setattr(api, name, lambda *args, _name=name, **kwargs: calls.append((_name, args)) or {})
    cli("task", "list", "--status", "Queued")
    cli("task", "summary")
    cli("task", "show", "result_1")
    cli("task", "prioritize", "result_1", "--priority", "30")
    cli("task", "retry", "result_1")
    cli("task", "cancel", "result_1")
    assert calls == [
        ("list_tasks", ()),
        ("get_tasks_summary", ()),
        ("get_task", ("result_1",)),
        ("prioritize_task", ("result_1", 30)),
        ("retry_task", ("result_1",)),
        ("cancel_task", ("result_1",)),
    ]


def test_every_cli_command_has_a_handler():
    """Each command and action of the parser is in COMMANDS, and the other way round."""

    def actions(parser):
        """Names and parsers of the subcommands of ``parser``."""
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                return action.choices
        return {None: None}

    parsed = {
        (command, name) for command, parser in actions(orochi_cli.build_parser()).items() for name in actions(parser)
    }
    assert parsed == set(orochi_cli.COMMANDS)


def test_cli_rejects_a_parameter_without_value(capsys):
    """NAME=VALUE is required."""
    with pytest.raises(SystemExit):
        orochi_cli.build_parser().parse_args(["plugin", "run", "idx", PLUGIN, "--param", "pid"])
    assert "expected NAME=VALUE" in capsys.readouterr().err


def test_dump_iocs_list_scan_and_enrich(api, user, dump, monkeypatch):
    """IOC listing filters, scanning extracts public IPs, and enrichment updates the IOC."""
    assign_perm("website.can_see", user, dump)
    ip_ioc = DumpIOC.objects.create(
        dump=dump,
        ioc_type="ip",
        value="93.184.216.34",
        source_plugin="windows.netscan.NetScan",
        is_malicious=True,
        threat_score=90,
    )
    DumpIOC.objects.create(
        dump=dump,
        ioc_type="domain",
        value="benign.example.com",
        source_plugin="dnscache.DnsCache",
        is_malicious=False,
        threat_score=0,
    )

    all_iocs = api.get_dump_iocs(dump.index)
    assert all_iocs["total_count"] == 2
    assert all_iocs["malicious_count"] == 1
    assert [row["value"] for row in api.get_dump_iocs(dump.index, ioc_type="ip")["iocs"]] == ["93.184.216.34"]
    assert [row["value"] for row in api.get_dump_iocs(dump.index, is_malicious=True)["iocs"]] == ["93.184.216.34"]
    assert [row["value"] for row in api.get_dump_iocs(dump.index, is_malicious=False)["iocs"]] == ["benign.example.com"]
    assert [row["value"] for row in api.get_dump_iocs(dump.index, search="benign")["iocs"]] == ["benign.example.com"]

    netscan, _ = Plugin.objects.get_or_create(name="windows.netscan.NetScan", defaults={"operating_system": "Windows"})
    net_res = Result.objects.create(dump=dump, plugin=netscan, result=RESULT_STATUS_SUCCESS)
    Value.objects.create(
        result=net_res,
        value={
            "Proto": "TCPv4",
            "LocalAddr": "10.0.0.5",
            "LocalPort": 49152,
            "ForeignAddr": "93.184.216.35",
            "ForeignPort": 443,
            "State": "ESTABLISHED",
            "PID": 1234,
            "Owner": "beacon.exe",
        },
    )

    scanned = api.scan_dump_iocs(dump.index)
    assert "93.184.216.35" in {row["value"] for row in scanned["iocs"]}

    def fake_enrich(ioc):
        ioc.threat_score = 80
        ioc.is_malicious = True
        ioc.enrichment = {"vt": {"malicious": 5}}
        ioc.save(update_fields=["threat_score", "is_malicious", "enrichment"])

    monkeypatch.setattr("orochi.website.ioc.enrich_ioc", fake_enrich)
    monkeypatch.setattr(
        "orochi.website.ioc.enrich_iocs",
        lambda iocs: {"success": True, "message": f"Enriched {iocs.count()} IOCs"},
    )

    enriched = api.enrich_dump_ioc(dump.index, ip_ioc.pk)
    assert enriched["threat_score"] == 80
    assert enriched["enrichment"] == {"vt": {"malicious": 5}}

    batch = api.enrich_dump_iocs(dump.index)
    assert "Enriched" in batch["message"]


def test_dump_network_process_tree_and_timeline(api, user, dump):
    """Network report, process tree and super-timeline endpoints return structured dump artefacts."""
    assign_perm("website.can_see", user, dump)

    netscan, _ = Plugin.objects.get_or_create(name="windows.netscan.NetScan", defaults={"operating_system": "Windows"})
    net_res = Result.objects.create(dump=dump, plugin=netscan, result=RESULT_STATUS_SUCCESS)
    Value.objects.create(
        result=net_res,
        value={
            "Proto": "TCPv4",
            "LocalAddr": "10.0.0.5",
            "LocalPort": 51000,
            "ForeignAddr": "93.184.216.34",
            "ForeignPort": 443,
            "State": "ESTABLISHED",
            "PID": 1234,
            "Owner": "cmd.exe",
        },
    )

    pslist, _ = Plugin.objects.get_or_create(name=PLUGIN, defaults={"operating_system": "Windows"})
    ps_res = Result.objects.create(dump=dump, plugin=pslist, result=RESULT_STATUS_SUCCESS)
    Value.objects.create(result=ps_res, value={"PID": 4, "PPID": 0, "ImageFileName": "System"})
    Value.objects.create(result=ps_res, value={"PID": 1234, "PPID": 4, "ImageFileName": "cmd.exe"})

    timeliner, _ = Plugin.objects.get_or_create(name="timeliner.Timeliner", defaults={"operating_system": "Other"})
    tl_res = Result.objects.create(dump=dump, plugin=timeliner, result=RESULT_STATUS_SUCCESS)
    Value.objects.create(
        result=tl_res,
        value={
            "Plugin": "PsList",
            "Description": "Process cmd.exe started",
            "Created Date": "2026-12-10 10:00:00",
        },
    )

    network = api.get_dump_network(dump.index)
    assert network["stats"]["total_sockets"] == 1
    assert network["sockets"][0]["foreign_addr"] == "93.184.216.34"

    tree = api.get_dump_process_tree(dump.index)
    assert tree["dump"]["total_processes"] == 2
    assert {node["pid"] for node in tree["nodes"]} == {4, 1234}

    timeline = api.get_dump_timeline(dump.index, limit=10)
    assert timeline["dump_index"] == str(dump.index)
    assert len(timeline["events"]) >= 1


def test_global_search(api, user, dump):
    """Global search finds visible cases, dumps and plugin rows, and respects scope."""
    assign_perm("website.can_see", user, dump)
    needle = "ClientSearchNeedle"
    Case.objects.create(name=f"{needle} Case", user=user)
    dump.name = f"{needle} Dump"
    dump.save(update_fields=["name"])

    pslist, _ = Plugin.objects.get_or_create(name=PLUGIN, defaults={"operating_system": "Windows"})
    res = Result.objects.create(dump=dump, plugin=pslist, result=RESULT_STATUS_SUCCESS)
    Value.objects.create(result=res, value={"PID": 42, "ImageFileName": f"{needle}.exe"})

    all_hits = api.search(needle)
    assert all_hits["cases_count"] >= 1
    assert all_hits["dumps_count"] >= 1
    assert all_hits["plugin_results_count"] >= 1

    cases_only = api.search(needle, scope="cases", limit=5)
    assert cases_only["cases_count"] >= 1
    assert cases_only["dumps_count"] == 0
    assert cases_only["plugin_results_count"] == 0


def test_diff_dumps(api, user, admin, dump):
    """Temporal diff compares processes between two dumps and honors reverse."""
    assign_perm("website.can_see", user, dump)
    dump_b = Dump.objects.create(
        operating_system="Windows",
        name="later_dump",
        index=str(uuid4()),
        author=admin,
        upload=SimpleUploadedFile("later.raw", b"later"),
        sha256=hashlib.sha256(b"later").hexdigest(),
    )
    Dump.objects.filter(pk=dump_b.pk).update(created_at=timezone.now() + timedelta(minutes=10))
    assign_perm("website.can_see", user, dump_b)

    pslist, _ = Plugin.objects.get_or_create(name=PLUGIN, defaults={"operating_system": "Windows"})
    res_a = Result.objects.create(dump=dump, plugin=pslist, result=RESULT_STATUS_SUCCESS)
    Value.objects.create(result=res_a, value={"PID": 4, "PPID": 0, "ImageFileName": "System"})
    Value.objects.create(result=res_a, value={"PID": 100, "PPID": 4, "ImageFileName": "old.exe"})

    res_b = Result.objects.create(dump=dump_b, plugin=pslist, result=RESULT_STATUS_SUCCESS)
    Value.objects.create(result=res_b, value={"PID": 4, "PPID": 0, "ImageFileName": "System"})
    Value.objects.create(result=res_b, value={"PID": 200, "PPID": 4, "ImageFileName": "new.exe"})

    diff = api.diff_dumps(dump.index, dump_b.index)
    assert diff["meta"]["is_reversed"] is False
    assert diff["processes"]["persisted_count"] == 1
    assert diff["processes"]["terminated_count"] == 1
    assert diff["processes"]["new_count"] == 1

    rev = api.diff_dumps(dump.index, dump_b.index, reverse=True)
    assert rev["meta"]["is_reversed"] is True
    assert rev["t1"]["index"] == str(dump_b.index)


def test_cli_investigation_commands(cli, api, monkeypatch):
    """Every investigation CLI command reaches its client method with parsed arguments."""
    calls = []
    for name in (
        "get_dump_iocs",
        "scan_dump_iocs",
        "enrich_dump_ioc",
        "enrich_dump_iocs",
        "get_dump_network",
        "get_dump_process_tree",
        "get_dump_timeline",
        "search",
        "diff_dumps",
    ):
        monkeypatch.setattr(api, name, lambda *args, _name=name, **kwargs: calls.append((_name, args, kwargs)) or {})

    cli("iocs", "list", "idx-1", "--type", "ip", "--malicious", "--search", "93.184")
    cli("iocs", "list", "idx-1", "--not-malicious")
    cli("iocs", "scan", "idx-1")
    cli("iocs", "enrich", "idx-1", "7")
    cli("iocs", "enrich-all", "idx-1")
    cli("network", "idx-1")
    cli("process-tree", "idx-1")
    cli("timeline", "idx-1", "--limit", "250")
    cli("search", "mimikatz", "--scope", "results", "--limit", "20")
    cli("diff", "idx-1", "idx-2", "--reverse")

    assert calls == [
        ("get_dump_iocs", ("idx-1",), {"ioc_type": "ip", "is_malicious": True, "search": "93.184"}),
        ("get_dump_iocs", ("idx-1",), {"ioc_type": None, "is_malicious": False, "search": None}),
        ("scan_dump_iocs", ("idx-1",), {}),
        ("enrich_dump_ioc", ("idx-1", 7), {}),
        ("enrich_dump_iocs", ("idx-1",), {}),
        ("get_dump_network", ("idx-1",), {}),
        ("get_dump_process_tree", ("idx-1",), {}),
        ("get_dump_timeline", ("idx-1",), {"limit": 250}),
        ("search", ("mimikatz",), {"scope": "results", "limit": 20}),
        ("diff_dumps", ("idx-1", "idx-2"), {"reverse": True}),
    ]


def test_case_notes_and_timeline(api):
    """Case notes CRUD and manual case timeline events work through the real API."""
    case = api.create_case("Case Work")
    case_id = case["id"]

    note = api.create_case_note(case_id, "Initial finding", "Suspicious PowerShell")
    assert note["title"] == "Initial finding"
    assert [row["id"] for row in api.list_case_notes(case_id)] == [note["id"]]

    updated = api.update_case_note(case_id, note["id"], title="Confirmed", content="Encoded payload")
    assert (updated["title"], updated["content"]) == ("Confirmed", "Encoded payload")

    deleted_note = api.delete_case_note(case_id, note["id"])
    assert "deleted" in deleted_note["message"].lower()
    assert api.list_case_notes(case_id) == []

    event = api.create_case_timeline_event(
        case_id,
        "2026-12-10T10:00:00Z",
        "Initial access via phishing",
        event_type="Initial Access",
    )
    assert event["description"] == "Initial access via phishing"
    assert any(item.get("id") == event["id"] for item in api.get_case_timeline(case_id))

    deleted_event = api.delete_case_timeline_event(case_id, event["id"])
    assert "deleted" in deleted_event["message"].lower()
    assert not any(item.get("id") == event["id"] for item in api.get_case_timeline(case_id))


def test_promote_finding_secret_and_triage(api, user, dump):
    """Secrets and triage findings promote to an existing case or a new case."""
    assign_perm("website.can_see", user, dump)
    case = api.create_case("Existing Case")

    secret = DumpSecret.objects.create(
        dump=dump,
        category="api_key",
        rule_name="Test Token",
        matched_data="secret_value",
        masked_data="sec***lue",
    )
    triage = TriageFinding.objects.create(
        dump=dump,
        rule_id="RULE_1",
        rule_name="Suspicious Shell",
        category="process",
        severity="High",
        score=50,
        description="cmd spawned powershell",
    )

    secret_res = api.promote_finding(
        "secret",
        secret.pk,
        case_id=case["id"],
        severity="High",
        mitre_technique="T1552",
        note="leaked key",
        tags=["cred"],
    )
    assert "promoted" in secret_res["message"].lower()
    assert Finding.objects.filter(case_id=case["id"], mitre_attack_technique="T1552", note="leaked key").exists()

    triage_res = api.promote_finding(
        "triage",
        triage.pk,
        new_case_name="Promoted Triage Case",
        severity="Critical",
    )
    assert "promoted" in triage_res["message"].lower()
    new_case = Case.objects.get(name="Promoted Triage Case", user=user)
    assert Finding.objects.filter(case=new_case, severity="Critical").exists()


def test_case_graph_build_and_read(api, user, dump):
    """Building a case forensic graph creates process/injection nodes and filters malicious-only."""
    assign_perm("website.can_see", user, dump)
    case = api.create_case("Graph Case")
    case_id = case["id"]
    Evidence.objects.create(case_id=case_id, dump=dump, name="RAM")

    pslist, _ = Plugin.objects.get_or_create(name=PLUGIN, defaults={"operating_system": "Windows"})
    res_ps = Result.objects.create(dump=dump, plugin=pslist, result=RESULT_STATUS_SUCCESS)
    Value.objects.create(result=res_ps, value={"PID": 1000, "PPID": 400, "ImageFileName": "cmd.exe"})
    Value.objects.create(result=res_ps, value={"PID": 2000, "PPID": 1000, "ImageFileName": "powershell.exe"})

    malfind, _ = Plugin.objects.get_or_create(name="windows.malfind.Malfind", defaults={"operating_system": "Windows"})
    res_mal = Result.objects.create(dump=dump, plugin=malfind, result=RESULT_STATUS_SUCCESS)
    Value.objects.create(
        result=res_mal,
        value={"PID": 2000, "Start VPN": "0x2a00000", "Protection": "PAGE_EXECUTE_READWRITE"},
    )

    built = api.build_case_graph(case_id)
    assert len(built["nodes"]) >= 2
    assert len(built["edges"]) >= 1

    full = api.get_case_graph(case_id)
    mal_only = api.get_case_graph(case_id, include_benign=False)
    assert len(mal_only["nodes"]) < len(full["nodes"])
    assert mal_only["nodes"]
    assert all(node["is_malicious"] for node in mal_only["nodes"])


def test_cli_case_work_commands(cli, api, monkeypatch):
    """Every case work CLI command reaches its client method with parsed arguments."""
    calls = []
    for name in (
        "list_case_notes",
        "create_case_note",
        "update_case_note",
        "delete_case_note",
        "get_case_timeline",
        "create_case_timeline_event",
        "delete_case_timeline_event",
        "get_case_graph",
        "build_case_graph",
        "promote_finding",
    ):
        monkeypatch.setattr(api, name, lambda *args, _name=name, **kwargs: calls.append((_name, args, kwargs)) or {})

    cli("cases", "notes", "3")
    cli("cases", "note-add", "3", "Title", "--content", "Body")
    cli("cases", "note-update", "3", "9", "--title", "New", "--content", "Text")
    cli("cases", "note-delete", "3", "9")
    cli("cases", "timeline", "3")
    cli("cases", "timeline-add", "3", "2026-12-10T10:00:00Z", "Seen beacon", "--type", "C2")
    cli("cases", "timeline-delete", "3", "11")
    cli("cases", "graph", "3", "--malicious-only", "--min-score", "50")
    cli("cases", "graph-build", "3")
    cli(
        "cases",
        "promote",
        "triage",
        "42",
        "--case-id",
        "3",
        "--severity",
        "High",
        "--mitre",
        "T1059",
        "--note",
        "confirmed",
        "--tag",
        "ps",
        "--tag",
        "c2",
    )
    cli("cases", "promote", "secret", "7", "--new-case", "IR-99")

    assert calls == [
        ("list_case_notes", (3,), {}),
        ("create_case_note", (3, "Title"), {"content": "Body"}),
        ("update_case_note", (3, 9), {"title": "New", "content": "Text"}),
        ("delete_case_note", (3, 9), {}),
        ("get_case_timeline", (3,), {}),
        ("create_case_timeline_event", (3, "2026-12-10T10:00:00Z", "Seen beacon"), {"event_type": "C2"}),
        ("delete_case_timeline_event", (3, 11), {}),
        ("get_case_graph", (3,), {"include_benign": False, "min_score": 50}),
        ("build_case_graph", (3,), {}),
        (
            "promote_finding",
            ("triage", 42),
            {
                "case_id": 3,
                "new_case_name": None,
                "severity": "High",
                "mitre_technique": "T1059",
                "note": "confirmed",
                "tags": ["ps", "c2"],
            },
        ),
        (
            "promote_finding",
            ("secret", 7),
            {
                "case_id": None,
                "new_case_name": "IR-99",
                "severity": "Medium",
                "mitre_technique": None,
                "note": None,
                "tags": [],
            },
        ),
    ]


def test_dump_integrity_checks_and_verify(api, user, dump, monkeypatch):
    """Integrity checks are listed and on-demand verification enqueues the task."""
    assign_perm("website.can_see", user, dump)
    IntegrityCheck.objects.create(
        dump=dump,
        kind="received",
        target="test.raw",
        expected_sha256="a" * 64,
        actual_sha256="a" * 64,
        ok=True,
        user=user,
    )

    checks = api.list_integrity_checks(dump.index)
    assert len(checks) == 1
    assert checks[0]["kind"] == "received"
    assert checks[0]["ok"] is True

    enqueued = []
    monkeypatch.setattr(
        "orochi.website.tasks.verify_dump_integrity_task",
        SimpleNamespace(enqueue=lambda **kwargs: enqueued.append(kwargs)),
    )
    resp = api.verify_dump_integrity(dump.index)
    assert "started" in resp["message"].lower()
    assert enqueued == [{"dump_pk": dump.pk, "user_pk": user.pk}]


def test_plugin_run_history_and_snapshots(api, user, dump, result, tmp_path, monkeypatch):
    """Run history lists runs and archived snapshots can be downloaded and deleted."""
    snap_bytes = gzip.compress(b'{"PID": 4}\n')
    snap_file = tmp_path / "run1.jsonl.gz"
    snap_file.write_bytes(snap_bytes)

    ResultRun.objects.create(
        result=result,
        number=1,
        status=RESULT_STATUS_SUCCESS,
        user=user,
        row_count=1,
        rows_sha256="b" * 64,
        snapshot_path=str(snap_file),
        snapshot_sha256=hashlib.sha256(snap_bytes).hexdigest(),
        snapshot_size=len(snap_bytes),
    )
    monkeypatch.setattr("orochi.website.integrity.verify_dump_for_use", lambda *args, **kwargs: None)

    runs_list = api.list_plugin_runs(dump.index, PLUGIN)
    assert len(runs_list) == 1
    assert runs_list[0]["number"] == 1
    assert runs_list[0]["has_snapshot"] is True

    downloaded = api.download_plugin_run_snapshot(dump.index, PLUGIN, 1)
    assert downloaded == snap_bytes

    deleted = api.delete_plugin_run_snapshot(dump.index, PLUGIN, 1)
    assert "deleted" in deleted["message"].lower()
    assert not snap_file.exists()


def test_dump_symbols_diagnosis_auto_resolve_and_retry(api, user, dump, monkeypatch):
    """Symbol diagnosis, auto-resolve and unsatisfied-plugin retry reach the backend."""
    assign_perm("website.can_see", user, dump)
    monkeypatch.setattr("orochi.utils.volatility_dask_elk.invalidate_vol3_config_cache", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        "orochi.website.symbols_assistant.diagnose_symbols",
        lambda d: {"status": "missing", "banner": "Linux"},
    )
    resolved_calls = []

    def fake_auto_resolve(d, custom_path=None, user=None):
        resolved_calls.append(custom_path)
        return {"success": True, "message": "Resolved"}

    monkeypatch.setattr("orochi.website.symbols_assistant.auto_resolve_symbols", fake_auto_resolve)
    monkeypatch.setattr(
        "orochi.website.symbols_assistant.retry_unsatisfied_plugins",
        lambda d, user=None: ["linux.pslist.PsList"],
    )

    diag = api.diagnose_dump_symbols(dump.index)
    assert diag["status"] == "missing"

    res = api.auto_resolve_dump_symbols(dump.index, paths=["/sym/linux.json.xz"])
    assert res["message"] == "Resolved"
    assert resolved_calls == [["/sym/linux.json.xz"]]

    retried = api.retry_dump_symbols(dump.index)
    assert "linux.pslist.PsList" in retried["message"]


def test_recycle_bin_lifecycle_and_explicit_permanent_deletion(api, user, admin, dump, monkeypatch):
    """Soft-delete, list, restore, explicit purge(confirm=True) and permanent delete."""
    assign_perm("website.can_see", user, dump)
    purged = []
    monkeypatch.setattr("orochi.api.routers.dumps.retention_days", lambda: 7)
    monkeypatch.setattr("orochi.api.routers.dumps.schedule_purge", lambda: None)
    monkeypatch.setattr(
        "orochi.api.routers.dumps.purge",
        lambda d: purged.append(str(d.index)) or d.delete(),
    )

    soft = api.delete_dump(dump.index)
    assert "recycle bin" in soft["message"].lower()
    assert [item["index"] for item in api.list_recycle_bin()] == [str(dump.index)]

    restored = api.restore_dump(dump.index)
    assert "restored" in restored["message"].lower()
    assert api.list_recycle_bin() == []
    assert api.get_dump(dump.index)["index"] == str(dump.index)

    api.delete_dump(dump.index)
    with pytest.raises(ValueError, match="confirm=True"):
        api.purge_dump(dump.index)
    assert [item["index"] for item in api.list_recycle_bin()] == [str(dump.index)]

    purged_resp = api.purge_dump(dump.index, confirm=True)
    assert "permanently" in purged_resp["message"].lower()
    assert purged == [str(dump.index)]
    assert not Dump.objects.filter(index=dump.index).exists()

    dump_b = Dump.objects.create(
        operating_system="Linux",
        name="direct_delete_dump",
        index=str(uuid4()),
        author=admin,
        upload=SimpleUploadedFile("b.raw", b"b"),
        sha256=hashlib.sha256(b"b").hexdigest(),
    )
    assign_perm("website.can_see", user, dump_b)
    direct = api.delete_dump(dump_b.index, permanent=True)
    assert "permanently" in direct["message"].lower()
    assert not Dump.objects.filter(index=dump_b.index).exists()


def test_cli_evidence_symbols_and_recycle_bin_commands(cli, api, tmp_path, monkeypatch, capsys):
    """Evidence, symbols and recycle-bin CLI commands dispatch cleanly and guard permanent deletion."""
    calls = []
    for name in (
        "list_integrity_checks",
        "verify_dump_integrity",
        "list_plugin_runs",
        "delete_plugin_run_snapshot",
        "diagnose_dump_symbols",
        "auto_resolve_dump_symbols",
        "retry_dump_symbols",
        "list_recycle_bin",
        "delete_dump",
        "restore_dump",
        "purge_dump",
    ):
        monkeypatch.setattr(api, name, lambda *args, _name=name, **kwargs: calls.append((_name, args, kwargs)) or {})
    monkeypatch.setattr(
        api,
        "download_plugin_run_snapshot",
        lambda idx, plugin, num: calls.append(("download_plugin_run_snapshot", (idx, plugin, num), {})) or b"gzdata",
    )

    out_file = tmp_path / "snap.jsonl.gz"
    cli("integrity", "checks", "idx-1")
    cli("integrity", "verify", "idx-1")
    cli("plugin", "runs", "idx-1", PLUGIN)
    assert orochi_cli.main(["plugin", "snapshot-download", "idx-1", PLUGIN, "2", "-o", str(out_file)]) == 0
    capsys.readouterr()
    assert out_file.read_bytes() == b"gzdata"
    cli("plugin", "snapshot-delete", "idx-1", PLUGIN, "2")
    cli("symbols", "diagnosis", "idx-1")
    cli("symbols", "auto-resolve", "idx-1", "--path", "/a.json.xz", "--path", "/b.json.xz")
    cli("symbols", "retry", "idx-1")
    cli("recycle-bin", "list")
    cli("recycle-bin", "delete", "idx-1")
    cli("recycle-bin", "restore", "idx-1")
    cli("recycle-bin", "delete", "idx-1", "--permanent", "--yes")
    cli("recycle-bin", "purge", "idx-1", "--yes")

    assert calls == [
        ("list_integrity_checks", ("idx-1",), {}),
        ("verify_dump_integrity", ("idx-1",), {}),
        ("list_plugin_runs", ("idx-1", PLUGIN), {}),
        ("download_plugin_run_snapshot", ("idx-1", PLUGIN, 2), {}),
        ("delete_plugin_run_snapshot", ("idx-1", PLUGIN, 2), {}),
        ("diagnose_dump_symbols", ("idx-1",), {}),
        ("auto_resolve_dump_symbols", ("idx-1",), {"paths": ["/a.json.xz", "/b.json.xz"]}),
        ("retry_dump_symbols", ("idx-1",), {}),
        ("list_recycle_bin", (), {}),
        ("delete_dump", ("idx-1",), {"permanent": False}),
        ("restore_dump", ("idx-1",), {}),
        ("delete_dump", ("idx-1",), {"permanent": True}),
        ("purge_dump", ("idx-1",), {"confirm": True}),
    ]

    # Safety guards: non-interactive without --yes is refused
    calls.clear()
    monkeypatch.setattr(orochi_cli.sys.stdin, "isatty", lambda: False)
    with pytest.raises(SystemExit) as exc:
        orochi_cli.main(["recycle-bin", "purge", "idx-1"])
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        orochi_cli.main(["recycle-bin", "delete", "idx-1", "--permanent"])
    assert exc.value.code == 2
    assert calls == []

    # Interactive: 'no' aborts, 'yes' proceeds
    monkeypatch.setattr(orochi_cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt: "no")
    with pytest.raises(SystemExit) as exc:
        orochi_cli.main(["recycle-bin", "purge", "idx-1"])
    assert exc.value.code == 1
    assert calls == []

    monkeypatch.setattr("builtins.input", lambda prompt: "yes")
    cli("recycle-bin", "purge", "idx-1")
    assert calls == [("purge_dump", ("idx-1",), {"confirm": True})]


def test_detection_rules_crud_validate_and_hunt(api, monkeypatch):
    """Unified detection rules can be validated, created, listed, updated, hunted and deleted."""
    assert api.validate_detection_rule("text", "powershell -enc")["valid"] is True

    rule = api.create_detection_rule("PS Watch", engine="text", mode="watch", definition="powershell -enc")
    assert rule["enabled"] is True

    listed = api.list_detection_rules(engine="text", enabled=True, query="PS Watch")
    assert [row["id"] for row in listed] == [rule["id"]]

    updated = api.update_detection_rule(rule["id"], enabled=False, description="updated")
    assert updated["enabled"] is False
    assert updated["description"] == "updated"

    monkeypatch.setattr(
        "orochi.api.routers.detection_rules.launch_hunt_from_rule",
        lambda owner, r: SimpleNamespace(pk=77, status="queued", hits_count=0),
    )
    hunted = api.hunt_detection_rule(rule["id"])
    assert hunted == {"hunt_id": 77, "status": "queued", "hits_count": 0}

    deleted = api.delete_detection_rule(rule["id"])
    assert deleted == {"deleted": rule["id"]}
    assert api.list_detection_rules(query="PS Watch") == []


def test_plugin_admin_and_enable_disable(api, admin_api, user, result, tmp_path, monkeypatch):
    """Users toggle automatic plugin execution; admins install, upload and sync plugins."""
    api.set_plugin_enabled(PLUGIN, True)
    assert UserPlugin.objects.get(user=user, plugin__name=PLUGIN).automatic is True
    api.set_plugin_enabled(PLUGIN, False)
    assert UserPlugin.objects.get(user=user, plugin__name=PLUGIN).automatic is False

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("demo.py", "x = 1\n")
    zip_bytes = buf.getvalue()
    zip_sha = hashlib.sha256(zip_bytes).hexdigest()

    monkeypatch.setattr("orochi.api.routers.plugins.validate_public_https_url", lambda url: url)
    monkeypatch.setattr(
        "orochi.api.routers.plugins.requests.get",
        lambda url, allow_redirects=True, timeout=120: SimpleNamespace(ok=True, content=zip_bytes),
    )
    monkeypatch.setattr(
        "orochi.api.routers.plugins.process_plugin_installation",
        lambda *args, **kwargs: ["custom.Demo"],
    )

    with pytest.raises(OrochiAPIError) as exc:
        api.install_plugin("https://example.com/demo.zip", operating_system="Linux", async_mode=False, sha256=zip_sha)
    assert exc.value.status_code == 403

    installed = admin_api.install_plugin(
        "https://example.com/demo.zip", operating_system="Linux", async_mode=False, sha256=zip_sha
    )
    assert installed["installed_plugins"] == ["custom.Demo"]

    zip_path = tmp_path / "demo.zip"
    zip_path.write_bytes(zip_bytes)
    uploaded = admin_api.upload_plugin(zip_path, operating_system="Linux", comment="demo")
    assert uploaded["installed_plugins"] == ["custom.Demo"]

    monkeypatch.setattr(
        "orochi.website.tasks.sync_volatility_plugins",
        SimpleNamespace(enqueue=lambda: SimpleNamespace(id="sync-1")),
    )
    synced = admin_api.sync_plugins()
    assert "sync-1" in synced["message"]


def test_exports_misp_thehive_and_siem(api, user, dump, monkeypatch):
    """MISP, TheHive and SIEM export endpoints receive the client parameters."""
    assign_perm("website.can_see", user, dump)
    ioc = DumpIOC.objects.create(
        dump=dump,
        ioc_type="ip",
        value="93.184.216.34",
        source_plugin="windows.netscan.NetScan",
    )
    case = api.create_case("Export Case")

    misp_calls = []
    monkeypatch.setattr(
        "orochi.website.ioc.export_iocs_to_misp",
        lambda d, iocs, u: (
            misp_calls.append([i.pk for i in iocs])
            or {"success": True, "message": "Exported", "event_id": 10, "exported_count": len(iocs)}
        ),
    )
    misp_one = api.export_dump_misp(dump.index, ioc_ids=[ioc.pk])
    assert misp_one["event_id"] == 10
    misp_all = api.export_dump_misp(dump.index, export_all_iocs=True)
    assert misp_all["exported_count"] == 1
    assert misp_calls == [[ioc.pk], [ioc.pk]]

    thehive_calls = []
    monkeypatch.setattr(
        "orochi.website.integrations.export_case_to_thehive",
        lambda c, push=True, user=None: thehive_calls.append(push) or {"success": True, "case_id": "th-1"},
    )
    th_res = api.export_case_thehive(case["id"], push=False)
    assert th_res == {"success": True, "case_id": "th-1"}
    assert thehive_calls == [False]

    siem_calls = []
    monkeypatch.setattr(
        "orochi.website.integrations.forward_case_to_siem",
        lambda c, provider=None, user=None: siem_calls.append(provider) or {"success": True, "status_code": 200},
    )
    siem_res = api.forward_case_siem(case["id"], provider="splunk")
    assert siem_res == {"success": True, "status_code": 200}
    assert siem_calls == ["splunk"]


def test_cli_admin_and_export_commands(cli, api, tmp_path, monkeypatch):
    """Detection rule, plugin admin and export CLI commands reach their client methods."""
    calls = []
    for name in (
        "list_detection_rules",
        "validate_detection_rule",
        "create_detection_rule",
        "update_detection_rule",
        "delete_detection_rule",
        "hunt_detection_rule",
        "install_plugin",
        "upload_plugin",
        "set_plugin_enabled",
        "sync_plugins",
        "export_dump_misp",
        "export_case_thehive",
        "forward_case_siem",
    ):
        monkeypatch.setattr(api, name, lambda *args, _name=name, **kwargs: calls.append((_name, args, kwargs)) or {})

    def_file = tmp_path / "rule.txt"
    def_file.write_text("powershell -enc", encoding="utf-8")

    cli("rules", "list", "--mode", "watch", "--engine", "text", "--enabled", "--search", "ps")
    cli("rules", "validate", "text", f"@{def_file}", "--mode", "hunt", "--visibility", "team", "--scope", "case")
    cli(
        "rules",
        "create",
        "MyRule",
        f"@{def_file}",
        "--engine",
        "text",
        "--mode",
        "watch",
        "--description",
        "desc",
        "--visibility",
        "team",
        "--os",
        "Windows",
        "--plugin-filter",
        "*cmdline*",
        "--disabled",
    )
    cli("rules", "update", "5", "--name", "Renamed", "--definition", f"@{def_file}", "--disabled")
    cli("rules", "delete", "5")
    cli("rules", "hunt", "5")
    cli("plugin", "install", "https://example.com/p.zip", "--os", "Linux", "--sha256", "abc", "--sync")
    cli("plugin", "upload", "p.zip", "--os", "Windows", "--comment", "c", "--disabled", "--async")
    cli("plugin", "enable", PLUGIN)
    cli("plugin", "disable", PLUGIN)
    cli("plugin", "sync")
    cli("export", "misp", "idx-1", "--ioc-ids", "1", "2", "--all-iocs")
    cli("export", "thehive", "9", "--no-push")
    cli("export", "siem", "9", "--provider", "elastic")

    assert calls == [
        ("list_detection_rules", (), {"mode": "watch", "engine": "text", "enabled": True, "query": "ps"}),
        (
            "validate_detection_rule",
            ("text", "powershell -enc"),
            {"mode": "hunt", "visibility": "team", "scope": "case"},
        ),
        (
            "create_detection_rule",
            ("MyRule",),
            {
                "engine": "text",
                "mode": "watch",
                "definition": "powershell -enc",
                "description": "desc",
                "visibility": "team",
                "operating_system": "Windows",
                "plugin_filter": "*cmdline*",
                "enabled": False,
            },
        ),
        (
            "update_detection_rule",
            (5,),
            {"name": "Renamed", "definition": "powershell -enc", "enabled": False},
        ),
        ("delete_detection_rule", (5,), {}),
        ("hunt_detection_rule", (5,), {}),
        (
            "install_plugin",
            ("https://example.com/p.zip",),
            {"operating_system": "Linux", "async_mode": False, "sha256": "abc"},
        ),
        (
            "upload_plugin",
            ("p.zip",),
            {"operating_system": "Windows", "comment": "c", "disabled": True, "async_mode": True},
        ),
        ("set_plugin_enabled", (PLUGIN, True), {}),
        ("set_plugin_enabled", (PLUGIN, False), {}),
        ("sync_plugins", (), {}),
        ("export_dump_misp", ("idx-1",), {"filepath": None, "ioc_ids": [1, 2], "export_all_iocs": True}),
        ("export_case_thehive", (9,), {"push": False}),
        ("forward_case_siem", (9,), {"provider": "elastic"}),
    ]


def test_plugin_rows_pagination_and_search(api, admin, dump, result):
    """Paginated plugin rows endpoint returns pages, supports search and hides invisible dumps."""
    Value.objects.create(result=result, value={"PID": 4, "ImageFileName": "System"})
    Value.objects.create(result=result, value={"PID": 100, "ImageFileName": "cmd.exe"})
    Value.objects.create(result=result, value={"PID": 200, "ImageFileName": "powershell.exe"})

    page1 = api.get_plugin_rows(dump.index, PLUGIN, limit=2, offset=0)
    assert (page1["total"], page1["limit"], page1["offset"]) == (3, 2, 0)
    assert [row["value"]["ImageFileName"] for row in page1["rows"]] == ["System", "cmd.exe"]

    page2 = api.get_plugin_rows(dump.index, PLUGIN, limit=2, offset=2)
    assert page2["total"] == 3
    assert [row["value"]["ImageFileName"] for row in page2["rows"]] == ["powershell.exe"]

    filtered = api.get_plugin_rows(dump.index, PLUGIN, search="powershell")
    assert filtered["total"] == 1
    assert filtered["rows"][0]["value"]["ImageFileName"] == "powershell.exe"

    hidden_dump = Dump.objects.create(
        operating_system="Windows",
        name="hidden",
        index=str(uuid4()),
        author=admin,
        upload=SimpleUploadedFile("hidden.raw", b"h"),
        sha256=hashlib.sha256(b"h").hexdigest(),
    )
    with pytest.raises(OrochiAPIError) as exc:
        api.get_plugin_rows(hidden_dump.index, PLUGIN)
    assert exc.value.status_code == 404


def test_ctf_categories_objectives_scenario_and_leaderboard(api):
    """CTF categories, objectives, scenario import/export and leaderboard work through the real API."""
    case = api.create_case("CTF Lab")
    case_id = case["id"]
    api.update_case(case_id, is_ctf=True)

    cat_a = api.create_ctf_category(case_id, "Processes")
    cat_b = api.create_ctf_category(case_id, "Temp Category")
    assert {c["name"] for c in api.list_ctf_categories(case_id)} == {"Processes", "Temp Category"}

    renamed = api.rename_ctf_category(case_id, cat_b["id"], "Network")
    assert renamed["name"] == "Network"
    api.delete_ctf_category(case_id, cat_b["id"])
    assert [c["name"] for c in api.list_ctf_categories(case_id)] == ["Processes"]

    obj = api.create_ctf_objective(
        case_id,
        "Find C2",
        {"ImageFileName": "beacon.exe"},
        entity_type="process",
        points=150,
        category_id=cat_a["id"],
    )
    assert [o["title"] for o in api.list_ctf_objectives(case_id)] == ["Find C2"]

    unassigned = api.set_ctf_objective_category(case_id, obj["id"], None)
    assert unassigned["category"] is None
    reassigned = api.set_ctf_objective_category(case_id, obj["id"], cat_a["id"])
    assert reassigned["category"]["id"] == cat_a["id"]

    exported = api.export_ctf_scenario(case_id, fmt="yaml")
    assert exported["format"] == "yaml"
    assert "Find C2" in exported["content"]

    api.delete_ctf_objective(case_id, obj["id"])
    assert api.list_ctf_objectives(case_id) == []

    imported = api.import_ctf_scenario(case_id, exported["content"], replace_existing=True)
    assert imported["objectives_created"] >= 1
    assert [o["title"] for o in api.list_ctf_objectives(case_id)] == ["Find C2"]
    assert api.get_ctf_leaderboard(case_id) == []


def test_cli_plugin_rows_and_ctf_commands(cli, api, tmp_path, monkeypatch, capsys):
    """``plugin rows`` and all ``ctf`` CLI commands reach their client methods cleanly."""
    calls = []
    for name in (
        "get_plugin_rows",
        "list_ctf_objectives",
        "create_ctf_objective",
        "set_ctf_objective_category",
        "delete_ctf_objective",
        "list_ctf_categories",
        "create_ctf_category",
        "rename_ctf_category",
        "delete_ctf_category",
        "import_ctf_scenario",
        "get_ctf_leaderboard",
    ):
        monkeypatch.setattr(api, name, lambda *args, _name=name, **kwargs: calls.append((_name, args, kwargs)) or {})
    monkeypatch.setattr(
        api,
        "export_ctf_scenario",
        lambda case_id, fmt="yaml": (
            calls.append(("export_ctf_scenario", (case_id,), {"fmt": fmt}))
            or {"format": fmt, "content": "mode: training\n"}
        ),
    )

    crit_file = tmp_path / "criteria.json"
    crit_file.write_text('{"ImageFileName": "beacon.exe"}', encoding="utf-8")
    scenario_out = tmp_path / "scenario.yaml"

    cli("plugin", "rows", "idx-1", PLUGIN, "--limit", "50", "--offset", "10", "--search", "cmd")
    cli("ctf", "objectives", "7")
    cli(
        "ctf",
        "objective-create",
        "7",
        "Find C2",
        f"@{crit_file}",
        "--entity-type",
        "process",
        "--points",
        "200",
        "--description",
        "desc",
        "--mitre",
        "T1071",
        "--mitre-bonus",
        "30",
        "--order",
        "2",
        "--category-id",
        "4",
    )
    cli("ctf", "objective-category", "7", "12", "--category-id", "4")
    cli("ctf", "objective-category", "7", "12")
    cli("ctf", "objective-delete", "7", "12")
    cli("ctf", "categories", "7")
    cli("ctf", "category-create", "7", "Persistence")
    cli("ctf", "category-rename", "7", "4", "Execution")
    cli("ctf", "category-delete", "7", "4")
    assert orochi_cli.main(["ctf", "scenario-export", "7", "--format", "yaml", "-o", str(scenario_out)]) == 0
    capsys.readouterr()
    assert scenario_out.read_text(encoding="utf-8") == "mode: training\n"
    cli("ctf", "scenario-import", "7", str(scenario_out), "--replace")
    cli("ctf", "leaderboard", "7")

    assert calls == [
        ("get_plugin_rows", ("idx-1", PLUGIN), {"limit": 50, "offset": 10, "search": "cmd"}),
        ("list_ctf_objectives", (7,), {}),
        (
            "create_ctf_objective",
            (7, "Find C2", {"ImageFileName": "beacon.exe"}),
            {
                "entity_type": "process",
                "points": 200,
                "description": "desc",
                "required_mitre": "T1071",
                "mitre_bonus": 30,
                "order": 2,
                "category_id": 4,
            },
        ),
        ("set_ctf_objective_category", (7, 12, 4), {}),
        ("set_ctf_objective_category", (7, 12, None), {}),
        ("delete_ctf_objective", (7, 12), {}),
        ("list_ctf_categories", (7,), {}),
        ("create_ctf_category", (7, "Persistence"), {}),
        ("rename_ctf_category", (7, 4, "Execution"), {}),
        ("delete_ctf_category", (7, 4), {}),
        ("export_ctf_scenario", (7,), {"fmt": "yaml"}),
        ("import_ctf_scenario", (7, "mode: training\n"), {"replace_existing": True}),
        ("get_ctf_leaderboard", (7,), {}),
    ]


def test_auth_session_password_and_tokens(user, mailoutbox):
    """Session login/logout, password change/reset, and API token CRUD work end-to-end."""
    from django.contrib.auth.tokens import default_token_generator

    user.set_password("OldPass123!")
    user.email = f"{user.username}@example.org"
    user.save()

    dj_client = DjangoTestClient()
    session = requests.Session()
    session.mount("http://", DjangoAdapter(dj_client))
    client = OrochiClient("http://orochi.test", session=session)

    with pytest.raises(OrochiAPIError) as unauth_err:
        client.me()
    assert unauth_err.value.status_code == 401

    logged = client.login(user.username, "OldPass123!")
    assert logged["username"] == user.username
    assert client.me()["username"] == user.username

    created = client.create_token("ci-runner", scopes=["read"])
    assert created["token"].startswith("oro_")
    assert any(t["id"] == created["id"] for t in client.list_tokens())

    # Authenticate a fresh client using the newly minted Bearer token
    token_session = requests.Session()
    token_session.mount("http://", DjangoAdapter(DjangoTestClient()))
    bearer_client = OrochiClient("http://orochi.test", token=created["token"], session=token_session)
    assert bearer_client.me()["username"] == user.username

    revoked = client.revoke_token(created["id"])
    assert "revoked" in revoked["message"].lower()
    assert not any(t["id"] == created["id"] for t in client.list_tokens())

    client.change_password("OldPass123!", "NewPass123!")
    client.logout()
    with pytest.raises(OrochiAPIError) as old_pw_err:
        client.login(user.username, "OldPass123!")
    assert old_pw_err.value.status_code == 403

    client.request_password_reset(user.email)
    assert len(mailoutbox) == 1
    user.refresh_from_db()
    reset_token = default_token_generator.make_token(user)
    reset_user = client.reset_password(user.username, reset_token, "ResetPass123!")
    assert reset_user["username"] == user.username
    client.logout()


def test_users_crud_and_roles(admin_api, api):
    """Superusers can list, create, re-role, and delete users via OrochiClient."""
    uname = f"analyst_{uuid4().hex[:6]}"
    created = admin_api.create_user(
        uname,
        "S3curePass!123",
        email=f"{uname}@example.org",
        first_name="Ada",
        last_name="Lovelace",
        role="Reviewer",
    )
    assert created["username"] == uname

    users_page = admin_api.list_users(limit=50, offset=0)
    assert users_page["count"] >= 1
    assert any(u["username"] == uname for u in users_page["items"])

    updated = admin_api.update_user_role(uname, "Analyst")
    assert updated["username"] == uname

    with pytest.raises(OrochiAPIError) as forbidden:
        api.list_users()
    assert forbidden.value.status_code == 403

    deleted = admin_api.delete_user(uname)
    assert uname in deleted["message"]


def test_bookmarks_folders_hosts_and_case_delete(api, admin_api, result):
    """Bookmarks, folders, hosts, and case deletion work against real Django Ninja endpoints."""
    folder = api.create_folder("incident-2026")
    assert folder["name"] == "incident-2026"
    assert any(f["name"] == "incident-2026" for f in api.list_folders())
    assert "deleted" in api.delete_folder("incident-2026")["message"].lower()

    host_name = f"ws-{uuid4().hex[:6]}"
    host = api.create_host(host_name)
    assert host["name"] == host_name
    assert any(h["name"] == host_name for h in api.list_hosts())
    assert "deleted" in admin_api.delete_host(host_name)["message"].lower()

    bm = api.create_bookmark(
        f"bm-{uuid4().hex[:4]}",
        [result.dump.index],
        result.plugin.name,
        query="lsass",
        star=False,
    )
    assert bm["query"] == "lsass"
    assert any(b["id"] == bm["id"] for b in api.list_bookmarks())
    assert api.get_bookmark(bm["id"])["id"] == bm["id"]

    patched = api.update_bookmark(bm["id"], name=bm["name"], icon=bm["icon"], query="svchost")
    assert patched["query"] == "svchost"
    starred = api.star_bookmark(bm["id"], True)
    assert "starred" in starred["message"].lower()
    assert "deleted" in api.delete_bookmark(bm["id"])["message"].lower()

    case = api.create_case(f"temp-case-{uuid4().hex[:4]}")
    assert "deleted" in api.delete_case(case["id"])["message"].lower()


def test_dump_annotations_secrets_narrative_watchlists_and_ops(api, admin_api, result):
    """Annotations, secrets, narrative, watchlist lifecycle, task pruning, and admin/utils info work."""
    val = Value.objects.create(result=result, value={"PID": 4242, "ImageFileName": "beacon.exe"})

    ann = api.create_value_annotation(val.pk, "Suspicious child process", status="suspicious")
    assert ann["comment"] == "Suspicious child process"
    anns = api.list_value_annotations(val.pk)
    assert len(anns) == 1
    assert "deleted" in api.delete_value_annotation(ann["id"])["message"].lower()

    secrets = api.get_dump_secrets(result.dump.index)
    assert isinstance(secrets, (list, dict))
    with pytest.raises(OrochiAPIError) as no_nar:
        api.get_dump_narrative(result.dump.index)
    assert no_nar.value.status_code == 404

    wl = api.create_watchlist(f"wl-{uuid4().hex[:4]}", kind="text", query="beacon.exe")
    assert api.get_watchlist(wl["id"])["id"] == wl["id"]
    wl_upd = api.update_watchlist(wl["id"], wl["name"], kind="text", query="mimikatz")
    assert wl_upd["query"] == "mimikatz"
    assert "deleted" in api.delete_watchlist(wl["id"])["message"].lower()

    settings_data = admin_api.get_admin_settings()
    assert isinstance(settings_data, dict)
    dask_data = api.get_dask_status()
    assert isinstance(dask_data, dict)
    changelog_data = api.get_changelog()
    assert "note" in changelog_data
    pruned = admin_api.prune_tasks(days=30, prune_all=False)
    assert "message" in pruned


def test_cli_auth_users_bookmarks_and_ops_dispatch(cli, api, monkeypatch):
    """New CLI subcommands dispatch to their matching OrochiClient methods."""
    calls = []
    for name in (
        "list_tokens",
        "create_token",
        "revoke_token",
        "change_password",
        "request_password_reset",
        "reset_password",
        "me",
        "list_users",
        "create_user",
        "delete_user",
        "update_user_role",
        "list_bookmarks",
        "get_bookmark",
        "create_bookmark",
        "update_bookmark",
        "delete_bookmark",
        "star_bookmark",
        "list_folders",
        "create_folder",
        "delete_folder",
        "list_hosts",
        "create_host",
        "delete_host",
        "get_host_timeline",
        "list_watchlists",
        "get_watchlist",
        "create_watchlist",
        "delete_watchlist",
        "get_watchlist_hits",
        "retro_run_watchlist",
        "delete_case",
        "analyze_case_cortex",
        "bulk_kill_tasks",
        "prune_tasks",
        "restart_workers",
        "reload_dump_symbols",
        "get_dump_secrets",
        "scan_dump_secrets",
        "get_dump_narrative",
        "generate_dump_narrative",
        "list_value_annotations",
        "create_value_annotation",
        "delete_value_annotation",
        "get_admin_settings",
        "get_dask_status",
        "get_changelog",
    ):
        monkeypatch.setattr(api, name, lambda *args, _name=name, **kwargs: calls.append((_name, args, kwargs)) or {})

    cli("auth", "tokens")
    cli("auth", "token-create", "ci", "--scope", "read")
    cli("auth", "token-revoke", "5")
    cli("auth", "change-password", "--old-password", "old", "--new-password", "new")
    cli("auth", "request-password-reset", "u@example.org")
    cli("auth", "reset-password", "alice", "tok-1", "--new-password", "new")
    cli("users", "me")
    cli("users", "list", "--limit", "10", "--offset", "0")
    cli("users", "create", "bob", "--password", "pw", "--role", "Analyst")
    cli("users", "set-role", "bob", "Reviewer")
    cli("users", "delete", "bob")
    cli("bookmarks", "list")
    cli("bookmarks", "get", "9")
    cli("bookmarks", "create", "bm", "--indexes", "idx1", "--plugin", PLUGIN, "--query", "pid")
    cli("bookmarks", "update", "9", "--query", "newq")
    cli("bookmarks", "star", "9")
    cli("bookmarks", "delete", "9")
    cli("folders", "list")
    cli("folders", "create", "IR")
    cli("folders", "delete", "IR")
    cli("hosts", "list")
    cli("hosts", "create", "ws01")
    cli("hosts", "timeline", "3")
    cli("hosts", "delete", "ws01")
    cli("watchlists", "list")
    cli("watchlists", "get", "2")
    cli("watchlists", "create", "wl", "--query", "cmd")
    cli("watchlists", "hits", "2")
    cli("watchlists", "retro-run", "2")
    cli("watchlists", "delete", "2")
    cli("cases", "delete", "4")
    cli("cases", "cortex-analyze", "4", "8", "VirusTotal_GetReport_3_1")
    cli("task", "bulk-kill", "--all-queued")
    cli("task", "prune", "--days", "14", "--all")
    cli("task", "restart-workers")
    cli("symbols", "reload", "idx1")
    cli("secrets", "list", "idx1")
    cli("secrets", "scan", "idx1")
    cli("narrative", "get", "idx1")
    cli("narrative", "generate", "idx1", "--model", "gpt")
    cli("annotations", "list", "12")
    cli("annotations", "add", "12", "note", "--status", "suspicious")
    cli("annotations", "delete", "15")
    cli("admin", "settings")
    cli("admin", "dask-status")
    cli("admin", "changelog")

    assert [c[0] for c in calls] == [
        "list_tokens",
        "create_token",
        "revoke_token",
        "change_password",
        "request_password_reset",
        "reset_password",
        "me",
        "list_users",
        "create_user",
        "update_user_role",
        "delete_user",
        "list_bookmarks",
        "get_bookmark",
        "create_bookmark",
        "update_bookmark",
        "star_bookmark",
        "delete_bookmark",
        "list_folders",
        "create_folder",
        "delete_folder",
        "list_hosts",
        "create_host",
        "get_host_timeline",
        "delete_host",
        "list_watchlists",
        "get_watchlist",
        "create_watchlist",
        "get_watchlist_hits",
        "retro_run_watchlist",
        "delete_watchlist",
        "delete_case",
        "analyze_case_cortex",
        "bulk_kill_tasks",
        "prune_tasks",
        "restart_workers",
        "reload_dump_symbols",
        "get_dump_secrets",
        "scan_dump_secrets",
        "get_dump_narrative",
        "generate_dump_narrative",
        "list_value_annotations",
        "create_value_annotation",
        "delete_value_annotation",
        "get_admin_settings",
        "get_dask_status",
        "get_changelog",
    ]

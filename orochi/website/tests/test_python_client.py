"""The official Python client and CLI against the real API: each request goes through Django, encoding included."""

import argparse
import io
import json
import sys
import tracemalloc
from pathlib import Path
from urllib.request import pathname2url

import pytest
import requests
from guardian.shortcuts import assign_perm

from orochi.website.defaults import (
    DUMP_STATUS_COMPLETED,
    DUMP_STATUS_CREATED,
    RESULT_STATUS_NOT_STARTED,
    RESULT_STATUS_RUNNING,
    RESULT_STATUS_SUCCESS,
)
from orochi.website.models import Dump, Plugin, Result, UserPlugin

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
        answer = self.django_client.generic(
            request.method,
            request.path_url,
            body,
            content_type=request.headers.get("Content-Type", "application/octet-stream"),
        )
        response = requests.Response()
        response.status_code = answer.status_code
        response.raw = io.BytesIO(answer.content)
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

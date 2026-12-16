import json
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from orochi.website.defaults import (
    RESULT_STATUS_RUNNING,
)
from orochi.website.models import Plugin, Result, TaskLog

pytestmark = pytest.mark.django_db


@pytest.fixture
def sample_tasks(admin, dump, plugin):
    # 1. Create a running Result
    res = Result.objects.create(
        dump=dump,
        plugin=plugin,
        result=RESULT_STATUS_RUNNING,
    )

    # 2. Create TaskLog entries
    t1 = TaskLog.objects.create(task_id="tlog-1", name="sync_volatility_plugins", status="Running")
    t2 = TaskLog.objects.create(task_id="tlog-2", name="sync_volatility_symbols", status="Submitted")
    t3 = TaskLog.objects.create(task_id="tlog-3", name="build_cache_in_background", status="Completed", result="OK")
    t4 = TaskLog.objects.create(task_id="tlog-4", name="sync_yara_rules", status="Failed", error="Timeout")

    return {
        "dump": dump,
        "result": res,
        "tasklogs": [t1, t2, t3, t4],
    }


def test_tasks_list_and_filters(client, admin, sample_tasks):
    client.force_login(admin)

    with patch("orochi.api.routers.tasks.get_dask_cluster_state") as mock_cluster:
        mock_cluster.return_value = ([], {}, {}, 1)

        # 1. List all
        resp = client.get("/api/tasks/")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] >= 5
        assert len(data["tasks"]) >= 5

        # 2. Filter by status: Running
        resp_running = client.get("/api/tasks/?status=Running")
        assert resp_running.status_code == 200
        running_tasks = resp_running.json()["tasks"]
        for t in running_tasks:
            assert t["state"].lower() in ("running", "processing", "unzipping")

        # 3. Filter by status: Queued / Submitted
        resp_queued = client.get("/api/tasks/?status=Submitted")
        assert resp_queued.status_code == 200
        queued_tasks = resp_queued.json()["tasks"]
        assert any(t["task_id"] == "tlog-2" for t in queued_tasks)

        # 4. Filter by task_type: system_task
        resp_system = client.get("/api/tasks/?task_type=system_task")
        assert resp_system.status_code == 200
        for t in resp_system.json()["tasks"]:
            assert t["task_type"] == "system_task"

        # 5. Search query
        resp_search = client.get("/api/tasks/?search=yara")
        assert resp_search.status_code == 200
        search_tasks = resp_search.json()["tasks"]
        assert len(search_tasks) == 1
        assert search_tasks[0]["name"] == "sync_yara_rules"

        # 6. Pagination
        resp_page = client.get("/api/tasks/?limit=2&offset=0")
        assert resp_page.status_code == 200
        assert len(resp_page.json()["tasks"]) == 2


def test_tasks_summary_endpoint(client, admin, sample_tasks):
    client.force_login(admin)

    with patch("orochi.api.routers.tasks.get_dask_cluster_state") as mock_cluster:
        mock_worker = MagicMock()
        mock_worker.name = "worker-1"
        mock_worker.address = "tcp://worker:8786"
        mock_worker.nthreads = 4
        mock_worker.memory_limit = 1024 * 1024 * 1024
        mock_worker.executing = 1
        mock_worker.status = "paused"
        mock_cluster.return_value = ([mock_worker], {}, {}, 1)

        resp = client.get("/api/tasks/summary")
        assert resp.status_code == 200
        data = resp.json()
        assert data["running"] >= 1
        assert data["queued"] >= 1
        assert data["completed"] >= 1
        assert data["failed"] >= 1
        assert data["workers_count"] == 1
        assert data["workers"][0]["status"] == "paused"


def test_get_dask_cluster_state_preserves_paused_worker_status(monkeypatch):
    from orochi.api.routers.tasks import get_dask_cluster_state

    client = MagicMock()
    client.scheduler_info.return_value = {
        "workers": {
            "tcp://worker:8786": {
                "name": "worker-paused",
                "status": "paused",
                "nthreads": 2,
                "memory_limit": 3 * 1024**3,
            }
        }
    }
    client.processing.return_value = {}
    client.run_on_scheduler.return_value = {}
    monkeypatch.setattr("orochi.api.routers.tasks._get_dask_client", lambda timeout: client)

    workers, _, _, running = get_dask_cluster_state()

    assert running == 0
    assert workers[0].status == "paused"


def test_tasks_get_info_endpoints(client, admin, sample_tasks):
    client.force_login(admin)
    res = sample_tasks["result"]
    tlog = sample_tasks["tasklogs"][0]

    # Info for Result task
    resp_res = client.get(f"/api/tasks/result_{res.pk}")
    assert resp_res.status_code == 200
    assert resp_res.json()["plugin_name"] == res.plugin.name

    # Info for TaskLog task
    resp_tlog = client.get(f"/api/tasks/{tlog.task_id}")
    assert resp_tlog.status_code == 200
    assert resp_tlog.json()["name"] == tlog.name


def test_tasks_kill_individual(client, admin, sample_tasks):
    client.force_login(admin)
    tlog = sample_tasks["tasklogs"][0]

    with patch("orochi.api.routers.utils.Client"):
        resp = client.post(f"/api/tasks/{tlog.task_id}/kill")
        assert resp.status_code == 200
        tlog.refresh_from_db()
        assert tlog.status == "Failed"
        assert "killed" in tlog.error.lower() or "cancel" in tlog.error.lower()


def test_tasks_retry_tasklog(client, admin, sample_tasks):
    client.force_login(admin)
    failed_log = sample_tasks["tasklogs"][3]  # sync_yara_rules

    with patch("orochi.ya.tasks.sync_yara_rules") as mock_task:
        mock_task.enqueue.return_value = MagicMock(id="new-task-id-123")

        resp = client.post(f"/api/tasks/{failed_log.task_id}/retry")
        assert resp.status_code == 200
        assert "new-task-id-123" in resp.json()["message"]
        mock_task.enqueue.assert_called_once()


def test_tasks_retry_rejects_an_active_tasklog(client, admin, sample_tasks):
    client.force_login(admin)
    active_log = sample_tasks["tasklogs"][0]

    with patch("orochi.website.tasks.sync_volatility_plugins") as mock_task:
        resp = client.post(f"/api/tasks/{active_log.task_id}/retry")

    assert resp.status_code == 400
    assert "already" in resp.json()["errors"] or "running" in resp.json()["errors"]
    mock_task.enqueue.assert_not_called()


def test_legacy_rerun_rejects_an_active_tasklog(client, admin, sample_tasks):
    client.force_login(admin)
    active_log = sample_tasks["tasklogs"][0]

    with patch("orochi.website.tasks.sync_volatility_plugins") as mock_task:
        response = client.post(f"/api/utils/tasks/rerun/{active_log.task_id}")

    assert response.status_code == 400
    assert "running" in response.json()["errors"]
    mock_task.enqueue.assert_not_called()


def test_plugin_retry_rejects_a_running_result(client, admin, sample_tasks):
    client.force_login(admin)
    result = sample_tasks["result"]

    resp = client.post(f"/api/tasks/result_{result.pk}/retry")

    assert resp.status_code == 400
    assert "already queued or running" in resp.json()["errors"]


def test_readonly_user_cannot_retry_or_prioritize_tasks(client, readonly_user, sample_tasks):
    client.force_login(readonly_user)
    result = sample_tasks["result"]

    retry_response = client.post(f"/api/tasks/result_{result.pk}/retry")
    priority_response = client.post(f"/api/tasks/result_{result.pk}/prioritize")

    assert retry_response.status_code == 403
    assert priority_response.status_code == 403


def test_readonly_user_sees_no_task_control_actions(client, readonly_user, sample_tasks):
    from guardian.shortcuts import assign_perm

    client.force_login(readonly_user)
    result = sample_tasks["result"]
    assign_perm("website.can_see", readonly_user, result.dump)
    scheduler = SimpleNamespace(
        tasks={f"run_plugin-{result.pk}-queued": SimpleNamespace(state="queued", processing_on=None)}
    )
    fake = MagicMock()
    fake.scheduler_info.return_value = {"workers": {}}
    fake.processing.return_value = {}
    fake.run_on_scheduler.side_effect = lambda callback: callback(scheduler)

    with patch("orochi.api.routers.utils._get_dask_client", return_value=fake):
        response = client.get("/api/utils/dask_status")
        info_response = client.get(f"/api/utils/tasks/info/result_{result.pk}")

    assert response.status_code == 200 and info_response.status_code == 200
    plugin_task = next(task for task in response.json()["live_tasks"] if task["task_id"] == f"result_{result.pk}")
    assert plugin_task["can_kill"] is False
    assert plugin_task["can_prioritize"] is False
    assert info_response.json()["can_kill"] is False


def test_prioritize_only_updates_queued_plugin_tasks(client, admin, sample_tasks):
    client.force_login(admin)
    result = sample_tasks["result"]
    queued = SimpleNamespace(state="queued", priority=(0, 0))
    running = SimpleNamespace(state="processing", priority=(0, 0))
    unrelated = SimpleNamespace(state="queued", priority=(0, 0))
    scheduler = SimpleNamespace(
        tasks={
            f"run_plugin-{result.pk}-queued": queued,
            f"run_plugin-{result.pk}-running": running,
            "run_plugin-999-queued": unrelated,
        }
    )
    fake = MagicMock()
    fake.run_on_scheduler.side_effect = lambda callback: callback(scheduler)

    with (
        patch("orochi.api.routers.tasks._get_dask_client", return_value=fake),
        patch("orochi.api.routers.tasks._safe_close_client"),
    ):
        response = client.post(f"/api/tasks/result_{result.pk}/prioritize?priority=100")

    assert response.status_code == 200
    assert queued.priority == (-100, 0)
    assert running.priority == (0, 0)
    assert unrelated.priority == (0, 0)
    fake.cancel.assert_not_called()
    fake.submit.assert_not_called()


@pytest.fixture
def real_queue(dump, tmp_path):
    """Real Dask cluster with one thread and the production queue plugin; plugins log their name and wait for a gate."""
    from distributed import Client, Event, LocalCluster

    from orochi.backends.dask_queue import PluginQueue

    # Dask sends functions by value: the order is collected in a file, not in a shared list
    log = tmp_path / "order.txt"

    def fake_run_plugin(dump_obj, plugin_obj, params=None, user_pk=None):
        with log.open("a") as fh:
            fh.write(f"{plugin_obj.name}\n")
        Event("orochi-gate").wait(30)

    def finalize(_results, _dump_pk):
        with log.open("a") as fh:
            fh.write("finalized\n")

    def started(count):
        """Open the gate and return the plugins in start order, once there are ``count`` (or after 15 s)."""
        Event("orochi-gate", client=dask_client).set()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            names = log.read_text().split() if log.exists() else []
            if len(names) >= count:
                break
            time.sleep(0.05)
        time.sleep(0.3)  # anything that should not start would show up now
        return log.read_text().split()

    # Fewer plugins than Dask would queue by itself (twice the threads, plus one)
    plugins = [Plugin.objects.create(name=f"linux.queue{i}.Queue", operating_system="Linux") for i in range(3)]
    results = [Result.objects.create(dump=dump, plugin=p, result=RESULT_STATUS_RUNNING) for p in plugins]
    with (
        LocalCluster(n_workers=1, threads_per_worker=1, processes=False, dashboard_address=None) as cluster,
        Client(cluster, set_as_default=False) as dask_client,
        patch("orochi.api.routers.dumps.run_plugin", fake_run_plugin),
        patch("orochi.utils.volatility_dask_elk.run_plugin", fake_run_plugin),
        patch("orochi.utils.volatility_dask_elk.finalize_dump", finalize),
        patch("orochi.api.routers.tasks._get_dask_client", return_value=dask_client),
        patch("orochi.api.routers.utils._get_dask_client", return_value=dask_client),
    ):
        dask_client.register_plugin(PluginQueue())
        yield SimpleNamespace(client=dask_client, plugins=plugins, results=results, started=started)


def _launch(queue, dump, admin):
    from orochi.api.routers.dumps import plugin_f_and_f

    for plugin in queue.plugins:
        plugin_f_and_f(dump, plugin, {}, admin.pk, dask_client=queue.client)
    # submit() returns before the scheduler has the task
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        keys = queue.client.run_on_scheduler(lambda dask_scheduler: [str(key) for key in dask_scheduler.tasks])
        if sum(key.startswith("run_plugin-") for key in keys) == len(queue.plugins):
            return
        time.sleep(0.02)
    pytest.fail("the scheduler did not receive the plugins")


def test_prioritize_moves_a_normally_launched_plugin_ahead(client, admin, dump, real_queue):
    """#1564: keys from the real submission path, order from a real scheduler, only three plugins."""
    client.force_login(admin)
    _launch(real_queue, dump, admin)
    last = real_queue.results[-1]

    live = client.get("/api/utils/dask_status").json()["live_tasks"]
    states = {t["task_id"]: t["state"] for t in live}
    assert [states[f"result_{r.pk}"] for r in real_queue.results] == ["Running", "Queued", "Queued"]
    assert client.post(f"/api/tasks/result_{last.pk}/prioritize?priority=100").status_code == 200

    first, second, third = (p.name for p in real_queue.plugins)
    assert real_queue.started(3) == [first, third, second]


def test_prioritizing_an_upload_plugin_keeps_the_batch_and_its_finalization(client, admin, dump, real_queue):
    from orochi.utils.volatility_dask_elk import dispatch_automatic_plugins

    client.force_login(admin)
    assert dispatch_automatic_plugins(dump, admin.pk, dask_client=real_queue.client) == 3
    time.sleep(0.3)
    queued = real_queue.client.run_on_scheduler(
        lambda dask_scheduler: [k for k, t in dask_scheduler.tasks.items() if t.state == "queued"]
    )
    assert len(queued) == 2
    target = int(queued[-1].split("-")[1])
    assert client.post(f"/api/tasks/result_{target}/prioritize?priority=100").status_code == 200

    names = real_queue.started(4)
    assert names[1] == Result.objects.get(pk=target).plugin.name
    assert len(names) == 4 and names[-1] == "finalized"


def test_cancelling_a_queued_plugin_removes_only_that_plugin(client, admin, dump, real_queue):
    client.force_login(admin)
    _launch(real_queue, dump, admin)
    target = real_queue.results[1]

    assert client.post(f"/api/tasks/result_{target.pk}/kill").status_code == 200

    target.refresh_from_db()
    assert target.description == "Cancelled by user"
    assert real_queue.started(2) == [real_queue.plugins[0].name, real_queue.plugins[2].name]


def test_cancelling_an_upload_plugin_keeps_the_rest_of_the_batch(client, admin, dump, real_queue):
    """Dask would cancel finalize_dump and every sibling with it: run_plugin skips the cancelled result instead."""
    from orochi.utils.volatility_dask_elk import dispatch_automatic_plugins

    client.force_login(admin)
    dispatch_automatic_plugins(dump, admin.pk, dask_client=real_queue.client)
    assert client.post(f"/api/tasks/result_{real_queue.results[1].pk}/kill").status_code == 200
    assert real_queue.started(4)[-1] == "finalized"


def test_bulk_cancel_by_dump_stops_its_queued_plugins(client, admin, dump, real_queue):
    client.force_login(admin)
    _launch(real_queue, dump, admin)

    response = client.post("/api/tasks/bulk/kill", data={"dump_id": dump.pk}, content_type="application/json")

    assert response.status_code == 200
    assert not dump.result_set.filter(result=RESULT_STATUS_RUNNING).exists()
    assert real_queue.started(1) == [real_queue.plugins[0].name]


def test_prioritize_does_not_resubmit_a_running_plugin(client, admin, sample_tasks):
    client.force_login(admin)
    result = sample_tasks["result"]
    scheduler = SimpleNamespace(
        tasks={f"run_plugin-{result.pk}-running": SimpleNamespace(state="processing", priority=(0, 0))}
    )
    fake = MagicMock()
    fake.run_on_scheduler.side_effect = lambda callback: callback(scheduler)

    with (
        patch("orochi.api.routers.tasks._get_dask_client", return_value=fake),
        patch("orochi.api.routers.tasks._safe_close_client"),
    ):
        response = client.post(f"/api/tasks/result_{result.pk}/prioritize")

    assert response.status_code == 409
    fake.cancel.assert_not_called()
    fake.submit.assert_not_called()


def test_prioritize_rejects_out_of_range_priority(client, admin, sample_tasks):
    client.force_login(admin)
    result = sample_tasks["result"]

    response = client.post(f"/api/tasks/result_{result.pk}/prioritize?priority=101")

    assert response.status_code == 400
    assert "between 1 and 100" in response.json()["errors"]


def test_dask_status_marks_queued_plugin_tasks_for_prioritization(client, admin, sample_tasks):
    client.force_login(admin)
    result = sample_tasks["result"]
    scheduler = SimpleNamespace(
        tasks={f"run_plugin-{result.pk}-queued": SimpleNamespace(state="queued", processing_on=None)}
    )
    fake = MagicMock()
    fake.scheduler_info.return_value = {"workers": {}}
    fake.processing.return_value = {}
    fake.run_on_scheduler.side_effect = lambda callback: callback(scheduler)

    with patch("orochi.api.routers.utils._get_dask_client", return_value=fake):
        response = client.get("/api/utils/dask_status")

    assert response.status_code == 200
    queued_plugin = next(task for task in response.json()["live_tasks"] if task["task_id"] == f"result_{result.pk}")
    assert queued_plugin["state"] == "Queued"
    assert queued_plugin["can_prioritize"] is True
    assert response.json()["queued"] == 2
    assert response.json()["running"] == 2
    terminal_log = next(task for task in response.json()["recent_tasks"] if task["task_id"] == "tlog-3")
    assert terminal_log["can_retry"] is True


def test_tasks_bulk_kill(client, admin, sample_tasks):
    client.force_login(admin)

    with patch("orochi.api.routers.tasks.Client") as mock_client_cls:
        mock_client = MagicMock()
        mock_client.processing.return_value = {}
        mock_client_cls.return_value = mock_client

        resp = client.post(
            "/api/tasks/bulk/kill",
            data=json.dumps({"all_running": True, "all_queued": True}),
            content_type="application/json",
        )
        assert resp.status_code == 200
        assert "cancelled" in resp.json()["message"].lower()

        # Running and queued logs should now be Failed
        assert not TaskLog.objects.filter(status="Running").exists()
        assert not TaskLog.objects.filter(status="Submitted").exists()


def test_tasks_prune(client, admin, sample_tasks):
    client.force_login(admin)
    # Prune all completed and failed logs
    resp = client.delete("/api/tasks/prune?all=true")
    assert resp.status_code == 200
    assert "pruned" in resp.json()["message"].lower()

    # Completed and Failed logs should be deleted
    assert not TaskLog.objects.filter(status__in=["Completed", "Failed"]).exists()
    # Running / Submitted logs should remain
    assert TaskLog.objects.filter(status__in=["Running", "Submitted"]).exists()


def test_tasks_workers_restart(client, admin, analyst_user):
    # Analyst cannot restart workers
    client.force_login(analyst_user)
    resp_analyst = client.post("/api/tasks/workers/restart")
    assert resp_analyst.status_code == 403

    # Admin can restart workers
    client.force_login(admin)
    with patch("orochi.api.routers.tasks.Client") as mock_client_cls:
        mock_client = MagicMock()
        mock_client_cls.return_value = mock_client

        resp = client.post("/api/tasks/workers/restart")
        assert resp.status_code == 200
        assert "restart of" in resp.json()["message"].lower()
        mock_client.restart.assert_called_once()


def test_retry_resubmits_the_plugin_with_objects_and_a_fresh_key(client, admin, dump):
    """#1564 (found live): retry passed ids to run_plugin, which needs the objects, so the result stayed Running."""

    plugin, _ = Plugin.objects.get_or_create(name="linux.pslist.PsList", defaults={"operating_system": "Linux"})
    res = Result.objects.create(dump=dump, plugin=plugin, result=5, parameter={"pid": [1]})
    client.force_login(admin)
    fake = MagicMock()
    fake.submit.side_effect = lambda fn, *args, **kw: MagicMock(key=kw["key"])
    with (
        patch("orochi.api.routers.tasks.Client", return_value=fake),
        patch("orochi.api.routers.tasks.fire_and_forget"),
        patch("orochi.backends.dask_client.wait_for_scheduler", return_value=True),
    ):
        first = client.post(f"/api/tasks/result_{res.pk}/retry")
        Result.objects.filter(pk=res.pk).update(result=5)
        second = client.post(f"/api/tasks/result_{res.pk}/retry")
    assert first.status_code == 200 and second.status_code == 200
    (fn, dump_arg, plugin_arg, params, user_pk), _kw = (
        fake.submit.call_args_list[0].args,
        fake.submit.call_args_list[0].kwargs,
    )
    assert fn.__name__ == "run_plugin" and dump_arg == dump and plugin_arg == plugin and params == {"pid": [1]}
    assert user_pk == admin.pk
    keys = [c.kwargs["key"] for c in fake.submit.call_args_list]
    assert keys[0] != keys[1] and all(k.startswith(f"run_plugin-{res.pk}-") for k in keys)


def test_retry_reports_when_the_scheduler_does_not_receive_it(client, admin, dump):

    plugin, _ = Plugin.objects.get_or_create(name="linux.pslist.PsList", defaults={"operating_system": "Linux"})
    res = Result.objects.create(dump=dump, plugin=plugin, result=5)
    client.force_login(admin)
    with (
        patch("orochi.api.routers.tasks.Client", return_value=MagicMock()),
        patch("orochi.api.routers.tasks.fire_and_forget"),
        patch("orochi.backends.dask_client.wait_for_scheduler", return_value=False),
    ):
        resp = client.post(f"/api/tasks/result_{res.pk}/retry")
    assert resp.status_code == 400 and "did not receive" in resp.json()["errors"]

"""#1687: indexing the symbols must neither block the workers nor be repeated by each of them."""

import base64
import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest
import volatility3.symbols
from distributed import Client, LocalCluster
from distributed.core import Status
from volatility3.framework import constants

from orochi.utils import symbol_index
from orochi.utils.symbol_index import ensure_symbol_index


def _isf(path: Path, banner: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = base64.b64encode(banner.encode()).decode()
    path.write_text(json.dumps({"symbols": {"linux_banner": {"address": 1, "constant_data": data}}}))
    return path


def _banners() -> set[str]:
    with sqlite3.connect(symbol_index._index_path()) as database:
        rows = database.execute("SELECT identifier FROM cache WHERE identifier IS NOT NULL").fetchall()
    return {row[0].decode() for row in rows}


@pytest.fixture
def symbols(tmp_path, monkeypatch, no_symbol_indexing):
    """Empty symbol and cache folders."""
    folder = tmp_path / "symbols"
    folder.mkdir()
    monkeypatch.setattr(constants, "CACHE_PATH", str(tmp_path / "cache"))
    monkeypatch.setattr(volatility3.symbols, "__path__", [str(folder)])
    monkeypatch.setattr(symbol_index, "_unreadable", {})
    monkeypatch.setattr(symbol_index, "ensure_symbol_index", ensure_symbol_index)  # stubbed in conftest.py
    return folder


def _age(path: Path, seconds: int) -> None:
    stamp = time.time() + seconds
    os.utime(path, (stamp, stamp))


def test_index_is_built_once_and_follows_the_files(symbols):
    first = _isf(symbols / "linux" / "a.json", "Linux version A")
    _age(first, -60)
    assert symbol_index.ensure_symbol_index()
    assert _banners() == {"Linux version A"}

    with patch("orochi.utils.symbol_index.subprocess.run") as build:
        assert symbol_index.ensure_symbol_index()
    build.assert_not_called()

    # A symbol pack replaced in place: Volatility alone would keep the old row for three days
    _isf(first, "Linux version B")
    _age(first, 2)
    assert symbol_index.pending_symbols()
    symbol_index.ensure_symbol_index()
    assert _banners() == {"Linux version B"}


def test_an_unreadable_file_is_not_retried_until_it_changes(symbols):
    broken = symbols / "linux" / "broken.json"
    _isf(symbols / "linux" / "good.json", "Linux version A")
    broken.write_text("{")
    for path in broken.parent.iterdir():
        _age(path, -60)

    assert symbol_index.ensure_symbol_index()
    assert _banners() == {"Linux version A"}
    with patch("orochi.utils.symbol_index.subprocess.run") as build:
        symbol_index.ensure_symbol_index()
    build.assert_not_called()

    _isf(broken, "Linux version C")
    _age(broken, -30)
    symbol_index.ensure_symbol_index()
    assert _banners() == {"Linux version A", "Linux version C"}


def test_a_failed_build_is_reported(symbols):
    _isf(symbols / "a.json", "Linux version A")
    with patch("orochi.utils.symbol_index.sys.executable", "/bin/false"):
        assert symbol_index.ensure_symbol_index() is False


@pytest.mark.django_db
def test_distributing_symbols_keeps_the_index_it_has_just_built(symbols):
    """framework.clear_cache() deleted it, and every worker started again from nothing."""
    from orochi.website.symbols_assistant import distribute_symbols_to_workers

    path = _isf(symbols / "a.json", "Linux version A")
    _age(path, -60)
    download = Path(constants.CACHE_PATH, "data_remote.cache")
    download.parent.mkdir(parents=True)
    download.touch()
    with (
        patch("orochi.website.symbols_assistant.ensure_symbol_environment", return_value={}),
        patch("distributed.Client", side_effect=OSError("no scheduler")),
    ):
        distribute_symbols_to_workers()
    assert _banners() == {"Linux version A"}
    assert not download.exists()


def test_functions_for_the_workers_run_outside_their_event_loop():
    from orochi.backends.dask_client import in_worker_thread

    with (
        LocalCluster(n_workers=1, threads_per_worker=1, processes=False, dashboard_address=None) as cluster,
        Client(cluster, set_as_default=False) as client,
    ):
        (loop_thread,) = client.run(threading.get_ident).values()
        (other_thread,) = client.run(in_worker_thread(threading.get_ident)).values()
    assert loop_thread != other_thread


def test_an_idle_worker_paused_by_its_memory_is_restarted():
    from orochi.backends.dask_queue import PluginQueue

    def pause(dask_worker):
        dask_worker.status = Status.paused

    plugin = PluginQueue()
    plugin.CHECK_SECONDS = 1
    with (
        LocalCluster(n_workers=1, threads_per_worker=1, memory_limit=0, dashboard_address=None) as cluster,
        Client(cluster, set_as_default=False) as client,
    ):
        (before,) = client.run(os.getpid).values()
        client.register_plugin(plugin)
        client.run(pause)
        # Runs only if the worker comes back
        assert client.submit(os.getpid, pure=False).result(timeout=60) != before

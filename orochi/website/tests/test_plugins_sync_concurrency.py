"""Regression tests for concurrent plugin sync and exit codes (#1712)."""

from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError

from orochi.website.defaults import DUMP_STATUS_COMPLETED
from orochi.website.models import Dump, Plugin, Result, TaskLog, UserPlugin
from orochi.website.tasks import sync_volatility_plugins

pytestmark = pytest.mark.django_db


def _fake_plugin_class(doc: str):
    return SimpleNamespace(__doc__=doc)


def test_sync_volatility_plugins_idempotent_and_registers_all():
    """Repeated sync over unchanged catalogue creates no duplicates and keeps registrations complete."""
    user = get_user_model().objects.create_user(username="sync_analyst", password="pw")
    dump = Dump.objects.create(
        name="SyncWinDump",
        operating_system="Windows",
        author=user,
        status=DUMP_STATUS_COMPLETED,
    )
    fake_plugins = {
        "windows.pslist.PsList": _fake_plugin_class("List Windows processes"),
        "linux.pslist.PsList": _fake_plugin_class("List Linux processes"),
    }

    with (
        patch("orochi.website.tasks.contexts.Context"),
        patch("orochi.website.tasks.framework.import_files"),
        patch("orochi.website.tasks.framework.list_plugins", return_value=fake_plugins),
    ):
        first = sync_volatility_plugins.func()
        second = sync_volatility_plugins.func()

    assert "Installed 2 new plugins" in first
    assert "Installed 0 new plugins" in second
    assert Plugin.objects.filter(name="windows.pslist.PsList").count() == 1
    assert Plugin.objects.filter(name="linux.pslist.PsList").count() == 1
    assert UserPlugin.objects.filter(user=user, plugin__name="windows.pslist.PsList").count() == 1
    assert UserPlugin.objects.filter(user=user, plugin__name="linux.pslist.PsList").count() == 1
    assert Result.objects.filter(dump=dump, plugin__name="windows.pslist.PsList").count() == 1


def test_sync_volatility_plugins_joins_in_progress_sync_when_locked():
    """An overlapping sync that cannot acquire the lock returns an explicit message instead of failing."""

    @contextmanager
    def _busy_lock():
        yield False

    with patch("orochi.website.tasks._acquire_plugins_sync_lock", _busy_lock):
        result = sync_volatility_plugins.func()

    assert "in-progress sync" in result


def test_plugins_sync_command_exits_nonzero_when_scheduler_missing():
    """plugins_sync raises CommandError when the scheduler never receives the task."""
    fake_task = MagicMock()
    fake_task.enqueue.return_value = MagicMock(id="task-no-sched")
    with (
        patch("orochi.website.management.commands.plugins_sync.sync_volatility_plugins", fake_task),
        patch("orochi.website.management.commands.plugins_sync.wait_for_scheduler", return_value=False),
        pytest.raises(CommandError, match="did not receive"),
    ):
        call_command("plugins_sync")


def test_plugins_sync_command_exits_nonzero_on_task_failure():
    """plugins_sync --wait raises CommandError when TaskLog records Failed."""
    fake_task = MagicMock()
    fake_task.enqueue.return_value = MagicMock(id="task-failed-123")
    TaskLog.objects.create(
        task_id="task-failed-123",
        name="sync_volatility_plugins",
        status="Failed",
        error="duplicate key value violates unique constraint",
    )
    with (
        patch("orochi.website.management.commands.plugins_sync.sync_volatility_plugins", fake_task),
        patch("orochi.website.management.commands.plugins_sync.wait_for_scheduler", return_value=True),
        pytest.raises(CommandError, match="Task failed: duplicate key"),
    ):
        call_command("plugins_sync", "--wait", "--timeout", "5")


def test_plugins_sync_command_exits_zero_on_task_completion():
    """plugins_sync --wait succeeds cleanly when TaskLog records Completed."""
    fake_task = MagicMock()
    fake_task.enqueue.return_value = MagicMock(id="task-ok-123")
    TaskLog.objects.create(
        task_id="task-ok-123",
        name="sync_volatility_plugins",
        status="Completed",
        result="Plugins sync completed",
    )
    with (
        patch("orochi.website.management.commands.plugins_sync.sync_volatility_plugins", fake_task),
        patch("orochi.website.management.commands.plugins_sync.wait_for_scheduler", return_value=True),
    ):
        call_command("plugins_sync", "--wait", "--timeout", "5")


def test_plugins_sync_command_exits_nonzero_on_timeout():
    """plugins_sync --wait raises CommandError when timeout expires before completion."""
    fake_task = MagicMock()
    fake_task.enqueue.return_value = MagicMock(id="task-timeout-123")
    with (
        patch("orochi.website.management.commands.plugins_sync.sync_volatility_plugins", fake_task),
        patch("orochi.website.management.commands.plugins_sync.wait_for_scheduler", return_value=True),
        patch("orochi.website.management.commands.plugins_sync.time.sleep"),
        pytest.raises(CommandError, match="Timed out"),
    ):
        call_command("plugins_sync", "--wait", "--timeout", "0")

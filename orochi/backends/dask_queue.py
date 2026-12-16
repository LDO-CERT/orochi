"""Scheduler side of the plugin queue (#1564), loaded by ``compose/local/dask/daskworkerinit.py``."""

import asyncio
import logging
import re
from collections import Counter

from distributed.core import Status
from distributed.diagnostics.plugin import SchedulerPlugin
from tornado.ioloop import PeriodicCallback

logger = logging.getLogger(__name__)

_PLUGIN_OWNER = re.compile(r"run_plugin-\d+-(?:auto-)?u(\d+)-")


def task_owner(key) -> str | None:
    """User a plugin run was submitted for, from its key (``plugin_task_key``); None for any other task."""
    match = _PLUGIN_OWNER.match(str(key))
    return match.group(1) if match else None


def read_user_limit() -> int:
    """``PLUGIN_MAX_RUNNING_PER_USER`` from the Extra Settings; 0 = no limit."""
    from django.db import connection
    from extra_settings.models import Setting

    try:
        # Not Setting.get: its cache could hide a change from this long-lived process
        row = Setting.objects.filter(name="PLUGIN_MAX_RUNNING_PER_USER").first()
        return max(0, int(row.value or 0)) if row else 0
    finally:
        connection.close()


class PluginQueue(SchedulerPlugin):
    """Keep every waiting plugin run in the scheduler queue, however few there are.

    By default Dask queues only the tasks of a group larger than twice the cluster threads and hands the others to a
    worker at once: there they wait unseen behind a running plugin, possibly on a paused worker (#1687), and can no
    longer be reprioritized.

    When a worker is free, the waiting run with the highest priority starts; between equal priorities, the one of the
    user with the fewest plugins running, then of the one served least recently, then the oldest. With
    ``max_running_per_user`` a user's further runs wait even if a worker is free.
    """

    name = "orochi-plugin-queue"
    CHECK_SECONDS = 60

    def __init__(self, max_running_per_user: int = 0):
        self.max_running_per_user = max_running_per_user
        self._starts = 0
        self._last_start: dict[str, int] = {}
        self._stuck: set[str] = set()
        self._watch: PeriodicCallback | None = None

    async def start(self, scheduler):
        """Give each worker only what it can run now (the default hands out one task more per worker)."""
        scheduler.WORKER_SATURATION = 1.0
        self._share_between_users(scheduler)
        self._watch = PeriodicCallback(lambda: self._check(scheduler), self.CHECK_SECONDS * 1000)
        self._watch.start()

    async def _check(self, scheduler):
        await self.refresh_limit(scheduler)
        await self.restart_stuck_workers(scheduler)

    async def refresh_limit(self, scheduler):
        """Read the limit again, so a change applies without a restart; the last known one stays if the read fails."""
        try:
            limit = await asyncio.to_thread(read_user_limit)
        except Exception as exc:
            logger.warning("Per-user plugin limit not read, still %s: %s", self.max_running_per_user, exc)
            return
        if limit != self.max_running_per_user:
            logger.info("Plugins running at once per user: %s", limit or "no limit")
            self.max_running_per_user = limit
            scheduler.stimulus_queue_slots_maybe_opened(stimulus_id="orochi-user-limit")

    @staticmethod
    def _running_per_user(scheduler) -> Counter:
        return Counter(
            owner for ws in scheduler.workers.values() for ts in ws.processing if (owner := task_owner(ts.key))
        )

    def _at_limit(self, owner: str | None, running: Counter) -> bool:
        return bool(owner and self.max_running_per_user and running[owner] >= self.max_running_per_user)

    def next_task(self, scheduler):
        """Queued task to start now, or None when every waiting one belongs to a user at the limit."""
        running = self._running_per_user(scheduler)
        # sorted(): runs submitted together have the same priority, and only the queue knows which came first
        ready = [ts for ts in scheduler.queued.sorted() if not self._at_limit(task_owner(ts.key), running)]

        def turn(ts):
            owner = task_owner(ts.key)
            return ts.priority[0], running[owner], self._last_start.get(owner, 0), *ts.priority[1:]

        return min(ready, key=turn, default=None)

    def transition(self, key, start, finish, *args, **kwargs):
        """Remember when each user was last served."""
        if finish == "processing" and (owner := task_owner(key)):
            self._starts += 1
            self._last_start[owner] = self._starts

    def _share_between_users(self, scheduler):
        """Replace the two places where Dask starts a queueable task, which know nothing about users.

        Dask has no public hook for this: the cluster tests in ``test_task_queue_management.py`` fail if an update
        changes these methods.
        """
        table = dict(type(scheduler)._TRANSITIONS_TABLE)
        start_now = table["waiting", "processing"]

        def waiting_processing(state, key, stimulus_id):
            """A new run goes straight to a free worker, unless its user is at the limit."""
            owner = task_owner(key)
            if owner and self.max_running_per_user and self._at_limit(owner, self._running_per_user(state)):
                return {key: "queued"}, {}, {}
            return start_now(state, key, stimulus_id)

        def fill_free_workers(*, stimulus_id):
            while scheduler.queued and scheduler.idle_task_count:
                ts = self.next_task(scheduler)
                if ts is None:
                    return
                scheduler.transitions({ts.key: "processing"}, stimulus_id)
                if ts.state == "queued":
                    return

        table["waiting", "processing"] = waiting_processing
        scheduler._TRANSITIONS_TABLE = table
        scheduler.stimulus_queue_slots_maybe_opened = fill_free_workers

    async def restart_stuck_workers(self, scheduler):
        """Restart the workers that are paused and idle at two checks in a row (#1687).

        Dask pauses a worker above 80% of its memory limit. With no task to finish there is nothing left to free, and
        the worker would stay paused for good.
        """
        idle = {
            address
            for address, ws in scheduler.workers.items()
            if ws.status == Status.paused and ws.nanny and not ws.processing
        }
        stuck, self._stuck = idle & self._stuck, idle
        if stuck:
            logger.warning("Restarting idle workers paused by their memory use: %s", ", ".join(sorted(stuck)))
            self._stuck -= stuck
            await scheduler.restart_workers(
                sorted(stuck), wait_for_workers=False, on_error="return", stimulus_id="orochi-restart-stuck-workers"
            )

    async def close(self):
        """Stop the periodic check with the scheduler."""
        if self._watch is not None:
            self._watch.stop()

    def update_graph(self, scheduler, *, tasks, **kwargs):
        """Mark the new plugin runs as "data producers", the tasks Dask always queues."""
        for key in tasks:
            if not str(key).startswith("run_plugin-"):
                continue
            ts = scheduler.tasks.get(key)
            if ts is not None and ts.run_spec is not None:
                ts.run_spec._data_producer = True


async def install(scheduler) -> None:
    """Add :class:`PluginQueue` to ``scheduler``."""
    plugin = PluginQueue()
    await plugin.start(scheduler)
    scheduler.add_plugin(plugin, name=PluginQueue.name, idempotent=True)
    await plugin.refresh_limit(scheduler)

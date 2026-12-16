"""Scheduler side of the plugin queue (#1564), loaded by ``compose/local/dask/daskworkerinit.py``."""

import logging

from distributed.core import Status
from distributed.diagnostics.plugin import SchedulerPlugin
from tornado.ioloop import PeriodicCallback

logger = logging.getLogger(__name__)


class PluginQueue(SchedulerPlugin):
    """Keep every waiting plugin run in the scheduler queue, however few there are.

    By default Dask queues only the tasks of a group larger than twice the cluster threads and hands the others to a
    worker at once: there they wait unseen behind a running plugin, possibly on a paused worker (#1687), and can no
    longer be reprioritized.
    """

    name = "orochi-plugin-queue"
    CHECK_SECONDS = 60

    def __init__(self):
        self._stuck: set[str] = set()
        self._watch: PeriodicCallback | None = None

    async def start(self, scheduler):
        """Give each worker only what it can run now (the default hands out one task more per worker)."""
        scheduler.WORKER_SATURATION = 1.0
        self._watch = PeriodicCallback(lambda: self.restart_stuck_workers(scheduler), self.CHECK_SECONDS * 1000)
        self._watch.start()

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

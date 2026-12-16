"""Scheduler side of the plugin queue (#1564), loaded by ``compose/local/dask/daskworkerinit.py``."""

import logging

from distributed.diagnostics.plugin import SchedulerPlugin

logger = logging.getLogger(__name__)


class PluginQueue(SchedulerPlugin):
    """Keep every waiting plugin run in the scheduler queue, however few there are.

    By default Dask queues only the tasks of a group larger than twice the cluster threads and hands the others to a
    worker at once: there they wait unseen behind a running plugin, possibly on a paused worker (#1687), and can no
    longer be reprioritized.
    """

    name = "orochi-plugin-queue"

    async def start(self, scheduler):
        """Give each worker only what it can run now (the default hands out one task more per worker)."""
        scheduler.WORKER_SATURATION = 1.0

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

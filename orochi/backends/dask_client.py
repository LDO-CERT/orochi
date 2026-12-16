import asyncio
import logging
import threading
import time
import uuid

from dask.distributed import Client
from django.conf import settings

logger = logging.getLogger(__name__)

_client_lock = threading.Lock()
_global_client: Client | None = None
# After a failed connection, fail fast for this many seconds instead of waiting for the connect timeout again:
# every page polls the scheduler status, and with Dask down each poll would hold a web worker for the whole timeout.
CONNECT_BACKOFF_SECONDS = 15.0
_last_connect_failure: float | None = None


def plugin_task_key(result_pk: int, user_pk: int | None = None, *, automatic: bool = False) -> str:
    """Dask key of one execution of the plugin ``Result`` ``result_pk`` for the user ``user_pk`` (#1564).

    ``orochi.backends.dask_queue`` recognizes the ``run_plugin-`` prefix and keeps these tasks in the scheduler queue,
    where they can be reprioritized and shared fairly between the users. ``automatic`` marks the plugins ``finalize_dump`` depends on: cancelling one of
    them in Dask would cancel the whole batch.
    """
    owner = f"u{user_pk}-" if user_pk else ""
    return f"run_plugin-{result_pk}-{'auto-' if automatic else ''}{owner}{uuid.uuid4().hex}"


def is_plugin_task_key(key, result_pk: int) -> bool:
    """True when the Dask ``key`` is an execution of the plugin ``Result`` ``result_pk``."""
    return str(key).startswith(f"run_plugin-{result_pk}-")


def is_automatic_plugin_key(key) -> bool:
    """True for a plugin submitted in the batch ``finalize_dump`` depends on."""
    parts = str(key).split("-")
    return parts[0] == "run_plugin" and len(parts) > 3 and parts[2] == "auto"


def cancel_plugin_tasks(client, result_pks, *, whole_batch: bool = False, extra_keys=()) -> list[str]:
    """Cancel in Dask the queued and running executions of ``result_pks``; returns the cancelled keys.

    Automatic plugins are skipped unless ``whole_batch``: Dask would cancel ``finalize_dump`` and their siblings too.
    They stop by themselves instead, because ``run_plugin`` checks whether its result was cancelled.
    """
    wanted = {str(pk) for pk in result_pks}
    extra = {str(key) for key in extra_keys}

    # One step on the scheduler: Client.cancel only queues a message, and a worker that becomes free before it arrives
    # starts the plugin. Sent by value: it must not use anything from this module.
    def _cancel(dask_scheduler, wanted=wanted, extra=extra, whole_batch=whole_batch, client_id=client.id):
        keys = [
            key
            for key in map(str, dask_scheduler.tasks)
            if key in extra
            or (
                key.startswith("run_plugin-")
                and key.split("-")[1] in wanted
                and (whole_batch or not key.split("-")[2].startswith("auto"))
            )
        ]
        # Dependents first: releasing finalize_dump also releases the plugins that only it wants
        for key in sorted(keys, key=lambda k: k not in extra):
            ts = dask_scheduler.tasks.get(key)
            if ts is not None and ts.who_wants:
                dask_scheduler.stimulus_cancel([key], client_id, force=True, reason="cancelled", msg=None)
        return keys

    return client.run_on_scheduler(_cancel)


def in_worker_thread(function):
    """Wrap ``function`` for ``Client.run``, which would execute it on the worker's event loop.

    A worker sends no heartbeat until such a function returns, and after five minutes the scheduler restarts it (#1687).
    """

    async def _run(*args, **kwargs):
        return await asyncio.to_thread(function, *args, **kwargs)

    return _run


def _is_usable(client: Client | None) -> bool:
    """True when the client exists and neither it nor its cluster is closed."""
    if client is None or client.status in ("closed", "closing"):
        return False
    cluster = getattr(client, "cluster", None)
    return cluster is None or cluster.status not in ("closed", "closing")


def get_dask_client(timeout: str = "5s") -> Client:
    """Returns a thread-safe, process-level persistent Dask client singleton.

    Automatically reconnects if the client or cluster was closed. When the last connection attempt failed less than
    ``CONNECT_BACKOFF_SECONDS`` ago it raises ``OSError`` at once instead of trying again.
    """
    global _global_client, _last_connect_failure
    if _is_usable(_global_client):
        return _global_client
    with _client_lock:
        if _is_usable(_global_client):
            return _global_client
        if _last_connect_failure is not None:
            wait = CONNECT_BACKOFF_SECONDS - (time.monotonic() - _last_connect_failure)
            if wait > 0:
                raise OSError(f"Dask scheduler {settings.DASK_SCHEDULER_URL} unreachable, next attempt in {wait:.0f}s")
        logger.info("Initializing persistent Dask Client connected to %s", settings.DASK_SCHEDULER_URL)
        try:
            _global_client = Client(
                settings.DASK_SCHEDULER_URL,
                timeout=timeout,
                set_as_default=False,
            )
        except Exception:
            _last_connect_failure = time.monotonic()
            raise
        _last_connect_failure = None
    return _global_client


def close_dask_client() -> None:
    """Closes the persistent Dask client if open and forgets a previous connection failure."""
    global _global_client, _last_connect_failure
    with _client_lock:
        _last_connect_failure = None
        if _global_client is not None:
            try:
                _global_client.close()
            except Exception as e:
                logger.warning("Error closing Dask client: %s", e)
            finally:
                _global_client = None


def wait_for_scheduler(key: str, timeout: float = 30.0, client: Client | None = None) -> bool:
    """Block until the scheduler knows the task ``key``; False after ``timeout`` seconds.

    ``submit`` and ``fire_and_forget`` only queue messages in the client: a short-lived process (management command,
    script) that exits right after can lose the task. Web servers and workers are long-lived and do not need this.
    """
    client = client or get_dask_client()
    deadline = time.monotonic() + timeout
    while True:
        try:
            if client.run_on_scheduler(lambda dask_scheduler, key=key: key in dask_scheduler.tasks):
                return True
        except Exception as exc:
            logger.debug("Scheduler check for %s failed: %s", key, exc)
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.5)


def submit_and_confirm(fn, *args, timeout: float = 30.0, **kwargs) -> str:
    """Submit ``fn(*args, **kwargs)`` as fire-and-forget and return its key once the scheduler holds it.

    Raises ``RuntimeError`` when the scheduler does not acknowledge the task within ``timeout`` seconds.
    """
    from distributed import fire_and_forget

    client = get_dask_client()
    future = client.submit(fn, *args, pure=False, **kwargs)
    fire_and_forget(future)
    if not wait_for_scheduler(future.key, timeout=timeout, client=client):
        raise RuntimeError(f"Dask scheduler did not receive task {future.key}")
    return future.key

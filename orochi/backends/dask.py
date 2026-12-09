import contextlib
import logging
import uuid
from contextvars import ContextVar
from copy import deepcopy

from dask.distributed import fire_and_forget
from django.tasks.backends.base import BaseTaskBackend
from django.tasks.base import TaskResult, TaskResultStatus

logger = logging.getLogger(__name__)

# Fair-scheduling priority classes for Dask workers (ARC-2)
PRIORITY_INTERACTIVE = 100  # UI-triggered single plugin, dossier, hex/export
PRIORITY_NORMAL = 50  # ingest, triage, workflows, event outbox
PRIORITY_BACKGROUND = 10  # retro-hunts, integrity sweep, backfills

_current_task_id: ContextVar[str | None] = ContextVar("orochi_current_task_id", default=None)


def current_task_id() -> str | None:
    """TaskLog id of the Django task running in this context (``None`` outside a task)."""
    return _current_task_id.get()


def _was_cancelled(log) -> bool:
    """True when the TaskLog was killed by a user while the task was running."""
    with contextlib.suppress(Exception):
        log.refresh_from_db(fields=["status", "error"])
        return log.status == "Failed" and (log.error or "").startswith("Killed")
    return False


def _dask_task_wrapper(task_func, task_id, *args, **kwargs):
    """Run a Django task on a Dask worker and track it in TaskLog.

    Sets up Django when needed, refreshes DB connections, marks the TaskLog Running, then Completed or Failed
    with the result or error.
    """
    import time

    import django

    if not django.apps.apps.ready:
        django.setup()

    from django.db import close_old_connections

    close_old_connections()

    from orochi.website.models import TaskLog

    log = None
    for _ in range(10):
        try:
            log = TaskLog.objects.get(task_id=task_id)
            break
        except TaskLog.DoesNotExist:
            time.sleep(0.3)
        except Exception as e:
            logger.error(f"Error querying TaskLog {task_id}: {e}")
            time.sleep(0.3)

    if not log:
        try:
            task_name = task_func if isinstance(task_func, str) else getattr(task_func, "__name__", "unknown_task")
            log, _ = TaskLog.objects.get_or_create(
                task_id=task_id,
                defaults={"name": task_name, "status": "Running"},
            )
        except Exception as e:
            logger.error(f"Could not recover TaskLog {task_id}: {e}")

    task_name = getattr(log, "name", None) or (
        task_func if isinstance(task_func, str) else getattr(task_func, "__name__", "unknown_task")
    )

    if log:
        try:
            log.status = "Running"
            log.save()
        except Exception as e:
            logger.error(f"Failed to update TaskLog {task_id} to Running: {e}")

    logger.info(f"Task {task_name} [{task_id}] started execution")

    token = _current_task_id.set(task_id)
    try:
        if isinstance(task_func, str):
            from django.utils.module_loading import import_string

            task_obj = import_string(task_func)
            if hasattr(task_obj, "call") and callable(task_obj.call):
                result = task_obj.call(*args, **kwargs)
            else:
                result = task_obj(*args, **kwargs)
        elif hasattr(task_func, "call") and callable(task_func.call):
            result = task_func.call(*args, **kwargs)
        else:
            result = task_func(*args, **kwargs)
        if not log:
            with contextlib.suppress(Exception):
                log = TaskLog.objects.get(task_id=task_id)
        if log and _was_cancelled(log):
            # Cancelled while running: keep the reported state truthful (#1663)
            logger.info(f"Task {task_name} [{task_id}] stopped after cancellation")
            return result
        if log:
            try:
                log.status = "Completed"
                if result:
                    log.result = str(result)
                log.save()
            except Exception as e:
                logger.error(f"Failed to update TaskLog {task_id} to Completed: {e}")
        logger.info(f"Task {task_name} [{task_id}] completed successfully: {result}")
        return result
    except Exception as e:
        if not log:
            with contextlib.suppress(Exception):
                log = TaskLog.objects.get(task_id=task_id)
        if log:
            try:
                log.status = "Failed"
                log.error = str(e)
                log.save()
            except Exception as err:
                logger.error(f"Failed to update TaskLog {task_id} to Failed: {err}")
        logger.error(f"Task {task_name} [{task_id}] failed: {e}", exc_info=True)
        raise
    finally:
        _current_task_id.reset(token)
        close_old_connections()


class DaskTaskBackend(BaseTaskBackend):
    """Django Tasks backend that submits tasks to the Dask cluster and records each one in TaskLog."""

    supports_priority = True

    def __init__(self, alias, **kwargs):
        super().__init__(alias, **kwargs)
        self._client = None

    @property
    def client(self):
        """Shared Dask client (created lazily)."""
        from orochi.backends.dask_client import get_dask_client

        return get_dask_client()

    def enqueue(self, task, args, kwargs):
        """Create a ``Submitted`` TaskLog and submit the task to Dask; a submit error marks the TaskLog Failed."""
        logger.info(f"Enqueuing task {task.name}")

        task_id = str(uuid.uuid4())
        try:
            from django.db.utils import OperationalError, ProgrammingError

            from orochi.website.models import TaskLog

            TaskLog.objects.create(task_id=task_id, name=task.name, status="Submitted")
        except (ProgrammingError, OperationalError):
            logger.warning(f"Failed to create TaskLog for {task.name}. Has the database been migrated?")
        except ImportError:
            pass

        try:
            from django.conf import settings

            task_priority = getattr(task, "priority", 0)
            dask_priority = task_priority if task_priority else PRIORITY_NORMAL
            submit_kwargs = {"pure": False, "key": task_id, "priority": dask_priority}
            resource_map = getattr(settings, "DASK_TASK_RESOURCES", None) or {}
            if task.name in resource_map and resource_map[task.name]:
                submit_kwargs["resources"] = resource_map[task.name]

            future = self.client.submit(
                _dask_task_wrapper,
                task.module_path,
                task_id,
                *args,
                **submit_kwargs,
                **kwargs,
            )
            fire_and_forget(future)
        except Exception as e:
            logger.error(f"Failed to submit task {task.name} to Dask: {e}")
            with contextlib.suppress(Exception):
                from orochi.website.models import TaskLog

                log = TaskLog.objects.get(task_id=task_id)
                log.status = "Failed"
                log.error = f"Failed to submit task to Dask: {e}"
                log.save()
            raise
        result = TaskResult(
            task=task,
            id=future.key,
            status=TaskResultStatus.READY,
            enqueued_at=None,
            started_at=None,
            last_attempted_at=None,
            finished_at=None,
            args=args,
            kwargs=kwargs,
            backend=self.alias,
            errors=[],
            worker_ids=[],
        )
        return deepcopy(result)

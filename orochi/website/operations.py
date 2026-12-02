"""Periodic maintenance job scheduler (Redis-locked) and Operations health metrics (C1)."""

from __future__ import annotations

import logging
import shutil
import time
from pathlib import Path
from typing import Any

from django.conf import settings
from django.core.cache import cache
from django.db import connection

from orochi.website.models import Dump, ResultRun, TaskLog
from orochi.website.settings_registry import get_runtime_setting

logger = logging.getLogger(__name__)

PERIODIC_JOBS: dict[str, dict[str, Any]] = {
    "recycle_bin": {
        "label": "Purge Recycle Bin",
        "description": "Permanently deletes soft-deleted dumps past DUMP_RETENTION_DAYS.",
        "setting_name": "PERIODIC_RECYCLE_BIN_HOURS",
        "default_hours": 24,
    },
    "yara_sync": {
        "label": "Sync YARA Feeds",
        "description": "Downloads and compiles updated community YARA rulesets.",
        "setting_name": "PERIODIC_YARA_SYNC_HOURS",
        "default_hours": 24,
    },
    "symbols_sync": {
        "label": "Sync Volatility Symbols",
        "description": "Downloads new Volatility 3 symbol packs from configured sources.",
        "setting_name": "PERIODIC_SYMBOLS_SYNC_HOURS",
        "default_hours": 168,
    },
    "plugins_sync": {
        "label": "Sync Volatility Plugins",
        "description": "Synchronizes available Volatility 3 plugins in the database.",
        "setting_name": "PERIODIC_PLUGINS_SYNC_HOURS",
        "default_hours": 168,
    },
}

_DB_SIZES_CACHE_KEY = "orochi:ops:db_sizes"
_DB_SIZES_TTL_SECONDS = 60


def _job_interval_hours(job_key: str) -> int:
    meta = PERIODIC_JOBS[job_key]
    raw = get_runtime_setting(meta["setting_name"], meta["default_hours"])
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return int(meta["default_hours"])


def _dispatch_job(job_key: str) -> Any:
    """Execute or enqueue the underlying maintenance task for ``job_key``."""
    from orochi.website.tasks import (
        _using_dummy_task_backend,
        purge_recycle_bin_task,
        sync_volatility_plugins,
        sync_volatility_symbols,
    )

    if job_key == "recycle_bin":
        if _using_dummy_task_backend():
            return purge_recycle_bin_task.func()
        return purge_recycle_bin_task.enqueue()
    if job_key == "symbols_sync":
        if _using_dummy_task_backend():
            return sync_volatility_symbols.func()
        return sync_volatility_symbols.enqueue()
    if job_key == "plugins_sync":
        if _using_dummy_task_backend():
            return sync_volatility_plugins.func()
        return sync_volatility_plugins.enqueue()
    if job_key == "yara_sync":
        from django.core.management import call_command

        call_command("rules_sync")
        return {"ok": True}
    raise ValueError(f"Unknown periodic job: {job_key}")


def run_periodic_job(job_key: str, *, force: bool = False, user_pk: int | str | None = None) -> dict[str, Any]:
    """Run a single periodic job with a Redis lock preventing concurrent duplicate runs across replicas."""
    if job_key not in PERIODIC_JOBS:
        raise ValueError(f"Unknown periodic job: {job_key}")

    interval_hours = _job_interval_hours(job_key)
    last_key = f"orochi:periodic_last:{job_key}"
    lock_key = f"orochi:periodic_lock:{job_key}"
    now_ts = time.time()

    if not force:
        if interval_hours <= 0:
            return {"job": job_key, "status": "disabled", "interval_hours": 0}
        last_ts = cache.get(last_key)
        if last_ts is not None and (now_ts - float(last_ts)) < interval_hours * 3600:
            return {"job": job_key, "status": "not_due", "interval_hours": interval_hours}

    if not cache.add(lock_key, "1", timeout=300):
        return {"job": job_key, "status": "locked", "interval_hours": interval_hours}

    task_log = TaskLog.objects.create(
        task_id=f"periodic:{job_key}:{int(now_ts * 1000)}",
        name=f"periodic:{job_key}",
        status="Running",
    )
    try:
        result = _dispatch_job(job_key)
        cache.set(last_key, now_ts, timeout=max(interval_hours, 24) * 3600 * 2)
        task_log.status = "Success"
        task_log.result = str(result)[:1000]
        task_log.save(update_fields=["status", "result", "updated_at"])
        return {"job": job_key, "status": "ok", "result": str(result)}
    except Exception as exc:
        logger.exception("Periodic job %s failed", job_key)
        task_log.status = "Error"
        task_log.error = str(exc)[:1000]
        task_log.save(update_fields=["status", "error", "updated_at"])
        return {"job": job_key, "status": "error", "error": str(exc)}
    finally:
        cache.delete(lock_key)


def run_due_periodic_jobs() -> list[dict[str, Any]]:
    """Check all configured periodic jobs and execute those that are due."""
    return [run_periodic_job(job_key, force=False) for job_key in PERIODIC_JOBS]


def _get_db_table_sizes() -> list[dict[str, Any]]:
    """Return PostgreSQL total relation sizes for key Orochi tables, cached in Redis for 60s."""
    cached = cache.get(_DB_SIZES_CACHE_KEY)
    if cached is not None:
        return cached

    tables = [
        ("website_value", "Plugin Result Rows (website_value)"),
        ("website_resultrun", "Run History (website_resultrun)"),
        ("website_dump", "Memory Dumps (website_dump)"),
        ("website_tasklog", "Task Logs (website_tasklog)"),
        ("easyaudit_crudevent", "Audit Events (easyaudit_crudevent)"),
    ]
    rows: list[dict[str, Any]] = []
    try:
        with connection.cursor() as cursor:
            for table_name, label in tables:
                cursor.execute(
                    "SELECT CASE WHEN to_regclass(%s) IS NOT NULL THEN pg_total_relation_size(%s) ELSE 0 END",
                    [table_name, table_name],
                )
                size_bytes = int(cursor.fetchone()[0] or 0)
                rows.append({"table": table_name, "label": label, "bytes": size_bytes})
    except Exception as exc:
        logger.debug("Could not query pg_total_relation_size: %s", exc)
    cache.set(_DB_SIZES_CACHE_KEY, rows, timeout=_DB_SIZES_TTL_SECONDS)
    return rows


def _get_disk_usage(path: Path) -> dict[str, Any]:
    try:
        target = path if path.exists() else path.parent
        usage = shutil.disk_usage(target)
        pct = round((usage.used / usage.total) * 100, 1) if usage.total else 0.0
        return {
            "path": str(path),
            "total_bytes": usage.total,
            "used_bytes": usage.used,
            "free_bytes": usage.free,
            "used_percent": pct,
        }
    except OSError:
        return {"path": str(path), "total_bytes": 0, "used_bytes": 0, "free_bytes": 0, "used_percent": 0.0}


def collect_operations_metrics() -> dict[str, Any]:
    """Gather disk, DB table sizes, snapshot counts, recycle bin, Dask cluster state, and periodic job status."""
    from orochi.api.routers.tasks import get_dask_cluster_state

    media_root = Path(getattr(settings, "MEDIA_ROOT", "/media"))
    disk = _get_disk_usage(media_root)
    db_sizes = _get_db_table_sizes()

    snapshot_count = ResultRun.objects.exclude(snapshot_path="").count()
    recycle_bin_count = Dump.all_objects.filter(deleted_at__isnull=False).count()

    try:
        dask_state = get_dask_cluster_state()
    except Exception as exc:
        dask_state = {"connected": False, "error": str(exc), "workers": []}

    jobs_status = []
    for job_key, meta in PERIODIC_JOBS.items():
        last_log = TaskLog.objects.filter(name=f"periodic:{job_key}").order_by("-created_at").first()
        jobs_status.append(
            {
                "key": job_key,
                "label": meta["label"],
                "description": meta["description"],
                "setting_name": meta["setting_name"],
                "interval_hours": _job_interval_hours(job_key),
                "last_log": last_log,
            }
        )

    return {
        "disk": disk,
        "db_sizes": db_sizes,
        "snapshot_count": snapshot_count,
        "recycle_bin_count": recycle_bin_count,
        "dask_state": dask_state,
        "jobs": jobs_status,
    }

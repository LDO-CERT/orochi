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
    "workflow_runs": {
        "label": "Close Stuck Workflow Runs",
        "description": "Marks aborted the workflow playbook runs waiting for plugins longer than WORKFLOW_RUN_TIMEOUT_HOURS.",
        "setting_name": "PERIODIC_WORKFLOW_RUNS_HOURS",
        "default_hours": 1,
    },
    "retention": {
        "label": "Apply Retention",
        "description": "Deletes watchlist hits, finished workflow runs and host diffs past their retention days; reopens findings of expired suppression rules.",
        "setting_name": "PERIODIC_RETENTION_HOURS",
        "default_hours": 24,
    },
    "stalled_results": {
        "label": "Fail Stalled Plugin Runs",
        "description": "Marks as error the plugin runs still running after STALLED_RESULT_HOURS (worker crashed or lost).",
        "setting_name": "PERIODIC_STALLED_RESULTS_HOURS",
        "default_hours": 1,
    },
    "integrity_sweep": {
        "label": "Integrity Sweep",
        "description": "Re-hashes one completed dump per run, the one verified least recently, and alerts on mismatch.",
        "setting_name": "PERIODIC_INTEGRITY_SWEEP_HOURS",
        "default_hours": 6,
    },
    "log_retention": {
        "label": "Log Retention",
        "description": "Deletes task logs past TASKLOG_RETENTION_DAYS, audit events past AUDIT_RETENTION_DAYS "
        "(audit retention is off unless set) and event deliveries (delivered after 30 days, failed after 90).",
        "setting_name": "PERIODIC_LOG_RETENTION_HOURS",
        "default_hours": 24,
    },
    "standing_hunts": {
        "label": "Standing Retro-Hunts",
        "description": "Runs due recurring Retro-Hunts incrementally over newly completed dumps and notifies on new hits.",
        "setting_name": "PERIODIC_STANDING_HUNTS_HOURS",
        "default_hours": 1,
    },
    "feed_pull": {
        "label": "Threat Intel IOC Feeds",
        "description": "Pulls external MISP/STIX/CSV IOC feeds configured on enabled IOC watchlists with aging and TLP.",
        "setting_name": "PERIODIC_FEED_PULL_HOURS",
        "default_hours": 6,
    },
}


def _int_setting(name: str, default: int) -> int:
    try:
        return max(0, int(get_runtime_setting(name, default)))
    except (TypeError, ValueError):
        return default


def abort_stuck_workflow_runs(timeout_hours: int | None = None) -> int:
    """Mark aborted the workflow runs still waiting for plugins after the timeout (audit N3); returns how many."""
    from datetime import timedelta

    from django.db import transaction
    from django.utils import timezone

    from orochi.website.models import PlaybookRun

    hours = _int_setting("WORKFLOW_RUN_TIMEOUT_HOURS", 12) if timeout_hours is None else timeout_hours
    if hours <= 0:
        return 0
    cutoff = timezone.now() - timedelta(hours=hours)
    aborted = 0
    for run_pk in list(
        PlaybookRun.objects.filter(status=PlaybookRun.STATUS_RUNNING, updated_at__lt=cutoff).values_list(
            "pk", flat=True
        )
    ):
        with transaction.atomic():
            run = PlaybookRun.objects.select_for_update().get(pk=run_pk)
            if run.status != PlaybookRun.STATUS_RUNNING or run.updated_at >= cutoff:
                continue
            waiting = sorted({p for plugins in (run.waiting or {}).values() for p in plugins})
            run.node_log.append(
                {
                    "node": "timeout",
                    "type": "limit",
                    "outcome": "aborted",
                    "detail": f"still waiting after {hours}h for {', '.join(waiting) or 'nothing'}",
                    "at": timezone.now().isoformat(),
                }
            )
            run.status = PlaybookRun.STATUS_ABORTED
            run.waiting = {}
            run.save(update_fields=["status", "waiting", "node_log", "updated_at"])
            aborted += 1
    return aborted


def apply_retention() -> dict[str, int]:
    """Delete watchlist hits, finished workflow runs and host diffs older than their retention (audit N4)."""
    from datetime import timedelta

    from django.utils import timezone

    from orochi.website.models import HostDiff, PlaybookRun, WatchlistHit

    now = timezone.now()
    deleted: dict[str, int] = {}
    for label, qs, setting, default in (
        ("watchlist_hits", WatchlistHit.objects.all(), "WATCHLIST_HIT_RETENTION_DAYS", 180),
        (
            "playbook_runs",
            PlaybookRun.objects.exclude(status=PlaybookRun.STATUS_RUNNING),
            "PLAYBOOK_RUN_RETENTION_DAYS",
            90,
        ),
        ("host_diffs", HostDiff.objects.all(), "HOST_DIFF_RETENTION_DAYS", 0),
    ):
        days = _int_setting(setting, default)
        deleted[label] = qs.filter(created_at__lt=now - timedelta(days=days)).delete()[0] if days else 0
    from orochi.website.detection.suppressions import release_expired_rules

    deleted["expired_suppression_rules"] = release_expired_rules()  # their findings go back to open (G2)
    return deleted


def fail_stalled_results(stalled_hours: int | None = None) -> int:
    """Mark as error the plugin runs RUNNING for longer than STALLED_RESULT_HOURS (G1); returns how many."""
    from datetime import timedelta

    from django.utils import timezone

    from orochi.website.defaults import RESULT_STATUS_ERROR, RESULT_STATUS_RUNNING
    from orochi.website.models import Result

    hours = _int_setting("STALLED_RESULT_HOURS", 6) if stalled_hours is None else stalled_hours
    if hours <= 0:
        return 0
    cutoff = timezone.now() - timedelta(hours=hours)
    return Result.objects.filter(result=RESULT_STATUS_RUNNING, updated_at__lt=cutoff).update(
        result=RESULT_STATUS_ERROR,
        description=f"Marked as failed by the scheduler: still running after {hours}h (worker lost?). Run it again.",
        updated_at=timezone.now(),
    )


def integrity_sweep() -> dict[str, Any]:
    """Verify the completed dump checked least recently (G1). One dump per run keeps the disk I/O bounded."""
    from django.db.models import F, Max, Q

    from orochi.website.defaults import DUMP_STATUS_COMPLETED
    from orochi.website.integrity import verify_dump

    dump = (
        Dump.objects.filter(status=DUMP_STATUS_COMPLETED)
        .annotate(last_verify=Max("integrity_checks__checked_at", filter=Q(integrity_checks__kind="verify")))
        .order_by(F("last_verify").asc(nulls_first=True), "pk")
        .first()
    )
    if dump is None:
        return {"verified": None}
    check = verify_dump(dump)
    return {"verified": dump.name, "ok": check.ok}


def apply_log_retention() -> dict[str, int]:
    """Delete old TaskLog rows and, only when AUDIT_RETENTION_DAYS is set, old easyaudit events (G1)."""
    from datetime import timedelta

    from django.utils import timezone

    now = timezone.now()
    deleted: dict[str, int] = {}
    days = _int_setting("TASKLOG_RETENTION_DAYS", 90)
    # Periodic and audit entries are the scheduler's and the auditors' history: they follow the audit retention
    deleted["task_logs"] = (
        TaskLog.objects.filter(created_at__lt=now - timedelta(days=days)).exclude(name__startswith="audit:").delete()[0]
        if days
        else 0
    )
    audit_days = _int_setting("AUDIT_RETENTION_DAYS", 0)
    if audit_days:
        from easyaudit.models import CRUDEvent, LoginEvent, RequestEvent

        cutoff = now - timedelta(days=audit_days)
        deleted["audit_task_logs"] = TaskLog.objects.filter(created_at__lt=cutoff, name__startswith="audit:").delete()[
            0
        ]
        deleted["crud_events"] = CRUDEvent.objects.filter(datetime__lt=cutoff).delete()[0]
        deleted["login_events"] = LoginEvent.objects.filter(datetime__lt=cutoff).delete()[0]
        deleted["request_events"] = RequestEvent.objects.filter(datetime__lt=cutoff).delete()[0]
    from orochi.website.event_outbox import purge_old_deliveries

    deleted["event_deliveries"] = purge_old_deliveries()
    return deleted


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
    if job_key == "workflow_runs":
        return {"aborted": abort_stuck_workflow_runs()}
    if job_key == "retention":
        return apply_retention()
    if job_key == "stalled_results":
        return {"failed": fail_stalled_results()}
    if job_key == "integrity_sweep":
        return integrity_sweep()
    if job_key == "log_retention":
        return apply_log_retention()
    if job_key == "standing_hunts":
        from orochi.website.hunting import run_due_standing_hunts

        return run_due_standing_hunts()
    if job_key == "feed_pull":
        from orochi.website.ioc_feeds import pull_all_ioc_feeds

        return pull_all_ioc_feeds()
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


SCHEDULER_HEARTBEAT_KEY = "orochi:periodic:heartbeat"


def run_due_periodic_jobs() -> list[dict[str, Any]]:
    """Check all configured periodic jobs and execute those that are due."""
    cache.set(SCHEDULER_HEARTBEAT_KEY, time.time(), timeout=7 * 24 * 3600)
    results = [_retry_event_deliveries()]
    return results + [run_periodic_job(job_key, force=False) for job_key in PERIODIC_JOBS]


def _retry_event_deliveries() -> dict[str, Any]:
    """Retry due SIEM/webhook deliveries on every scheduler loop (A2), not on an hourly interval."""
    from orochi.website.event_outbox import retry_due_deliveries

    if not cache.add("orochi:periodic_lock:event_deliveries", "1", timeout=300):
        return {"job": "event_deliveries", "status": "locked"}
    try:
        return {"job": "event_deliveries", "status": "ok", "result": str(retry_due_deliveries())}
    except Exception as exc:
        logger.exception("Event delivery retry failed")
        return {"job": "event_deliveries", "status": "error", "error": str(exc)}
    finally:
        cache.delete("orochi:periodic_lock:event_deliveries")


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


def collect_operations_metrics(ed_service: str = "") -> dict[str, Any]:
    """Gather disk, DB table sizes, snapshot counts, recycle bin, Dask cluster state, and periodic job status."""
    from orochi.api.routers.tasks import get_dask_cluster_state

    media_root = Path(getattr(settings, "MEDIA_ROOT", "/media"))
    disk = _get_disk_usage(media_root)
    db_sizes = _get_db_table_sizes()

    snapshot_count = ResultRun.objects.exclude(snapshot_path="").count()
    recycle_bin_count = Dump.all_objects.filter(deleted_at__isnull=False).count()

    try:
        # get_dask_cluster_state returns (workers, task_to_worker, scheduler_tasks, running) and an empty
        # worker list when the scheduler cannot be reached.
        workers, _task_to_worker, _scheduler_tasks, running = get_dask_cluster_state()
        worker_statuses = [getattr(worker, "status", "unknown") for worker in workers]
        dask_state = {
            "connected": bool(workers),
            "workers": workers,
            "running": running,
            "running_workers": sum(status == "running" for status in worker_statuses),
            "paused_workers": sum(status == "paused" for status in worker_statuses),
            "other_workers": sum(status not in {"running", "paused"} for status in worker_statuses),
            "error": "" if workers else "Scheduler unreachable or no worker connected",
        }
    except Exception as exc:
        dask_state = {
            "connected": False,
            "error": str(exc),
            "workers": [],
            "running": 0,
            "running_workers": 0,
            "paused_workers": 0,
            "other_workers": 0,
        }

    from datetime import timedelta

    jobs_status = []
    for job_key, meta in PERIODIC_JOBS.items():
        last_log = TaskLog.objects.filter(name=f"periodic:{job_key}").order_by("-created_at").first()
        interval = _job_interval_hours(job_key)
        jobs_status.append(
            {
                "key": job_key,
                "label": meta["label"],
                "description": meta["description"],
                "setting_name": meta["setting_name"],
                "interval_hours": interval,
                "last_log": last_log,
                # Next check of the scheduler loop; None when disabled, "due" when it has never run
                "next_run": (last_log.created_at + timedelta(hours=interval)) if (last_log and interval) else None,
            }
        )
    scheduler_heartbeat = cache.get(SCHEDULER_HEARTBEAT_KEY)
    from orochi.website.event_outbox import delivery_stats

    return {
        "event_deliveries": delivery_stats(service_filter=ed_service),
        "disk": disk,
        "db_sizes": db_sizes,
        "snapshot_count": snapshot_count,
        "recycle_bin_count": recycle_bin_count,
        "dask_state": dask_state,
        "jobs": jobs_status,
        "scheduler_heartbeat": scheduler_heartbeat,
        "scheduler_heartbeat_at": _from_ts(scheduler_heartbeat),
    }


def _from_ts(ts):
    from datetime import UTC, datetime

    return datetime.fromtimestamp(float(ts), tz=UTC) if ts else None

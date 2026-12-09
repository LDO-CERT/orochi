"""Unified retro-hunt (P2): one text, YARA or Sigma query over every visible dump, run asynchronously.

Coverage is complete: every successful plugin result of every target dump is read (rows streamed from the
database), and every hit is stored up to ``HuntRun.MAX_HITS``; reaching the cap marks the run ``truncated``.
"""

from __future__ import annotations

import logging
from typing import Any

from django.utils import timezone

from orochi.website.defaults import RESULT_STATUS_SUCCESS
from orochi.website.models import Dump, HuntHit, HuntRun, Result, Value

logger = logging.getLogger(__name__)


class HuntValidationError(ValueError):
    pass


def validate_hunt(kind: str, query: str, user=None) -> None:
    """Raise :class:`HuntValidationError` when the query cannot run (empty text, bad YARA or Sigma)."""
    query = (query or "").strip()
    if kind not in dict(HuntRun.KIND_CHOICES):
        raise HuntValidationError(f"Unknown hunt kind '{kind}'.")
    if not query:
        raise HuntValidationError("The hunt query cannot be empty.")
    if kind == HuntRun.KIND_YARA:
        try:
            from orochi.ya.forensics import _compile_scanner

            _compile_scanner(rule_source=query, user=user)
        except Exception as exc:
            raise HuntValidationError(f"YARA rules do not compile: {exc}") from exc
    if kind == HuntRun.KIND_SIGMA:
        from orochi.website.detection.sigma_engine import SigmaRuleValidationError, parse_and_validate_sigma_rule

        try:
            parse_and_validate_sigma_rule(query)
        except SigmaRuleValidationError as exc:
            raise HuntValidationError(str(exc)) from exc


def hunt_dumps(run: HuntRun):
    """Dumps the hunt covers: those its owner can see, narrowed to the chosen host or case."""
    from guardian.shortcuts import get_objects_for_user

    dumps = get_objects_for_user(run.owner, "website.can_see", klass=Dump)
    if run.host_id:
        dumps = dumps.filter(host_id=run.host_id)
    if run.case_id:
        from orochi.website.case_sharing import case_dump_ids

        dumps = dumps.filter(pk__in=case_dump_ids(run.case))
    return dumps.order_by("pk")


def _plugin_filter(run: HuntRun, sigma: dict[str, Any] | None) -> str:
    plugin_filter = (run.plugin_filter or "").strip()
    if not plugin_filter and sigma:
        logsource = sigma.get("logsource") if isinstance(sigma.get("logsource"), dict) else {}
        plugin_filter = str(logsource.get("plugin") or "").strip()
    return "" if plugin_filter == "*" else plugin_filter.lower()


class _Matcher:
    """Yields ``(value_id, row, matches)`` for the matching rows of one plugin result."""

    def __init__(self, run: HuntRun):
        self.kind = run.kind
        self.query = run.query.strip()
        self.sigma = None
        self.scanner = None
        if self.kind == HuntRun.KIND_SIGMA:
            from orochi.website.detection.sigma_engine import parse_and_validate_sigma_rule

            self.sigma = parse_and_validate_sigma_rule(self.query)
        elif self.kind == HuntRun.KIND_YARA:
            import yara_x

            from orochi.ya.forensics import _compile_scanner

            self.scanner = yara_x.Scanner(_compile_scanner(rule_source=self.query, user=run.owner))
            self.scanner.set_timeout(15)

    def scan(self, result: Result, limit: int):
        rows = Value.objects.filter(result=result)
        if self.kind == HuntRun.KIND_TEXT:
            from orochi.website.watchlists import text_query_filter

            scanned = rows.count()
            matches = [{"query": self.query}]
            # LIMIT in SQL: rows past the cap are never fetched
            matched = rows.filter(text_query_filter(self.query)).order_by("pk").only("id", "value")[: max(0, limit)]
            return scanned, [(v.pk, v.value, matches) for v in matched.iterator(chunk_size=2000)]
        if self.kind == HuntRun.KIND_YARA:
            from orochi.ya.forensics import scan_values_with_yara

            qs = rows.select_related("result__plugin").only("id", "value", "result__plugin__name")
            scanned, found = scan_values_with_yara(qs, self.scanner, limit=limit)
            ids = [h["value_id"] for h in found]
            values = dict(Value.objects.filter(pk__in=ids).values_list("pk", "value"))
            return scanned, [(h["value_id"], values.get(h["value_id"], {}), h["matches"]) for h in found]

        from orochi.website.detection.sigma_engine import match_sigma_rule_on_row

        scanned, hits = 0, []
        title = self.sigma.get("title") or "sigma"
        for pk, row in rows.values_list("pk", "value").iterator(chunk_size=2000):
            scanned += 1
            if isinstance(row, dict) and match_sigma_rule_on_row(self.sigma, row):
                hits.append((pk, row, [{"rule": title}]))
                if len(hits) >= limit:
                    break
        return scanned, hits


def run_hunt_dump_shard(
    run_pk: int, dump_pk: int, *, matcher=None, plugin_filter: str | None = None, notify: bool = True
) -> dict:
    """Scan a single dump shard for ``run_pk`` with atomic progress/cap updates (ARC-2)."""
    from django.db import transaction
    from django.db.models import F

    run = HuntRun.objects.select_related("owner", "case").get(pk=run_pk)
    if run.status in (HuntRun.STATUS_CANCELLED, HuntRun.STATUS_ERROR, HuntRun.STATUS_DONE) or run.truncated:
        return {"run_pk": run_pk, "dump_pk": dump_pk, "skipped": True, "hits": 0}

    matcher = matcher or _Matcher(run)
    if plugin_filter is None:
        plugin_filter = _plugin_filter(run, matcher.sigma)

    dump = Dump.objects.filter(pk=dump_pk).first()
    if dump is None:
        return {"run_pk": run_pk, "dump_pk": dump_pk, "skipped": True, "hits": 0}

    new_hits: list[HuntHit] = []
    rows_scanned = 0
    shard_truncated = False

    results = Result.objects.filter(dump=dump, result=RESULT_STATUS_SUCCESS).select_related("plugin")
    for result in results:
        if plugin_filter and not result.plugin.name.lower().endswith(plugin_filter):
            continue
        current_hits = HuntRun.objects.filter(pk=run_pk).values_list("hits_count", flat=True).first() or 0
        room = HuntRun.MAX_HITS - current_hits - len(new_hits)
        if room <= 0:
            shard_truncated = True
            break
        scanned, hits = matcher.scan(result, room + 1)
        rows_scanned += scanned
        if len(hits) > room:
            shard_truncated = True
            hits = hits[:room]
        new_hits.extend(
            HuntHit(run=run, dump=dump, plugin=result.plugin.name, value_id=pk, row=row, matches=m)
            for pk, row, m in hits
        )

    finalized = False
    with transaction.atomic():
        locked = HuntRun.objects.select_for_update(of=("self",)).select_related("owner", "case").get(pk=run_pk)
        if locked.status == HuntRun.STATUS_CANCELLED:
            return {"run_pk": run_pk, "dump_pk": dump_pk, "cancelled": True, "hits": 0}
        remaining = max(0, HuntRun.MAX_HITS - locked.hits_count)
        if len(new_hits) > remaining:
            new_hits = new_hits[:remaining]
            shard_truncated = True
        if new_hits:
            HuntHit.objects.bulk_create(new_hits, batch_size=1000)
        HuntRun.objects.filter(pk=run_pk).update(
            hits_count=F("hits_count") + len(new_hits),
            dumps_done=F("dumps_done") + 1,
            rows_scanned=F("rows_scanned") + rows_scanned,
            truncated=locked.truncated or shard_truncated,
            last_scanned_dump_id=max(locked.last_scanned_dump_id, dump.pk),
        )
        locked.refresh_from_db()
        if locked.status == HuntRun.STATUS_RUNNING and (locked.dumps_done >= locked.dumps_total or locked.truncated):
            locked.status = HuntRun.STATUS_DONE
            locked.finished_at = timezone.now()
            locked.save(update_fields=["status", "finished_at"])
            finalized = True

    if finalized and notify:
        _notify_done(locked)
    return {
        "run_pk": run_pk,
        "dump_pk": dump_pk,
        "hits": len(new_hits),
        "rows_scanned": rows_scanned,
        "finalized": finalized,
    }


def run_hunt(run_pk: int) -> HuntRun:
    """Coordinate a hunt across visible dumps: shards onto Dask workers in production, runs inline in tests (ARC-2)."""
    from orochi.website.tasks import _using_dummy_task_backend, run_hunt_shard_task

    run = HuntRun.objects.select_related("owner", "case").get(pk=run_pk)
    if run.status not in (HuntRun.STATUS_QUEUED, HuntRun.STATUS_RUNNING):
        return run
    try:
        matcher = _Matcher(run)
        dumps = list(hunt_dumps(run))
        plugin_filter = _plugin_filter(run, matcher.sigma)
        run.status, run.started_at, run.dumps_total = HuntRun.STATUS_RUNNING, timezone.now(), len(dumps)
        run.save(update_fields=["status", "started_at", "dumps_total"])

        if not dumps:
            run.status = HuntRun.STATUS_DONE
            run.finished_at = timezone.now()
            run.save(update_fields=["status", "finished_at"])
            _notify_done(run)
            return run

        if not _using_dummy_task_backend() and len(dumps) > 1:
            for dump in dumps:
                run_hunt_shard_task.enqueue(run.pk, dump.pk)
            run.refresh_from_db()
            return run

        for dump in dumps:
            if HuntRun.objects.filter(pk=run.pk, status=HuntRun.STATUS_CANCELLED).exists():
                run.refresh_from_db()
                return run
            res = run_hunt_dump_shard(run.pk, dump.pk, matcher=matcher, plugin_filter=plugin_filter)
            run.refresh_from_db()
            if res.get("finalized") or run.truncated:
                break
        if run.status == HuntRun.STATUS_RUNNING:
            run.status = HuntRun.STATUS_DONE
            run.finished_at = timezone.now()
            run.save(update_fields=["status", "finished_at"])
            _notify_done(run)
    except Exception as exc:
        logger.exception("Hunt %s failed", run_pk)
        run.status, run.error = HuntRun.STATUS_ERROR, str(exc)[:2000]
        run.finished_at = timezone.now()
        run.save(update_fields=["status", "error", "finished_at"])
        _notify_done(run)
    return run


def _notify_done(run: HuntRun) -> None:
    try:
        from django.urls import reverse
        from django.utils.html import escape

        from orochi.website.notifier import bold, notify_user

        label = escape(run.name or f"{run.get_kind_display()} hunt #{run.pk}")
        url = reverse("website:hunt_detail", kwargs={"pk": run.pk})
        verdict = (
            f"failed: {escape(run.error[:200])}"
            if run.status == HuntRun.STATUS_ERROR
            else f"{run.hits_count} hit(s) in {run.dumps_done} dump(s)" + (" (cap reached)" if run.truncated else "")
        )
        message = f'Hunt <a href="{url}">{bold(label)}</a> {verdict}.'
        notify_user(run.owner, message, html=True, kind="finding")

        from orochi.website.events import build_event, emit_event
        from orochi.website.notifications import send_external_notifications

        event = emit_event(
            build_event(
                "hunt.finished",
                title=f"Hunt finished: {run.name or run.get_kind_display()}",
                message=message,
                severity="Medium" if run.hits_count else "Info",
                actor=run.owner,
                case=run.case,
                url=url,
                data={
                    "hunt": run.pk,
                    "kind": run.kind,
                    "status": run.status,
                    "hits": run.hits_count,
                    "dumps": run.dumps_done,
                    "truncated": run.truncated,
                },
            )
        )
        send_external_notifications(run.owner, "Hunt finished", message, event_type="task", event=event)
    except Exception as exc:
        logger.debug("Hunt %s notification not sent: %s", run.pk, exc)


def start_hunt(
    owner,
    *,
    kind: str,
    query: str,
    name: str = "",
    host=None,
    case=None,
    plugin_filter: str = "",
    schedule_hours: int = 0,
):
    """Validate, create and enqueue a hunt; with the test task backend it runs immediately."""
    from datetime import timedelta

    from django.conf import settings

    from orochi.website.tasks import _using_dummy_task_backend, run_hunt_task

    validate_hunt(kind, query, owner)
    max_active = int(getattr(settings, "MAX_CONCURRENT_HUNTS_PER_USER", 3) or 0)
    if max_active > 0:
        active = HuntRun.objects.filter(owner=owner, status__in=(HuntRun.STATUS_QUEUED, HuntRun.STATUS_RUNNING)).count()
        if active >= max_active:
            raise HuntValidationError(
                f"You already have {active} active hunt(s) (limit {max_active}). Wait or cancel one first."
            )
    valid_schedules = {choice[0] for choice in HuntRun.SCHEDULE_CHOICES}
    sched = int(schedule_hours) if int(schedule_hours or 0) in valid_schedules else 0
    next_run = timezone.now() + timedelta(hours=sched) if sched > 0 else None
    run = HuntRun.objects.create(
        owner=owner,
        kind=kind,
        query=query.strip(),
        name=(name or "").strip()[:200],
        host=host,
        case=case,
        plugin_filter=(plugin_filter or "").strip()[:255],
        schedule_hours=sched,
        next_run_at=next_run,
    )
    if _using_dummy_task_backend():
        run_hunt_task.func(run.pk)
    else:
        run_hunt_task.enqueue(run.pk)
    run.refresh_from_db()
    return run


def run_due_standing_hunts() -> dict[str, int]:
    """Scan newly completed dumps for due standing hunts and notify only when new hits are found (PR-3)."""
    from datetime import timedelta

    now = timezone.now()
    due = list(
        HuntRun.objects.filter(
            schedule_hours__gt=0,
            status=HuntRun.STATUS_DONE,
            next_run_at__lte=now,
        )
        .select_related("owner", "case", "host")
        .order_by("next_run_at")
    )
    summary = {"checked": len(due), "dumps_scanned": 0, "new_hits": 0}
    for run in due:
        new_dumps = list(hunt_dumps(run).filter(pk__gt=run.last_scanned_dump_id).order_by("pk"))
        next_at = now + timedelta(hours=run.schedule_hours)
        if not new_dumps:
            run.next_run_at = next_at
            run.save(update_fields=["next_run_at"])
            continue
        matcher = _Matcher(run)
        plugin_filter = _plugin_filter(run, matcher.sigma)
        run.status = HuntRun.STATUS_RUNNING
        run.dumps_total += len(new_dumps)
        run.save(update_fields=["status", "dumps_total"])
        added_hits = 0
        for dump in new_dumps:
            res = run_hunt_dump_shard(run.pk, dump.pk, matcher=matcher, plugin_filter=plugin_filter, notify=False)
            added_hits += int(res.get("hits") or 0)
            summary["dumps_scanned"] += 1
        run.refresh_from_db()
        run.status = HuntRun.STATUS_DONE
        run.next_run_at = next_at
        run.finished_at = timezone.now()
        run.save(update_fields=["status", "next_run_at", "finished_at"])
        summary["new_hits"] += added_hits
        if added_hits > 0:
            _notify_done(run)
    return summary


def hit_to_evidence(hit: HuntHit, case) -> None:
    """Save a hunt hit as evidence of a case (the row and its plugin, like "Save to case" in the workbench)."""
    from orochi.website.models import Evidence

    Evidence.objects.create(
        case=case,
        dump=hit.dump,
        plugin=hit.plugin,
        result_row=hit.row,
        name=f"Hunt #{hit.run_id}: {hit.plugin.split('.')[-1]}",
        description=f"Retro-hunt match ({hit.run.get_kind_display()}): {hit.run.query[:200]}",
    )

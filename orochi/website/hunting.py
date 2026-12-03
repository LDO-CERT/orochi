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
            hits = [
                (v.pk, v.value, matches)
                for v in rows.filter(text_query_filter(self.query)).only("id", "value").iterator(chunk_size=2000)
            ]
            return scanned, hits[:limit]
        if self.kind == HuntRun.KIND_YARA:
            from orochi.ya.forensics import scan_values_with_yara

            values = {}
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


def run_hunt(run_pk: int) -> HuntRun:
    """Execute a hunt, saving progress after every dump; a cancelled run stops at the next dump."""
    run = HuntRun.objects.select_related("owner", "case").get(pk=run_pk)
    if run.status not in (HuntRun.STATUS_QUEUED, HuntRun.STATUS_RUNNING):
        return run
    try:
        matcher = _Matcher(run)
        dumps = list(hunt_dumps(run))
        plugin_filter = _plugin_filter(run, matcher.sigma)
        run.status, run.started_at, run.dumps_total = HuntRun.STATUS_RUNNING, timezone.now(), len(dumps)
        run.save(update_fields=["status", "started_at", "dumps_total"])

        for dump in dumps:
            if HuntRun.objects.filter(pk=run.pk, status=HuntRun.STATUS_CANCELLED).exists():
                run.refresh_from_db()
                return run
            new_hits: list[HuntHit] = []
            results = Result.objects.filter(dump=dump, result=RESULT_STATUS_SUCCESS).select_related("plugin")
            for result in results:
                if plugin_filter and not result.plugin.name.lower().endswith(plugin_filter):
                    continue
                room = HuntRun.MAX_HITS - run.hits_count - len(new_hits)
                if room <= 0:
                    run.truncated = True
                    break
                scanned, hits = matcher.scan(result, room + 1)
                run.rows_scanned += scanned
                if len(hits) > room:
                    run.truncated = True
                    hits = hits[:room]
                new_hits.extend(
                    HuntHit(run=run, dump=dump, plugin=result.plugin.name, value_id=pk, row=row, matches=m)
                    for pk, row, m in hits
                )
            HuntHit.objects.bulk_create(new_hits, batch_size=1000)
            run.hits_count += len(new_hits)
            run.dumps_done += 1
            run.save(update_fields=["hits_count", "dumps_done", "rows_scanned", "truncated"])
            if run.truncated:
                break

        run.status = HuntRun.STATUS_DONE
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


def start_hunt(owner, *, kind: str, query: str, name: str = "", host=None, case=None, plugin_filter: str = ""):
    """Validate, create and enqueue a hunt; with the test task backend it runs immediately."""
    from orochi.website.tasks import _using_dummy_task_backend, run_hunt_task

    validate_hunt(kind, query, owner)
    run = HuntRun.objects.create(
        owner=owner,
        kind=kind,
        query=query.strip(),
        name=(name or "").strip()[:200],
        host=host,
        case=case,
        plugin_filter=(plugin_filter or "").strip()[:255],
    )
    if _using_dummy_task_backend():
        run_hunt_task.func(run.pk)
    else:
        run_hunt_task.enqueue(run.pk)
    run.refresh_from_db()
    return run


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

"""Watchlists: saved text queries and YARA rules run on the rows of every plugin result that completes (audit B3)."""

from __future__ import annotations

import logging
from typing import Any

from django.contrib.postgres.search import SearchQuery
from django.urls import reverse
from guardian.shortcuts import get_objects_for_user

from orochi.website.defaults import RESULT_STATUS_SUCCESS
from orochi.website.models import Dump, Result, Value, Watchlist, WatchlistHit
from orochi.website.notifier import bold, notify_user

logger = logging.getLogger(__name__)

# Hits stored per watchlist and plugin result
MAX_HITS_PER_RESULT = 50


def _applies(watchlist: Watchlist, result: Result) -> bool:
    """True when the watchlist's OS and plugin filters accept the result."""
    if watchlist.operating_system and watchlist.operating_system != result.dump.operating_system:
        return False
    plugin_ids = [p.pk for p in watchlist.plugins.all()]
    return not plugin_ids or result.plugin_id in plugin_ids


def build_scanner(watchlist: Watchlist):
    """yara-x scanner for a YARA watchlist: inline source, else its custom rule, else the owner's default."""
    import yara_x

    from orochi.ya.forensics import _compile_scanner

    compiled = _compile_scanner(
        rule_source=watchlist.yara_source or None,
        custom_rule_id=watchlist.custom_rule_id,
        user=watchlist.owner,
    )
    scanner = yara_x.Scanner(compiled)
    scanner.set_timeout(15)
    return scanner


def validate_watchlist(watchlist: Watchlist) -> list[str]:
    """Errors that would make the watchlist fail at run time (empty query, YARA that does not compile)."""
    errors = []
    if watchlist.kind == Watchlist.KIND_TEXT and not watchlist.query.strip():
        errors.append("A text watchlist needs a query.")
    if watchlist.kind == Watchlist.KIND_YARA:
        try:
            build_scanner(watchlist)
        except Exception as exc:
            errors.append(f"YARA rules not usable: {exc}")
    return errors


def _match_rows(watchlist: Watchlist, result: Result, scanner=None) -> list[dict[str, Any]]:
    """Rows of ``result`` matched by the watchlist, as ``{value_id, preview, matches}``."""
    rows = Value.objects.filter(result=result)
    if watchlist.kind == Watchlist.KIND_TEXT:
        query = SearchQuery(watchlist.query, search_type="websearch", config="english")
        return [
            {"value_id": v.pk, "preview": str(v.value)[:240], "matches": [{"query": watchlist.query}]}
            for v in rows.filter(search_vector=query).only("id", "value")[:MAX_HITS_PER_RESULT]
        ]
    from orochi.ya.forensics import scan_values_with_yara

    scanner = scanner or build_scanner(watchlist)
    _, hits = scan_values_with_yara(
        rows.select_related("result__plugin").only("id", "value", "result__plugin__name"),
        scanner,
        limit=MAX_HITS_PER_RESULT,
    )
    return hits


def run_watchlist_on_result(watchlist: Watchlist, result: Result, *, notify: bool = True, scanner=None) -> int:
    """Store the new hits of one watchlist on one result and notify the owner once; returns new hits."""
    matched = _match_rows(watchlist, result, scanner=scanner)
    if not matched:
        return 0
    known = set(
        WatchlistHit.objects.filter(watchlist=watchlist, value_id__in=[m["value_id"] for m in matched]).values_list(
            "value_id", flat=True
        )
    )
    new = [m for m in matched if m["value_id"] not in known]
    WatchlistHit.objects.bulk_create(
        [
            WatchlistHit(
                watchlist=watchlist,
                dump=result.dump,
                result=result,
                value_id=m["value_id"],
                preview=m["preview"][:240],
                matches=m["matches"],
            )
            for m in new
        ],
        ignore_conflicts=True,
    )
    if new and notify and watchlist.notify:
        _notify(watchlist, result, len(new))
    return len(new)


def _notify(watchlist: Watchlist, result: Result, count: int) -> None:
    from orochi.website.notifications import send_external_notifications

    url = reverse("website:watchlists") + f"?watchlist={watchlist.pk}"
    message = (
        f"Watchlist {bold(watchlist.name)}: {count} new match{'es' if count != 1 else ''} in "
        f"{bold(result.plugin.name)} on {bold(result.dump.name)}<br><a href='{url}'>Open watchlist</a>"
    )
    notify_user(watchlist.owner, message, html=True, kind="finding")
    try:
        send_external_notifications(watchlist.owner, "Watchlist match", message, event_type="finding")
    except Exception as exc:
        logger.warning("External notification for watchlist %s not sent: %s", watchlist.pk, exc)


def evaluate_result(result: Result) -> int:
    """Run every enabled watchlist whose owner can see the dump on a successful result; returns new hits."""
    if result.result != RESULT_STATUS_SUCCESS:
        return 0
    total = 0
    for watchlist in Watchlist.objects.filter(enabled=True).select_related("owner").prefetch_related("plugins"):
        if not _applies(watchlist, result):
            continue
        if not watchlist.owner.has_perm("website.can_see", result.dump):
            continue
        try:
            total += run_watchlist_on_result(watchlist, result)
        except Exception as exc:
            logger.warning("Watchlist %s on result %s failed: %s", watchlist.pk, result.pk, exc)
    return total


def retro_run(watchlist: Watchlist) -> int:
    """Run a watchlist on every successful result of the dumps its owner can see; one notification at the end."""
    dumps = get_objects_for_user(watchlist.owner, "website.can_see", klass=Dump)
    if watchlist.operating_system:
        dumps = dumps.filter(operating_system=watchlist.operating_system)
    results = Result.objects.filter(dump__in=dumps, result=RESULT_STATUS_SUCCESS).select_related("dump", "plugin")
    plugin_ids = list(watchlist.plugins.values_list("pk", flat=True))
    if plugin_ids:
        results = results.filter(plugin_id__in=plugin_ids)
    scanner = build_scanner(watchlist) if watchlist.kind == Watchlist.KIND_YARA else None
    total = 0
    for result in results.iterator():
        try:
            total += run_watchlist_on_result(watchlist, result, notify=False, scanner=scanner)
        except Exception as exc:
            logger.warning("Watchlist %s retro-run on result %s failed: %s", watchlist.pk, result.pk, exc)
    if total and watchlist.notify:
        notify_user(
            watchlist.owner,
            f"Watchlist {bold(watchlist.name)}: retro-run found {total} new match{'es' if total != 1 else ''}",
            html=True,
            kind="finding",
        )
    return total

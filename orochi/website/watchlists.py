"""Watchlists: saved text queries and YARA rules run on the rows of every plugin result that completes (audit B3)."""

from __future__ import annotations

import json
import logging
import threading
from typing import Any

from django.urls import reverse
from guardian.shortcuts import get_objects_for_user

from orochi.website.defaults import RESULT_STATUS_SUCCESS
from orochi.website.models import DetectionRule, Dump, Result, Value, WatchlistHit
from orochi.website.notifier import bold, notify_user

logger = logging.getLogger(__name__)

# Hits stored per watchlist and plugin result
MAX_HITS_PER_RESULT = 50


def owned_watchlists(user):
    """Watchlists of ``user`` with ``hit_count`` counting only hits on dumps the user can still see."""
    from django.db.models import Count, Q

    visible = get_objects_for_user(user, "website.can_see", klass=Dump).values("pk")
    return (
        DetectionRule.objects.filter(mode=DetectionRule.MODE_WATCH, owner=user)
        .prefetch_related("plugins")
        .annotate(hit_count=Count("hits", filter=Q(hits__dump__in=visible)))
    )


def visible_hits(user, watchlist: DetectionRule):
    """Hits of ``watchlist`` on dumps ``user`` can still see (access may be revoked after the match)."""
    visible = get_objects_for_user(user, "website.can_see", klass=Dump).values("pk")
    return WatchlistHit.objects.filter(watchlist=watchlist, dump__in=visible).select_related("dump", "result__plugin")


# Compiled YARA rules per watchlist, reused across plugin results in the same worker (audit N5).
# Key: (watchlist pk, updated_at); entries expire so a changed rule file or default ruleset is picked up.
_RULES_CACHE: dict[tuple[int, float], tuple[float, Any]] = {}
_RULES_CACHE_LOCK = threading.Lock()
RULES_CACHE_TTL_SECONDS = 600
RULES_CACHE_MAX = 64


def _compiled_rules(watchlist: DetectionRule):
    import time

    from orochi.ya.forensics import _compile_scanner

    key = (watchlist.pk, watchlist.updated_at.timestamp() if watchlist.updated_at else 0.0)
    now = time.monotonic()
    if watchlist.pk:
        with _RULES_CACHE_LOCK:
            cached = _RULES_CACHE.get(key)
            if cached and now - cached[0] < RULES_CACHE_TTL_SECONDS:
                return cached[1]
    compiled = _compile_scanner(
        rule_source=watchlist.yara_source or None,
        custom_rule_id=watchlist.custom_rule_id,
        user=watchlist.owner,
    )
    if watchlist.pk:
        with _RULES_CACHE_LOCK:
            for stale in [k for k in _RULES_CACHE if k[0] == watchlist.pk]:
                _RULES_CACHE.pop(stale, None)
            if len(_RULES_CACHE) >= RULES_CACHE_MAX:
                oldest = min(_RULES_CACHE, key=lambda k: _RULES_CACHE[k][0])
                _RULES_CACHE.pop(oldest, None)
            _RULES_CACHE[key] = (now, compiled)
    return compiled


def build_scanner(watchlist: DetectionRule):
    """yara-x scanner for a YARA watchlist: inline source, else its custom rule, else the owner's default.

    The compiled rules are cached; the scanner itself is new each time (it holds per-scan state).
    """
    import yara_x

    scanner = yara_x.Scanner(_compiled_rules(watchlist))
    scanner.set_timeout(15)
    return scanner


def validate_watchlist(watchlist: DetectionRule) -> list[str]:
    """Errors that would make the watchlist fail at run time (empty query, YARA that does not compile)."""
    errors = []
    if watchlist.kind == DetectionRule.ENGINE_TEXT and not watchlist.query.strip():
        errors.append("A text watchlist needs a query.")
    if watchlist.kind == DetectionRule.ENGINE_YARA:
        try:
            build_scanner(watchlist)
        except Exception as exc:
            errors.append(f"YARA rules not usable: {exc}")
    return errors


# Scalar values anywhere in the row (nested ``__children`` included), compared as plain unescaped text:
# column names never match, and ``C:\Windows`` is found as typed rather than as its JSON-escaped form.
# Substring match on scalar JSONB values only, backed by the pg_trgm GIN index ``value_values_trgm_idx`` (ARC-1)
_VALUE_SUBSTRING_SQL = "orochi_jsonb_values_text({column}) ILIKE %s"

# Full-text match on the values only (``Value.search_vector`` also indexes the column names)
_VALUE_FULLTEXT_SQL = (
    "jsonb_to_tsvector('english', {column}, '[\"string\", \"numeric\"]') @@ websearch_to_tsquery('english', %s)"
)


def _like_contains(text: str) -> str:
    """``%text%`` with the LIKE wildcards and the escape character of ``text`` taken literally."""
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def value_substring_filter(text: str):
    """Rows of ``Value`` with a scalar value (at any depth) containing ``text``, case-insensitively."""
    from django.db.models import BooleanField
    from django.db.models.expressions import RawSQL

    column = f'"{Value._meta.db_table}"."value"'
    return RawSQL(_VALUE_SUBSTRING_SQL.format(column=column), (_like_contains(text),), output_field=BooleanField())


def text_query_filter(raw_query: str):
    """Row filter of a text watchlist: full-text (web-search syntax) plus, for a single plain term, a substring match.

    Both parts look at the row values only, never at the column names: ``Value.search_vector`` is built from
    ``value::text`` (keys included), so a watchlist "PID" would hit every row; the full-text part here uses
    ``jsonb_to_tsvector`` on string and numeric values instead (rows are already narrowed to one result).
    PostgreSQL indexes file names such as ``powershell.exe`` as one token, so the full-text query ``powershell``
    alone misses them; for a single plain term the values are also matched as substrings.
    """
    from django.db.models import BooleanField, Q
    from django.db.models.expressions import RawSQL

    query = (raw_query or "").strip()
    column = f'"{Value._meta.db_table}"."value"'
    condition = Q(RawSQL(_VALUE_FULLTEXT_SQL.format(column=column), (query,), output_field=BooleanField()))
    if query and not any(ch.isspace() for ch in query) and not query.startswith(("-", '"')):
        condition |= value_substring_filter(query)
    return condition


def _format_preview(value_dict) -> str:
    """Compact JSON preview for WatchlistHit (falls back to string truncation)."""
    if isinstance(value_dict, dict):
        return json.dumps(value_dict, default=str)[:400]
    return str(value_dict)[:240]


def _match_rows(watchlist: DetectionRule, result: Result, scanner=None) -> list[dict[str, Any]]:
    """Rows of ``result`` matched by the watchlist, as ``{value_id, row_sha256, row, preview, matches}``."""
    from orochi.website.rules_engine.matchers import row_hash

    rows = Value.objects.filter(result=result)
    if watchlist.kind == DetectionRule.ENGINE_TEXT:
        return [
            {
                "value_id": v.pk,
                "row_sha256": row_hash(v.value),
                "row": v.value if isinstance(v.value, dict) else {"value": v.value},
                "preview": _format_preview(v.value),
                "matches": [{"query": watchlist.query}],
            }
            for v in rows.filter(text_query_filter(watchlist.query)).only("id", "value")[:MAX_HITS_PER_RESULT]
        ]
    from orochi.ya.forensics import scan_values_with_yara

    scanner = scanner or build_scanner(watchlist)
    _, hits = scan_values_with_yara(
        rows.select_related("result__plugin").only("id", "value", "result__plugin__name"),
        scanner,
        limit=MAX_HITS_PER_RESULT,
    )
    val_map = {
        v.pk: v.value
        for v in Value.objects.filter(pk__in=[h["value_id"] for h in hits if h.get("value_id")]).only("id", "value")
    }
    for h in hits:
        row_dict = val_map.get(h.get("value_id")) or {}
        if not isinstance(row_dict, dict):
            row_dict = {"value": row_dict}
        h["row"] = row_dict
        h["row_sha256"] = row_hash(row_dict)
    return hits


def run_watchlist_on_result(watchlist: DetectionRule, result: Result, *, notify: bool = True, scanner=None) -> int:
    """Store the new hits of one watchlist on one result and notify the owner once; returns new hits."""
    matched = _match_rows(watchlist, result, scanner=scanner)
    if not matched:
        return 0
    known = set(
        WatchlistHit.objects.filter(watchlist=watchlist, value_id__in=[m["value_id"] for m in matched]).values_list(
            "value_id", flat=True
        )
    )
    known_hashes = set(
        WatchlistHit.objects.filter(
            watchlist=watchlist,
            result=result,
            row_sha256__in=[m["row_sha256"] for m in matched if m.get("row_sha256")],
        ).values_list("row_sha256", flat=True)
    )
    new = [m for m in matched if m["value_id"] not in known and m.get("row_sha256") not in known_hashes]
    WatchlistHit.objects.bulk_create(
        [
            WatchlistHit(
                watchlist=watchlist,
                dump=result.dump,
                result=result,
                value_id=m["value_id"],
                row_sha256=m.get("row_sha256", ""),
                row=m.get("row") or {},
                preview=m["preview"][:400],
                matches=m["matches"],
            )
            for m in new
        ],
        ignore_conflicts=True,
    )
    if new and notify and watchlist.notify:
        _notify(watchlist, result, len(new))
    return len(new)


def _notify(watchlist: DetectionRule, result: Result, count: int) -> None:
    from orochi.website.notifications import send_external_notifications

    url = reverse("website:watchlists") + f"?watchlist={watchlist.pk}"
    message = (
        f"Watchlist {bold(watchlist.name)}: {count} new match{'es' if count != 1 else ''} in "
        f"{bold(result.plugin.name)} on {bold(result.dump.name)}<br><a href='{url}'>Open watchlist</a>"
    )
    notify_user(watchlist.owner, message, html=True, kind="finding")
    try:
        from orochi.website.events import build_event, emit_event

        event = emit_event(
            build_event(
                "watchlist.hit",
                title=f"Watchlist match: {watchlist.name}",
                message=message,
                severity="Medium",
                actor=watchlist.owner,
                dump=result.dump,
                url=url,
                data={
                    "watchlist": {"id": watchlist.pk, "name": watchlist.name, "kind": watchlist.kind},
                    "plugin": result.plugin.name,
                    "new_hits": count,
                },
            )
        )
        send_external_notifications(watchlist.owner, "Watchlist match", message, event_type="finding", event=event)
    except Exception as exc:
        logger.warning("External notification for watchlist %s not sent: %s", watchlist.pk, exc)


def candidate_watchlists(result: Result):
    """Enabled watchlists that apply to the result: owner can see the dump, OS and plugin filters match.

    Filtered in the database, so the cost does not grow with the watchlists of users who cannot see the dump.
    """
    from django.db.models import Q
    from guardian.shortcuts import get_users_with_perms

    dump = result.dump
    owners = {u.pk for u in get_users_with_perms(dump, only_with_perms_in=["can_see"], with_superusers=True)}
    return (
        DetectionRule.objects.filter(mode=DetectionRule.MODE_WATCH, enabled=True, owner_id__in=owners)
        .filter(Q(operating_system="") | Q(operating_system=dump.operating_system))
        .filter(Q(plugins__isnull=True) | Q(plugins=result.plugin_id))
        .distinct()
        .select_related("owner")
    )


def evaluate_result(result: Result) -> int:
    """Run the watchlists that apply to a successful result; returns new hits."""
    if result.result != RESULT_STATUS_SUCCESS:
        return 0
    total = 0
    for watchlist in candidate_watchlists(result):
        try:
            total += run_watchlist_on_result(watchlist, result)
        except Exception as exc:
            logger.warning("Watchlist %s on result %s failed: %s", watchlist.pk, result.pk, exc)
    return total


def retro_run(watchlist: DetectionRule) -> int:
    """Run a watchlist on every successful result of the dumps its owner can see; one notification at the end."""
    dumps = get_objects_for_user(watchlist.owner, "website.can_see", klass=Dump)
    if watchlist.operating_system:
        dumps = dumps.filter(operating_system=watchlist.operating_system)
    results = Result.objects.filter(dump__in=dumps, result=RESULT_STATUS_SUCCESS).select_related("dump", "plugin")
    plugin_ids = list(watchlist.plugins.values_list("pk", flat=True))
    if plugin_ids:
        results = results.filter(plugin_id__in=plugin_ids)
    scanner = build_scanner(watchlist) if watchlist.kind == DetectionRule.ENGINE_YARA else None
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

"""Per-host view of memory dumps and the automatic temporal diff between consecutive dumps (audit B4)."""

from __future__ import annotations

import logging
from typing import Any

from django.urls import reverse
from guardian.shortcuts import get_objects_for_user, get_users_with_perms

from orochi.website.defaults import DUMP_STATUS_COMPLETED
from orochi.website.models import Dump, Host, HostDiff
from orochi.website.notifier import bold, notify_user

logger = logging.getLogger(__name__)

# Names of new processes, regions and connections kept in a HostDiff summary
SUMMARY_SAMPLE = 10


def visible_host_dumps(user, host: Host):
    """Dumps of ``host`` the user can see, oldest first."""
    return get_objects_for_user(user, "website.can_see", klass=Dump).filter(host=host).order_by("created_at", "pk")


def visible_hosts(user):
    """Hosts with at least one dump ``user`` can see, plus hosts with no dumps yet (admins see every host)."""
    from django.db.models import Q

    if user.is_superuser:
        return Host.objects.all()
    visible = get_objects_for_user(user, "website.can_see", klass=Dump).values("host_id")
    return Host.objects.filter(
        Q(pk__in=visible) | ~Q(pk__in=Dump.all_objects.filter(host__isnull=False).values("host_id"))
    )


def user_can_edit_host(user, host: Host) -> bool:
    """Criticality, tags and diff backfill are shared by everyone: only admins or users who see all its dumps."""
    from orochi.website.views.common import is_not_readonly

    if user.is_superuser:
        return True
    if not is_not_readonly(user):
        return False
    visible = get_objects_for_user(user, "website.can_see", klass=Dump).filter(host=host).values("pk")
    return not Dump.objects.filter(host=host).exclude(pk__in=visible).exists()


def user_can_delete_host(user, host: Host) -> bool:
    """Admins, or a non-readonly user who authored every dump of the host (recycle bin included)."""
    from orochi.website.views.common import is_not_readonly

    if user.is_superuser:
        return True
    if not is_not_readonly(user):
        return False
    return not Dump.all_objects.filter(host=host).exclude(author=user).exists()


def previous_completed_dump(dump: Dump) -> Dump | None:
    """Latest completed dump of the same host created before ``dump`` (recycle bin excluded)."""
    if not dump.host_id:
        return None
    return (
        Dump.objects.filter(host_id=dump.host_id, status=DUMP_STATUS_COMPLETED, created_at__lt=dump.created_at)
        .exclude(pk=dump.pk)
        .order_by("-created_at", "-pk")
        .first()
    )


def _summarize(diff: dict[str, Any]) -> dict[str, Any]:
    """Counts of ``compute_temporal_diff`` plus a short sample of what is new in the later dump."""
    summary = dict(diff.get("summary") or {})
    summary["new_process_names"] = sorted(
        {str(p.get("name") or "Unknown") for p in diff.get("processes", {}).get("new", [])}
    )[:SUMMARY_SAMPLE]
    summary["new_injected_processes"] = sorted(
        {str(r.get("process") or r.get("pid") or "Unknown") for r in diff.get("injected", {}).get("new", [])}
    )[:SUMMARY_SAMPLE]
    summary["new_connection_endpoints"] = sorted(
        {
            f"{c.get('foreign_addr')}:{c.get('foreign_port')}"
            for c in diff.get("network", {}).get("new", [])
            if c.get("foreign_addr") not in (None, "", "*", "0.0.0.0", "::")
        }
    )[:SUMMARY_SAMPLE]
    return summary


def compute_host_diff(before: Dump, after: Dump) -> HostDiff:
    """Compute (or recompute) the diff between two dumps of the same host and store it."""
    from orochi.website.temporal import compute_temporal_diff

    diff = compute_temporal_diff(before, after)
    host_diff, _ = HostDiff.objects.update_or_create(
        dump_before=before,
        dump_after=after,
        defaults={"host_id": after.host_id, "summary": _summarize(diff)},
    )
    return host_diff


def compute_baseline_diff(host: Host, dump: Dump) -> HostDiff | None:
    """Compare ``dump`` against ``host.baseline_dump`` and emit ``host.baseline_drift`` when drift is found (PR-3)."""
    baseline = host.baseline_dump
    if baseline is None or baseline.pk == dump.pk or baseline.host_id != host.pk:
        return None
    host_diff = compute_host_diff(baseline, dump)
    if host_diff.has_changes:
        try:
            from django.urls import reverse

            from orochi.website.event_outbox import queue_event_deliveries
            from orochi.website.events import build_event, emit_event

            url = reverse("website:temporal_diff", kwargs={"index_a": baseline.index, "index_b": dump.index})
            event = emit_event(
                build_event(
                    "host.baseline_drift",
                    title=f"Baseline drift on {host.name}",
                    message=f"Dump {dump.name} drifted from baseline {baseline.name}",
                    severity="High" if host.criticality == "high" else "Medium",
                    dump=dump,
                    url=url,
                    data={
                        "host": host.name,
                        "baseline_dump": baseline.index,
                        "dump": dump.index,
                        "summary": host_diff.summary,
                    },
                )
            )
            queue_event_deliveries(event, siem=True, legacy_event="host.baseline_drift")
        except Exception:
            logger.debug("host.baseline_drift event skipped", exc_info=True)
    return host_diff


def notify_host_diff(host_diff: HostDiff) -> int:
    """Tell the users who can see both dumps what is new on the host; returns how many were notified."""
    if not host_diff.has_changes:
        return 0
    before_users = set(get_users_with_perms(host_diff.dump_before, only_with_perms_in=["can_see"]))
    users = [u for u in get_users_with_perms(host_diff.dump_after, only_with_perms_in=["can_see"]) if u in before_users]
    s = host_diff.summary
    url = reverse("website:host_detail", kwargs={"pk": host_diff.host_id})
    message = (
        f"Host {bold(host_diff.host.name)}: {bold(host_diff.dump_after.name)} vs {bold(host_diff.dump_before.name)}"
        f"<br>New processes: {int(s.get('new_processes') or 0)}, new injected regions: "
        f"{int(s.get('new_injected') or 0)}, new connections: {int(s.get('new_connections') or 0)}"
        f"<br><a href='{url}'>Open host</a>"
    )
    for user in users:
        notify_user(user, message, html=True, kind="dump")
    return len(users)


def diff_with_previous(dump: Dump, *, notify: bool = True) -> HostDiff | None:
    """Diff a completed dump with the previous completed dump of its host; None when there is none."""
    previous = previous_completed_dump(dump)
    if previous is None:
        return None
    host_diff = compute_host_diff(previous, dump)
    if notify:
        notify_host_diff(host_diff)
    return host_diff


def backfill_host(host: Host) -> int:
    """Compute the missing diffs between consecutive completed dumps of ``host``; returns how many were added."""
    dumps = list(Dump.objects.filter(host=host, status=DUMP_STATUS_COMPLETED).order_by("created_at", "pk"))
    existing = set(HostDiff.objects.filter(host=host).values_list("dump_before_id", "dump_after_id"))
    added = 0
    for before, after in zip(dumps, dumps[1:], strict=False):
        if (before.pk, after.pk) in existing:
            continue
        try:
            compute_host_diff(before, after)
            added += 1
        except Exception as exc:
            logger.warning("Host diff %s -> %s not computed: %s", before.pk, after.pk, exc)
    return added


def host_timeline(user, host: Host) -> dict[str, Any]:
    """Visible dumps of a host with risk and triage counts, and the diffs between visible dumps."""
    from django.db.models import Count, Q

    dumps = list(
        visible_host_dumps(user, host).annotate(
            triage_high=Count(
                "triage_findings",
                filter=Q(
                    triage_findings__severity__in=["High", "Critical"],
                    triage_findings__status__in=["open", "escalated"],
                ),
                distinct=True,
            ),
            malicious_iocs=Count("iocs", filter=Q(iocs__is_malicious=True), distinct=True),
        )
    )
    visible_ids = {d.pk for d in dumps}
    diffs = [
        d
        for d in HostDiff.objects.filter(host=host).select_related("dump_before", "dump_after")
        if d.dump_before_id in visible_ids and d.dump_after_id in visible_ids
    ]
    return {"host": host, "dumps": dumps, "diffs": diffs}


def host_directory(user, *, criticality: str = "", tag: str = "", query: str = "") -> list[dict[str, Any]]:
    """Fleet Host Directory (U1): every visible host with its visible dumps, max and latest risk, last diff.

    Counts and risks only use the dumps ``user`` can see; filters narrow by criticality, tag and name.
    """
    from django.db.models import Count, Max, OuterRef, Subquery

    hosts = visible_hosts(user)
    if criticality in dict(Host.CRITICALITY_CHOICES):
        hosts = hosts.filter(criticality=criticality)
    if query:
        hosts = hosts.filter(name__icontains=query)
    if tag:
        hosts = hosts.filter(tags__contains=[tag])
    hosts = list(hosts.order_by("name"))

    visible = get_objects_for_user(user, "website.can_see", klass=Dump).filter(host__in=hosts)
    latest = visible.filter(host_id=OuterRef("host_id")).order_by("-created_at", "-pk")
    stats = {
        row["host_id"]: row
        for row in visible.values("host_id")
        .annotate(
            dumps=Count("pk", distinct=True),
            max_risk=Max("risk_score"),
            last_at=Max("created_at"),
            last_risk=Subquery(latest.values("risk_score")[:1]),
            last_name=Subquery(latest.values("name")[:1]),
        )
        .order_by()
    }
    # Only diffs between two dumps the user can see (a diff summarises both)
    visible_ids = visible.values("pk")
    last_diffs: dict[int, HostDiff] = {}
    for diff in HostDiff.objects.filter(
        host__in=hosts, dump_before__in=visible_ids, dump_after__in=visible_ids
    ).order_by("host_id", "-created_at"):
        last_diffs.setdefault(diff.host_id, diff)
    rank = {"high": 0, "medium": 1, "low": 2}
    rows = [
        {
            "host": host,
            "dumps": stats.get(host.pk, {}).get("dumps", 0),
            "max_risk": stats.get(host.pk, {}).get("max_risk"),
            "last_risk": stats.get(host.pk, {}).get("last_risk"),
            "last_name": stats.get(host.pk, {}).get("last_name"),
            "last_at": stats.get(host.pk, {}).get("last_at"),
            "last_diff": last_diffs.get(host.pk),
            "can_delete": user_can_delete_host(user, host),
        }
        for host in hosts
    ]
    rows.sort(key=lambda r: (rank.get(r["host"].criticality, 3), -(r["max_risk"] or 0), r["host"].name.lower()))
    return rows


def all_host_tags(user) -> list[str]:
    """Distinct tags of the hosts ``user`` can see, for the directory filter."""
    tags: set[str] = set()
    for host_tags in visible_hosts(user).values_list("tags", flat=True):
        tags.update(str(t) for t in host_tags or [])
    return sorted(tags, key=str.lower)

"""Artefact and manual events of a case timeline, shared by the case, its report and the super-timeline (#1691)."""

from __future__ import annotations

import contextlib
import hashlib
import heapq
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from django.db.models import Q
from django.utils.dateparse import parse_datetime
from guardian.shortcuts import get_objects_for_user

from orochi.website.case_sharing import case_dump_ids, dump_case_ids
from orochi.website.defaults import ACTIVITY_EVENT_TYPES, RESULT_STATUS_SUCCESS
from orochi.website.models import Case, Dump, ForensicEdge, ForensicNode, Value

# A recursive printkey lists every key of every hive: keep the most recent ones of each dump
REGISTRY_EVENTS_PER_DUMP = 5000

# Super-timeline category of the events of each graph node type
NODE_CATEGORIES = {"process": "process", "socket": "network", "file": "filesystem", "registry": "registry"}


@dataclass
class ArtefactEvent:
    """Dated artefact of a case: a graph node (``node_type``) or a relation between two nodes (``edge_type``)."""

    timestamp: datetime
    label: str
    dumps: list[Dump]
    node_type: str = ""
    edge_type: str = ""
    attributes: dict[str, Any] = field(default_factory=dict)

    @property
    def event_type(self) -> str:
        """Type shown in the report, the case page and the super-timeline."""
        return f"Relation ({self.edge_type})" if self.edge_type else f"Artifact ({self.node_type})"

    @property
    def category(self) -> str:
        """Super-timeline category."""
        if self.edge_type:
            return "network" if self.edge_type == "connects" else "process"
        return NODE_CATEGORIES.get(self.node_type, "system")


def parse_forensic_timestamp(val):
    """Parse a plugin timestamp (datetime, ISO 8601 or ``YYYY-MM-DD HH:MM:SS[.f]`` with optional UTC/Z) as aware UTC.

    Unparseable values give ``None``.
    """
    if isinstance(val, str):
        parsed = None
        with contextlib.suppress(ValueError):
            parsed = parse_datetime(val.strip().removesuffix(" UTC"))
        val = parsed
    if not isinstance(val, datetime):
        return None
    return val if val.tzinfo else val.replace(tzinfo=UTC)


def _registry_artefact(row: dict):
    """Return ``(name, timestamp)`` of a registry plugin row, or None without a usable name and time.

    ``printkey`` gives a key's last-write time on the rows of its values and on the row of the key itself, where
    ``Key`` is the parent path; ``userassist`` has its own time for each program (``Last Updated``).
    """
    updated = parse_forensic_timestamp(row.get("Last Updated"))
    if updated and updated.year >= 1970 and row.get("Name"):
        name, seen = f"UserAssist: {row['Name']}", updated
    else:
        seen = parse_forensic_timestamp(row.get("Last Write Time"))
        name = str(row.get("Key") or row.get("Path") or "")
        if row.get("Key") and row.get("Type") == "Key" and row.get("Name"):
            name = f"{name}\\{row['Name']}"
    # Times before 1970 are null or corrupt FILETIMEs
    return (name, seen) if name and seen and seen.year >= 1970 else None


def registry_nodes(case: Case, dump: Dump) -> list[ForensicNode]:
    """Unsaved ``registry`` nodes, one for each dated key or UserAssist program in the dump's registry results."""
    last_seen = {}
    rows = (
        Value.objects.filter(
            result__dump=dump, result__result=RESULT_STATUS_SUCCESS, result__plugin__name__icontains="registry."
        )
        .filter(Q(value__has_key="Last Write Time") | Q(value__has_key="Last Updated"))
        .values_list("result__plugin__name", "value")
    )
    for plugin_name, row in rows.iterator(chunk_size=2000):
        if artefact := _registry_artefact(row):
            name, seen = artefact
            last_seen[row.get("Hive Offset"), name] = (seen, plugin_name)
    recent = heapq.nlargest(REGISTRY_EVENTS_PER_DUMP, last_seen.items(), key=lambda item: item[1][0])
    return [
        ForensicNode(
            case=case,
            dump=dump,
            canonical_id=f"dump:{dump.pk}|registry:{hashlib.sha256(f'{hive}|{name}'.encode()).hexdigest()}",
            node_type="registry",
            label=name if len(name) <= 255 else f"...{name[-252:]}",
            attributes={
                "key": name,
                "hive_offset": hive,
                "plugin": plugin_name,
                "dump_name": dump.name,
                "dump_id": dump.pk,
            },
            first_seen=seen,
        )
        for (hive, name), (seen, plugin_name) in recent
    ]


def save_registry_nodes(case: Case, dump: Dump) -> int:
    """Replace the registry nodes of a dump in the case graph; returns how many there are."""
    nodes = registry_nodes(case, dump)
    ForensicNode.objects.filter(case=case, dump=dump, node_type="registry").exclude(
        canonical_id__in=[node.canonical_id for node in nodes]
    ).delete()
    ForensicNode.objects.bulk_create(
        nodes,
        batch_size=1000,
        update_conflicts=True,
        unique_fields=["case", "canonical_id"],
        update_fields=["label", "attributes", "first_seen"],
    )
    return len(nodes)


def artefact_events(case: Case) -> list[ArtefactEvent]:
    """Dated artefacts of a case: graph nodes and relations, plus the registry of the dumps not yet in the graph."""
    nodes = list(ForensicNode.objects.filter(case=case, first_seen__isnull=False).select_related("dump"))
    with_registry = {node.dump_id for node in nodes if node.node_type == "registry"}
    for dump in Dump.objects.filter(pk__in=case_dump_ids(case) - with_registry):
        nodes += registry_nodes(case, dump)
    events = [
        ArtefactEvent(
            timestamp=node.first_seen,
            label=node.label,
            dumps=[node.dump],
            node_type=node.node_type,
            attributes=node.attributes or {},
        )
        for node in nodes
    ]
    edges = ForensicEdge.objects.filter(case=case, timestamp__isnull=False)
    for edge in edges.select_related("source__dump", "target__dump"):
        events.append(
            ArtefactEvent(
                timestamp=edge.timestamp,
                label=f"{edge.source.label} -> {edge.target.label}",
                dumps=list({edge.source.dump, edge.target.dump}),
                edge_type=edge.edge_type,
                attributes=edge.metadata or {},
            )
        )
    return events


def super_timeline_entries(user, dumps) -> list[dict[str, Any]]:
    """Manual and artefact events, for the super-timeline, of the cases the dumps belong to.

    Only the cases ``user`` can open, and only the artefacts of dumps ``user`` can see. An artefact found in more
    than one case is returned once.
    """
    case_ids = set().union(*(dump_case_ids(dump) for dump in dumps))
    cases = Case.objects.visible_to(user, all_for_superuser=True).filter(pk__in=case_ids).order_by("pk")
    if not cases:
        return []
    visible_dumps = set(get_objects_for_user(user, "website.can_see", klass=Dump).values_list("pk", flat=True))
    entries = []
    seen = set()
    for case in cases:
        origin = {"case_id": case.pk, "case_name": case.name}
        entries += [
            {
                **origin,
                "id": f"case-event-{event.pk}",
                "source": "manual",
                "category": "manual",
                "Plugin": event.event_type,
                "Description": event.description,
                "Date": event.timestamp,
                "dump_name": "",
            }
            for event in case.timeline_events.exclude(event_type__in=ACTIVITY_EVENT_TYPES)
        ]
        for event in artefact_events(case):
            key = (event.timestamp, event.event_type, event.label, *sorted(dump.pk for dump in event.dumps))
            if key in seen or any(dump.pk not in visible_dumps for dump in event.dumps):
                continue
            seen.add(key)
            entries.append(
                {
                    **origin,
                    "source": "artefact",
                    "category": event.category,
                    "Plugin": event.event_type,
                    "Description": event.label,
                    "Date": event.timestamp,
                    "dump_name": event.dumps[0].name,
                    "dump_index": event.dumps[0].index,
                    "dump_color": event.dumps[0].color,
                }
            )
    return entries

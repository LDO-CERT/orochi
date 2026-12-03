"""Structured event bus for webhooks and SIEM (R4): one ``orochi.event/v1`` document per occurrence.

Every event has the same shape whatever produced it::

    {
      "schema": "orochi.event/v1",
      "id": "<uuid>",
      "type": "triage.findings",           # see EVENT_TYPES
      "event": "finding",                  # legacy category (dump, task, finding) kept for existing receivers
      "occurred_at": "2026-12-03T10:00:00+00:00",
      "severity": "High",                  # Critical/High/Medium/Low/Info
      "title": "...", "message": "...",    # plain text
      "actor": "alice",                    # user the event is about, if any
      "dump": {"index", "name", "operating_system", "host", "host_criticality", "tlp", "pap", "risk_score"},
      "case": {"id", "name", "tlp"},
      "findings": [{"fingerprint", "rule_id", "rule_name", "severity", "entity", "mitre_technique"}],
      "url": "https://orochi.example/dump/<index>/triage",   # absolute when OROCHI_BASE_URL is set
      "data": {...}                        # type specific details
    }

The SIEM receives each event once, asynchronously (``deliver_event_task``), and only the event types listed in
the service's ``event_types`` (empty = all; ``triage.*`` matches a family). Personal channels (webhook, Slack,
email) keep following each user's notification preferences; their webhook payload is the same event plus the
legacy ``title``/``message``/``user`` keys.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from django.utils import timezone

logger = logging.getLogger(__name__)

EVENT_SCHEMA = "orochi.event/v1"

EVENT_TYPES = {
    "triage.findings": "New High/Critical (or Medium on high-criticality hosts) triage findings on a dump",
    "watchlist.hit": "New watchlist matches in a plugin result",
    "workflow.notify": "A workflow playbook reached a Notify block",
    "hunt.finished": "A retro-hunt finished (done, error or cap reached)",
    "plugin.finished": "A plugin run on a dump finished",
    "dump.status": "A dump changed status (upload processed, deleted, ...)",
    "task.finished": "A background task finished",
    "notification": "Any other notification",
}

# Legacy ``event_type`` of send_external_notifications -> event type, and back
LEGACY_TYPES = {"dump": "dump.status", "task": "task.finished", "finding": "notification"}
CATEGORY = {
    "triage.findings": "finding",
    "watchlist.hit": "finding",
    "workflow.notify": "finding",
    "notification": "finding",
    "hunt.finished": "task",
    "task.finished": "task",
    "plugin.finished": "dump",
    "dump.status": "dump",
}


def _base_url() -> str:
    from orochi.website.settings_registry import get_runtime_setting

    return str(get_runtime_setting("OROCHI_BASE_URL", "") or "").rstrip("/")


def absolute_url(path: str | None) -> str | None:
    if not path:
        return None
    if path.startswith(("http://", "https://")):
        return path
    base = _base_url()
    return f"{base}{path}" if base else path


def _dump_part(dump) -> dict[str, Any] | None:
    if dump is None:
        return None
    host = dump.host if getattr(dump, "host_id", None) else None
    return {
        "index": dump.index,
        "name": dump.name,
        "operating_system": dump.operating_system,
        "host": host.name if host else None,
        "host_criticality": host.criticality if host else None,
        "tlp": getattr(dump, "tlp", None),
        "pap": getattr(dump, "pap", None),
        "risk_score": dump.risk_score,
    }


def _case_part(case) -> dict[str, Any] | None:
    if case is None:
        return None
    return {"id": case.pk, "name": case.name, "tlp": getattr(case, "tlp", None)}


def finding_part(finding) -> dict[str, Any]:
    """A triage finding (model or DetectionResult) as event data."""
    from orochi.website.detection.fingerprint import finding_fingerprint

    fingerprint = getattr(finding, "fingerprint", None) or finding_fingerprint(
        finding.rule_id, finding.entity, getattr(finding, "raw_data", None)
    )
    return {
        "fingerprint": fingerprint,
        "rule_id": finding.rule_id,
        "rule_name": finding.rule_name,
        "severity": finding.severity,
        "entity": finding.entity,
        "mitre_technique": getattr(finding, "mitre_technique", None),
    }


def build_event(
    event_type: str,
    *,
    title: str,
    message: str = "",
    severity: str = "Info",
    actor=None,
    dump=None,
    case=None,
    findings: list | None = None,
    url: str | None = None,
    data: dict | None = None,
) -> dict[str, Any]:
    """Build an ``orochi.event/v1`` document (``message`` may be HTML: it is turned into plain text)."""
    from orochi.website.notifications import html_to_plain_text

    event_type = event_type if event_type in EVENT_TYPES else "notification"
    return {
        "schema": EVENT_SCHEMA,
        "id": str(uuid.uuid4()),
        "type": event_type,
        "event": CATEGORY[event_type],
        "occurred_at": timezone.now().isoformat(),
        "severity": severity,
        "title": html_to_plain_text(title),
        "message": html_to_plain_text(message),
        "actor": getattr(actor, "username", actor) if actor else None,
        "dump": _dump_part(dump),
        "case": _case_part(case),
        "findings": [f if isinstance(f, dict) else finding_part(f) for f in (findings or [])][:50],
        "url": absolute_url(url),
        "data": data or {},
    }


def service_accepts(service, event_type: str) -> bool:
    """``Service.event_types`` filter: empty = every type; ``family.*`` matches a family (``triage.*``)."""
    wanted = [str(t).strip() for t in (getattr(service, "event_types", None) or []) if str(t).strip()]
    if not wanted:
        return True
    return any(event_type == t or (t.endswith(".*") and event_type.startswith(t[:-1])) for t in wanted)


def deliver_to_siem(event: dict[str, Any]) -> dict[str, Any] | None:
    """Forward one event to the SIEM service when configured and subscribed to its type."""
    from orochi.website.defaults import SERVICE_SIEM
    from orochi.website.integrations import forward_to_siem
    from orochi.website.models import Service

    siem = Service.objects.filter(name=SERVICE_SIEM).first()
    if siem is None or not service_accepts(siem, event.get("type", "")):
        return None
    return forward_to_siem(event, service=siem)


def emit_event(event: dict[str, Any]) -> dict[str, Any]:
    """Send ``event`` to the organisation stream (SIEM) once, after the current transaction commits."""
    from django.db import transaction

    def _go():
        from orochi.website.tasks import _using_dummy_task_backend, deliver_event_task

        try:
            if _using_dummy_task_backend():
                deliver_event_task.func(event)
            else:
                deliver_event_task.enqueue(event)
        except Exception as exc:
            logger.warning("Event %s (%s) not delivered: %s", event.get("id"), event.get("type"), exc)

    transaction.on_commit(_go)
    return event

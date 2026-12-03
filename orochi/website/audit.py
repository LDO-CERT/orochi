"""Semantic audit logging and unified Admin Audit Explorer queries (C2)."""

from __future__ import annotations

import json
import logging
import uuid
from datetime import timedelta
from typing import Any

from django.utils import timezone

from orochi.website.defaults import SERVICE_SIEM
from orochi.website.integrations import forward_to_siem
from orochi.website.models import Service, TaskLog

logger = logging.getLogger(__name__)


def record_semantic_audit(
    user, action: str, target: str, details: dict[str, Any] | None = None, *, forward: bool = True
) -> TaskLog:
    """Record a semantic audit event (download, export, token use) in TaskLog and forward to SIEM if configured."""
    username = getattr(user, "username", str(user or "anonymous"))
    payload = {
        "user": username,
        "action": action,
        "target": target,
        **(details or {}),
    }
    entry = TaskLog.objects.create(
        task_id=f"audit:{action}:{uuid.uuid4().hex[:12]}",
        name=f"audit:{action}",
        status="Success",
        result=json.dumps(payload, default=str)[:1000],
    )
    if forward and (siem := Service.objects.filter(name=SERVICE_SIEM).first()):
        try:
            forward_to_siem({"event": f"audit.{action}", **payload}, service=siem)
        except Exception as exc:
            logger.debug("SIEM audit forward failed for %s: %s", action, exc)
    return entry


def query_audit_events(
    *,
    source: str = "all",
    days: int = 30,
    username: str = "",
    q: str = "",
    limit: int = 500,
) -> list[dict[str, Any]]:
    """Aggregate recent EasyAudit CRUD/Login events and semantic audit TaskLogs newest-first."""
    from easyaudit.models import CRUDEvent, LoginEvent

    safe_days = max(1, min(int(days or 30), 365))
    since = timezone.now() - timedelta(days=safe_days)
    uname = (username or "").strip().lower()
    needle = (q or "").strip().lower()
    events: list[dict[str, Any]] = []

    if source in ("all", "crud"):
        qs = CRUDEvent.objects.select_related("user", "content_type").filter(datetime__gte=since).order_by("-datetime")
        if uname:
            qs = qs.filter(user__username__icontains=uname)
        for ev in qs[:limit]:
            actor = ev.user.username if ev.user_id else "system"
            model_label = ev.content_type.model if ev.content_type_id else "object"
            summary = f"{ev.get_event_type_display()} {model_label}: {ev.object_repr}"
            if needle and needle not in summary.lower() and needle not in actor.lower():
                continue
            events.append(
                {
                    "timestamp": ev.datetime,
                    "source": "CRUD",
                    "user": actor,
                    "action": ev.get_event_type_display(),
                    "target": f"{model_label} ({ev.object_id})",
                    "detail": ev.object_repr[:200],
                }
            )

    if source in ("all", "login"):
        qs = LoginEvent.objects.select_related("user").filter(datetime__gte=since).order_by("-datetime")
        if uname:
            qs = qs.filter(username__icontains=uname)
        for ev in qs[:limit]:
            actor = ev.username or (ev.user.username if ev.user_id else "anonymous")
            detail = f"IP: {ev.remote_ip or 'n/a'}"
            if needle and needle not in detail.lower() and needle not in actor.lower():
                continue
            events.append(
                {
                    "timestamp": ev.datetime,
                    "source": "Login",
                    "user": actor,
                    "action": ev.get_login_type_display(),
                    "target": "auth",
                    "detail": detail,
                }
            )

    if source in ("all", "semantic"):
        qs = TaskLog.objects.filter(name__startswith="audit:", created_at__gte=since).order_by("-created_at")
        for ev in qs[:limit]:
            try:
                data = json.loads(ev.result or "{}")
            except Exception:
                data = {}
            actor = str(data.get("user") or "system")
            if uname and uname not in actor.lower():
                continue
            action = ev.name.removeprefix("audit:")
            target = str(data.get("target") or "")
            detail = json.dumps({k: v for k, v in data.items() if k not in ("user", "action", "target")})[:200]
            if needle and needle not in f"{actor} {action} {target} {detail}".lower():
                continue
            events.append(
                {
                    "timestamp": ev.created_at,
                    "source": "Semantic",
                    "user": actor,
                    "action": action,
                    "target": target,
                    "detail": detail if detail != "{}" else "",
                }
            )

    events.sort(key=lambda r: r["timestamp"], reverse=True)
    return events[:limit]

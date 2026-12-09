"""Event outbox (A2): each orochi.event/v1 event reaches each organisation service (SIEM, webhook) once.

:func:`queue_event_deliveries` stores one :class:`~orochi.website.models.EventDelivery` row per accepting
service, inside the caller's transaction, and dispatches them after the commit. The unique
``(event_id, service)`` pair makes it idempotent: the same event queued again (by several notification paths,
or for several users who can see the dump) is not sent again.

A delivery that fails with a network error or a 5xx/408/429 answer is retried by the scheduler
(:func:`retry_due_deliveries`, every loop of ``run_scheduled_jobs``) with backoff, up to :data:`MAX_ATTEMPTS`;
other 4xx answers fail at once. Errors are stored without the service URL, which may hold a token.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import timedelta
from typing import Any

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from orochi.website.defaults import SERVICE_SIEM, SERVICE_WEBHOOK
from orochi.website.models import EventDelivery, Service

logger = logging.getLogger(__name__)

MAX_ATTEMPTS = 5
# Delay before attempt 2, 3, 4 and 5 (the scheduler loop runs every 5 minutes by default)
BACKOFF = (timedelta(minutes=5), timedelta(minutes=15), timedelta(hours=1), timedelta(hours=4))
RETRY_BATCH = 200
DELIVERED_RETENTION_DAYS = 30
FAILED_RETENTION_DAYS = 90
PENDING_ALERT_THRESHOLD = 50
_SERVICE_FILTER_MAP = {"siem": SERVICE_SIEM, "webhook": SERVICE_WEBHOOK}


def _notify_admins_dead_letter(delivery: EventDelivery) -> None:
    """Alert active superusers in-app when an outbox delivery exhausts retries."""
    try:
        from django.contrib.auth import get_user_model

        from orochi.website.notifier import notify_users

        admins = list(get_user_model().objects.filter(is_active=True, is_superuser=True))
        if not admins:
            return
        msg = (
            f"Event delivery failed permanently: {delivery.event_type} -> {delivery.service} "
            f"({delivery.attempts} attempt(s): {delivery.last_error or 'error'}). "
            f"Review and retry in /operations."
        )
        notify_users(admins, msg, kind="error")
    except Exception:
        logger.debug("Dead-letter admin notification skipped", exc_info=True)


def _webhook_payload(event: dict[str, Any], legacy_event: str, recipients: list[str]) -> dict[str, Any]:
    """The event plus the legacy webhook keys (``event``, ``title``, ``message``, ``user``) and ``recipients``."""
    return {
        **event,
        "event": legacy_event or event.get("event"),
        "title": event.get("title", ""),
        "message": event.get("message", ""),
        "user": event.get("actor") or (recipients[0] if recipients else None),
        "recipients": recipients,
    }


def queue_event_deliveries(
    event: dict[str, Any],
    *,
    siem: bool = True,
    legacy_event: str | None = None,
    webhook_recipients: list[str] | None = None,
) -> list[int]:
    """Queue ``event`` for the SIEM (``siem``) and, when ``webhook_recipients`` is not empty, for the webhook.

    Returns the ids of the deliveries created now (already queued ones are skipped).
    """
    from orochi.website.events import service_accepts

    event_id = str(event.get("id") or uuid.uuid4())
    event_type = str(event.get("type") or "notification")
    services = []
    if siem:
        services += list(Service.objects.filter(name=SERVICE_SIEM))
    if webhook_recipients:
        services += list(Service.objects.filter(name=SERVICE_WEBHOOK))
    created: list[int] = []
    for service in services:
        if not service.url or not service_accepts(service, event_type):
            continue
        payload = (
            event
            if service.name == SERVICE_SIEM
            else _webhook_payload(event, legacy_event or "", list(webhook_recipients or []))
        )
        delivery, new = EventDelivery.objects.get_or_create(
            event_id=event_id,
            service=service,
            defaults={"event_type": event_type, "payload": payload, "next_attempt_at": timezone.now()},
        )
        if not new and service.name == SERVICE_WEBHOOK and delivery.status == EventDelivery.STATUS_PENDING:
            # Same occurrence notified for more users before it was sent: one delivery listing them all
            merged = sorted(set(delivery.payload.get("recipients") or []) | set(webhook_recipients or []))
            if merged != delivery.payload.get("recipients"):
                delivery.payload = {**delivery.payload, "recipients": merged}
                delivery.save(update_fields=["payload"])
        if new:
            created.append(delivery.pk)
    if created:
        transaction.on_commit(lambda pks=tuple(created): _dispatch(pks))
    return created


def _dispatch(pks) -> None:
    from orochi.website.tasks import _using_dummy_task_backend, deliver_event_delivery_task

    for pk in pks:
        try:
            if _using_dummy_task_backend():
                deliver(pk)
            else:
                deliver_event_delivery_task.enqueue(pk)
        except Exception as exc:  # the scheduler retries pending rows
            logger.warning("Event delivery %s not dispatched: %s", pk, exc)


def _send(delivery: EventDelivery) -> tuple[bool, int | None]:
    service = delivery.service
    if service.name == SERVICE_SIEM:
        from orochi.website import integrations

        res = integrations.forward_to_siem(delivery.payload, service=service)
        return bool(res.get("success")), res.get("status_code")

    import requests

    from orochi.website.notifications import build_webhook_request

    body, headers = build_webhook_request(
        delivery.payload, secret=service.decrypted_key or "", event_type=str(delivery.payload.get("event") or "")
    )
    resp = requests.post(service.url, data=body, headers=headers, timeout=5, verify=service.verify_ssl)
    return 200 <= resp.status_code < 300, resp.status_code


def _retryable(status_code: int | None) -> bool:
    return status_code is None or status_code >= 500 or status_code in (408, 429)


def deliver(pk: int) -> str | None:
    """Try one delivery now; returns its new status, or ``None`` when it is not pending (or locked elsewhere)."""
    from orochi.website.notifications import redact_error

    with transaction.atomic():
        delivery = (
            EventDelivery.objects.select_for_update(skip_locked=True)
            .select_related("service")
            .filter(pk=pk, status=EventDelivery.STATUS_PENDING)
            .first()
        )
        if delivery is None:
            return None
        ok, code, error = False, None, ""
        try:
            ok, code = _send(delivery)
            if not ok:
                error = f"HTTP {code}"
        except Exception as exc:
            error = redact_error(f"{type(exc).__name__}: {exc}", delivery.service.url)
        now = timezone.now()
        delivery.attempts += 1
        delivery.last_status_code = code
        delivery.last_error = error[:500]
        if ok:
            delivery.status = EventDelivery.STATUS_DELIVERED
            delivery.delivered_at = now
            delivery.next_attempt_at = None
        elif not _retryable(code) or delivery.attempts >= MAX_ATTEMPTS:
            delivery.status = EventDelivery.STATUS_FAILED
            delivery.next_attempt_at = None
            logger.error(
                "Event %s (%s) not delivered to %s after %d attempt(s): %s",
                delivery.event_id,
                delivery.event_type,
                delivery.service,
                delivery.attempts,
                delivery.last_error,
            )
            transaction.on_commit(lambda d=delivery: _notify_admins_dead_letter(d))
        else:
            delivery.next_attempt_at = now + BACKOFF[min(delivery.attempts, len(BACKOFF)) - 1]
        delivery.save(
            update_fields=["attempts", "last_status_code", "last_error", "status", "delivered_at", "next_attempt_at"]
        )
        return delivery.status


def retry_due_deliveries(limit: int = RETRY_BATCH) -> dict[str, int]:
    """Deliver the pending rows whose next attempt is due (also those whose dispatch after commit was lost)."""
    now = timezone.now()
    due = list(
        EventDelivery.objects.filter(status=EventDelivery.STATUS_PENDING, next_attempt_at__lte=now)
        .order_by("next_attempt_at")
        .values_list("pk", flat=True)[:limit]
    )
    counts = {"due": len(due), "delivered": 0, "failed": 0, "pending": 0}
    for pk in due:
        status = deliver(pk)
        if status:
            counts[status] += 1
    return counts


def purge_old_deliveries() -> int:
    """Delete delivered rows after 30 days and failed ones after 90 (the event stays in the SIEM / receiver)."""
    now = timezone.now()
    delivered = EventDelivery.objects.filter(
        status=EventDelivery.STATUS_DELIVERED, created_at__lt=now - timedelta(days=DELIVERED_RETENTION_DAYS)
    ).delete()[0]
    failed = EventDelivery.objects.filter(
        status=EventDelivery.STATUS_FAILED, created_at__lt=now - timedelta(days=FAILED_RETENTION_DAYS)
    ).delete()[0]
    return delivered + failed


def requeue_delivery(pk: int) -> bool:
    """Reset one failed delivery to pending and dispatch it after commit. Delivered rows are never touched."""
    with transaction.atomic():
        delivery = (
            EventDelivery.objects.select_for_update(skip_locked=True)
            .filter(pk=pk, status=EventDelivery.STATUS_FAILED)
            .first()
        )
        if delivery is None:
            return False
        delivery.status = EventDelivery.STATUS_PENDING
        delivery.attempts = 0
        delivery.last_error = ""
        delivery.last_status_code = None
        delivery.next_attempt_at = timezone.now()
        delivery.save(update_fields=["status", "attempts", "last_error", "last_status_code", "next_attempt_at"])
        transaction.on_commit(lambda dpk=delivery.pk: _dispatch((dpk,)))
        return True


def requeue_failed(service_filter: str = "", limit: int = RETRY_BATCH) -> int:
    """Reset failed deliveries (optionally filtered by ``'siem'``/``'webhook'``) to pending and dispatch."""
    with transaction.atomic():
        qs = EventDelivery.objects.select_for_update(skip_locked=True).filter(status=EventDelivery.STATUS_FAILED)
        svc_code = _SERVICE_FILTER_MAP.get((service_filter or "").strip().lower())
        if svc_code is not None:
            qs = qs.filter(service__name=svc_code)
        rows = list(qs.order_by("created_at")[:limit])
        if not rows:
            return 0
        now = timezone.now()
        pks = [r.pk for r in rows]
        EventDelivery.objects.filter(pk__in=pks).update(
            status=EventDelivery.STATUS_PENDING,
            attempts=0,
            last_error="",
            last_status_code=None,
            next_attempt_at=now,
        )
        transaction.on_commit(lambda batch=tuple(pks): _dispatch(batch))
        return len(pks)


def delivery_stats(hours: int = 24, service_filter: str = "") -> dict[str, Any]:
    """Counts for the Operations page: pending now, delivered and failed in the last ``hours``, recent failures."""
    from django.db.models import Count

    since = timezone.now() - timedelta(hours=hours)
    svc_key = (service_filter or "").strip().lower()
    svc_code = _SERVICE_FILTER_MAP.get(svc_key)
    if svc_code is None:
        svc_key = ""

    base_qs = EventDelivery.objects.all()
    if svc_code is not None:
        base_qs = base_qs.filter(service__name=svc_code)

    recent = dict(
        base_qs.filter(created_at__gte=since).values_list("status").annotate(n=Count("id")).values_list("status", "n")
    )
    failures = list(
        base_qs.filter(status=EventDelivery.STATUS_FAILED).select_related("service").order_by("-created_at")[:15]
    )
    pending_count = base_qs.filter(status=EventDelivery.STATUS_PENDING).count()
    total_failed = base_qs.filter(status=EventDelivery.STATUS_FAILED).count()
    threshold = int(getattr(settings, "EVENT_OUTBOX_PENDING_ALERT_THRESHOLD", PENDING_ALERT_THRESHOLD) or 0)
    return {
        "pending": pending_count,
        "pending_alert": bool(threshold and pending_count >= threshold),
        "delivered": recent.get(EventDelivery.STATUS_DELIVERED, 0),
        "failed": recent.get(EventDelivery.STATUS_FAILED, 0),
        "total_failed": total_failed,
        "hours": hours,
        "service_filter": svc_key,
        "recent_failures": [
            {
                "id": d.pk,
                "event_id": d.event_id,
                "event_type": d.event_type,
                "service": str(d.service),
                "attempts": d.attempts,
                "status_code": d.last_status_code,
                "error": d.last_error,
                "at": d.created_at,
                "payload_json": json.dumps(d.payload, indent=2, default=str)[:4000],
            }
            for d in failures
        ],
    }

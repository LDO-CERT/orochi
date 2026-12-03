import html
import logging
import re

import requests
from django.conf import settings
from django.core.mail import EmailMultiAlternatives

from orochi.website.defaults import (
    SERVICE_EMAIL,
    SERVICE_SIEM,
    SERVICE_SLACK,
    SERVICE_WEBHOOK,
)
from orochi.website.models import Service

logger = logging.getLogger(__name__)

_BR_RE = re.compile(r"<br\s*/?>", re.IGNORECASE)
_BOLD_RE = re.compile(r"<(?:b|strong)(?:\s[^>]*)?>(.*?)</(?:b|strong)>", re.IGNORECASE | re.DOTALL)
_ITALIC_RE = re.compile(r"<(?:i|em)(?:\s[^>]*)?>(.*?)</(?:i|em)>", re.IGNORECASE | re.DOTALL)
_CODE_RE = re.compile(r"<code(?:\s[^>]*)?>(.*?)</code>", re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")


def html_to_slack_mrkdwn(text: str) -> str:
    """Convert HTML notification text to Slack mrkdwn with no raw HTML tags (Issue #1664)."""
    if not text:
        return ""
    out = _BR_RE.sub("\n", str(text))
    out = _BOLD_RE.sub(r"*\1*", out)
    out = _ITALIC_RE.sub(r"_\1_", out)
    out = _CODE_RE.sub(r"`\1`", out)
    out = _TAG_RE.sub("", out)
    return html.unescape(out).strip()


def html_to_plain_text(text: str) -> str:
    """Strip HTML tags for plain-text email bodies."""
    if not text:
        return ""
    out = _BR_RE.sub("\n", str(text))
    out = _TAG_RE.sub("", out)
    return html.unescape(out).strip()


def sign_webhook_payload(secret: str, body: bytes) -> str:
    """Compute HMAC-SHA256 signature header value ``sha256=<hex>`` for outbound webhooks (C3)."""
    import hashlib
    import hmac

    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def deliver_webhook_payload(
    url: str,
    payload: dict,
    *,
    secret: str = "",
    event_type: str = "dump",
    verify_ssl: bool = True,
    max_attempts: int = 3,
    backoff_base: float = 1.0,
) -> dict:
    """Deliver a versioned, HMAC-signed webhook with exponential backoff retry and TaskLog audit (C3)."""
    import json
    import time
    import uuid

    from django.utils import timezone

    from orochi.website.models import TaskLog

    enriched_payload = {
        "schema_version": "1.0",
        "timestamp": timezone.now().isoformat(),
        **payload,
    }
    body = json.dumps(enriched_payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "X-Orochi-Event": event_type,
        "X-Orochi-Schema": "1.0",
    }
    if enriched_payload.get("schema"):
        headers["X-Orochi-Event-Schema"] = str(enriched_payload["schema"])
        headers["X-Orochi-Event-Type"] = str(enriched_payload.get("type", ""))
    if secret:
        headers["Authorization"] = f"Bearer {secret}"
        headers["X-Orochi-Signature"] = sign_webhook_payload(secret, body)

    task_log = TaskLog.objects.create(
        task_id=f"webhook:{event_type}:{uuid.uuid4().hex[:12]}",
        name=f"webhook:{event_type}",
        status="Running",
    )

    last_error = ""
    attempts_made = 0
    for attempt in range(1, max(1, max_attempts) + 1):
        attempts_made = attempt
        try:
            resp = requests.post(url, data=body, headers=headers, timeout=5, verify=verify_ssl)
            if 200 <= resp.status_code < 300:
                task_log.status = "Success"
                task_log.result = f"HTTP {resp.status_code} (attempt {attempt})"
                task_log.save(update_fields=["status", "result", "updated_at"])
                return {"ok": True, "status_code": resp.status_code, "attempts": attempt}
            last_error = f"HTTP {resp.status_code}"
            if 400 <= resp.status_code < 500:
                break  # do not retry client errors
        except Exception as exc:
            last_error = str(exc)

        if attempt < max_attempts and backoff_base > 0:
            time.sleep(backoff_base * (2 ** (attempt - 1)))

    task_log.status = "Error"
    task_log.error = f"{last_error} (url={url})"[:1000]
    task_log.save(update_fields=["status", "error", "updated_at"])
    logger.error("Webhook delivery to %s failed after %d attempt(s): %s", url, attempts_made, last_error)
    return {"ok": False, "error": last_error, "attempts": attempts_made}


def send_external_notifications(user, title, message, event_type="dump", *, event: dict | None = None):
    """
    Dispatch notifications to external services based on user preferences.
    event_type can be 'dump', 'task', or 'finding'.

    ``event`` is the orochi.event/v1 document of the occurrence (R4). Callers that pass it have already sent it
    to the SIEM once with :func:`orochi.website.events.emit_event`; without it a generic event is built from
    ``title``/``message`` and sent to the SIEM here, asynchronously.
    """
    from orochi.website.events import LEGACY_TYPES, build_event, emit_event, service_accepts

    if event is None:
        # SIEM forwarding (#1568) is an organisation level audit stream configured by the
        # administrators: it does not depend on the personal notification preferences.
        event = build_event(LEGACY_TYPES.get(event_type, "notification"), title=title, message=message, actor=user)
        if Service.objects.filter(name=SERVICE_SIEM).exists():
            emit_event(event)

    if not user.enable_notifications:
        return

    if event_type == "dump" and not user.notify_on_dump_completion:
        return
    if event_type == "task" and not user.notify_on_task_completion:
        return

    plain_message = html_to_plain_text(message)
    slack_message = html_to_slack_mrkdwn(message)

    # Webhook (C3: async signed delivery with retry & TaskLog; R4: orochi.event/v1 body)
    if user.notify_via_webhook:
        from orochi.website.tasks import _using_dummy_task_backend, deliver_webhook_task

        webhooks = Service.objects.filter(name=SERVICE_WEBHOOK)
        for webhook in webhooks:
            if not service_accepts(webhook, event.get("type", "")):
                continue
            try:
                payload = {
                    **event,
                    "event": event_type,
                    "title": title,
                    "message": plain_message,
                    "user": user.username,
                }
                if _using_dummy_task_backend():
                    deliver_webhook_payload(
                        webhook.url,
                        payload,
                        secret=webhook.decrypted_key or "",
                        event_type=event_type,
                        verify_ssl=webhook.verify_ssl,
                        backoff_base=0,
                    )
                else:
                    deliver_webhook_task.enqueue(
                        webhook.url,
                        payload,
                        webhook.pk,
                        event_type,
                    )
            except Exception as e:
                logger.error(f"Failed to send webhook notification: {e}")

    # Slack
    if user.notify_via_slack:
        slacks = Service.objects.filter(name=SERVICE_SLACK)
        for slack in slacks:
            try:
                payload = {"text": f"*{title}*\n{slack_message}\n_User: {user.username}_"}
                requests.post(slack.url, json=payload, timeout=5)
            except Exception as e:
                logger.error(f"Failed to send Slack notification: {e}")

    # Email
    if user.notify_via_email:
        emails = Service.objects.filter(name=SERVICE_EMAIL)
        for email_svc in emails:
            try:
                if recipient := user.email or email_svc.url:
                    msg = EmailMultiAlternatives(
                        subject=f"[Orochi] {title}",
                        body=plain_message,
                        from_email=settings.DEFAULT_FROM_EMAIL,
                        to=[recipient],
                    )
                    msg.send()
            except Exception as e:
                logger.error(f"Failed to send Email notification: {e}")

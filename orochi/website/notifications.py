import logging
from html.parser import HTMLParser

import requests
from django.conf import settings
from django.core.mail import EmailMultiAlternatives

from orochi.website.defaults import (
    SERVICE_EMAIL,
    SERVICE_SLACK,
)
from orochi.website.models import Service

logger = logging.getLogger(__name__)


_SLACK_MARKS = {"b": "*", "strong": "*", "i": "_", "em": "_", "code": "`"}


class _NotificationHtmlConverter(HTMLParser):
    """Linear-time HTML stripper/Slack converter avoiding regex backtracking.

    Slack marks are emitted only for balanced tags: an unclosed ``<b>`` is closed at the end and a stray
    ``</b>`` is dropped, so the receiver never shows a lone ``*``.
    """

    def __init__(self, *, slack: bool = False):
        super().__init__(convert_charrefs=True)
        self._slack = slack
        self._parts: list[str] = []
        self._open: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        t = tag.lower()
        if t == "br":
            self._parts.append("\n")
        elif self._slack and t in _SLACK_MARKS:
            self._parts.append(_SLACK_MARKS[t])
            self._open.append(t)

    def handle_startendtag(self, tag: str, attrs) -> None:
        if tag.lower() == "br":
            self._parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if not self._slack or t not in self._open:
            return
        while self._open:
            closed = self._open.pop()
            self._parts.append(_SLACK_MARKS[closed])
            if closed == t:
                break

    def handle_data(self, data: str) -> None:
        self._parts.append(data)

    def text(self) -> str:
        self.close()
        closing = "".join(_SLACK_MARKS[t] for t in reversed(self._open))
        return ("".join(self._parts) + closing).strip()


def _convert_html(text: str, *, slack: bool) -> str:
    if not text:
        return ""
    parser = _NotificationHtmlConverter(slack=slack)
    parser.feed(str(text))
    return parser.text()


def html_to_slack_mrkdwn(text: str) -> str:
    """Convert HTML notification text to Slack mrkdwn with no raw HTML tags (Issue #1664)."""
    return _convert_html(text, slack=True)


def html_to_plain_text(text: str) -> str:
    """Strip HTML tags for plain-text email bodies."""
    return _convert_html(text, slack=False)


def sign_webhook_payload(secret: str, body: bytes) -> str:
    """Compute HMAC-SHA256 signature header value ``sha256=<hex>`` for outbound webhooks (C3)."""
    import hashlib
    import hmac

    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def redact_url(url: str) -> str:
    """Keep only scheme, host and port of ``url``: webhook paths and queries often carry a token (Slack, Teams)."""
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(str(url or ""))
        port_num = parts.port
    except ValueError:
        return "<invalid url>"
    if not parts.netloc:
        return "<redacted>"
    host = parts.hostname or ""
    port = f":{port_num}" if port_num else ""
    return (
        f"{parts.scheme}://{host}{port}/…"
        if parts.path not in ("", "/") or parts.query
        else f"{parts.scheme}://{host}{port}"
    )


def redact_error(text: str, url: str) -> str:
    """Remove ``url`` (and its path) from an error message before it is stored or logged."""
    text = str(text or "")
    if url:
        text = text.replace(url, redact_url(url))
        from urllib.parse import urlsplit

        try:
            path = urlsplit(url).path
        except ValueError:
            path = ""
        if path and path != "/":
            text = text.replace(path, "/…")
    return text


def build_webhook_request(payload: dict, *, secret: str = "", event_type: str = "dump") -> tuple[bytes, dict]:
    """Return the JSON body and headers (schema, event type, HMAC signature) of an outbound webhook (C3, R4)."""
    import json

    from django.utils import timezone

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
        if enriched_payload.get("id"):
            headers["X-Orochi-Event-Id"] = str(enriched_payload["id"])
    if secret:
        headers["Authorization"] = f"Bearer {secret}"
        headers["X-Orochi-Signature"] = sign_webhook_payload(secret, body)
    return body, headers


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
    """Deliver a versioned, HMAC-signed webhook with exponential backoff retry and TaskLog audit (C3).

    Used for one-off deliveries (CTF leaderboard webhooks); events go through the outbox
    (:mod:`orochi.website.event_outbox`).
    """
    import time
    import uuid

    from orochi.website.models import TaskLog

    body, headers = build_webhook_request(payload, secret=secret, event_type=event_type)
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
            last_error = redact_error(str(exc), url)

        if attempt < max_attempts and backoff_base > 0:
            time.sleep(backoff_base * (2 ** (attempt - 1)))

    task_log.status = "Error"
    task_log.error = f"{last_error} (url={redact_url(url)})"[:1000]
    task_log.save(update_fields=["status", "error", "updated_at"])
    logger.error("Webhook delivery to %s failed after %d attempt(s): %s", redact_url(url), attempts_made, last_error)
    return {"ok": False, "error": last_error, "attempts": attempts_made}


def _wants(user, event_type: str) -> bool:
    """The user's notification preferences accept external notifications of this legacy category."""
    if not getattr(user, "enable_notifications", False):
        return False
    if event_type == "dump" and not user.notify_on_dump_completion:
        return False
    if event_type == "task" and not user.notify_on_task_completion:
        return False
    return True


def notify_external(users, title: str, message: str, event_type: str = "dump", *, event: dict | None = None) -> dict:
    """Send one occurrence to the external channels (A2): organisation services once, personal channels per user.

    * SIEM: always (organisation audit stream), once per event.
    * Webhook: once per event when at least one recipient asked for webhook notifications; the payload is the
      event plus the legacy ``title``/``message``/``user`` keys and the ``recipients`` list.
    * Slack and email: once per recipient, following each user's preferences.

    ``event`` is the orochi.event/v1 document of the occurrence; without it a generic one is built from
    ``title``/``message``. Deliveries go through the outbox, so calling this twice with the same event (or after
    :func:`orochi.website.events.emit_event`) never sends it twice to the same service.
    """
    from orochi.website.event_outbox import queue_event_deliveries
    from orochi.website.events import LEGACY_TYPES, build_event

    users = [u for u in users if u is not None]
    if event is None:
        actor = users[0] if len(users) == 1 else None
        event = build_event(LEGACY_TYPES.get(event_type, "notification"), title=title, message=message, actor=actor)
    recipients = [u for u in users if _wants(u, event_type)]
    webhook_users = [u.username for u in recipients if u.notify_via_webhook]
    queued = queue_event_deliveries(event, legacy_event=event_type, webhook_recipients=webhook_users)

    personal = [u.pk for u in recipients if u.notify_via_slack or u.notify_via_email]
    if personal:
        _queue_personal_notifications(personal, title, message, event_type)
    return {"event": event["id"], "deliveries": queued, "personal": len(personal)}


def _queue_personal_notifications(user_pks: list, title: str, message: str, event_type: str) -> None:
    from django.db import transaction

    from orochi.website.tasks import _using_dummy_task_backend, send_personal_notifications_task

    if _using_dummy_task_backend():
        send_personal_notifications(user_pks, title, message, event_type)
        return

    def _enqueue():
        try:
            send_personal_notifications_task.enqueue(user_pks, title, message, event_type)
        except Exception as exc:
            logger.warning("Personal notifications '%s' not queued: %s", title, exc)

    transaction.on_commit(_enqueue)


def send_personal_notifications(user_pks: list, title: str, message: str, event_type: str = "dump") -> int:
    """Send the Slack and email notifications of one occurrence to each user who asked for them."""
    from django.contrib.auth import get_user_model

    plain_message = html_to_plain_text(message)
    slack_message = html_to_slack_mrkdwn(message)
    plain_title = html_to_plain_text(title)
    slacks = list(Service.objects.filter(name=SERVICE_SLACK))
    emails = list(Service.objects.filter(name=SERVICE_EMAIL))
    sent = 0
    for user in get_user_model().objects.filter(pk__in=user_pks):
        if not _wants(user, event_type):
            continue
        if user.notify_via_slack:
            for slack in slacks:
                if not slack.url:
                    continue
                try:
                    payload = {"text": f"*{plain_title}*\n{slack_message}\n_User: {user.username}_"}
                    requests.post(slack.url, json=payload, timeout=5, verify=slack.verify_ssl)
                    sent += 1
                except Exception as e:
                    logger.error("Failed to send Slack notification: %s", redact_error(str(e), slack.url))
        if user.notify_via_email:
            for email_svc in emails:
                try:
                    if recipient := user.email or email_svc.url:
                        msg = EmailMultiAlternatives(
                            subject=f"[Orochi] {plain_title}",
                            body=plain_message,
                            from_email=settings.DEFAULT_FROM_EMAIL,
                            to=[recipient],
                        )
                        msg.send()
                        sent += 1
                except Exception as e:
                    logger.error(f"Failed to send Email notification: {e}")
    return sent


def send_external_notifications(user, title, message, event_type="dump", *, event: dict | None = None):
    """Notify one user on the external channels: see :func:`notify_external`.

    event_type can be 'dump', 'task' or 'finding' (the legacy category gating the user's preferences).
    """
    return notify_external([user], title, message, event_type, event=event)

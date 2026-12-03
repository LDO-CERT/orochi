"""Triage suppression rules (G2): list the visible rules, revoke, reactivate or change their expiry."""

from datetime import datetime

from django.db.models import Count
from django.shortcuts import get_object_or_404
from django.utils import timezone
from ninja import Router, Schema, Status

from orochi.api.models import ErrorsOut
from orochi.api.security import dual_auth

router = Router()


class SuppressionRuleOut(Schema):
    id: int
    name: str
    rule_id: str
    entity_pattern: str
    scope: str
    host_id: int | None = None
    case_id: int | None = None
    reason: str
    created_by: str | None = None
    created_at: datetime
    expires_at: datetime | None = None
    state: str
    findings: int
    can_manage: bool


class SuppressionRuleUpdateIn(Schema):
    """``action``: ``revoke``, ``reactivate`` or ``set_expiry`` (``expires_at`` null = never expires)."""

    action: str
    expires_at: datetime | None = None


def _out(rule, user) -> dict:
    from orochi.website.detection.suppressions import can_manage_rule, rule_state

    return {
        "id": rule.pk,
        "name": rule.name,
        "rule_id": rule.rule_id,
        "entity_pattern": rule.entity_pattern,
        "scope": rule.scope,
        "host_id": rule.host_id,
        "case_id": rule.case_id,
        "reason": rule.reason,
        "created_by": rule.created_by.username if rule.created_by else None,
        "created_at": rule.created_at,
        "expires_at": rule.expires_at,
        "state": rule_state(rule),
        "findings": getattr(rule, "findings", None) or rule.suppressed_findings.count(),
        "can_manage": can_manage_rule(user, rule),
    }


@router.get("/", auth=dual_auth, response=list[SuppressionRuleOut], url_name="list_triage_suppressions")
def list_suppressions(request, state: str = "active", scope: str = ""):
    """Rules the caller can see (``state``: active, expired, revoked or all; optional ``scope``)."""
    from orochi.website.detection.suppressions import visible_rules

    rules = visible_rules(request.user).annotate(findings=Count("suppressed_findings"))
    now = timezone.now()
    if state == "active":
        rules = rules.filter(is_active=True).exclude(expires_at__lte=now)
    elif state == "expired":
        rules = rules.filter(is_active=True, expires_at__lte=now)
    elif state == "revoked":
        rules = rules.filter(is_active=False)
    if scope:
        rules = rules.filter(scope=scope)
    return [_out(r, request.user) for r in rules.order_by("-created_at")[:1000]]


@router.post(
    "/{int:rule_id}",
    auth=dual_auth,
    response={200: SuppressionRuleOut, 400: ErrorsOut, 403: ErrorsOut, 404: ErrorsOut},
    url_name="update_triage_suppression",
)
def update_suppression(request, rule_id: int, payload: SuppressionRuleUpdateIn):
    """Revoke, reactivate or set the expiry of a rule; the dumps it covers are re-evaluated in the background."""
    from orochi.website.detection.suppressions import update_rule, visible_rules
    from orochi.website.models import TriageSuppressionRule
    from orochi.website.roles import token_allows_admin

    rule = get_object_or_404(visible_rules(request.user), pk=rule_id)
    if rule.scope == TriageSuppressionRule.SCOPE_GLOBAL and not token_allows_admin(request):
        return Status(403, {"errors": "Global rules need an admin-scoped token."})
    try:
        update_rule(rule, request.user, action=payload.action, expires_at=payload.expires_at)
    except PermissionError as exc:
        return Status(403, {"errors": str(exc)})
    except ValueError as exc:
        return Status(400, {"errors": str(exc)})
    rule.refresh_from_db()
    return _out(rule, request.user)

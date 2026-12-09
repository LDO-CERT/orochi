"""Governance of triage suppression rules (G2): who may create which scope, default expiry, revocation.

A suppression rule turns matching triage findings into false positives on every dump of its scope:

* ``global``: every dump. Only the Admin role creates, edits or revokes it.
* ``host``: the dumps of one host.
* ``case``: the dumps linked to one case (evidence or case folder).

New rules expire after ``TRIAGE_SUPPRESSION_DEFAULT_DAYS`` (default 90, ``0`` = never). Creating, revoking,
reactivating or changing the expiry of a rule re-applies it in the background to the dumps it covers, so open
findings of those dumps are suppressed (or released) without waiting for the next triage evaluation.
"""

from __future__ import annotations

import logging
from datetime import timedelta

from django.db.models import Q
from django.utils import timezone

logger = logging.getLogger(__name__)

DEFAULT_EXPIRY_DAYS = 90


def default_expiry_days() -> int:
    from orochi.website.operations import _int_setting

    return _int_setting("TRIAGE_SUPPRESSION_DEFAULT_DAYS", DEFAULT_EXPIRY_DAYS)


def default_expires_at():
    days = default_expiry_days()
    return timezone.now() + timedelta(days=days) if days else None


def can_use_scope(user, scope: str) -> bool:
    """Global rules belong to the Admin role; any user who can triage may create host and case rules."""
    from orochi.website.models import DetectionRule
    from orochi.website.roles import ROLE_ADMIN, ROLE_READONLY, get_user_role

    role = get_user_role(user)
    if role == ROLE_READONLY:
        return False
    if scope == DetectionRule.SCOPE_GLOBAL:
        return role == ROLE_ADMIN
    return True


def can_manage_rule(user, rule) -> bool:
    """Admins manage every rule; other users the host and case rules they created."""
    from orochi.website.models import DetectionRule
    from orochi.website.roles import ROLE_ADMIN, ROLE_READONLY, get_user_role

    role = get_user_role(user)
    if role == ROLE_ADMIN:
        return True
    if role == ROLE_READONLY or rule.scope == DetectionRule.SCOPE_GLOBAL:
        return False
    return rule.owner_id == user.pk


def visible_rules(user):
    """Rules a user may list: all for admins; otherwise global ones and those on visible hosts or cases."""
    from orochi.website.hosts import visible_hosts
    from orochi.website.models import Case, DetectionRule
    from orochi.website.roles import ROLE_ADMIN, get_user_role

    qs = DetectionRule.objects.filter(mode=DetectionRule.MODE_SUPPRESS).select_related("host", "case", "owner")
    if get_user_role(user) == ROLE_ADMIN:
        return qs
    return qs.filter(
        Q(scope=DetectionRule.SCOPE_GLOBAL)
        | Q(owner=user)
        | Q(scope=DetectionRule.SCOPE_HOST, host__in=visible_hosts(user))
        | Q(scope=DetectionRule.SCOPE_CASE, case__in=Case.objects.visible_to(user))
    )


def rule_state(rule) -> str:
    if not rule.is_active:
        return "revoked"
    if rule.expires_at and rule.expires_at <= timezone.now():
        return "expired"
    return "active"


def scoped_dumps(rule):
    """Dumps a rule covers."""
    from orochi.website.case_sharing import case_dump_ids
    from orochi.website.models import DetectionRule, Dump

    if rule.scope == DetectionRule.SCOPE_HOST:
        return Dump.objects.filter(host_id=rule.host_id) if rule.host_id else Dump.objects.none()
    if rule.scope == DetectionRule.SCOPE_CASE:
        return Dump.objects.filter(pk__in=case_dump_ids(rule.case)) if rule.case_id else Dump.objects.none()
    return Dump.objects.all()


def reapply_rule(rule_pk: int) -> dict:
    """Suppress the matching open findings of the rule's dumps, or release those it suppressed when it no
    longer applies (revoked or expired); recalculates the risk of every dump that changed."""
    from orochi.website.detection.engine import active_suppression_rules_for_dump, recalculate_dump_risk_score
    from orochi.website.models import DetectionRule, Dump, TriageFinding

    rule = (
        DetectionRule.objects.filter(mode=DetectionRule.MODE_SUPPRESS)
        .select_related("host", "case")
        .filter(pk=rule_pk)
        .first()
    )
    if rule is None:
        return {"suppressed": 0, "released": 0, "dumps": 0}
    changed_dumps: set[int] = set()
    suppressed = released = 0

    if rule_state(rule) == "active":
        candidates = TriageFinding.objects.filter(
            dump__in=scoped_dumps(rule), status=TriageFinding.STATUS_OPEN, suppressed_by_rule__isnull=True
        )
        if rule.rule_id != "*":
            candidates = candidates.filter(rule_id=rule.rule_id)
        matched = [
            f for f in candidates.only("pk", "dump_id", "rule_id", "entity") if rule.matches(f.rule_id, f.entity)
        ]
        for f in matched:
            f.status = TriageFinding.STATUS_FALSE_POSITIVE
            f.suppressed_by_rule = rule
            f.disposition_note = rule.reason or f"Suppressed by rule: {rule.name}"
            f.disposition_by_id = rule.created_by_id
            f.disposition_at = timezone.now()
            changed_dumps.add(f.dump_id)
        TriageFinding.objects.bulk_update(
            matched, ["status", "suppressed_by_rule", "disposition_note", "disposition_by", "disposition_at"]
        )
        suppressed = len(matched)
    else:
        findings = list(TriageFinding.objects.filter(suppressed_by_rule=rule).select_related("dump"))
        rules_by_dump: dict[int, list] = {}
        for f in findings:
            others = rules_by_dump.setdefault(f.dump_id, active_suppression_rules_for_dump(f.dump))
            other = next((r for r in others if r.pk != rule.pk and r.matches(f.rule_id, f.entity)), None)
            if other is not None:
                f.suppressed_by_rule = other
                f.disposition_note = other.reason or f"Suppressed by rule: {other.name}"
            else:
                f.status = TriageFinding.STATUS_OPEN
                f.suppressed_by_rule = None
                f.disposition_note = ""
                f.disposition_by_id = None
                f.disposition_at = None
                released += 1
            changed_dumps.add(f.dump_id)
        TriageFinding.objects.bulk_update(
            findings, ["status", "suppressed_by_rule", "disposition_note", "disposition_by", "disposition_at"]
        )

    for dump in Dump.objects.filter(pk__in=changed_dumps):
        recalculate_dump_risk_score(dump)
    return {"rule": rule.pk, "suppressed": suppressed, "released": released, "dumps": len(changed_dumps)}


def enqueue_reapply(rule_pk: int) -> None:
    """Re-apply a rule after the current transaction commits (immediately with the test task backend)."""
    from django.db import transaction

    from orochi.website.tasks import _using_dummy_task_backend, reapply_suppression_rule_task

    def _go():
        try:
            if _using_dummy_task_backend():
                reapply_suppression_rule_task.func(rule_pk)
            else:
                reapply_suppression_rule_task.enqueue(rule_pk)
        except Exception as exc:  # the next triage evaluation applies the rule anyway
            logger.warning("Suppression rule %s not re-applied: %s", rule_pk, exc)

    transaction.on_commit(_go)


def release_expired_rules() -> int:
    """Release the findings still held by rules that expired (run by the daily ``retention`` job)."""
    from orochi.website.models import DetectionRule

    expired = DetectionRule.objects.filter(
        mode=DetectionRule.MODE_SUPPRESS,
        enabled=True,
        expires_at__lte=timezone.now(),
        suppressed_findings__isnull=False,
    ).distinct()
    count = 0
    for rule in expired:
        reapply_rule(rule.pk)
        count += 1
    return count


def update_rule(rule, user, *, action: str, expires_at=None) -> None:
    """``revoke``, ``reactivate`` or ``set_expiry`` (``expires_at`` ``None`` = never) on a rule the user manages."""
    if not can_manage_rule(user, rule):
        raise PermissionError("You cannot manage this suppression rule.")
    if action == "revoke":
        rule.enabled = False
    elif action == "reactivate":
        rule.enabled = True
        if rule.expires_at and rule.expires_at <= timezone.now():
            rule.expires_at = default_expires_at()
    elif action == "set_expiry":
        if expires_at is not None and expires_at <= timezone.now():
            raise ValueError("The expiry must be in the future.")
        rule.expires_at = expires_at
    else:
        raise ValueError(f"Unknown action '{action}'.")
    rule.save(update_fields=["enabled", "expires_at"])
    enqueue_reapply(rule.pk)

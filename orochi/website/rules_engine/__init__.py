"""Unified DetectionRule engine: RBAC visibility, validation, matching and retro-hunt launch."""

from __future__ import annotations

from django.db.models import Q
from django.utils.text import slugify

from orochi.website.models import DetectionRule
from orochi.website.rules_engine.matchers import match_result, row_hash, rule_matches_finding
from orochi.website.rules_engine.validator import RuleValidationError, validate_rule_payload


def unique_rule_slug(name: str, *, exclude_pk: int | None = None) -> str:
    """Generate a unique slug for DetectionRule."""
    base = slugify(name or "rule")[:120] or "rule"
    candidate = base
    n = 1
    qs = DetectionRule.objects.all()
    if exclude_pk is not None:
        qs = qs.exclude(pk=exclude_pk)
    while qs.filter(slug=candidate).exists():
        n += 1
        candidate = f"{base[:110]}-{n}"
    return candidate


def visible_detection_rules(user):
    """DetectionRules visible to ``user`` (global + team + own private; superusers see all)."""
    if user.is_superuser:
        return DetectionRule.objects.all()
    return DetectionRule.objects.filter(
        Q(visibility__in=(DetectionRule.VISIBILITY_GLOBAL, DetectionRule.VISIBILITY_TEAM)) | Q(owner=user)
    )


def can_manage_detection_rule(user, rule: DetectionRule) -> bool:
    """Superusers manage any rule; non-readonly users manage their own non-global rules."""
    from orochi.website.views.common import is_not_readonly

    if user.is_superuser:
        return True
    if not is_not_readonly(user):
        return False
    if rule.visibility == DetectionRule.VISIBILITY_GLOBAL:
        return False
    if rule.mode == DetectionRule.MODE_SUPPRESS and rule.scope == DetectionRule.SCOPE_GLOBAL:
        return False
    return rule.owner_id == user.pk


def launch_hunt_from_rule(owner, rule: DetectionRule, *, host=None, case=None):
    """Start a Retro-Hunt directly from any text/YARA/Sigma DetectionRule (linked via HuntRun.rule)."""
    from orochi.website.hunting import start_hunt
    from orochi.website.models import HuntRun

    engine_to_kind = {
        DetectionRule.ENGINE_TEXT: HuntRun.KIND_TEXT,
        DetectionRule.ENGINE_YARA: HuntRun.KIND_YARA,
        DetectionRule.ENGINE_SIGMA: HuntRun.KIND_SIGMA,
    }
    kind = engine_to_kind.get(rule.engine)
    if not kind:
        raise RuleValidationError(f"Cannot launch a Retro-Hunt from a '{rule.engine}' rule.")

    query = rule.definition
    if rule.engine == DetectionRule.ENGINE_YARA and not query.strip() and rule.custom_rule and rule.custom_rule.path:
        with open(rule.custom_rule.path, encoding="utf-8", errors="ignore") as fh:
            query = fh.read()

    plugin_filter = "" if rule.plugin_filter in ("", "*") else rule.plugin_filter
    run = start_hunt(
        owner,
        kind=kind,
        query=query,
        name=f"Rule: {rule.name}",
        host=host or rule.host,
        case=case or rule.case,
        plugin_filter=plugin_filter,
        schedule_hours=int((rule.config or {}).get("schedule_hours") or 0),
    )
    run.rule = rule
    run.save(update_fields=["rule"])
    return run


__all__ = [
    "RuleValidationError",
    "can_manage_detection_rule",
    "launch_hunt_from_rule",
    "match_result",
    "row_hash",
    "rule_matches_finding",
    "unique_rule_slug",
    "validate_rule_payload",
    "visible_detection_rules",
]

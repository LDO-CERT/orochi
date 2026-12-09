"""Unified DetectionRule REST API (/api/detection-rules/)."""

from __future__ import annotations

from typing import Any

from django.db.models import Q
from django.shortcuts import get_object_or_404
from ninja import Router, Schema, Status

from orochi.api.security import dual_auth
from orochi.website.models import Case, CustomRule, DetectionRule, Host
from orochi.website.rules_engine import (
    RuleValidationError,
    can_manage_detection_rule,
    launch_hunt_from_rule,
    unique_rule_slug,
    validate_rule_payload,
    visible_detection_rules,
)
from orochi.website.views.common import is_not_readonly

router = Router(auth=dual_auth)


class DetectionRuleOut(Schema):
    id: int
    slug: str
    name: str
    description: str
    engine: str
    mode: str
    visibility: str
    enabled: bool
    operating_system: str
    plugin_filter: str
    definition: str
    scope: str
    host_id: int | None = None
    case_id: int | None = None
    reason: str
    config: dict[str, Any]
    owner: str | None = None
    can_manage: bool = False


class DetectionRuleCreateIn(Schema):
    name: str
    description: str = ""
    engine: str = DetectionRule.ENGINE_TEXT
    mode: str = DetectionRule.MODE_WATCH
    visibility: str = DetectionRule.VISIBILITY_PRIVATE
    enabled: bool = True
    operating_system: str = ""
    plugin_filter: str = "*"
    definition: str = ""
    custom_rule_id: int | None = None
    scope: str = DetectionRule.SCOPE_GLOBAL
    host_id: int | None = None
    case_id: int | None = None
    reason: str = ""
    config: dict[str, Any] = {}


class DetectionRulePatchIn(Schema):
    name: str | None = None
    description: str | None = None
    enabled: bool | None = None
    visibility: str | None = None
    definition: str | None = None
    plugin_filter: str | None = None
    reason: str | None = None
    config: dict[str, Any] | None = None


class DetectionRuleValidateIn(Schema):
    engine: str
    mode: str = DetectionRule.MODE_WATCH
    definition: str = ""
    visibility: str = DetectionRule.VISIBILITY_PRIVATE
    scope: str = DetectionRule.SCOPE_GLOBAL
    config: dict[str, Any] = {}


def _serialize(rule: DetectionRule, user) -> dict[str, Any]:
    return {
        "id": rule.pk,
        "slug": rule.slug,
        "name": rule.name,
        "description": rule.description,
        "engine": rule.engine,
        "mode": rule.mode,
        "visibility": rule.visibility,
        "enabled": rule.enabled,
        "operating_system": rule.operating_system,
        "plugin_filter": rule.plugin_filter,
        "definition": rule.definition,
        "scope": rule.scope,
        "host_id": rule.host_id,
        "case_id": rule.case_id,
        "reason": rule.reason,
        "config": rule.config or {},
        "owner": rule.owner.username if rule.owner else None,
        "can_manage": can_manage_detection_rule(user, rule),
    }


@router.get("/", response=list[DetectionRuleOut])
def list_detection_rules(
    request,
    mode: str | None = None,
    engine: str | None = None,
    enabled: bool | None = None,
    q: str | None = None,
):
    qs = visible_detection_rules(request.user).select_related("owner")
    if mode:
        qs = qs.filter(mode=mode)
    if engine:
        qs = qs.filter(engine=engine)
    if enabled is not None:
        qs = qs.filter(enabled=enabled)
    if q:
        qs = qs.filter(Q(name__icontains=q) | Q(description__icontains=q) | Q(definition__icontains=q))
    return [_serialize(r, request.user) for r in qs[:200]]


@router.post("/validate", response={200: dict, 400: dict})
def validate_detection_rule(request, payload: DetectionRuleValidateIn):
    try:
        validate_rule_payload(
            engine=payload.engine,
            mode=payload.mode,
            definition=payload.definition,
            owner=request.user,
            visibility=payload.visibility,
            scope=payload.scope,
            config=payload.config,
        )
        return Status(200, {"valid": True})
    except RuleValidationError as exc:
        return Status(400, {"valid": False, "errors": str(exc)})


@router.post("/", response={201: DetectionRuleOut, 400: dict, 403: dict})
def create_detection_rule(request, payload: DetectionRuleCreateIn):
    if not is_not_readonly(request.user):
        return Status(403, {"errors": "Read-only users cannot create detection rules."})

    custom_rule = CustomRule.objects.filter(pk=payload.custom_rule_id).first() if payload.custom_rule_id else None
    host = Host.objects.filter(pk=payload.host_id).first() if payload.host_id else None
    case = Case.objects.visible_to(request.user).filter(pk=payload.case_id).first() if payload.case_id else None
    try:
        validated = validate_rule_payload(
            engine=payload.engine,
            mode=payload.mode,
            definition=payload.definition,
            custom_rule=custom_rule,
            owner=request.user,
            visibility=payload.visibility,
            scope=payload.scope,
            host=host,
            case=case,
            config=payload.config,
        )
    except RuleValidationError as exc:
        return Status(400, {"errors": str(exc)})

    rule = DetectionRule.objects.create(
        name=payload.name.strip() or "Untitled rule",
        slug=unique_rule_slug(payload.name),
        description=payload.description,
        engine=validated["engine"],
        mode=validated["mode"],
        owner=request.user,
        visibility=validated["visibility"],
        enabled=payload.enabled,
        operating_system=payload.operating_system,
        plugin_filter=payload.plugin_filter or "*",
        definition=validated["definition"],
        custom_rule=custom_rule,
        scope=validated["scope"],
        host=host,
        case=case,
        reason=payload.reason,
        config=validated["config"],
    )
    if rule.engine == DetectionRule.ENGINE_IOC and rule.definition.strip():
        from orochi.website.ioc_feeds import pull_ioc_feed_for_rule

        pull_ioc_feed_for_rule(rule)
    return Status(201, _serialize(rule, request.user))


@router.patch("/{rule_id}", response={200: DetectionRuleOut, 400: dict, 403: dict})
def update_detection_rule(request, rule_id: int, payload: DetectionRulePatchIn):
    rule = get_object_or_404(visible_detection_rules(request.user), pk=rule_id)
    if not can_manage_detection_rule(request.user, rule):
        return Status(403, {"errors": "You cannot modify this detection rule."})

    new_def = rule.definition if payload.definition is None else payload.definition
    new_vis = rule.visibility if payload.visibility is None else payload.visibility
    new_cfg = rule.config if payload.config is None else payload.config
    try:
        validated = validate_rule_payload(
            engine=rule.engine,
            mode=rule.mode,
            definition=new_def,
            custom_rule=rule.custom_rule,
            owner=request.user,
            visibility=new_vis,
            scope=rule.scope,
            host=rule.host,
            case=rule.case,
            config=new_cfg,
        )
    except RuleValidationError as exc:
        return Status(400, {"errors": str(exc)})

    if payload.name is not None:
        rule.name = payload.name.strip() or rule.name
    if payload.description is not None:
        rule.description = payload.description
    if payload.enabled is not None:
        rule.enabled = payload.enabled
    if payload.plugin_filter is not None:
        rule.plugin_filter = payload.plugin_filter or "*"
    if payload.reason is not None:
        rule.reason = payload.reason
    rule.definition = validated["definition"]
    rule.visibility = validated["visibility"]
    rule.config = validated["config"]
    rule.save()
    return Status(200, _serialize(rule, request.user))


@router.delete("/{rule_id}", response={200: dict, 403: dict})
def delete_detection_rule(request, rule_id: int):
    rule = get_object_or_404(visible_detection_rules(request.user), pk=rule_id)
    if not can_manage_detection_rule(request.user, rule):
        return Status(403, {"errors": "You cannot delete this detection rule."})
    rule.delete()
    return Status(200, {"deleted": rule_id})


@router.post("/{rule_id}/hunt", response={201: dict, 400: dict, 403: dict})
def hunt_from_detection_rule(request, rule_id: int):
    if not is_not_readonly(request.user):
        return Status(403, {"errors": "Read-only users cannot start retro-hunts."})
    rule = get_object_or_404(visible_detection_rules(request.user), pk=rule_id)
    try:
        run = launch_hunt_from_rule(request.user, rule)
    except (RuleValidationError, ValueError) as exc:
        return Status(400, {"errors": str(exc)})
    return Status(201, {"hunt_id": run.pk, "status": run.status, "hits_count": run.hits_count})

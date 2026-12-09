"""Unified Detection & Hunting Rules Hub (/rules-hub/)."""

from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Q
from django.http import HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods

from orochi.website.models import DetectionRule
from orochi.website.rules_engine import (
    RuleValidationError,
    can_manage_detection_rule,
    launch_hunt_from_rule,
    unique_rule_slug,
    validate_rule_payload,
    visible_detection_rules,
)
from orochi.website.views.common import is_not_readonly, pk_param


@login_required
@require_http_methods(["GET", "POST"])
def rules_hub(request):
    """Unified view over DetectionRule (Triage Sigma, Watchlists, Standing Hunts, Suppressions)."""
    readonly = not is_not_readonly(request.user)

    if request.method == "POST":
        if readonly:
            return HttpResponseForbidden("Read-only users cannot manage detection rules.")
        action = (request.POST.get("action") or "").strip()

        if action == "create":
            name = (request.POST.get("name") or "").strip()
            engine = (request.POST.get("engine") or DetectionRule.ENGINE_TEXT).strip()
            mode = (request.POST.get("mode") or DetectionRule.MODE_WATCH).strip()
            visibility = (request.POST.get("visibility") or DetectionRule.VISIBILITY_PRIVATE).strip()
            definition = request.POST.get("definition") or ""
            plugin_filter = (request.POST.get("plugin_filter") or "*").strip()
            description = (request.POST.get("description") or "").strip()
            try:
                validated = validate_rule_payload(
                    engine=engine,
                    mode=mode,
                    definition=definition,
                    owner=request.user,
                    visibility=visibility,
                    scope=DetectionRule.SCOPE_GLOBAL,
                )
                created_rule = DetectionRule.objects.create(
                    name=name or "Untitled rule",
                    slug=unique_rule_slug(name or "rule"),
                    description=description,
                    engine=validated["engine"],
                    mode=validated["mode"],
                    owner=request.user,
                    visibility=validated["visibility"],
                    plugin_filter=plugin_filter or "*",
                    definition=validated["definition"],
                    scope=validated["scope"],
                    config=validated["config"],
                )
                if created_rule.engine == DetectionRule.ENGINE_IOC and created_rule.definition.strip():
                    from orochi.website.ioc_feeds import pull_ioc_feed_for_rule

                    pull_ioc_feed_for_rule(created_rule)
                messages.success(request, f"Detection rule '{name or 'Untitled rule'}' created.")
            except RuleValidationError as exc:
                messages.error(request, str(exc))
            return redirect("website:rules_hub")

        rule_pk = pk_param(request.POST.get("rule_id"))
        rule = get_object_or_404(visible_detection_rules(request.user), pk=rule_pk) if rule_pk else None
        if rule is None:
            messages.error(request, "Invalid detection rule id.")
            return redirect("website:rules_hub")

        if action == "hunt":
            try:
                run = launch_hunt_from_rule(request.user, rule)
                messages.success(request, f"Retro-Hunt #{run.pk} launched from '{rule.name}'.")
                return redirect("website:hunt_detail", pk=run.pk)
            except (RuleValidationError, ValueError) as exc:
                messages.error(request, str(exc))
                return redirect("website:rules_hub")

        if not can_manage_detection_rule(request.user, rule):
            return HttpResponseForbidden("You cannot modify this detection rule.")

        if action == "toggle":
            rule.enabled = not rule.enabled
            rule.save(update_fields=["enabled"])
            messages.success(request, f"Rule '{rule.name}' {'enabled' if rule.enabled else 'disabled'}.")
        elif action == "delete":
            name = rule.name
            rule.delete()
            messages.success(request, f"Rule '{name}' deleted.")
        return redirect("website:rules_hub")

    mode_filter = (request.GET.get("mode") or "").strip()
    engine_filter = (request.GET.get("engine") or "").strip()
    q = (request.GET.get("q") or "").strip()

    qs = visible_detection_rules(request.user).select_related("owner", "host", "case")
    counts = {
        "all": qs.count(),
        "triage": qs.filter(mode=DetectionRule.MODE_TRIAGE).count(),
        "watch": qs.filter(mode=DetectionRule.MODE_WATCH).count(),
        "hunt": qs.filter(mode=DetectionRule.MODE_HUNT).count(),
        "suppress": qs.filter(mode=DetectionRule.MODE_SUPPRESS).count(),
    }
    if mode_filter:
        qs = qs.filter(mode=mode_filter)
    if engine_filter:
        qs = qs.filter(engine=engine_filter)
    if q:
        qs = qs.filter(Q(name__icontains=q) | Q(description__icontains=q) | Q(definition__icontains=q))

    rows = [
        {
            "rule": r,
            "can_manage": can_manage_detection_rule(request.user, r),
            "can_hunt": not readonly
            and r.engine in (DetectionRule.ENGINE_TEXT, DetectionRule.ENGINE_YARA, DetectionRule.ENGINE_SIGMA),
        }
        for r in qs[:200]
    ]
    return render(
        request,
        "website/rules_hub.html",
        {
            "rows": rows,
            "counts": counts,
            "filters": {"mode": mode_filter, "engine": engine_filter, "q": q},
            "mode_choices": DetectionRule.MODE_CHOICES,
            "engine_choices": DetectionRule.ENGINE_CHOICES,
            "visibility_choices": (
                DetectionRule.VISIBILITY_CHOICES
                if request.user.is_superuser
                else [c for c in DetectionRule.VISIBILITY_CHOICES if c[0] != DetectionRule.VISIBILITY_GLOBAL]
            ),
            "readonly": readonly,
        },
    )

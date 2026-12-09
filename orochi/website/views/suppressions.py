"""Triage suppression rules page (G2): list, revoke, reactivate and change the expiry of the visible rules."""

from datetime import datetime, time
from urllib.parse import urlencode

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from orochi.website.models import DetectionRule
from orochi.website.views.common import is_not_readonly, pk_param


def _parse_expiry(value: str):
    """``YYYY-MM-DD`` (end of that day, server time zone) or blank for "never"."""
    value = (value or "").strip()
    if not value:
        return None
    day = datetime.strptime(value, "%Y-%m-%d").date()
    return timezone.make_aware(datetime.combine(day, time(23, 59, 59)))


@login_required
@require_http_methods(["GET", "POST"])
def triage_suppressions(request):
    """Suppression rules the user can see, with the actions of those they can manage."""
    from orochi.website.detection.suppressions import (
        can_manage_rule,
        default_expiry_days,
        rule_state,
        update_rule,
        visible_rules,
    )

    rules = visible_rules(request.user)
    if request.method == "POST":
        rule = get_object_or_404(rules, pk=pk_param(request.POST.get("rule")))
        action = request.POST.get("action") or ""
        try:
            expiry = _parse_expiry(request.POST.get("expires_at")) if action == "set_expiry" else None
            update_rule(rule, request.user, action=action, expires_at=expiry)
            messages.success(request, f"Suppression rule '{rule.name}' updated; its dumps are being re-evaluated.")
        except PermissionError as exc:
            messages.error(request, str(exc))
        except ValueError as exc:
            messages.error(request, f"Not updated: {exc}")
        # Rebuilt from the route plus the page's own filters, never from request.get_full_path()
        filters = {key: request.GET[key] for key in ("state", "scope") if request.GET.get(key)}
        return redirect(f"{reverse('website:triage_suppressions')}?{urlencode(filters)}")

    state = request.GET.get("state") or "active"
    scope = request.GET.get("scope") or ""
    now = timezone.now()
    if state == "active":
        rules = rules.filter(enabled=True).exclude(expires_at__lte=now)
    elif state == "expired":
        rules = rules.filter(enabled=True, expires_at__lte=now)
    elif state == "revoked":
        rules = rules.filter(enabled=False)
    if scope in dict(DetectionRule.SCOPE_CHOICES):
        rules = rules.filter(scope=scope)
    rows = [
        {"rule": r, "state": rule_state(r), "can_manage": can_manage_rule(request.user, r)}
        for r in rules.annotate(findings=Count("suppressed_findings")).order_by("-created_at")[:500]
    ]
    return render(
        request,
        "website/triage_suppressions.html",
        {
            "rows": rows,
            "filters": {"state": state, "scope": scope},
            "scope_choices": DetectionRule.SCOPE_CHOICES,
            "default_days": default_expiry_days(),
            "readonly": not is_not_readonly(request.user),
        },
    )

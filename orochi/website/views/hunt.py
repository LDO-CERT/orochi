"""Retro-Hunt Console (P2): start text/YARA/Sigma hunts over visible dumps, follow them, act on the hits."""

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.http import Http404, HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods

from orochi.website.models import Case, HuntRun, Watchlist
from orochi.website.views.common import is_not_readonly


def _visible_runs(user):
    return HuntRun.objects.all() if user.is_superuser else HuntRun.objects.filter(owner=user)


def _user_cases(user):
    from django.db.models import Q

    if user.is_superuser:
        return Case.objects.all().order_by("name")
    return Case.objects.filter(Q(user=user) | Q(collaborators=user)).distinct().order_by("name")


@login_required
@require_http_methods(["GET", "POST"])
def hunt_console(request):
    """List the user's hunts and start a new one."""
    from orochi.website.hosts import visible_hosts
    from orochi.website.hunting import HuntValidationError, start_hunt

    readonly = not is_not_readonly(request.user)
    form = {"kind": "text", "query": "", "name": "", "host": "", "case": "", "plugin_filter": ""}
    if request.method == "POST":
        if readonly:
            return HttpResponseForbidden("Read-only users cannot start hunts.")
        form = {k: (request.POST.get(k) or "").strip() for k in form}
        host = visible_hosts(request.user).filter(pk=form["host"]).first() if form["host"].isdigit() else None
        case = _user_cases(request.user).filter(pk=form["case"]).first() if form["case"].isdigit() else None
        try:
            run = start_hunt(
                request.user,
                kind=form["kind"],
                query=form["query"],
                name=form["name"],
                host=host,
                case=case,
                plugin_filter=form["plugin_filter"],
            )
            return redirect("website:hunt_detail", pk=run.pk)
        except HuntValidationError as exc:
            messages.error(request, str(exc))

    return render(
        request,
        "website/hunt.html",
        {
            "runs": _visible_runs(request.user).select_related("host", "case")[:50],
            "form": form,
            "kind_choices": HuntRun.KIND_CHOICES,
            "hosts": visible_hosts(request.user).order_by("name"),
            "cases": _user_cases(request.user),
            "readonly": readonly,
        },
    )


@login_required
@require_http_methods(["GET", "POST"])
def hunt_detail(request, pk):
    """Progress and hits of a hunt; actions: cancel, promote hits to a case, save as watchlist or hunting rule."""
    run = get_object_or_404(_visible_runs(request.user).select_related("host", "case", "owner"), pk=pk)
    readonly = not is_not_readonly(request.user)

    if request.method == "POST":
        if readonly:
            return HttpResponseForbidden("Read-only users cannot act on hunts.")
        _handle_action(request, run)
        return redirect("website:hunt_detail", pk=run.pk)

    hits = Paginator(run.hits.select_related("dump"), 100).get_page(request.GET.get("page"))
    context = {
        "run": run,
        "hits": hits,
        "cases": _user_cases(request.user),
        "readonly": readonly,
        "can_save_watchlist": run.kind in (HuntRun.KIND_TEXT, HuntRun.KIND_YARA),
    }
    if request.GET.get("partial") == "progress":
        return render(request, "website/partials/hunt_progress.html", context)
    return render(request, "website/hunt_detail.html", context)


def _handle_action(request, run: HuntRun) -> None:
    from orochi.website.hunting import hit_to_evidence

    action = request.POST.get("action")
    if action == "cancel":
        if run.is_active:
            HuntRun.objects.filter(pk=run.pk).update(status=HuntRun.STATUS_CANCELLED)
            messages.info(request, "Hunt cancelled: it stops after the dump it is scanning.")
    elif action == "promote":
        case = _user_cases(request.user).filter(pk=request.POST.get("case") or 0).first()
        if case is None:
            messages.error(request, "Choose a case you can work on.")
            return
        from orochi.website.views.common import user_can_see_dump

        selected = run.hits.filter(pk__in=request.POST.getlist("hits")).select_related("dump", "run")
        promoted = 0
        for hit in selected:
            if user_can_see_dump(request.user, hit.dump):
                hit_to_evidence(hit, case)
                promoted += 1
        messages.success(request, f"{promoted} hit(s) saved as evidence of case '{case.name}'.")
    elif action == "save_watchlist":
        if run.kind == HuntRun.KIND_SIGMA:
            messages.error(request, "Sigma hunts become hunting rules, not watchlists.")
            return
        watchlist = Watchlist.objects.create(
            owner=request.user,
            name=(run.name or f"Hunt #{run.pk}")[:150],
            kind=Watchlist.KIND_TEXT if run.kind == HuntRun.KIND_TEXT else Watchlist.KIND_YARA,
            query=run.query[:500] if run.kind == HuntRun.KIND_TEXT else "",
            yara_source=run.query if run.kind == HuntRun.KIND_YARA else "",
        )
        messages.success(request, f"Watchlist '{watchlist.name}' created: new plugin results are checked against it.")
    elif action == "create_rule":
        if run.kind != HuntRun.KIND_SIGMA:
            messages.error(request, "Only Sigma hunts can become hunting rules.")
            return
        rule = _create_hunting_rule(request.user, run)
        state = "enabled" if rule.enabled else "saved disabled: an administrator enables it for every dump"
        messages.success(request, f"Hunting rule '{rule.slug}' {state}.")
    else:
        raise Http404("Unknown action")


def _create_hunting_rule(user, run: HuntRun):
    """Turn a Sigma hunt into a triage HuntingRule. Rules from analysts start disabled (they affect all dumps)."""
    from django.utils.text import slugify

    from orochi.website.detection.sigma_engine import parse_and_validate_sigma_rule
    from orochi.website.models import HuntingRule

    parsed = parse_and_validate_sigma_rule(run.query)
    base = slugify(run.name or parsed.get("title") or f"hunt-{run.pk}")[:100] or f"hunt-{run.pk}"
    slug, n = base, 1
    while HuntingRule.objects.filter(slug=slug).exists():
        n += 1
        slug = f"{base}-{n}"
    return HuntingRule.objects.create(
        slug=slug,
        name=str(parsed.get("title") or run.name or slug)[:255],
        description=str(parsed.get("description") or f"Created from hunt #{run.pk}"),
        plugin_filter=run.plugin_filter or "*",
        yaml_content=run.query,
        author=user,
        enabled=bool(user.is_superuser),
    )

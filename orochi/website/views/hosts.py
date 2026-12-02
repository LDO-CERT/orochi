"""Host page: dumps of a host over time and the diffs between consecutive dumps (audit B4)."""

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods

from orochi.website.models import Host
from orochi.website.views.common import is_not_readonly


@login_required
@require_http_methods(["GET", "POST"])
def host_detail(request, pk: int):
    """Dumps of a host the user can see, risk over time and the automatic diffs; 404 when none is visible."""
    from orochi.website.hosts import host_timeline

    host = get_object_or_404(Host, pk=pk)
    timeline = host_timeline(request.user, host)
    if not timeline["dumps"]:
        raise Http404("404")
    can_edit = is_not_readonly(request.user)

    if request.method == "POST":
        if not can_edit:
            raise Http404("404")
        action = request.POST.get("action")
        if action == "update":
            criticality = request.POST.get("criticality", host.criticality)
            if criticality in dict(Host.CRITICALITY_CHOICES):
                host.criticality = criticality
            host.tags = [t.strip() for t in request.POST.get("tags", "").split(",") if t.strip()][:20]
            host.save(update_fields=["criticality", "tags"])
            messages.success(request, "Host updated.")
        elif action == "backfill":
            from orochi.website.tasks import _using_dummy_task_backend, backfill_host_diffs_task

            if _using_dummy_task_backend():
                backfill_host_diffs_task.func(host.pk)
            else:
                backfill_host_diffs_task.enqueue(host.pk)
            messages.success(request, "Missing diffs are being computed.")
        return redirect("website:host_detail", pk=host.pk)

    dumps = timeline["dumps"]
    chart = {
        "x": [d.created_at.isoformat() for d in dumps],
        "y": [d.risk_score for d in dumps],
        "text": [d.name for d in dumps],
    }
    return render(
        request,
        "website/host_detail.html",
        {
            "host": host,
            "dumps": list(reversed(dumps)),
            "diffs": timeline["diffs"],
            "chart": chart if len(dumps) > 1 else None,
            "can_edit": can_edit,
            "criticality_choices": Host.CRITICALITY_CHOICES,
        },
    )


@login_required
@require_http_methods(["GET"])
def host_by_name(request):
    """Redirect to the page of the host named ``?name=`` (the sidebar groups dumps by host name)."""
    from orochi.website.hosts import visible_host_dumps

    host = Host.objects.filter(name=request.GET.get("name", "")).order_by("pk").first()
    if host is None or not visible_host_dumps(request.user, host).exists():
        raise Http404("404")
    return redirect("website:host_detail", pk=host.pk)

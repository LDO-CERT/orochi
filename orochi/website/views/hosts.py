"""Host page: dumps of a host over time and the diffs between consecutive dumps (audit B4)."""

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy
from django.views.decorators.http import require_http_methods

from orochi.website.models import Host
from orochi.website.views.common import pk_param

CRITICALITY_CHOICES_I18N = (
    ("low", gettext_lazy("Low")),
    ("medium", gettext_lazy("Medium")),
    ("high", gettext_lazy("High")),
)


@login_required
@require_http_methods(["GET", "POST"])
def host_detail(request, pk: int):
    """Dumps of a host the user can see, risk over time and the automatic diffs; 404 when none is visible."""
    from orochi.website.hosts import host_timeline, user_can_edit_host

    host = get_object_or_404(Host, pk=pk)
    timeline = host_timeline(request.user, host)
    if not timeline["dumps"]:
        raise Http404("404")
    can_edit = user_can_edit_host(request.user, host)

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
            messages.success(request, _("Host updated."))
        elif action == "backfill":
            from orochi.website.tasks import _using_dummy_task_backend, backfill_host_diffs_task

            if _using_dummy_task_backend():
                backfill_host_diffs_task.func(host.pk)
            else:
                backfill_host_diffs_task.enqueue(host.pk)
            messages.success(request, _("Missing diffs are being computed."))
        elif action == "set_baseline":
            from orochi.website.hosts import compute_baseline_diff, visible_host_dumps

            dump_pk = pk_param(request.POST.get("dump"))
            target_dump = visible_host_dumps(request.user, host).filter(pk=dump_pk).first() if dump_pk else None
            if target_dump is None:
                messages.error(request, _("Select a valid dump of this host as baseline."))
            else:
                host.baseline_dump = target_dump
                host.save(update_fields=["baseline_dump"])
                latest = timeline["dumps"][-1] if timeline["dumps"] else None
                if latest and latest.pk != target_dump.pk:
                    compute_baseline_diff(host, latest)
                messages.success(request, _("'%(name)s' marked as host baseline.") % {"name": target_dump.name})
        elif action == "clear_baseline":
            host.baseline_dump = None
            host.save(update_fields=["baseline_dump"])
            messages.info(request, _("Host baseline cleared."))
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
            "criticality_choices": CRITICALITY_CHOICES_I18N,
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


@login_required
@require_http_methods(["GET", "POST"])
def hosts_list(request):
    """Fleet Host Directory (U1): visible hosts with their dumps, risk and last diff; filters and delete."""
    from orochi.website.hosts import all_host_tags, host_directory, user_can_delete_host, visible_hosts

    if request.method == "POST":
        host = visible_hosts(request.user).filter(pk=pk_param(request.POST.get("host"))).first()
        if host is None or request.POST.get("action") != "delete":
            raise Http404("404")
        if not user_can_delete_host(request.user, host):
            messages.error(request, _("Only admins or the author of all its dumps can delete this host."))
        else:
            name = host.name
            host.delete()
            messages.success(
                request, _("Host '%(name)s' deleted: its dumps are kept, without a host.") % {"name": name}
            )
        return redirect("website:hosts_list")

    filters = {
        "criticality": request.GET.get("criticality", ""),
        "tag": request.GET.get("tag", ""),
        "q": request.GET.get("q", "").strip(),
    }
    rows = host_directory(request.user, criticality=filters["criticality"], tag=filters["tag"], query=filters["q"])
    return render(
        request,
        "website/hosts_list.html",
        {
            "rows": rows,
            "filters": filters,
            "tags": all_host_tags(request.user),
            "criticality_choices": CRITICALITY_CHOICES_I18N,
        },
    )

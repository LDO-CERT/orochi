"""Admin Operations & Periodic Jobs dashboard view (C1 + OPS-1)."""

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render
from django.views.decorators.http import require_http_methods

from orochi.website.event_outbox import requeue_delivery, requeue_failed
from orochi.website.operations import PERIODIC_JOBS, collect_operations_metrics, run_periodic_job
from orochi.website.views.common import is_admin, pk_param, role_required


@login_required
@role_required(is_admin)
@require_http_methods(["GET", "POST"])
def operations_dashboard(request):
    """Display system health, storage/DB sizes, Dask workers, event outbox, and trigger maintenance jobs."""
    if request.method == "POST":
        action = (request.POST.get("action") or "").strip()
        if action == "retry_delivery":
            delivery_pk = pk_param(request.POST.get("delivery_id"))
            if delivery_pk is None:
                messages.error(request, "Invalid event delivery id.")
            elif requeue_delivery(delivery_pk):
                messages.success(request, f"Event delivery #{delivery_pk} queued for retry.")
            else:
                messages.warning(request, f"Event delivery #{delivery_pk} is not in failed state or is locked.")
            return redirect("website:operations")
        if action == "retry_all_failed":
            svc_filter = (request.POST.get("ed_service") or "").strip().lower()
            count = requeue_failed(service_filter=svc_filter)
            if count:
                messages.success(request, f"Queued {count} failed event delivery(ies) for retry.")
            else:
                messages.info(request, "No failed event deliveries to retry.")
            return redirect("website:operations")

        job_key = (request.POST.get("job") or "").strip()
        if job_key not in PERIODIC_JOBS:
            messages.error(request, f"Unknown maintenance job: {job_key}")
        else:
            res = run_periodic_job(job_key, force=True, user_pk=request.user.pk)
            if res["status"] == "ok":
                messages.success(request, f"Maintenance job '{PERIODIC_JOBS[job_key]['label']}' completed.")
            elif res["status"] == "locked":
                messages.warning(request, f"Maintenance job '{PERIODIC_JOBS[job_key]['label']}' is already running.")
            else:
                messages.error(
                    request,
                    f"Maintenance job '{PERIODIC_JOBS[job_key]['label']}' failed: {res.get('error', 'unknown error')}",
                )
        return redirect("website:operations")

    ed_service = (request.GET.get("ed_service") or "").strip().lower()
    metrics = collect_operations_metrics(ed_service=ed_service)
    return render(request, "website/operations.html", {"metrics": metrics})

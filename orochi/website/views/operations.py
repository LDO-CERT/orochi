"""Admin Operations & Periodic Jobs dashboard view (C1)."""

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render
from django.views.decorators.http import require_http_methods

from orochi.website.operations import PERIODIC_JOBS, collect_operations_metrics, run_periodic_job
from orochi.website.views.common import is_admin, role_required


@login_required
@role_required(is_admin)
@require_http_methods(["GET", "POST"])
def operations_dashboard(request):
    """Display system health, storage/DB sizes, Dask workers, and trigger periodic maintenance jobs."""
    if request.method == "POST":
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

    metrics = collect_operations_metrics()
    return render(request, "website/operations.html", {"metrics": metrics})

"""Admin Audit Log Explorer view with server-side pagination and CSV export (C2)."""

import csv

from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.http import HttpResponse
from django.shortcuts import render
from django.views.decorators.http import require_http_methods

from orochi.website.audit import query_audit_events
from orochi.website.views.common import is_admin, role_required


def _csv_safe(value: str) -> str:
    text = str(value or "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


@login_required
@role_required(is_admin)
@require_http_methods(["GET"])
def audit_log_view(request):
    """Filterable, paginated audit trail for administrators (EasyAudit CRUD/Login + Semantic events)."""
    source = (request.GET.get("source") or "all").strip().lower()
    if source not in ("all", "crud", "login", "semantic"):
        source = "all"
    try:
        days = max(1, min(int(request.GET.get("days") or 30), 365))
    except ValueError:
        days = 30
    username = (request.GET.get("user") or "").strip()
    q = (request.GET.get("q") or "").strip()

    events = query_audit_events(source=source, days=days, username=username, q=q)

    if request.GET.get("export") == "csv":
        response = HttpResponse(content_type="text/csv; charset=utf-8")
        response["Content-Disposition"] = f'attachment; filename="orochi_audit_{source}_{days}d.csv"'
        writer = csv.writer(response)
        writer.writerow(["Timestamp (UTC)", "Source", "User", "Action", "Target", "Detail"])
        for ev in events:
            writer.writerow(
                [
                    ev["timestamp"].isoformat(),
                    _csv_safe(ev["source"]),
                    _csv_safe(ev["user"]),
                    _csv_safe(ev["action"]),
                    _csv_safe(ev["target"]),
                    _csv_safe(ev["detail"]),
                ]
            )
        return response

    paginator = Paginator(events, 50)
    page_obj = paginator.get_page(request.GET.get("page") or 1)
    return render(
        request,
        "website/audit_log.html",
        {
            "page_obj": page_obj,
            "total_events": len(events),
            "source": source,
            "days": days,
            "username": username,
            "q": q,
        },
    )

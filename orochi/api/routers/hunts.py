"""Retro-hunt API (P2): start a text/YARA/Sigma hunt over visible dumps, follow it, read its hits."""

from datetime import datetime

from ninja import Router, Schema, Status

from orochi.api.models import ErrorsOut
from orochi.api.security import dual_auth
from orochi.website.models import HuntRun
from orochi.website.views.common import is_not_readonly

router = Router()


class HuntIn(Schema):
    kind: str = "text"
    query: str
    name: str = ""
    host_id: int | None = None
    case_id: int | None = None
    plugin_filter: str = ""


class HuntOut(Schema):
    id: int
    name: str
    kind: str
    query: str
    status: str
    dumps_total: int
    dumps_done: int
    rows_scanned: int
    hits_count: int
    truncated: bool
    error: str
    created_at: datetime
    finished_at: datetime | None = None


class HuntHitOut(Schema):
    id: int
    dump_index: str
    dump_name: str
    plugin: str
    row: dict
    matches: list


def _runs(user):
    return HuntRun.objects.all() if user.is_superuser else HuntRun.objects.filter(owner=user)


@router.post("/", auth=dual_auth, response={201: HuntOut, 400: ErrorsOut, 403: ErrorsOut}, url_name="start_hunt")
def start_hunt_api(request, payload: HuntIn):
    """Validate and start a hunt; it runs in the background (poll ``GET /api/hunts/{id}``)."""
    from orochi.website.hosts import visible_hosts
    from orochi.website.hunting import HuntValidationError, start_hunt
    from orochi.website.views.hunt import _user_cases

    if not is_not_readonly(request.user):
        return Status(403, {"errors": "Read-only users cannot start hunts."})
    host = visible_hosts(request.user).filter(pk=payload.host_id).first() if payload.host_id else None
    case = _user_cases(request.user).filter(pk=payload.case_id).first() if payload.case_id else None
    if (payload.host_id and host is None) or (payload.case_id and case is None):
        return Status(400, {"errors": "Unknown host or case."})
    try:
        run = start_hunt(
            request.user,
            kind=payload.kind,
            query=payload.query,
            name=payload.name,
            host=host,
            case=case,
            plugin_filter=payload.plugin_filter,
        )
    except HuntValidationError as exc:
        return Status(400, {"errors": str(exc)})
    return Status(201, run)


@router.get("/", auth=dual_auth, response=list[HuntOut], url_name="list_hunts")
def list_hunts_api(request):
    """The caller's hunts, newest first (all hunts for administrators)."""
    return list(_runs(request.user)[:100])


@router.get("/{int:run_id}", auth=dual_auth, response={200: HuntOut, 404: ErrorsOut}, url_name="get_hunt")
def get_hunt_api(request, run_id: int):
    run = _runs(request.user).filter(pk=run_id).first()
    return Status(200, run) if run else Status(404, {"errors": "Hunt not found."})


@router.get(
    "/{int:run_id}/hits", auth=dual_auth, response={200: list[HuntHitOut], 404: ErrorsOut}, url_name="hunt_hits"
)
def hunt_hits_api(request, run_id: int, limit: int = 500, offset: int = 0):
    """Hits of a hunt, paginated with ``limit`` (max 1000) and ``offset``."""
    run = _runs(request.user).filter(pk=run_id).first()
    if run is None:
        return Status(404, {"errors": "Hunt not found."})
    limit = max(1, min(limit, 1000))
    hits = run.hits.select_related("dump")[offset : offset + limit]
    return Status(
        200,
        [
            {
                "id": h.pk,
                "dump_index": str(h.dump.index),
                "dump_name": h.dump.name,
                "plugin": h.plugin,
                "row": h.row if isinstance(h.row, dict) else {"value": h.row},
                "matches": h.matches or [],
            }
            for h in hits
        ],
    )


@router.post("/{int:run_id}/cancel", auth=dual_auth, response={200: HuntOut, 404: ErrorsOut}, url_name="cancel_hunt")
def cancel_hunt_api(request, run_id: int):
    run = _runs(request.user).filter(pk=run_id).first()
    if run is None:
        return Status(404, {"errors": "Hunt not found."})
    if run.is_active:
        HuntRun.objects.filter(pk=run.pk).update(status=HuntRun.STATUS_CANCELLED)
        run.refresh_from_db()
    return Status(200, run)

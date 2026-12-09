"""Watchlists API: saved text queries and YARA rules run on every completed plugin result (audit B3)."""

from datetime import datetime

from django.shortcuts import get_object_or_404
from ninja import Router, Schema, Status
from ninja.pagination import paginate

from orochi.api.models import ErrorsOut, SuccessResponse
from orochi.api.permissions import ninja_test_required
from orochi.api.security import dual_auth
from orochi.website.models import DetectionRule, Plugin

router = Router()


class WatchlistIn(Schema):
    name: str
    kind: str = DetectionRule.ENGINE_TEXT
    query: str = ""
    yara_source: str = ""
    custom_rule_id: int | None = None
    operating_system: str = ""
    plugins: list[str] = []
    enabled: bool = True
    notify: bool = True


class WatchlistOut(Schema):
    id: int
    name: str
    kind: str
    query: str
    yara_source: str
    custom_rule_id: int | None = None
    operating_system: str
    plugins: list[str]
    enabled: bool
    notify: bool
    hit_count: int
    created_at: datetime
    updated_at: datetime

    @staticmethod
    def resolve_plugins(obj):
        return [p.name for p in obj.plugins.all()]

    @staticmethod
    def resolve_hit_count(obj):
        annotated = getattr(obj, "hit_count", None)
        return annotated if annotated is not None else obj.hits.count()


class WatchlistHitOut(Schema):
    id: int
    dump_index: str
    dump_name: str
    plugin: str
    value_id: int | None = None
    preview: str
    matches: list
    created_at: datetime

    @staticmethod
    def resolve_dump_index(obj):
        return obj.dump.index

    @staticmethod
    def resolve_dump_name(obj):
        return obj.dump.name

    @staticmethod
    def resolve_plugin(obj):
        return obj.result.plugin.name


def _own(request):
    from orochi.website.watchlists import owned_watchlists

    return owned_watchlists(request.user)


def _apply(watchlist: DetectionRule, payload: WatchlistIn) -> list[str]:
    """Copy the payload on the watchlist and return the validation errors (nothing saved when there are any)."""
    from django.db.models import Q

    from orochi.website.models import CustomRule
    from orochi.website.watchlists import validate_watchlist

    if payload.kind not in dict(DetectionRule.KIND_CHOICES):
        return [f"Unknown kind '{payload.kind}'."]
    watchlist.mode = DetectionRule.MODE_WATCH
    watchlist.name = payload.name.strip()[:150]
    watchlist.engine = payload.kind
    watchlist.definition = (
        payload.query.strip()[:500] if payload.kind == DetectionRule.ENGINE_TEXT else payload.yara_source
    )
    watchlist.operating_system = payload.operating_system
    watchlist.enabled = payload.enabled
    watchlist.notify = payload.notify
    watchlist.custom_rule = None
    if payload.custom_rule_id:
        watchlist.custom_rule = CustomRule.objects.filter(
            Q(user=watchlist.owner) | Q(public=True), pk=payload.custom_rule_id
        ).first()
        if watchlist.custom_rule is None:
            return ["Custom rule not found."]
    if not watchlist.name:
        return ["A watchlist needs a name."]
    return validate_watchlist(watchlist)


def _set_plugins(watchlist: DetectionRule, names: list[str]) -> list[str]:
    plugins = list(Plugin.objects.filter(name__in=names))
    missing = sorted(set(names) - {p.name for p in plugins})
    if missing:
        return [f"Unknown plugin(s): {', '.join(missing)}"]
    watchlist.plugins.set(plugins)
    return []


@router.get("/", auth=dual_auth, response=list[WatchlistOut])
@paginate
def list_watchlists(request):
    """The caller's watchlists."""
    return _own(request).order_by("name")


@router.post("/", auth=dual_auth, response={201: WatchlistOut, 400: ErrorsOut, 403: ErrorsOut})
@ninja_test_required("is_not_readonly")
def create_watchlist(request, payload: WatchlistIn):
    """Create a watchlist: ``kind`` is ``text`` (``query``) or ``yara`` (``yara_source`` or ``custom_rule_id``)."""
    watchlist = DetectionRule(
        owner=request.user,
        mode=DetectionRule.MODE_WATCH,
        visibility=DetectionRule.VISIBILITY_PRIVATE,
    )
    if errors := _apply(watchlist, payload):
        return Status(400, {"errors": " ".join(errors)})
    watchlist.save()
    if errors := _set_plugins(watchlist, payload.plugins):
        watchlist.delete()
        return Status(400, {"errors": " ".join(errors)})
    return Status(201, watchlist)


@router.get("/{int:watchlist_id}", auth=dual_auth, response=WatchlistOut)
def get_watchlist(request, watchlist_id: int):
    """One of the caller's watchlists."""
    return get_object_or_404(_own(request), pk=watchlist_id)


@router.put("/{int:watchlist_id}", auth=dual_auth, response={200: WatchlistOut, 400: ErrorsOut, 403: ErrorsOut})
@ninja_test_required("is_not_readonly")
def update_watchlist(request, watchlist_id: int, payload: WatchlistIn):
    """Replace a watchlist's settings."""
    watchlist = get_object_or_404(_own(request), pk=watchlist_id)
    if errors := _apply(watchlist, payload):
        return Status(400, {"errors": " ".join(errors)})
    if errors := _set_plugins(watchlist, payload.plugins):
        return Status(400, {"errors": " ".join(errors)})
    watchlist.save()
    return watchlist


@router.delete("/{int:watchlist_id}", auth=dual_auth, response={200: SuccessResponse, 403: ErrorsOut})
@ninja_test_required("is_not_readonly")
def delete_watchlist(request, watchlist_id: int):
    """Delete a watchlist and its hits."""
    get_object_or_404(_own(request), pk=watchlist_id).delete()
    return {"message": "Watchlist deleted"}


@router.post("/{int:watchlist_id}/retro-run", auth=dual_auth, response={200: SuccessResponse, 403: ErrorsOut})
@ninja_test_required("is_not_readonly")
def retro_run_watchlist(request, watchlist_id: int):
    """Run the watchlist on the existing results of the dumps the caller can see, in the background."""
    from orochi.website.tasks import _using_dummy_task_backend, retro_run_watchlist_task

    watchlist = get_object_or_404(_own(request), pk=watchlist_id)
    if _using_dummy_task_backend():
        retro_run_watchlist_task.func(watchlist.pk)
    else:
        retro_run_watchlist_task.enqueue(watchlist.pk)
    return {"message": "Retro-run queued"}


@router.get("/{int:watchlist_id}/hits", auth=dual_auth, response=list[WatchlistHitOut])
@paginate
def list_watchlist_hits(request, watchlist_id: int):
    """Rows matched by one of the caller's watchlists, newest first."""
    watchlist = get_object_or_404(_own(request), pk=watchlist_id)
    from orochi.website.watchlists import visible_hits

    return visible_hits(request.user, watchlist)

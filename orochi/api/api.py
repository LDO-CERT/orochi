from functools import wraps

from django.conf import settings
from django.http import JsonResponse
from ninja import NinjaAPI

from orochi.api.routers.admin import router as admin_router
from orochi.api.routers.auth import router as auth_router
from orochi.api.routers.bookmarks import router as bookmarks_router
from orochi.api.routers.cases import router as cases_router
from orochi.api.routers.ctf import router as ctf_router
from orochi.api.routers.customrules import router as customrules_router
from orochi.api.routers.detection_rules import router as detection_rules_router
from orochi.api.routers.dumps import router as dumps_router
from orochi.api.routers.folders import router as folders_router
from orochi.api.routers.hosts import router as hosts_router
from orochi.api.routers.hunts import router as hunts_router
from orochi.api.routers.playbooks import router as playbooks_router
from orochi.api.routers.plugins import router as plugins_router
from orochi.api.routers.rules import router as rules_router
from orochi.api.routers.search import router as search_router
from orochi.api.routers.suppressions import router as suppressions_router
from orochi.api.routers.symbols import router as symbols_router
from orochi.api.routers.tasks import router as tasks_router
from orochi.api.routers.users import router as users_router
from orochi.api.routers.utils import router as utils_router
from orochi.api.routers.watchlists import router as watchlists_router
from orochi.api.security import dual_auth


def _schema_auth_decorator(view_func):
    """Protect /api/docs and /api/openapi.json unless API_PUBLIC_SCHEMA=True (ARC-3)."""

    @wraps(view_func)
    def _wrapped(request, *args, **kwargs):
        if getattr(settings, "API_PUBLIC_SCHEMA", False):
            return view_func(request, *args, **kwargs)
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            return view_func(request, *args, **kwargs)
        # Also accept valid API auth (e.g. Bearer token) via dual_auth
        for authenticator in dual_auth:
            if authenticator(request) is not None:
                return view_func(request, *args, **kwargs)
        return JsonResponse({"detail": "Unauthorized"}, status=401)

    return _wrapped


api = NinjaAPI(
    auth=dual_auth,
    title="Orochi API",
    urls_namespace="api",
    docs_decorator=_schema_auth_decorator,
)
api.add_router("/admin/", admin_router, tags=["Admin"])
api.add_router("/auth/", auth_router, tags=["Auth"])
api.add_router("/users/", users_router, tags=["Users"])
api.add_router("/folders/", folders_router, tags=["Folders"])
api.add_router("/hosts/", hosts_router, tags=["Hosts"])
api.add_router("/cases/", cases_router, tags=["Cases"])
if getattr(settings, "ENABLE_CTF_APP", True):
    api.add_router("/cases/", ctf_router, tags=["CTF"])
api.add_router("/dumps/", dumps_router, tags=["Dumps"])
api.add_router("/playbooks/", playbooks_router, tags=["Playbooks"])
api.add_router("/plugins/", plugins_router, tags=["Plugins"])
api.add_router("/tasks/", tasks_router, tags=["Tasks"])
api.add_router("/utils/", utils_router, tags=["Utils"])
api.add_router("/bookmarks/", bookmarks_router, tags=["Bookmarks"])
api.add_router("/rules/", rules_router, tags=["Rules"])
api.add_router("/customrules/", customrules_router, tags=["Custom Rules"])
api.add_router("/symbols/", symbols_router, tags=["Symbols"])
api.add_router("/search/", search_router, tags=["Search"])
api.add_router("/watchlists/", watchlists_router, tags=["Watchlists"])
api.add_router("/hunts/", hunts_router, tags=["Hunts"])
api.add_router("/triage/suppressions/", suppressions_router, tags=["Triage"])
api.add_router("/detection-rules/", detection_rules_router, tags=["Detection Rules"])

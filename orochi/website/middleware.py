from django.urls import reverse
from extra_settings.models import Setting
from guardian.shortcuts import get_objects_for_user

from orochi.website.defaults import (
    RESULT_STATUS_DISABLED,
    RESULT_STATUS_NOT_STARTED,
    RESULT_STATUS_RUNNING,
    TOAST_RESULT_COLORS,
)
from orochi.website.models import Bookmark, Result
from orochi.website.notifier import bold

# History Log entries rendered with the page; newer events arrive over the notification WebSocket.
NEWS_LIMIT = 30


class UpdatesMiddleware:
    """Add the latest plugin results of the user's dumps to template responses as the ``news`` context."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_template_response(self, request, response):
        """Fill ``news`` with the latest ended plugin runs of visible dumps (skipped for anonymous users and the admin)."""
        if response.context_data is None:
            response.context_data = {}

        if (
            request.user
            and request.user.is_authenticated
            # AVOID RUNNING IN ADMIN COMMANDS
            and not request.path.startswith(reverse("admin:index"))
        ):
            # One bounded query: this runs on every template response, so it must not grow with the
            # number of dumps and plugin results the user can see.
            results = (
                Result.objects.filter(dump__in=get_objects_for_user(request.user, "website.can_see"))
                .exclude(result__in=[RESULT_STATUS_NOT_STARTED, RESULT_STATUS_RUNNING, RESULT_STATUS_DISABLED])
                .select_related("plugin", "dump")
                .order_by("-updated_at")[:NEWS_LIMIT]
            )
            news = [
                {
                    "date": result.updated_at,
                    "kind": "plugin",
                    "text": f"Plugin {bold(result.plugin.name)} on dump {bold(result.dump.name)} ended<br>"
                    f"Status: <b style='color:{TOAST_RESULT_COLORS[result.result]}'>{result.get_result_display()}</b>",
                }
                for result in results
            ]
            response.context_data["news"] = news
            bookmarks = Bookmark.objects.filter(user=request.user, star=True)
            response.context_data["bookmarks"] = bookmarks

        # Default logo or pick new one from extra settings
        if logo := Setting.get("CUSTOM_LOGO"):
            response.context_data["logo"] = logo.url
        else:
            response.context_data["logo"] = "/static/images/logo.png"
        return response

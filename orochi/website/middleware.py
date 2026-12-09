from django.http import HttpResponseBadRequest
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


class NullCharacterMiddleware:
    """Answer 400 to query-string or form values that contain a NUL character.

    PostgreSQL text cannot hold ``\\x00``: a lookup on such a value raises ``ValueError`` (HTTP 500)
    in every view that filters on raw GET/POST input (global search, IOC pivot, host filters...).
    """

    FORM_CONTENT_TYPE = "application/x-www-form-urlencoded"

    def __init__(self, get_response):
        self.get_response = get_response

    @staticmethod
    def _has_nul(querydict) -> bool:
        return any("\x00" in key or any("\x00" in value for value in values) for key, values in querydict.lists())

    def __call__(self, request):
        if self._has_nul(request.GET) or (
            request.method == "POST" and request.content_type == self.FORM_CONTENT_TYPE and self._has_nul(request.POST)
        ):
            return HttpResponseBadRequest("Null characters are not allowed in request parameters.")
        return self.get_response(request)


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

        if getattr(request, "htmx", False) or request.path.startswith("/api/"):
            return response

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


class APIRateLimitMiddleware:
    """Fixed-window Redis rate limiter for ``/api/`` requests returning ``X-RateLimit-*`` headers (D4)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if not request.path.startswith("/api/"):
            return self.get_response(request)

        import time

        from django.conf import settings
        from django.core.cache import cache
        from django.http import JsonResponse

        limit = int(getattr(settings, "API_RATE_LIMIT_PER_MINUTE", 0) or 0)
        if limit <= 0:
            return self.get_response(request)

        window = int(time.time() // 60)
        reset_at = (window + 1) * 60
        auth_header = request.META.get("HTTP_AUTHORIZATION", "")
        if auth_header.startswith("Bearer "):
            import hashlib

            ident = f"tok:{hashlib.sha256(auth_header[7:].strip().encode()).hexdigest()[:16]}"
        elif getattr(request, "user", None) and request.user.is_authenticated:
            ident = f"usr:{request.user.pk}"
        else:
            client_ip = request.META.get("REMOTE_ADDR", "unknown")
            if getattr(settings, "API_RATE_LIMIT_TRUSTED_PROXY", False):
                xff = (request.META.get("HTTP_X_FORWARDED_FOR") or "").strip()
                if xff:
                    client_ip = xff.split(",")[0].strip() or client_ip
            ident = f"ip:{client_ip}"

        cache_key = f"orochi:ratelimit:{ident}:{window}"
        if cache.add(cache_key, 1, timeout=65):
            count = 1
        else:
            try:
                count = cache.incr(cache_key)
            except ValueError:
                cache.add(cache_key, 1, timeout=65)
                count = 1
            except Exception:
                count = int(cache.get(cache_key) or 0) + 1
                cache.set(cache_key, count, timeout=65)

        remaining = max(0, limit - count)
        if count > limit:
            resp = JsonResponse(
                {"errors": "Rate limit exceeded. Please retry after the window resets."},
                status=429,
            )
            resp["X-RateLimit-Limit"] = str(limit)
            resp["X-RateLimit-Remaining"] = "0"
            resp["X-RateLimit-Reset"] = str(reset_at)
            resp["Retry-After"] = str(max(1, reset_at - int(time.time())))
            return resp

        response = self.get_response(request)
        response["X-RateLimit-Limit"] = str(limit)
        response["X-RateLimit-Remaining"] = str(remaining)
        response["X-RateLimit-Reset"] = str(reset_at)
        return response


CSP_MODE_REPORT_ONLY = "report-only"
CSP_MODE_ENFORCE = "enforce"
CSP_MODE_OFF = "off"
CSP_HEADERS = {
    CSP_MODE_REPORT_ONLY: "Content-Security-Policy-Report-Only",
    CSP_MODE_ENFORCE: "Content-Security-Policy",
}


class ContentSecurityPolicyMiddleware:
    """Attach ``CSP_POLICY`` as an enforcing or report-only Content-Security-Policy, as ``CSP_MODE`` says (D3/D6).

    An unknown ``CSP_MODE`` falls back to report-only, so a typo never starts blocking scripts.
    A header already set by the view is left alone.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        from django.conf import settings

        policy = (getattr(settings, "CSP_POLICY", "") or "").strip()
        mode = (getattr(settings, "CSP_MODE", CSP_MODE_REPORT_ONLY) or "").strip().lower()
        if not policy or mode == CSP_MODE_OFF:
            return response
        enforce_paths = getattr(settings, "CSP_ENFORCE_PATHS", ()) or ()
        if mode == CSP_MODE_ENFORCE or any(request.path.startswith(prefix) for prefix in enforce_paths):
            header = CSP_HEADERS[CSP_MODE_ENFORCE]
        else:
            header = CSP_HEADERS.get(mode, CSP_HEADERS[CSP_MODE_REPORT_ONLY])
        if header not in response:
            response[header] = policy
        return response


# Pre-2.8.2 name, kept for settings files that still list it
ContentSecurityPolicyReportOnlyMiddleware = ContentSecurityPolicyMiddleware

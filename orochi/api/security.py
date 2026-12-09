import hashlib
import ipaddress
import logging
import socket
from datetime import timedelta
from urllib.parse import urlparse

from django.utils import timezone
from ninja.errors import HttpError
from ninja.security import HttpBearer, django_auth
from ninja.security.session import SessionAuthSuperUser

from orochi.users.models import APIToken

logger = logging.getLogger(__name__)


def validate_public_https_url(url: str) -> str:
    """Validate an outbound URL against SSRF (HTTPS only, no private/loopback/link-local hosts)."""
    cleaned = (url or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("Only public https:// URLs are allowed.")
    host = parsed.hostname.lower().rstrip(".")
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        raise ValueError("Localhost and internal hostnames are not allowed.")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError("Private or internal IP addresses are not allowed.")
    except ValueError as exc:
        if "not allowed" in str(exc):
            raise
        # Hostname: best-effort DNS check if resolvable
        try:
            infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
            for info in infos:
                addr = ipaddress.ip_address(info[4][0])
                if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
                    raise ValueError("URL resolves to a private or internal IP address.")
        except socket.gaierror:
            pass
    return cleaned


# ``last_used_at`` is refreshed at most this often, so API traffic does not write the token row on every call
LAST_USED_RESOLUTION = timedelta(minutes=1)


def _client_ip(request) -> str | None:
    """The address the request came from (REMOTE_ADDR, as set by the trusted reverse proxy)."""
    raw = (getattr(request, "META", {}) or {}).get("REMOTE_ADDR") or ""
    try:
        return str(ipaddress.ip_address(raw.strip()))
    except ValueError:
        return None


def _touch_last_used(api_token: APIToken, request=None) -> None:
    """Record token use with a queryset update: no model signals, so no audit-log event per API request."""
    now = timezone.now()
    ip = _client_ip(request) if request is not None else None
    recent = api_token.last_used_at and now - api_token.last_used_at < LAST_USED_RESOLUTION
    if recent and (ip is None or ip == api_token.last_used_ip):
        return
    fields = {"last_used_at": now}
    if ip is not None:
        fields["last_used_ip"] = ip
        api_token.last_used_ip = ip
    APIToken.objects.filter(pk=api_token.pk).update(**fields)
    api_token.last_used_at = now


class APIKeyBearer(HttpBearer):
    """Bearer authentication with Orochi API tokens (``Authorization: Bearer oro_...``)."""

    def authenticate(self, request, token):
        """Look up the SHA-256 of the token among active tokens of active users and return the user, or None."""
        if not token:
            return None
        token_hash = hashlib.sha256(token.strip().encode("utf-8")).hexdigest()
        try:
            api_token = (
                APIToken.objects.select_related("user")
                .filter(is_active=True, user__is_active=True)
                .get(hashed_token=token_hash)
            )
            if api_token.is_expired:
                logger.debug("API token authentication failed: token expired")
                return None
            if not api_token.allows_method(getattr(request, "method", "GET")):
                raise HttpError(403, "API token scope does not permit this operation.")
            _touch_last_used(api_token, request)
            request.api_token = api_token
            request.user = api_token.user
            return api_token.user
        except APIToken.DoesNotExist:
            logger.debug("API token authentication failed: token not found or inactive")
            return None


SUPERUSER_REQUIRED = "Permission Denied: superuser required"


ADMIN_SCOPE_REQUIRED = "API token scope does not permit this operation: 'admin' scope required."


class APIKeyBearerSuperuser(APIKeyBearer):
    """Bearer authentication accepting only tokens that belong to superusers and carry the ``admin`` scope.

    A valid token of another user, or a superuser token restricted to ``read``/``write``, is a 403
    (authenticated, not allowed); an unknown token stays a 401. Tokens with no scopes keep full access.
    """

    def authenticate(self, request, token):
        """Authenticate the token and return the user only when it is a superuser with an admin-capable token."""
        user = super().authenticate(request, token)
        if not user:
            return None
        if not user.is_superuser:
            raise HttpError(403, SUPERUSER_REQUIRED)
        if not request.api_token.allows_admin():
            raise HttpError(403, ADMIN_SCOPE_REQUIRED)
        return user


class SessionAuthSuperuser403(SessionAuthSuperUser):
    """Session authentication for superusers: a signed-in non-superuser gets 403 instead of 401."""

    def authenticate(self, request, key):
        """Return the superuser, raise 403 for other signed-in users, None (401) for anonymous requests."""
        user = super().authenticate(request, key)
        if user is None and request.user.is_authenticated:
            raise HttpError(403, SUPERUSER_REQUIRED)
        return user


# Dual authentication schemas: evaluate Bearer token BEFORE SessionAuth(csrf=True)
# so API clients using Authorization: Bearer are not blocked by Django CSRF checks.
dual_auth = [APIKeyBearer(), django_auth]
dual_auth_superuser = [APIKeyBearerSuperuser(), SessionAuthSuperuser403()]

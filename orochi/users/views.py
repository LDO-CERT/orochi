from datetime import timedelta
from typing import Any

from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.mixins import LoginRequiredMixin
from django.db.models.query import QuerySet
from django.http import HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.utils import timezone
from django.views.generic import DetailView, RedirectView, TemplateView, UpdateView

from orochi.users.forms import UserNotificationsForm
from orochi.users.models import APIToken
from orochi.website.models import UserPlugin
from orochi.website.views.common import is_not_readonly

User = get_user_model()


class UserYaraView(LoginRequiredMixin, DetailView):
    """YARA rules page of the logged-in user (``/users/<username>/rules``)."""

    queryset = User.objects.prefetch_related("rules").all()
    slug_field = "username"
    slug_url_kwarg = "username"
    template_name = "users/user_rules.html"

    def dispatch(self, request, *args, **kwargs):
        """Block ReadOnly users from accessing the YARA rules management page."""
        if request.user.is_authenticated and not is_not_readonly(request.user):
            return HttpResponseForbidden("Read-only users cannot manage YARA rules.")
        return super().dispatch(request, *args, **kwargs)

    def get_queryset(self) -> QuerySet[Any]:
        """Users can only open their own page; other usernames give 404."""
        mine = self.request.user.username == self.kwargs["username"]
        qs = super().get_queryset()
        return qs if mine else qs.none()


user_yara_view = UserYaraView.as_view()


class UserPluginView(LoginRequiredMixin, DetailView):
    """Plugin preferences of the logged-in user: which plugins run automatically on new dumps."""

    queryset = User.objects.prefetch_related("plugins__plugin").all()
    slug_field = "username"
    slug_url_kwarg = "username"
    template_name = "users/user_plugins.html"

    def post(self, request, *args, **kwargs):
        """Enable or disable automatic execution for the posted UserPlugin ids (``id[]``, ``action``)."""
        action = request.POST.get("action")
        plugin_ids = request.POST.getlist("id[]")
        for plugin in plugin_ids:
            up = get_object_or_404(UserPlugin, pk=plugin, user=request.user)
            if action == "enable":
                up.automatic = True
            elif action == "disable":
                up.automatic = False
            elif action == "allow_exec" and request.user.is_staff:
                up.can_execute = True
            elif action == "deny_exec" and request.user.is_staff:
                up.can_execute = False
            elif action == "reset_exec" and request.user.is_staff:
                up.can_execute = None
            up.save()
        self.object = self.get_object()
        context = self.get_context_data(object=self.object)
        messages.add_message(
            request,
            (messages.SUCCESS if action in ["enable", "allow_exec", "reset_exec"] else messages.ERROR),
            f"{len(plugin_ids)} plugins updated ({action})",
        )
        return self.render_to_response(context)

    def get_queryset(self) -> QuerySet[Any]:
        """Users can only open their own page; other usernames give 404."""
        mine = self.request.user.username == self.kwargs["username"]
        qs = super().get_queryset()
        return qs if mine else qs.none()


user_plugins_view = UserPluginView.as_view()


class UserBookmarksView(LoginRequiredMixin, DetailView):
    """Bookmarks page of the logged-in user."""

    queryset = User.objects.prefetch_related("bookmarks").all()
    slug_field = "username"
    slug_url_kwarg = "username"
    template_name = "users/user_bookmarks.html"

    def get_queryset(self) -> QuerySet[Any]:
        """Users can only open their own page; other usernames give 404."""
        mine = self.request.user.username == self.kwargs["username"]
        qs = super().get_queryset()
        return qs if mine else qs.none()


user_bookmarks_view = UserBookmarksView.as_view()


class UserRedirectView(LoginRequiredMixin, RedirectView):
    """Redirect ``/users/~redirect/`` to the user's bookmarks page."""

    permanent = False

    def get_redirect_url(self, *args, **kwargs):
        """URL of the logged-in user's bookmarks page."""
        return reverse("users:bookmarks", kwargs={"username": self.request.user.username})


user_redirect_view = UserRedirectView.as_view()


class UserNotificationsView(LoginRequiredMixin, UpdateView):
    """Notification preferences (events and channels) of the logged-in user."""

    model = User
    form_class = UserNotificationsForm
    template_name = "users/user_notifications.html"

    def get_object(self):
        """Always edit the logged-in user."""
        return self.request.user

    def get_success_url(self):
        """Flash a confirmation and stay on the notifications page."""
        messages.success(self.request, "Notification preferences updated.")
        return reverse("users:notifications")


user_notifications_view = UserNotificationsView.as_view()


class UserTokensView(LoginRequiredMixin, TemplateView):
    """Self-service personal API token management page (``/users/tokens/``)."""

    template_name = "users/user_tokens.html"

    def _build_context(
        self, *, created_token: str | None = None, created_token_name: str | None = None
    ) -> dict[str, Any]:
        user = self.request.user
        is_admin = bool(user.is_staff or user.is_superuser)
        tokens = list(APIToken.objects.filter(user=user).order_by("-created_at"))
        available_scopes = [
            (APIToken.SCOPE_READ, "Read (GET/HEAD/OPTIONS endpoints)"),
            (APIToken.SCOPE_WRITE, "Write (create, update, run plugins & cases)"),
        ]
        if is_admin:
            available_scopes.append((APIToken.SCOPE_ADMIN, "Admin (staff & privileged endpoints)"))
        return {
            "tokens": tokens,
            "available_scopes": available_scopes,
            "is_admin_user": is_admin,
            "created_token": created_token,
            "created_token_name": created_token_name,
        }

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        ctx = super().get_context_data(**kwargs)
        ctx.update(self._build_context())
        return ctx

    def post(self, request, *args, **kwargs):
        action = (request.POST.get("action") or "create").strip()

        if action == "revoke":
            token_id = request.POST.get("token_id")
            token = APIToken.objects.filter(pk=token_id, user=request.user).first()
            if not token:
                messages.error(request, "API token not found.")
            else:
                token_name = token.name
                token.delete()
                messages.success(request, f"API token '{token_name}' revoked.")
            return redirect("users:tokens")

        name = (request.POST.get("name") or "").strip()
        if not name:
            messages.error(request, "Token name cannot be empty.")
            return redirect("users:tokens")

        requested_scopes = list(dict.fromkeys(request.POST.getlist("scopes")))
        invalid_scopes = [s for s in requested_scopes if s not in APIToken.VALID_SCOPES]
        if invalid_scopes:
            messages.error(request, f"Invalid scope(s): {', '.join(invalid_scopes)}.")
            return redirect("users:tokens")

        if APIToken.SCOPE_ADMIN in requested_scopes and not (request.user.is_staff or request.user.is_superuser):
            messages.error(request, "Only staff/admin users can create tokens with the 'admin' scope.")
            return redirect("users:tokens")

        expires_at = None
        expires_days_raw = (request.POST.get("expires_days") or "").strip()
        if expires_days_raw and expires_days_raw != "never":
            try:
                days = int(expires_days_raw)
                if days < 1 or days > 3650:
                    raise ValueError
            except ValueError:
                messages.error(request, "Invalid expiration duration.")
                return redirect("users:tokens")
            expires_at = timezone.now() + timedelta(days=days)

        token_instance, raw_token = APIToken.generate_token(
            user=request.user,
            name=name,
            scopes=requested_scopes,
            expires_at=expires_at,
        )
        ctx = self.get_context_data(**kwargs)
        ctx.update(self._build_context(created_token=raw_token, created_token_name=token_instance.name))
        return self.render_to_response(ctx)


user_tokens_view = UserTokensView.as_view()

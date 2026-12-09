import hashlib
import secrets

from django.conf import settings
from django.contrib.auth.models import AbstractUser
from django.db import models
from django.db.models import CharField
from django.urls import reverse
from django.utils.translation import gettext_lazy as _


class User(AbstractUser):
    """Orochi user: display name plus notification preferences (events and channels)."""

    name = CharField(_("Name of User"), blank=True, max_length=255)

    # Notification Settings
    enable_notifications = models.BooleanField(default=True)
    notify_via_email = models.BooleanField(default=False)
    notify_via_webhook = models.BooleanField(default=False)
    notify_via_slack = models.BooleanField(default=False)

    notify_on_dump_completion = models.BooleanField(default=True)
    notify_on_task_completion = models.BooleanField(default=True)

    # Non-interactive account for automations (SOAR, SIEM, scripts): no password, sees only what is shared with it
    is_service_account = models.BooleanField(default=False, db_default=False)

    def get_absolute_url(self):
        """URL of the user's bookmarks page."""
        return reverse("users:bookmarks", kwargs={"username": self.username})


class APIToken(models.Model):
    """Personal API token: only the SHA-256 hash and an 8 character prefix are stored."""

    SCOPE_READ = "read"
    SCOPE_WRITE = "write"
    SCOPE_ADMIN = "admin"
    VALID_SCOPES = (SCOPE_READ, SCOPE_WRITE, SCOPE_ADMIN)

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="api_tokens",
    )
    name = models.CharField(max_length=100)
    token_prefix = models.CharField(max_length=8)  # for safe UI display (e.g. oro_abc1)
    hashed_token = models.CharField(max_length=128, unique=True)  # SHA-256 hash of token
    scopes = models.JSONField(default=list, blank=True)  # empty list = full access (backward compatible)
    expires_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    last_used_ip = models.GenericIPAddressField(null=True, blank=True)
    is_active = models.BooleanField(default=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name = _("API Token")
        verbose_name_plural = _("API Tokens")

    def __str__(self):
        try:
            owner = self.user.username if self.user_id else "unknown"
        except User.DoesNotExist:
            owner = f"user #{self.user_id}"
        return f"{owner} - {self.name} ({self.token_prefix}...)"

    @property
    def is_expired(self) -> bool:
        from django.utils import timezone

        return bool(self.expires_at and self.expires_at <= timezone.now())

    def allows_method(self, http_method: str) -> bool:
        """Return True if token scopes allow ``http_method``. Empty scopes = full access."""
        if not self.scopes:
            return True
        if self.SCOPE_ADMIN in self.scopes or self.SCOPE_WRITE in self.scopes:
            return True
        return http_method.upper() in ("GET", "HEAD", "OPTIONS")

    def allows_admin(self) -> bool:
        """Return True if the token may call superuser-only endpoints. Empty scopes = full access."""
        return not self.scopes or self.SCOPE_ADMIN in self.scopes

    @classmethod
    def generate_token(
        cls, user, name: str, scopes: list[str] | None = None, expires_at=None
    ) -> tuple["APIToken", str]:
        """Create a token for ``user`` and return ``(instance, raw_token)``; the raw value is shown only once."""
        raw_token = f"oro_{secrets.token_urlsafe(32)}"
        prefix = raw_token[:8]
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        clean_scopes = [s for s in (scopes or []) if s in cls.VALID_SCOPES]
        instance = cls.objects.create(
            user=user,
            name=name,
            token_prefix=prefix,
            hashed_token=token_hash,
            scopes=clean_scopes,
            expires_at=expires_at,
        )
        return instance, raw_token

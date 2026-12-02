from django.conf import settings
from django.contrib.auth import authenticate, get_user_model, update_session_auth_hash
from django.contrib.auth import login as django_login
from django.contrib.auth import logout as django_logout
from django.contrib.auth.forms import (
    PasswordChangeForm,
    PasswordResetForm,
    SetPasswordForm,
)
from django.contrib.auth.tokens import default_token_generator
from ninja import Router, Status
from ninja.security import django_auth

from orochi.api.models import (
    APITokenCreatedOut,
    APITokenCreateIn,
    APITokenOut,
    ChangePasswordIn,
    ErrorsOut,
    LoginIn,
    RequestPasswordResetIn,
    SetPasswordIn,
    SuccessResponse,
    UserOutSchema,
)
from orochi.api.security import dual_auth
from orochi.users.models import APIToken

router = Router()


def _scope_level(scopes: list[str] | None) -> int:
    """Privilege rank of a token's scopes: read (1) < write (2) < admin or unrestricted (3)."""
    if not scopes or APIToken.SCOPE_ADMIN in scopes:
        return 3
    if APIToken.SCOPE_WRITE in scopes:
        return 2
    return 1


@router.post("/", response={200: UserOutSchema, 403: None}, auth=None)
def login(request, data: LoginIn):
    # Authenticate against all configured backends (ModelBackend, LDAP, AllAuth)
    """Open a session with username and password; 403 for wrong credentials or inactive users."""
    user = authenticate(request, username=data.username, password=data.password)
    if user is not None and user.is_active:
        django_login(request, user)
        return user
    return Status(403, None)


@router.delete("/", response={204: None}, auth=django_auth)
def logout(request):
    """Close the current session."""
    django_logout(request)
    return Status(204, None)


@router.get("/tokens/", response={200: list[APITokenOut]}, auth=dual_auth)
def list_tokens(request):
    """List all active API tokens for the currently authenticated user."""
    return APIToken.objects.filter(user=request.user, is_active=True).order_by("-created_at")


@router.post("/tokens/", response={201: APITokenCreatedOut, 400: ErrorsOut}, auth=dual_auth)
def create_token(request, data: APITokenCreateIn):
    """Generate a new personal API Bearer token for the user.

    The raw token is returned once and cannot be retrieved again.
    """
    from django.utils import timezone

    name = (data.name or "").strip()
    if not name:
        return Status(400, {"errors": "Token name cannot be empty."})

    requested_scopes = list(dict.fromkeys(data.scopes or []))
    invalid_scopes = [s for s in requested_scopes if s not in APIToken.VALID_SCOPES]
    if invalid_scopes:
        return Status(
            400,
            {
                "errors": f"Invalid scope(s): {', '.join(invalid_scopes)}. Valid scopes: {', '.join(sorted(APIToken.VALID_SCOPES))}."
            },
        )
    if APIToken.SCOPE_ADMIN in requested_scopes and not (request.user.is_staff or request.user.is_superuser):
        return Status(400, {"errors": "Only staff/admin users can create tokens with the 'admin' scope."})

    expires_at = data.expires_at
    if expires_at is not None:
        if timezone.is_naive(expires_at):
            expires_at = timezone.make_aware(expires_at, timezone.get_current_timezone())
        if expires_at <= timezone.now():
            return Status(400, {"errors": "Expiration date must be in the future."})

    # A token minted with a Bearer token can't be broader or longer-lived than the token used to create it
    caller_token = getattr(request, "api_token", None)
    if caller_token is not None:
        if _scope_level(requested_scopes) > _scope_level(caller_token.scopes):
            return Status(400, {"errors": "A new token cannot have broader scopes than the token used to create it."})
        if caller_token.expires_at is not None:
            if expires_at is None:
                expires_at = caller_token.expires_at
            elif expires_at > caller_token.expires_at:
                return Status(400, {"errors": "A new token cannot expire after the token used to create it."})

    token_instance, raw_token = APIToken.generate_token(
        user=request.user,
        name=name,
        scopes=requested_scopes,
        expires_at=expires_at,
    )
    return Status(
        201,
        {
            "id": token_instance.pk,
            "name": token_instance.name,
            "token_prefix": token_instance.token_prefix,
            "scopes": token_instance.scopes,
            "expires_at": token_instance.expires_at,
            "created_at": token_instance.created_at,
            "last_used_at": token_instance.last_used_at,
            "is_active": token_instance.is_active,
            "token": raw_token,
        },
    )


@router.delete("/tokens/{int:token_id}/", response={200: SuccessResponse, 404: ErrorsOut}, auth=dual_auth)
def revoke_token(request, token_id: int):
    """Revoke and delete an API token belonging to the current user."""
    token = APIToken.objects.filter(pk=token_id, user=request.user).first()
    if not token:
        return Status(404, {"errors": "Token not found"})
    token.delete()
    return Status(200, {"message": "Token revoked successfully"})


@router.post("/request_password_reset", response={204: None}, auth=None)
def request_password_reset(request, data: RequestPasswordResetIn):
    """Send the password reset email when the address belongs to a user (always answers the same way)."""
    form = PasswordResetForm(data.dict())
    if form.is_valid():
        extra = {"timeout_days": max(1, settings.PASSWORD_RESET_TIMEOUT // 86400)}
        if hasattr(settings, "FRONTEND_URL"):
            extra["frontend_url"] = settings.FRONTEND_URL
        # Django's default template links to ``password_reset_confirm``, which this project does not route
        # (allauth owns the web flow): send the username and token that /reset_password expects instead.
        form.save(
            request=request,
            email_template_name="registration/api_password_reset_email.txt",
            extra_email_context=extra,
        )
    return Status(204, None)


@router.post(
    "/reset_password",
    response={200: UserOutSchema, 403: ErrorsOut, 422: None},
    auth=None,
)
def reset_password(request, data: SetPasswordIn):
    """Set a new password with a reset token and log the user in; 403 on form errors, 422 for unknown user or bad token."""
    user_field = get_user_model().USERNAME_FIELD
    user_data = {user_field: getattr(data, user_field)}
    user = get_user_model().objects.filter(**user_data)

    if user.exists():
        user = user.get()
        if default_token_generator.check_token(user, data.token):
            form = SetPasswordForm(user, data.dict())
            if form.is_valid():
                form.save()
                backend = getattr(user, "backend", settings.AUTHENTICATION_BACKENDS[0])
                django_login(request, user, backend=backend)
                return user
            return Status(403, {"errors": dict(form.errors)})
    return Status(422, None)


@router.post("/change_password", response={200: None, 403: ErrorsOut}, auth=dual_auth)
def change_password(request, data: ChangePasswordIn):
    """Change the password of the logged-in user and keep the session valid."""
    form = PasswordChangeForm(request.user, data.dict())
    if form.is_valid():
        form.save()
        update_session_auth_hash(request, request.user)
        return 200
    return Status(403, {"errors": {k: [str(msg) for msg in v] for k, v in form.errors.items()}})

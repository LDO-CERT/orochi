from datetime import datetime

from django.contrib import messages
from django.core import management
from ninja import Router, Schema, Status

from orochi.api.models import ErrorsOut, SuccessResponse
from orochi.api.security import dual_auth_superuser

router = Router()


@router.get(
    "/rules/update",
    auth=dual_auth_superuser,
    response={200: SuccessResponse, 400: ErrorsOut},
    url_name="update_rules",
)
def update_rules(request):
    """Update rules.

    This endpoint triggers the synchronization of rules using a management command.
    It returns a success message if the synchronization is successful, or an error message if it fails.

    Args:
        request: The request object.

    Returns:
        Tuple[int, dict]: A tuple containing the status code and a dictionary with a message.
            Returns 200 and a success message if the synchronization is successful.
            Returns 400 and an error message if the synchronization fails.

    Raises:
        Exception: If an error occurs during rule synchronization.
    """
    try:
        management.call_command("rules_sync", verbosity=0)
        messages.add_message(request, messages.INFO, "Sync Rules started")
        return Status(200, {"message": "Sync Rules started"})
    except Exception as e:
        messages.add_message(request, messages.ERROR, f"Sync Rules failed: {e}")
        return Status(400, {"errors": "Error syncing rules"})


@router.get(
    "/rules/generate",
    auth=dual_auth_superuser,
    response={200: SuccessResponse, 400: ErrorsOut},
    url_name="generate_default_rule",
)
def generate_default_rule(request):
    """Generate a default rule.

    This endpoint triggers the generation of a default rule using a management command.
    It returns a success message if the rule creation is successful, or an error message if it fails.

    Args:
        request: The request object.

    Returns:
        Tuple[int, dict]: A tuple containing the status code and a dictionary with a message.
            Returns 200 and a success message if the rule creation is successful.
            Returns 400 and an error message if the rule creation fails.

    Raises:
        Exception: If an error occurs during rule generation.
    """
    try:
        management.call_command("generate_default_rule", verbosity=0)
        messages.add_message(request, messages.INFO, "Default Rule created")
        return Status(200, {"message": "Default Rule created"})
    except Exception as e:
        messages.add_message(request, messages.ERROR, f"Generate Default Rule failed: {e}")
        return Status(400, {"errors": "Error generating default rule"})


@router.get(
    "/plugins/update",
    auth=dual_auth_superuser,
    response={200: SuccessResponse, 400: ErrorsOut},
    url_name="update_plugins",
)
def update_plugins(request):
    """Update plugins for the application.

    This endpoint triggers a plugin synchronization process and returns a JSON status message.

    Args:
        request: The incoming HTTP request.

    Returns:
        Status: HTTP 200 with a success message if the synchronization is started.

    Raises:
        Exception: If an error occurs during plugin synchronization.
    """

    management.call_command("plugins_sync", verbosity=0)
    messages.add_message(request, messages.INFO, "Sync Plugin started")
    return Status(200, {"message": "Sync Plugin started"})


@router.get(
    "/symbols/update",
    auth=dual_auth_superuser,
    response={200: SuccessResponse, 400: ErrorsOut},
    url_name="update_symbols",
)
def update_symbols(request):
    """Update symbols for the application.

    This endpoint triggers a symbol synchronization process and returns a JSON status message.

    Args:
        request: The incoming HTTP request.

    Returns:
        Status: HTTP 200 with a success message if the synchronization is started.

    Raises:
        Exception: If an error occurs during symbol synchronization.
    """

    management.call_command("symbols_sync", verbosity=0)
    messages.add_message(request, messages.INFO, "Sync Symbols started")
    return Status(200, {"message": "Sync Symbols started"})


@router.get(
    "/settings",
    auth=dual_auth_superuser,
    response={200: dict, 400: ErrorsOut},
    url_name="admin_unified_settings",
)
def get_unified_settings(request):
    """Return consolidated runtime settings and configured external services (Issues #256 / #1576)."""
    from orochi.website.settings_registry import export_unified_settings

    return Status(200, export_unified_settings())


class ServiceAccountIn(Schema):
    """New service account: name, cases it may read, token scopes and optional expiry."""

    username: str
    cases: list[int] = []
    scopes: list[str] = ["read"]
    expires_at: datetime | None = None


class ServiceAccountOut(Schema):
    """Created service account and its token, shown only once."""

    username: str
    role: str
    cases: list[int]
    token: str


@router.post(
    "/service-accounts",
    auth=dual_auth_superuser,
    response={201: ServiceAccountOut, 400: ErrorsOut},
    url_name="create_service_account",
)
def create_service_account_api(request, payload: ServiceAccountIn):
    """Create a service account (no password) limited to the dumps of the given cases (G3)."""
    from orochi.users.service_accounts import ServiceAccountError, create_service_account
    from orochi.website.models import Case
    from orochi.website.roles import get_user_role

    cases = list(Case.objects.filter(pk__in=payload.cases))
    if missing := set(payload.cases) - {c.pk for c in cases}:
        return Status(400, {"errors": f"Unknown case id(s): {sorted(missing)}"})
    try:
        user, raw = create_service_account(
            payload.username, actor=request.user, cases=cases, scopes=payload.scopes, expires_at=payload.expires_at
        )
    except ServiceAccountError as exc:
        return Status(400, {"errors": str(exc)})
    return Status(
        201, {"username": user.username, "role": get_user_role(user), "cases": [c.pk for c in cases], "token": raw}
    )

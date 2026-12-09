"""Service accounts: non-interactive users for automations, limited to the cases shared with them (G3).

A personal token sees every dump its owner sees. A service account is a separate user with no password: it sees
only the dumps of the cases it collaborates on, so a SOAR or SIEM integration gets exactly that scope.
"""

from __future__ import annotations

from collections.abc import Iterable

from django.core.exceptions import ValidationError
from django.db import transaction

from orochi.users.models import APIToken, User
from orochi.website.roles import ROLE_ANALYST, ROLE_READONLY, set_user_role


class ServiceAccountError(ValueError):
    pass


@transaction.atomic
def create_service_account(
    username: str,
    *,
    actor,
    cases: Iterable = (),
    scopes: list[str] | None = None,
    expires_at=None,
) -> tuple[User, str]:
    """Create a service account collaborating on ``cases`` and return it with its first token (shown once).

    ``read``-only scopes give the ReadOnly role, anything else Analyst. The ``admin`` scope is refused: a service
    account is never a platform administrator.
    """
    from orochi.website.case_sharing import share_case_dumps_with_collaborators

    username = (username or "").strip()
    if not username:
        raise ServiceAccountError("Service account name cannot be empty.")
    try:
        # Same rule as interactive users: names end up in URLs such as /users/<username>/plugins/
        User.username_validator(username)
    except ValidationError as exc:
        raise ServiceAccountError(" ".join(exc.messages)) from exc
    if User.objects.filter(username=username).exists():
        raise ServiceAccountError(f"User '{username}' already exists.")
    scopes = list(dict.fromkeys(scopes or [APIToken.SCOPE_READ]))
    if APIToken.SCOPE_ADMIN in scopes:
        raise ServiceAccountError("Service accounts cannot hold the 'admin' scope.")
    if invalid := [s for s in scopes if s not in APIToken.VALID_SCOPES]:
        raise ServiceAccountError(f"Invalid scope(s): {', '.join(invalid)}.")

    user = User(username=username, name=f"Service account ({username})", is_service_account=True)
    user.set_unusable_password()
    user.save()
    set_user_role(user, ROLE_READONLY if scopes == [APIToken.SCOPE_READ] else ROLE_ANALYST)

    for case in cases:
        case.collaborators.add(user)
        share_case_dumps_with_collaborators(case, actor)

    _token, raw = APIToken.generate_token(user, name=f"{username} service token", scopes=scopes, expires_at=expires_at)
    return user, raw

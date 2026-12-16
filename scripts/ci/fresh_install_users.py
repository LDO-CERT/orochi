"""Create the users of the fresh-install gate; run it with ``manage.py shell`` after ``plugins_sync``.

Prints one ``<ROLE>_TOKEN=...`` line per user.
"""

import secrets

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group

from orochi.users.models import APIToken
from orochi.website.models import UserPlugin
from orochi.website.roles import ensure_default_groups

ensure_default_groups()
User = get_user_model()
for username, role in (("gate-analyst", "Analyst"), ("gate-readonly", "ReadOnly"), ("gate-outsider", "Analyst")):
    user = User.objects.create_user(username, f"{username}@example.invalid", secrets.token_urlsafe(24))
    assert not user.is_superuser and not user.is_staff
    user.groups.add(Group.objects.get(name=role))
    _, raw = APIToken.generate_token(user, "release-gate")
    print(f"{username.split('-')[1].upper()}_TOKEN={raw}")

# Run right after the upload, like the plugins a user marks as automatic
updated = UserPlugin.objects.filter(user__username="gate-analyst", plugin__name="linux.pslist.PsList").update(
    automatic=True
)
assert updated == 1, "plugins_sync did not create linux.pslist.PsList for the new user"

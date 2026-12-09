from django.core.management.base import BaseCommand, CommandError

from orochi.users.models import User
from orochi.users.service_accounts import ServiceAccountError, create_service_account
from orochi.website.models import Case


class Command(BaseCommand):
    help = "Create a service account limited to the given cases and print its API token once (G3)."

    def add_arguments(self, parser):
        parser.add_argument("username")
        parser.add_argument("--case", type=int, action="append", default=[], help="Case id (repeatable).")
        parser.add_argument("--scope", action="append", choices=["read", "write"], help="Token scope (repeatable).")
        parser.add_argument("--actor", help="Superuser granting the case dumps (default: first superuser).")

    def handle(self, *args, **opts):
        actor = (
            User.objects.filter(username=opts["actor"], is_superuser=True).first()
            if opts["actor"]
            else User.objects.filter(is_superuser=True).order_by("pk").first()
        )
        if actor is None:
            raise CommandError("A superuser is needed to share case dumps with the service account.")
        cases = list(Case.objects.filter(pk__in=opts["case"]))
        if missing := set(opts["case"]) - {c.pk for c in cases}:
            raise CommandError(f"Unknown case id(s): {sorted(missing)}")
        try:
            user, raw = create_service_account(opts["username"], actor=actor, cases=cases, scopes=opts["scope"])
        except ServiceAccountError as exc:
            raise CommandError(str(exc)) from exc
        self.stdout.write(f"Service account {user.username} created on {len(cases)} case(s).")
        self.stdout.write(f"Token (shown once): {raw}")

"""Compute the missing diffs between consecutive completed dumps of each host (audit B4)."""

from django.core.management.base import BaseCommand

from orochi.website.hosts import backfill_host
from orochi.website.models import Host


class Command(BaseCommand):
    help = "Compute the missing temporal diffs between consecutive completed dumps of each host."

    def add_arguments(self, parser):
        parser.add_argument("--host", help="Only the host with this name.")

    def handle(self, *args, **options):
        hosts = Host.objects.all().order_by("name")
        if options.get("host"):
            hosts = hosts.filter(name=options["host"])
        total = 0
        for host in hosts:
            added = backfill_host(host)
            total += added
            if added:
                self.stdout.write(f"{host.name}: {added} diff(s) added")
        self.stdout.write(self.style.SUCCESS(f"{total} diff(s) added"))

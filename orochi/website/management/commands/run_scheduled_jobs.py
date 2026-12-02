"""Management command to run due periodic maintenance jobs (C1).

Usage:
    python manage.py run_scheduled_jobs
    python manage.py run_scheduled_jobs --force recycle_bin
    python manage.py run_scheduled_jobs --loop --interval 300
"""

import time

from django.core.management.base import BaseCommand, CommandError

from orochi.website.operations import PERIODIC_JOBS, run_due_periodic_jobs, run_periodic_job


class Command(BaseCommand):
    help = "Run due Orochi periodic maintenance jobs (with Redis locks against duplicate replica execution)."

    def add_arguments(self, parser):
        parser.add_argument(
            "--force",
            choices=sorted(PERIODIC_JOBS.keys()),
            help="Force immediate execution of a specific periodic job.",
        )
        parser.add_argument(
            "--loop",
            action="store_true",
            help="Keep running in a loop checking due jobs every --interval seconds.",
        )
        parser.add_argument(
            "--interval",
            type=int,
            default=300,
            help="Polling interval in seconds when --loop is set (default: 300).",
        )

    def handle(self, *args, **options):
        force_job = options.get("force")
        if force_job:
            res = run_periodic_job(force_job, force=True)
            if res["status"] == "error":
                raise CommandError(f"Job {force_job} failed: {res.get('error')}")
            self.stdout.write(self.style.SUCCESS(f"{force_job}: {res['status']}"))
            return

        if options.get("loop"):
            interval = max(10, int(options.get("interval") or 300))
            self.stdout.write(f"Starting periodic job loop (interval={interval}s)...")
            while True:
                results = run_due_periodic_jobs()
                for res in results:
                    self.stdout.write(f"  {res['job']}: {res['status']}")
                time.sleep(interval)
        else:
            results = run_due_periodic_jobs()
            for res in results:
                self.stdout.write(f"{res['job']}: {res['status']}")

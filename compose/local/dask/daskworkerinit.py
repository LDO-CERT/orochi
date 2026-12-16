# sourcery skip: use-fstring-for-formatting
import logging
import os
import sys

import django

logger_one = logging.getLogger("distributed.preloading")
logger_one.setLevel(logging.ERROR)
logger_two = logging.getLogger("distributed.utils")
logger_two.setLevel(logging.ERROR)
logger_three = logging.getLogger("distributed.utils_perf")
logger_three.setLevel(logging.ERROR)

os.environ["DATABASE_URL"] = f"postgres://{os.environ['POSTGRES_USER']}:{os.environ['POSTGRES_PASSWORD']}@{os.environ['POSTGRES_HOST']}:{os.environ['POSTGRES_PORT']}/{os.environ['POSTGRES_DB']}"

sys.path.insert(0, "/app/orochi")
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings.production")
django.setup()


async def dask_setup(server):
    """Called by Dask for the scheduler and for each worker that preloads this file."""
    from distributed import Scheduler

    if isinstance(server, Scheduler):
        from orochi.backends.dask_queue import install

        await install(server)

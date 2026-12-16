"""Volatility's index of the local symbol files (``identifier.cache``), built in a separate process (#1687).

Indexing parses every symbol file: minutes for a full Windows set. Inside a Dask worker that meant missed heartbeats,
a restart that lost both the index and the running analyses, and memory the worker never gave back. Here one process
at a time does it, it saves its progress, and whoever comes later only waits for it.

This file is also the script of that process: it must not import Django or Orochi.
"""

from __future__ import annotations

import contextlib
import fcntl
import glob
import json
import logging
import os
import sqlite3
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

import volatility3.symbols
from volatility3.framework import constants
from volatility3.framework.symbols import intermed

logger = logging.getLogger(__name__)

# Files saved at a time: an interrupted build resumes from here
COMMIT_EVERY = 20

# Files a complete build could not index: not worth another attempt until they change
_unreadable: dict[str, float] = {}


def _index_path() -> Path:
    return Path(constants.CACHE_PATH, constants.IDENTIFIERS_FILENAME)


def _file_of(location: str) -> str | None:
    """Path of a ``file:`` symbol location, or of the archive of a ``jar:`` one."""
    parsed = urllib.parse.urlparse(location)
    if parsed.scheme == "jar":
        parsed = urllib.parse.urlparse(parsed.path.split("!")[0])
    return urllib.request.url2pathname(parsed.path) if parsed.scheme == "file" else None


def pending_symbols() -> dict[str, float]:
    """Symbol files missing from the index or changed after they were indexed, with their modification time."""
    indexed: dict[str, float] = {}
    if _index_path().exists():
        with contextlib.suppress(sqlite3.Error), contextlib.closing(sqlite3.connect(_index_path())) as database:
            indexed = {
                location: float(cached or 0)
                for location, cached in database.execute(
                    "SELECT location, strftime('%s', cached) FROM cache WHERE local = 1"
                )
            }
    pending = {}
    for location in intermed.IntermediateSymbolTable.file_symbol_url(""):
        path = _file_of(location)
        try:
            modified = os.stat(path).st_mtime if path else 0.0
        except OSError:
            continue
        if location not in indexed or modified > indexed[location]:
            pending[location] = modified
    return pending


def ensure_symbol_index() -> bool:
    """Bring the index up to date; False when the build failed (Volatility then indexes by itself)."""
    pending = pending_symbols()
    if not pending or pending.items() <= _unreadable.items():
        return True
    logger.info("Indexing %d symbol files", len(pending))
    paths = {"cache": constants.CACHE_PATH, "symbols": [str(path) for path in volatility3.symbols.__path__]}
    # -P: the folder of this script must not shadow other modules
    build = subprocess.run(
        [sys.executable, "-P", os.path.abspath(__file__), json.dumps(paths)],
        capture_output=True,
        text=True,
        check=False,
    )
    if build.returncode:
        logger.error("Symbol index build failed (exit %s): %s", build.returncode, build.stderr[-2000:])
        return False
    _unreadable.clear()
    _unreadable.update(pending_symbols())
    if _unreadable:
        logger.warning("%d symbol files cannot be indexed, e.g. %s", len(_unreadable), next(iter(_unreadable)))
    return True


def clear_downloads() -> None:
    """Forget the remote files cached by Volatility, such as the remote symbol list, but keep the index.

    ``framework.clear_cache`` deletes the index as well, and every worker had to build it again.
    """
    for name in glob.glob(os.path.join(glob.escape(constants.CACHE_PATH), "data_*.cache")):
        with contextlib.suppress(OSError):
            os.unlink(name)


def _build() -> None:
    """Index the pending files; runs in its own process, one at a time for each cache folder."""
    from volatility3.framework.automagic import symbol_cache

    os.makedirs(constants.CACHE_PATH, exist_ok=True)
    with open(os.path.join(constants.CACHE_PATH, "identifier.lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        pending = pending_symbols()  # another process may have done the work while this one waited
        if not pending:
            return
        index = symbol_cache.SqliteCache(str(_index_path()))
        # Volatility ignores for days a file replaced in place: without its old row it is indexed as a new one
        index._database.executemany("DELETE FROM cache WHERE location = ?", [(location,) for location in pending])
        index._database.commit()
        done = 0

        def save(*_args):
            nonlocal done
            done += 1
            if done % COMMIT_EVERY == 0:
                index._database.commit()

        index.update(save)


if __name__ == "__main__":
    _paths = json.loads(sys.argv[1])
    constants.CACHE_PATH = _paths["cache"]
    constants.OFFLINE = True
    volatility3.symbols.__path__ = _paths["symbols"]
    _build()

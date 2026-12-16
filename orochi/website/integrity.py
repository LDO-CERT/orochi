"""Evidence integrity of dumps (#1674 FR-1, FR-2).

- On receipt (:func:`record_received`) the uploaded file is hashed before anything touches it; with
  ``KEEP_ORIGINAL_UPLOAD`` (Admin › Extra settings, on by default) an archive is kept as received under
  ``MEDIA_ROOT/<index>/original/`` after the memory image is extracted.
- After extraction (:func:`record_image`) the memory image hash becomes the reference for later checks.
- :func:`verify_dump` re-hashes the image (and the kept original) and records the outcome; a mismatch
  notifies the users who can see the dump. Every check is an :class:`~orochi.website.models.IntegrityCheck`,
  exported with the case bundle as part of the custody log.
"""

from __future__ import annotations

import hashlib
import logging
import os
from pathlib import Path

logger = logging.getLogger(__name__)


class DumpIntegrityError(ValueError):
    """Raised when one or more dumps fail their required integrity verification.

    ``public_message`` is the text for API and UI responses: it names dumps and hashes, never server paths.
    """

    def __init__(self, public_message: str):
        super().__init__(public_message)
        self.public_message = public_message


def sha256_of(path: str | Path, block_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while block := fh.read(block_size):
            digest.update(block)
    return digest.hexdigest()


def keep_original_upload() -> bool:
    from orochi.website.runtime_settings import _get

    return bool(_get("KEEP_ORIGINAL_UPLOAD", True))


def record_received(dump, path: str, user_pk=None) -> str:
    """Hash the upload exactly as received and remember it on the dump."""
    from orochi.website.models import IntegrityCheck

    digest = sha256_of(path)
    dump.received_name = Path(path).name
    dump.received_size = Path(path).stat().st_size
    dump.received_sha256 = digest
    dump.save(update_fields=["received_name", "received_size", "received_sha256"])
    IntegrityCheck.objects.create(
        dump=dump, kind="received", user_id=user_pk, target=dump.received_name, actual_sha256=digest, ok=True
    )
    return digest


def record_image(dump, user_pk=None) -> None:
    """Record the hash of the extracted memory image (computed by the upload pipeline)."""
    from orochi.website.models import IntegrityCheck

    IntegrityCheck.objects.create(
        dump=dump, kind="image", user_id=user_pk, target=Path(dump.upload.name).name, actual_sha256=dump.sha256, ok=True
    )


def reuse_seconds() -> int:
    """How long a successful verification may be reused for unchanged files; 0 hashes every time."""
    from orochi.website.runtime_settings import _get

    try:
        return max(0, int(_get("INTEGRITY_REUSE_MINUTES", 60))) * 60
    except (TypeError, ValueError):
        return 3600


def _file_state(path: str | Path) -> list:
    """What changes when a file is written or replaced; ``ctime`` also reveals a ``touch`` that restores ``mtime``."""
    st = os.stat(path)
    return [str(path), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns]


def _evidence_state(dump, image: str) -> list:
    """State of the files of ``dump`` and their reference hashes: a verification holds while it does not change."""
    state = [dump.sha256, dump.received_sha256, _file_state(image)]
    if dump.original_path:
        state.append(_file_state(dump.original_path))
    return state


def _reusable_check(dump, user):
    """Record a check based on the last full verification, or ``None`` when the files must be hashed again."""
    from django.core.cache import cache

    from orochi.website.models import IntegrityCheck
    from orochi.website.storage import ensure_local_dump_path

    if not dump.sha256 or not reuse_seconds():
        return None
    try:
        known = cache.get(f"integrity-verified:{dump.pk}")
        if not known or known["state"] != _evidence_state(dump, ensure_local_dump_path(dump)):
            return None
    except Exception as exc:  # hashing again is always a correct answer
        logger.debug("No reusable verification for dump %s: %s", dump.pk, exc)
        return None
    full = IntegrityCheck.objects.filter(pk=known["check"], dump=dump, kind="verify", ok=True).first()
    if full is None or full.actual_sha256.lower() != dump.sha256.lower():
        return None
    return IntegrityCheck.objects.create(
        dump=dump,
        kind="verify",
        user=user,
        target=full.target,
        expected_sha256=dump.sha256,
        actual_sha256=full.actual_sha256,
        ok=True,
        detail=f"files unchanged since the full verification #{full.pk} of {full.checked_at.isoformat()}",
    )


def verify_dump(dump, user=None, *, reuse: bool = False):
    """Re-hash the memory image and the kept original upload; record and return the check.

    With ``reuse`` (analysis and exports) a full verification of the last ``INTEGRITY_REUSE_MINUTES`` is enough while
    the files have not been touched: a batch of plugins would otherwise read a multi-gigabyte image once per plugin.
    """
    from django.core.cache import cache

    from orochi.website.models import IntegrityCheck
    from orochi.website.storage import ensure_local_dump_path

    if reuse and (check := _reusable_check(dump, user)) is not None:
        return check

    problems, details = [], []
    state = None
    try:
        image = ensure_local_dump_path(dump)
        state = _evidence_state(dump, image)  # before hashing: a change during the read is noticed next time
        actual = sha256_of(image)
        details.append(f"image {Path(image).name}: {actual}")
        if not dump.sha256:
            problems.append("no reference SHA-256 is recorded for the memory image")
        elif actual.lower() != dump.sha256.lower():
            problems.append(f"memory image hash {actual} differs from the recorded {dump.sha256}")
    except Exception as exc:
        actual = ""
        logger.error("Memory image of dump %s not readable: %s", dump.pk, exc)
        problems.append("memory image not readable")
    if dump.original_path:
        try:
            original = sha256_of(dump.original_path)
            details.append(f"original {Path(dump.original_path).name}: {original}")
            if not dump.received_sha256:
                problems.append("no reference SHA-256 is recorded for the original upload")
            elif original.lower() != dump.received_sha256.lower():
                problems.append(f"original upload hash {original} differs from the one received {dump.received_sha256}")
        except Exception as exc:
            logger.error("Original upload of dump %s not readable: %s", dump.pk, exc)
            problems.append("original upload not readable")
    check = IntegrityCheck.objects.create(
        dump=dump,
        kind="verify",
        user=user,
        target=Path(dump.upload.name).name if dump.upload else "",
        expected_sha256=dump.sha256 or "",
        actual_sha256=actual,
        ok=not problems,
        detail="\n".join(problems or details),
    )
    if not problems and state and reuse_seconds():
        cache.set(f"integrity-verified:{dump.pk}", {"check": check.pk, "state": state}, reuse_seconds())
    if problems:
        logger.error("Integrity check failed for dump %s: %s", dump.pk, "; ".join(problems))
        try:
            from orochi.website.notifier import notify_dump_users

            notify_dump_users(dump, "INTEGRITY CHECK FAILED: " + "; ".join(problems), kind="dump")
        except Exception as exc:
            logger.warning("Could not notify users about integrity failure for dump %s: %s", dump.pk, exc)
    return check


def verify_dumps(dumps, user=None):
    """Verify each distinct dump and raise after recording all checks if any fail."""
    checks = []
    failures = []
    seen = set()
    for dump in dumps:
        if dump.pk in seen:
            continue
        seen.add(dump.pk)
        check = verify_dump(dump, user=user, reuse=True)
        checks.append(check)
        if not check.ok:
            failures.append(f"{dump.name} ({dump.index}): {check.detail or 'integrity verification failed'}")
    if failures:
        raise DumpIntegrityError("Evidence integrity verification failed: " + "; ".join(failures))
    return checks


def verify_dump_for_use(dump, user=None):
    """Verify one dump before analysis or export and raise on a failed check."""
    return verify_dumps([dump], user=user)[0]


def verify_case_dumps(case, user=None):
    """Verify every distinct dump attached to a case before exporting its evidence."""
    evidences = case.evidences.select_related("dump").filter(dump__isnull=False)
    return verify_dumps((evidence.dump for evidence in evidences), user=user)

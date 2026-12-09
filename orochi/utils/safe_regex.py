"""Bounded execution of user supplied regular expressions (Sigma ``|re``, CTF criteria, workflow filters).

Patterns written by analysts and instructors run against every row of every dump (Retro-Hunt, hunting
rules, workflows), so a catastrophic-backtracking pattern such as ``(a+)+$`` or ``(a|aa)+$`` could keep a
Dask worker busy for hours. Three layers keep the cost bounded:

1. :func:`regex_safety_error` refuses, when the pattern is saved, patterns that are too long, do not compile
   or nest unbounded quantifiers.
2. Every search runs with the ``regex`` module and a per-call ``timeout`` (``OROCHI_REGEX_TIMEOUT_MS``) on
   at most :data:`MAX_HAYSTACK_LEN` characters.
3. A pattern that times out :data:`MAX_TIMEOUTS` times in a process is disabled for the rest of the process
   (circuit breaker): later searches return ``False`` immediately, so one bad pattern costs at most a few
   timeouts per worker instead of one per row.

``google-re2`` would make the matching linear, but it has no wheel for the Python version Orochi uses.
"""

from __future__ import annotations

import logging
import re
import threading
from functools import lru_cache

import regex

logger = logging.getLogger(__name__)

MAX_PATTERN_LEN = 512
MAX_HAYSTACK_LEN = 65536
# Max product of the repeat bounds along a chain of nested quantifiers: ``(\d{1,3}\.){3}`` (3*3) is fine,
# ``(a+)+`` or ``(\w+\s)+`` (unbounded inside unbounded) backtrack catastrophically and are refused.
MAX_NESTED_REPEAT = 1000
DEFAULT_TIMEOUT_MS = 50
MAX_TIMEOUTS = 3

_REPEAT_OPS = frozenset(
    op
    for op in (
        getattr(re._constants, "MAX_REPEAT", None),
        getattr(re._constants, "MIN_REPEAT", None),
        getattr(re._constants, "POSSESSIVE_REPEAT", None),
    )
    if op is not None
)

_timeouts: dict[tuple[str, int], int] = {}
_timeouts_lock = threading.Lock()


class UnsafeRegexError(ValueError):
    """Raised by :func:`compile_safe` for a pattern refused by :func:`regex_safety_error`."""


def _child_subpatterns(av):
    """Yield every parsed sub-pattern held by a node argument (groups, branches, lookarounds, atomic groups)."""
    if isinstance(av, re._parser.SubPattern):
        yield av
    elif isinstance(av, (list, tuple)):
        for item in av:
            yield from _child_subpatterns(item)


def _has_nested_quantifier(subpattern, outer: float | None = None) -> bool:
    """Return True when the parsed regex nests quantifiers whose combined bound is unbounded or too large.

    ``outer`` is the product of the maxima of the enclosing quantifiers (``None`` outside any quantifier).
    """
    for op, av in subpattern:
        if op in _REPEAT_OPS:
            _min, maximum, body = av
            bound = float("inf") if maximum == re._constants.MAXREPEAT else float(maximum)
            if outer is not None and outer * bound > MAX_NESTED_REPEAT:
                return True
            if _has_nested_quantifier(body, bound if outer is None else outer * bound):
                return True
        elif any(_has_nested_quantifier(child, outer) for child in _child_subpatterns(av)):
            return True
    return False


def regex_safety_error(pattern: str, *, max_len: int = MAX_PATTERN_LEN) -> str | None:
    """Return why a user supplied regex is refused, or ``None`` when it may be saved and run."""
    if not pattern:
        return "The regex is empty."
    if len(pattern) > max_len:
        return f"The regex is longer than {max_len} characters."
    try:
        parsed = re._parser.parse(pattern)
    except re.error as exc:
        return f"Invalid regex: {exc}"
    if _has_nested_quantifier(parsed):
        return "The regex nests quantifiers (e.g. (a+)+) and could hang the matcher; use small bounded repeats such as {1,3}."
    return None


def _timeout_seconds() -> float:
    try:
        from django.conf import settings

        millis = float(getattr(settings, "OROCHI_REGEX_TIMEOUT_MS", DEFAULT_TIMEOUT_MS))
    except Exception:  # settings not configured (scripts, Dask bootstrap)
        millis = DEFAULT_TIMEOUT_MS
    return max(millis, 1.0) / 1000.0


@lru_cache(maxsize=512)
def _compile(pattern: str, flags: int, max_len: int) -> regex.Pattern:
    if error := regex_safety_error(pattern, max_len=max_len):
        raise UnsafeRegexError(error)
    try:
        return regex.compile(pattern, flags)
    except regex.error as exc:
        raise UnsafeRegexError(f"Invalid regex: {exc}") from exc


def compile_safe(pattern: str, flags: int = 0, *, max_len: int = MAX_PATTERN_LEN) -> regex.Pattern:
    """Compile ``pattern`` with the ``regex`` module, raising :class:`UnsafeRegexError` when it is refused.

    ``flags`` takes ``re`` or ``regex`` flags (``re.IGNORECASE`` and ``regex.IGNORECASE`` share their value).
    """
    return _compile(pattern, int(flags), max_len)


def is_disabled(pattern: str, flags: int = 0) -> bool:
    """True when ``pattern`` hit the circuit breaker in this process."""
    return _timeouts.get((pattern, int(flags)), 0) >= MAX_TIMEOUTS


def safe_search(pattern: str, text: str, flags: int = 0, *, max_len: int = MAX_PATTERN_LEN) -> bool:
    """Return whether ``pattern`` matches ``text``; refused, timed-out or disabled patterns never match."""
    key = (pattern, int(flags))
    if _timeouts.get(key, 0) >= MAX_TIMEOUTS:
        return False
    try:
        compiled = compile_safe(pattern, flags, max_len=max_len)
    except UnsafeRegexError:
        return False
    try:
        return compiled.search(text[:MAX_HAYSTACK_LEN], timeout=_timeout_seconds()) is not None
    except TimeoutError:
        with _timeouts_lock:
            count = _timeouts[key] = _timeouts.get(key, 0) + 1
        if count >= MAX_TIMEOUTS:
            logger.warning("Regex %r timed out %d times: disabled for this process.", pattern[:120], count)
        return False


def reset_circuit_breaker() -> None:
    """Forget the timeout counters (tests)."""
    with _timeouts_lock:
        _timeouts.clear()

"""A1: bounded execution of user supplied regexes (Sigma |re, CTF criteria, workflow filters)."""

import re
import time

import pytest

from orochi.utils import safe_regex
from orochi.utils.safe_regex import UnsafeRegexError, compile_safe, regex_safety_error, safe_search
from orochi.website.detection.sigma_engine import (
    SigmaRuleValidationError,
    match_sigma_rule_on_row,
    parse_and_validate_sigma_rule,
)

# Overlapping alternation: passes the static guard but backtracks exponentially with ``re``.
ALTERNATION_REDOS = r"(a|aa)+$"
HOSTILE_TEXT = "a" * 60 + "b"


@pytest.fixture(autouse=True)
def _clean_breaker(settings):
    settings.OROCHI_REGEX_TIMEOUT_MS = 20
    safe_regex.reset_circuit_breaker()
    yield
    safe_regex.reset_circuit_breaker()


@pytest.mark.parametrize(
    "pattern",
    [r"(\d{1,3}\.){3}\d{1,3}", r"([0-9a-f]{2}:){5}[0-9a-f]{2}", r"powershell.*-enc", r"^svchost\.exe$", r"\\temp\\"],
)
def test_common_patterns_are_accepted(pattern):
    assert regex_safety_error(pattern) is None
    compile_safe(pattern)


@pytest.mark.parametrize("pattern", ["", "(", r"(a+)+$", r"(\w+\s)+$", r"((ab)*)*", "a" * 600])
def test_unsafe_patterns_are_refused(pattern):
    assert regex_safety_error(pattern)
    with pytest.raises(UnsafeRegexError):
        compile_safe(pattern)
    assert safe_search(pattern, "aaaa") is False


def test_max_len_is_configurable():
    assert regex_safety_error("a" * 300) is None
    assert "256" in regex_safety_error("a" * 300, max_len=256)


def test_search_matches_and_honours_flags():
    assert safe_search(r"POWERSHELL", "c:\\powershell.exe -enc", re.IGNORECASE)
    assert not safe_search(r"POWERSHELL", "c:\\powershell.exe -enc")


def test_alternation_redos_is_cut_by_the_timeout_then_disabled():
    assert regex_safety_error(ALTERNATION_REDOS) is None  # not caught statically

    started = time.monotonic()
    for _ in range(safe_regex.MAX_TIMEOUTS):
        assert safe_search(ALTERNATION_REDOS, HOSTILE_TEXT) is False
    assert safe_regex.is_disabled(ALTERNATION_REDOS)

    # Once disabled the pattern costs nothing, even over many rows.
    for _ in range(1000):
        assert safe_search(ALTERNATION_REDOS, HOSTILE_TEXT) is False
    assert time.monotonic() - started < 5


def test_sigma_validation_refuses_unsafe_re_values():
    rule = "title: t\ndetection:\n  sel:\n    Args|re:\n      - 'ok.*'\n      - '(a+)+$'\n  condition: sel\n"
    with pytest.raises(SigmaRuleValidationError, match="nests quantifiers"):
        parse_and_validate_sigma_rule(rule)
    # Non-regex fields keep any value
    parse_and_validate_sigma_rule("title: t\ndetection:\n  sel:\n    Args|contains: '(a+)+$'\n  condition: sel\n")


def test_sigma_re_runs_bounded():
    rule = parse_and_validate_sigma_rule(
        f"title: t\ndetection:\n  sel:\n    Args|re: '{ALTERNATION_REDOS}'\n  condition: sel\n"
    )
    ok = parse_and_validate_sigma_rule("title: t\ndetection:\n  sel:\n    Args|re: '-enc [A-Z]+'\n  condition: sel\n")
    started = time.monotonic()
    for _ in range(200):
        assert match_sigma_rule_on_row(rule, {"Args": HOSTILE_TEXT}) is False
    assert time.monotonic() - started < 5
    assert match_sigma_rule_on_row(ok, {"Args": "powershell -enc AAA"})


def test_retro_hunt_refuses_unsafe_sigma_regex():
    from orochi.website.hunting import HuntValidationError, validate_hunt

    with pytest.raises(HuntValidationError):
        validate_hunt("sigma", "title: t\ndetection:\n  sel:\n    Args|re: '(\\w+\\s)+$'\n  condition: sel\n")


def test_workflow_regex_filter_is_bounded():
    from orochi.website.workflows import _row_matches

    assert _row_matches("lsass.exe", "regex", r"^lsass\.exe$")
    for _ in range(50):
        assert _row_matches(HOSTILE_TEXT, "regex", ALTERNATION_REDOS) is False


@pytest.mark.django_db
def test_ctf_admin_refuses_unsafe_criteria_regex():
    from orochi.ctf.admin import CTFObjectiveAdminForm

    form = CTFObjectiveAdminForm(data={"criteria": '{"regex": "(a+)+$"}'})
    form.is_valid()
    assert "criteria" in form.errors and "nests quantifiers" in str(form.errors["criteria"])

    form = CTFObjectiveAdminForm(data={"criteria": '{"regex": "(\\\\d{1,3}\\\\.){3}\\\\d{1,3}"}'})
    form.is_valid()
    assert "criteria" not in form.errors

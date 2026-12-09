"""TLP 2.0 / PAP classification of cases and dumps, and the guardrail on exports leaving Orochi (G4)."""

from __future__ import annotations

import logging
from collections.abc import Iterable
from typing import Any

from django.conf import settings

logger = logging.getLogger(__name__)

TLP_CLEAR = "clear"
TLP_GREEN = "green"
TLP_AMBER = "amber"
TLP_AMBER_STRICT = "amber+strict"
TLP_RED = "red"
TLP_CHOICES = (
    (TLP_CLEAR, "TLP:CLEAR"),
    (TLP_GREEN, "TLP:GREEN"),
    (TLP_AMBER, "TLP:AMBER"),
    (TLP_AMBER_STRICT, "TLP:AMBER+STRICT"),
    (TLP_RED, "TLP:RED"),
)
TLP_RANK = {value: rank for rank, (value, _label) in enumerate(TLP_CHOICES)}

PAP_CLEAR = "clear"
PAP_GREEN = "green"
PAP_AMBER = "amber"
PAP_RED = "red"
PAP_CHOICES = (
    (PAP_CLEAR, "PAP:CLEAR"),
    (PAP_GREEN, "PAP:GREEN"),
    (PAP_AMBER, "PAP:AMBER"),
    (PAP_RED, "PAP:RED"),
)
PAP_RANK = {value: rank for rank, (value, _label) in enumerate(PAP_CHOICES)}

# TheHive / Cortex numeric scale (0 white/clear, 1 green, 2 amber, 3 red). AMBER+STRICT has no own value there:
# it maps to red so the receiving side never treats it as shareable within the organisation's community.
THEHIVE_TLP = {TLP_CLEAR: 0, TLP_GREEN: 1, TLP_AMBER: 2, TLP_AMBER_STRICT: 3, TLP_RED: 3}
THEHIVE_PAP = {PAP_CLEAR: 0, PAP_GREEN: 1, PAP_AMBER: 2, PAP_RED: 3}


def default_tlp() -> str:
    value = str(getattr(settings, "OROCHI_DEFAULT_TLP", TLP_GREEN)).lower()
    return value if value in TLP_RANK else TLP_GREEN


def default_pap() -> str:
    value = str(getattr(settings, "OROCHI_DEFAULT_PAP", PAP_GREEN)).lower()
    return value if value in PAP_RANK else PAP_GREEN


def tlp_label(value: str | None) -> str:
    return dict(TLP_CHOICES).get(value or "", dict(TLP_CHOICES)[default_tlp()])


def pap_label(value: str | None) -> str:
    return dict(PAP_CHOICES).get(value or "", dict(PAP_CHOICES)[default_pap()])


def most_restrictive_tlp(values: Iterable[str | None]) -> str:
    known = [v for v in values if v in TLP_RANK]
    return max(known, key=TLP_RANK.__getitem__) if known else default_tlp()


def most_restrictive_pap(values: Iterable[str | None]) -> str:
    known = [v for v in values if v in PAP_RANK]
    return max(known, key=PAP_RANK.__getitem__) if known else default_pap()


def case_dumps(case) -> list:
    from orochi.website.case_sharing import case_dumps as linked_dumps

    return list(linked_dumps(case))


def effective_case_tlp(case, dumps: list | None = None) -> str:
    """A case is at least as restrictive as its own marking and every dump it contains."""
    dumps = case_dumps(case) if dumps is None else dumps
    return most_restrictive_tlp([case.tlp, *(d.tlp for d in dumps)])


def effective_case_pap(case, dumps: list | None = None) -> str:
    dumps = case_dumps(case) if dumps is None else dumps
    return most_restrictive_pap([case.pap, *(d.pap for d in dumps)])


def misp_tags(tlp: str, pap: str) -> list[str]:
    """MISP taxonomy tags (``tlp:amber+strict``, ``PAP:AMBER``)."""
    return [f"tlp:{tlp}", f"PAP:{pap.upper()}"]


# Widest MISP event distribution each TLP allows (0 organisation, 1 community, 2 connected, 3 all)
TLP_MAX_MISP_DISTRIBUTION = {TLP_CLEAR: 3, TLP_GREEN: 1, TLP_AMBER: 0, TLP_AMBER_STRICT: 0, TLP_RED: 0}


def misp_distribution(tlp: str | None) -> int:
    """Distribution of a MISP event: ``MISP_EVENT_DISTRIBUTION`` (default 0, your organisation only), never
    wider than the data's TLP allows (AMBER and RED stay in the organisation, GREEN at most in the community)."""
    from orochi.website.settings_registry import get_runtime_setting

    try:
        configured = int(get_runtime_setting("MISP_EVENT_DISTRIBUTION", 0))
    except (TypeError, ValueError):
        configured = 0
    configured = min(max(configured, 0), 3)
    return min(configured, TLP_MAX_MISP_DISTRIBUTION.get(tlp or "", 0))


class TLPExportBlocked(ValueError):
    """An export to a system outside Orochi is not allowed for the data's TLP marking."""


def blocked_external_levels() -> set[str]:
    configured = getattr(settings, "OROCHI_TLP_BLOCK_EXTERNAL", [TLP_RED, TLP_AMBER_STRICT])
    return {str(v).lower() for v in configured}


def guard_external_export(tlp: str, destination: str, *, user=None, target: str = "", **details: Any) -> None:
    """Refuse an export leaving Orochi when the marking forbids it, and audit the decision.

    External destinations are MISP, TheHive, Cortex, sandboxes, SIEM and remote LLMs. Downloads by the analyst
    (reports, bundles, STIX files) are marked but not blocked: the person downloading is inside the audience.
    """
    from orochi.website.audit import record_semantic_audit

    blocked = tlp in blocked_external_levels()
    try:
        record_semantic_audit(
            user,
            "tlp_export_blocked" if blocked else "tlp_export",
            target,
            {"destination": destination, "tlp": tlp, **details},
            # Allowed exports stay in the local audit trail; refusals also reach the SIEM
            forward=blocked,
        )
    except Exception as exc:  # auditing must not hide the decision itself
        logger.warning("TLP export audit for %s not recorded: %s", target, exc)
    if blocked:
        raise TLPExportBlocked(f"{tlp_label(tlp)} data cannot be sent to {destination}.")


def stix_marking(tlp: str) -> dict[str, Any]:
    """The standard STIX 2.1 TLP marking definition for a level (AMBER+STRICT has none: AMBER is the closest)."""
    import json

    import stix2

    marking = {
        TLP_CLEAR: stix2.TLP_WHITE,
        TLP_GREEN: stix2.TLP_GREEN,
        TLP_AMBER: stix2.TLP_AMBER,
        TLP_AMBER_STRICT: stix2.TLP_AMBER,
        TLP_RED: stix2.TLP_RED,
    }.get(tlp, stix2.TLP_AMBER)
    return json.loads(marking.serialize())


def apply_stix_marking(bundle: dict[str, Any], tlp: str) -> dict[str, Any]:
    """Mark every object of a STIX bundle with the TLP marking definition, which is added to the bundle."""
    marking = stix_marking(tlp)
    objects = [o for o in bundle.get("objects", []) if o.get("type") != "marking-definition"]
    for obj in objects:
        obj["object_marking_refs"] = [marking["id"]]
        if tlp == TLP_AMBER_STRICT and obj.get("type") in {"indicator", "report", "note"}:
            obj["labels"] = sorted({*obj.get("labels", []), "tlp:amber+strict"})
    bundle["objects"] = [marking, *objects]
    return bundle

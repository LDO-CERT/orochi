"""Stable identity of a triage finding across re-evaluations (R1/U2)."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def finding_fingerprint(rule_id: str, entity: str | None, raw_data: Any) -> str:
    """SHA-256 of ``(rule_id, entity, canonical raw_data)``.

    The same detection on the same row gives the same fingerprint at every evaluation, so a finding keeps its
    primary key, disposition and case link when triage runs again. Keep in sync with migration 0100.
    """
    payload = json.dumps([rule_id or "", entity or "", raw_data], sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()

"""Unified streaming matchers for DetectionRule (Text via pg_trgm, YARA-X, Sigma, Suppression)."""

from __future__ import annotations

import fnmatch
import hashlib
import json
from typing import Any

from django.utils import timezone

from orochi.website.models import DetectionRule, Result, Value


def row_hash(row: Any) -> str:
    """Canonical SHA-256 of a Volatility plugin row dict so hits survive plugin re-runs."""
    canonical = json.dumps(row if isinstance(row, dict) else {"value": str(row)}, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def rule_matches_finding(rule: DetectionRule, rule_id: str, entity: str | None = None) -> bool:
    """Evaluate a suppression DetectionRule against a TriageFinding's (rule_id, entity)."""
    if rule.mode != DetectionRule.MODE_SUPPRESS or not rule.enabled:
        return False
    if rule.expires_at and rule.expires_at <= timezone.now():
        return False
    target_rule_id = (rule.definition or "").strip()
    if target_rule_id != "*" and target_rule_id.lower() != (rule_id or "").lower():
        return False
    entity_pattern = str((rule.config or {}).get("entity_pattern") or "").strip()
    if not entity_pattern:
        return True
    entity_val = (entity or "").lower()
    pat = entity_pattern.lower()
    if "*" in pat or "?" in pat:
        return fnmatch.fnmatch(entity_val, pat)
    return pat in entity_val


def match_result(rule: DetectionRule, result: Result, *, limit: int = 100) -> list[dict[str, Any]]:
    """Run ``rule`` against one ``Result`` and return normalized hits ``{value_id, row_sha256, row, preview, matches}``."""
    rows = Value.objects.filter(result=result)

    if rule.engine == DetectionRule.ENGINE_TEXT:
        from orochi.website.watchlists import _format_preview, text_query_filter

        hits = []
        for v in rows.filter(text_query_filter(rule.definition)).only("id", "value")[:limit]:
            row_dict = v.value if isinstance(v.value, dict) else {"value": v.value}
            hits.append(
                {
                    "value_id": v.pk,
                    "row_sha256": row_hash(row_dict),
                    "row": row_dict,
                    "preview": _format_preview(row_dict),
                    "matches": [{"query": rule.definition}],
                }
            )
        return hits

    if rule.engine == DetectionRule.ENGINE_YARA:
        import yara_x

        from orochi.ya.forensics import scan_values_with_yara

        compiler = yara_x.Compiler()
        if rule.definition.strip():
            compiler.add_source(rule.definition)
        elif rule.custom_rule and rule.custom_rule.path:
            with open(rule.custom_rule.path, encoding="utf-8", errors="ignore") as fh:
                compiler.add_source(fh.read())
        else:
            return []
        scanner = yara_x.Scanner(compiler.build())
        _, raw_hits = scan_values_with_yara(
            rows.select_related("result__plugin").only("id", "value", "result__plugin__name"),
            scanner,
            limit=limit,
        )
        out = []
        val_map = {
            v.pk: v.value
            for v in Value.objects.filter(pk__in=[h["value_id"] for h in raw_hits if h.get("value_id")]).only(
                "id", "value"
            )
        }
        for h in raw_hits:
            row_dict = val_map.get(h.get("value_id")) or {}
            if not isinstance(row_dict, dict):
                row_dict = {"value": row_dict}
            out.append(
                {
                    "value_id": h.get("value_id"),
                    "row_sha256": row_hash(row_dict),
                    "row": row_dict,
                    "preview": h.get("preview", ""),
                    "matches": h.get("matches", []),
                }
            )
        return out

    if rule.engine == DetectionRule.ENGINE_SIGMA:
        from orochi.website.detection.sigma_engine import (
            SigmaRuleValidationError,
            match_sigma_rule_on_row,
            parse_and_validate_sigma_rule,
        )
        from orochi.website.watchlists import _format_preview

        try:
            parsed = parse_and_validate_sigma_rule(rule.definition)
        except SigmaRuleValidationError:
            return []
        title = parsed.get("title") or rule.name
        hits = []
        for pk, row in rows.values_list("id", "value").iterator(chunk_size=1000):
            if isinstance(row, dict) and match_sigma_rule_on_row(parsed, row):
                hits.append(
                    {
                        "value_id": pk,
                        "row_sha256": row_hash(row),
                        "row": row,
                        "preview": _format_preview(row),
                        "matches": [{"rule": title}],
                    }
                )
                if len(hits) >= limit:
                    break
        return hits

    return []

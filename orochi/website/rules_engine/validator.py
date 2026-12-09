"""Centralized validation for DetectionRule across all engines (text, yara, sigma, ioc, suppression)."""

from __future__ import annotations

from typing import Any

from orochi.website.models import DetectionRule


class RuleValidationError(ValueError):
    """Raised when a DetectionRule definition, scope or visibility is invalid."""


def validate_rule_payload(
    *,
    engine: str,
    mode: str,
    definition: str = "",
    custom_rule=None,
    owner=None,
    visibility: str = DetectionRule.VISIBILITY_PRIVATE,
    scope: str = DetectionRule.SCOPE_GLOBAL,
    host=None,
    case=None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate rule engine payload, visibility and RBAC scope; returns normalized metadata."""
    valid_engines = {c[0] for c in DetectionRule.ENGINE_CHOICES}
    valid_modes = {c[0] for c in DetectionRule.MODE_CHOICES}
    valid_vis = {c[0] for c in DetectionRule.VISIBILITY_CHOICES}
    valid_scopes = {c[0] for c in DetectionRule.SCOPE_CHOICES}

    if engine not in valid_engines:
        raise RuleValidationError(f"Unsupported rule engine: {engine}")
    if mode not in valid_modes:
        raise RuleValidationError(f"Unsupported rule mode: {mode}")
    if visibility not in valid_vis:
        raise RuleValidationError(f"Unsupported visibility: {visibility}")
    if scope not in valid_scopes:
        raise RuleValidationError(f"Unsupported scope: {scope}")

    is_superuser = bool(owner and getattr(owner, "is_superuser", False))
    if owner is not None:
        if visibility == DetectionRule.VISIBILITY_GLOBAL and not is_superuser:
            raise RuleValidationError("Only administrators can create global detection rules.")
        if mode == DetectionRule.MODE_SUPPRESS and scope == DetectionRule.SCOPE_GLOBAL and not is_superuser:
            raise RuleValidationError("Only administrators can create global suppression rules.")

    text = (definition or "").strip()
    cfg = dict(config or {})

    if engine == DetectionRule.ENGINE_TEXT:
        if not text:
            raise RuleValidationError("Text rule requires a non-empty query.")
        if len(text) > 500:
            raise RuleValidationError("Text query must be at most 500 characters.")
    elif engine == DetectionRule.ENGINE_YARA:
        if text:
            import yara_x

            try:
                compiler = yara_x.Compiler()
                compiler.add_source(text)
                compiler.build()
            except Exception as exc:
                raise RuleValidationError(f"Invalid YARA rule: {exc}") from exc
        elif custom_rule is None:
            raise RuleValidationError("YARA rule requires inline source or a linked CustomRule.")
    elif engine == DetectionRule.ENGINE_SIGMA:
        if not text:
            raise RuleValidationError("Sigma rule requires YAML content.")
        from orochi.website.detection.sigma_engine import SigmaRuleValidationError, parse_and_validate_sigma_rule

        try:
            parse_and_validate_sigma_rule(text)
        except SigmaRuleValidationError as exc:
            raise RuleValidationError(str(exc)) from exc
    elif engine == DetectionRule.ENGINE_SUPPRESSION:
        if not text:
            raise RuleValidationError("Suppression rule requires a rule_id (or '*').")
        if scope == DetectionRule.SCOPE_HOST and host is None:
            raise RuleValidationError("Host-scoped suppression rule requires a host.")
        if scope == DetectionRule.SCOPE_CASE and case is None:
            raise RuleValidationError("Case-scoped suppression rule requires a case.")
    elif engine == DetectionRule.ENGINE_IOC:
        if not text and not cfg.get("feed_url"):
            raise RuleValidationError("IOC rule requires an indicator list or feed URL.")
        if cfg.get("feed_url"):
            from orochi.api.security import validate_public_https_url

            try:
                cfg = {**cfg, "feed_url": validate_public_https_url(str(cfg["feed_url"]))}
            except ValueError as exc:
                raise RuleValidationError(f"Invalid feed URL: {exc}") from exc

    return {
        "engine": engine,
        "mode": mode,
        "definition": text,
        "visibility": visibility,
        "scope": scope,
        "config": cfg,
    }

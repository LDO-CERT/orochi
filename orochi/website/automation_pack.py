"""Automation Packs: share playbooks, hunting rules, suppressions and watchlists between Orochi instances (P4).

Format ``orochi-automation-pack/v1`` (JSON)::

    {"format": "orochi-automation-pack/v1", "exported_at": "...", "exported_by": "...",
     "playbooks": [...], "hunting_rules": [...], "suppressions": [...], "watchlists": [...]}

Import validates every item with the same checks as the UI (workflow graph, Sigma YAML, watchlist query) and
reports what was created, skipped (already present) or rejected. Hunting rules and suppression rules affect every
dump of the platform, so only administrators may import them; analysts import playbooks and their own watchlists.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from django.db import transaction
from django.utils.dateparse import parse_datetime

PACK_FORMAT = "orochi-automation-pack/v1"
PACK_FORMAT_V2 = "orochi-automation-pack/v2"
SUPPORTED_PACK_FORMATS = (PACK_FORMAT, PACK_FORMAT_V2)
MAX_ITEMS = 500


class AutomationPackError(ValueError):
    pass


def _playbook_item(pb) -> dict[str, Any]:
    return {
        "playbook_id": pb.playbook_id,
        "name": pb.name,
        "description": pb.description or "",
        "operating_system": pb.operating_system,
        "plugins": pb.plugin_names,
        "icon": pb.icon,
        "color": pb.color,
        "tags": pb.tags or [],
        "workflow": pb.workflow,
    }


def export_pack(user, *, playbook_ids: list[str] | None = None, include_rules: bool = True) -> dict[str, Any]:
    """Pack the custom playbooks ``user`` can see (all, or ``playbook_ids``), its watchlists and, for admins,
    the enabled hunting rules and the active global suppression rules."""
    from django.utils import timezone

    from orochi.website.models import DetectionRule, Playbook
    from orochi.website.playbooks import visible_playbooks_q
    from orochi.website.rules_engine import visible_detection_rules

    playbooks = Playbook.objects.prefetch_related("plugins")
    if not user.is_superuser:
        playbooks = playbooks.filter(visible_playbooks_q(user))
    if playbook_ids is not None:
        playbooks = playbooks.filter(playbook_id__in=playbook_ids)

    pack: dict[str, Any] = {
        "format": PACK_FORMAT,
        "exported_at": datetime.now(UTC).isoformat(),
        "exported_by": user.username,
        "playbooks": [_playbook_item(pb) for pb in playbooks.order_by("name")],
        "watchlists": [
            {
                "name": w.name,
                "kind": w.kind,
                "query": w.query,
                "yara_source": w.yara_source,
                "operating_system": w.operating_system,
                "plugins": list(w.plugins.values_list("name", flat=True)),
                "notify": w.notify,
            }
            for w in DetectionRule.objects.filter(mode=DetectionRule.MODE_WATCH, owner=user)
            .prefetch_related("plugins")
            .order_by("name")
        ],
        "hunting_rules": [],
        "suppressions": [],
        "detection_rules": [
            {
                "slug": dr.slug,
                "name": dr.name,
                "description": dr.description,
                "engine": dr.engine,
                "mode": dr.mode,
                "visibility": dr.visibility,
                "enabled": dr.enabled,
                "operating_system": dr.operating_system,
                "plugin_filter": dr.plugin_filter,
                "definition": dr.definition,
                "scope": dr.scope,
                "reason": dr.reason,
                "config": dr.config or {},
            }
            for dr in visible_detection_rules(user).order_by("slug")
            if dr.visibility != DetectionRule.VISIBILITY_GLOBAL or user.is_superuser
        ],
    }
    if include_rules and user.is_superuser:
        pack["hunting_rules"] = [
            {
                "slug": r.slug,
                "name": r.name,
                "description": r.description,
                "severity": r.severity,
                "score": r.score,
                "mitre_technique": r.mitre_technique,
                "plugin_filter": r.plugin_filter,
                "yaml_content": r.yaml_content,
            }
            for r in DetectionRule.objects.filter(
                mode=DetectionRule.MODE_TRIAGE, engine=DetectionRule.ENGINE_SIGMA, enabled=True
            ).order_by("slug")
        ]
        now = timezone.now()
        pack["suppressions"] = [
            {
                "name": s.name,
                "rule_id": s.rule_id,
                "entity_pattern": s.entity_pattern,
                "reason": s.reason,
                "expires_at": s.expires_at.isoformat() if s.expires_at else None,
            }
            for s in DetectionRule.objects.filter(
                mode=DetectionRule.MODE_SUPPRESS, scope=DetectionRule.SCOPE_GLOBAL, enabled=True
            )
            .exclude(expires_at__lt=now)
            .order_by("name")
        ]
    return pack


def _items(pack: dict[str, Any], key: str) -> list[dict[str, Any]]:
    items = pack.get(key) or []
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        raise AutomationPackError(f"'{key}' must be a list of objects.")
    if len(items) > MAX_ITEMS:
        raise AutomationPackError(f"'{key}' has more than {MAX_ITEMS} items.")
    return items


def import_pack(pack: Any, user, *, dry_run: bool = False) -> dict[str, Any]:
    """Validate and import a pack; returns ``{"created": {...}, "skipped": [...], "errors": [...]}``.

    Everything is imported in one transaction: with ``dry_run`` (or any unexpected failure) nothing is kept.
    Imported playbooks are private to the importing user.
    """
    if not isinstance(pack, dict) or pack.get("format") not in SUPPORTED_PACK_FORMATS:
        raise AutomationPackError(f"Not an automation pack: expected format '{PACK_FORMAT}' or '{PACK_FORMAT_V2}'.")
    sections = {
        key: _items(pack, key)
        for key in ("playbooks", "hunting_rules", "suppressions", "watchlists", "detection_rules")
    }
    if (sections["hunting_rules"] or sections["suppressions"]) and not user.is_superuser:
        raise AutomationPackError("Only administrators can import hunting rules and suppression rules.")

    report: dict[str, Any] = {
        "created": {"playbooks": 0, "hunting_rules": 0, "suppressions": 0, "watchlists": 0, "detection_rules": 0},
        "skipped": [],
        "errors": [],
        "dry_run": dry_run,
    }
    with transaction.atomic():
        _import_playbooks(sections["playbooks"], user, report)
        if pack.get("format") == PACK_FORMAT_V2 and sections["detection_rules"]:
            _import_detection_rules(sections["detection_rules"], user, report)
            dr_slugs = {str(i.get("slug") or "") for i in sections["detection_rules"]}
            dr_watch_names = {str(i.get("name") or "") for i in sections["detection_rules"] if i.get("mode") == "watch"}
            dr_sup_keys = {
                (str(i.get("definition") or ""), str((i.get("config") or {}).get("entity_pattern") or ""))
                for i in sections["detection_rules"]
                if i.get("mode") == "suppress"
            }
            _import_hunting_rules(
                [i for i in sections["hunting_rules"] if str(i.get("slug") or "") not in dr_slugs], user, report
            )
            _import_suppressions(
                [
                    i
                    for i in sections["suppressions"]
                    if (str(i.get("rule_id") or ""), str(i.get("entity_pattern") or "")) not in dr_sup_keys
                ],
                user,
                report,
            )
            _import_watchlists(
                [i for i in sections["watchlists"] if str(i.get("name") or "") not in dr_watch_names], user, report
            )
        else:
            _import_hunting_rules(sections["hunting_rules"], user, report)
            _import_suppressions(sections["suppressions"], user, report)
            _import_watchlists(sections["watchlists"], user, report)
            wl_names = {str(i.get("name") or "") for i in sections["watchlists"]}
            hr_slugs = {str(i.get("slug") or "") for i in sections["hunting_rules"]}
            sup_keys = {
                (str(i.get("rule_id") or ""), str(i.get("entity_pattern") or "")) for i in sections["suppressions"]
            }
            extra_drs = [
                i
                for i in sections["detection_rules"]
                if not (
                    (i.get("mode") == "watch" and str(i.get("name") or "") in wl_names)
                    or (i.get("mode") == "triage" and str(i.get("slug") or "") in hr_slugs)
                    or (
                        i.get("mode") == "suppress"
                        and (str(i.get("definition") or ""), str((i.get("config") or {}).get("entity_pattern") or ""))
                        in sup_keys
                    )
                )
            ]
            _import_detection_rules(extra_drs, user, report)
        if dry_run:
            transaction.set_rollback(True)
    return report


def _import_detection_rules(items, user, report) -> None:
    from orochi.website.models import DetectionRule
    from orochi.website.rules_engine import RuleValidationError, unique_rule_slug, validate_rule_payload

    for item in items:
        name = str(item.get("name") or "").strip()
        slug = str(item.get("slug") or "").strip()
        if slug and DetectionRule.objects.filter(slug=slug).exists():
            report["skipped"].append(f"detection rule '{slug}': already exists")
            continue
        engine = str(item.get("engine") or DetectionRule.ENGINE_TEXT)
        mode = str(item.get("mode") or DetectionRule.MODE_WATCH)
        visibility = str(item.get("visibility") or DetectionRule.VISIBILITY_PRIVATE)
        if not user.is_superuser and visibility == DetectionRule.VISIBILITY_GLOBAL:
            visibility = DetectionRule.VISIBILITY_PRIVATE
        scope = str(item.get("scope") or DetectionRule.SCOPE_GLOBAL)
        try:
            validated = validate_rule_payload(
                engine=engine,
                mode=mode,
                definition=str(item.get("definition") or ""),
                owner=user,
                visibility=visibility,
                scope=scope,
                config=item.get("config") if isinstance(item.get("config"), dict) else {},
            )
            DetectionRule.objects.create(
                name=name or slug or "Imported rule",
                slug=slug or unique_rule_slug(name or "imported-rule"),
                description=str(item.get("description") or ""),
                engine=validated["engine"],
                mode=validated["mode"],
                owner=user,
                visibility=validated["visibility"],
                enabled=bool(item.get("enabled", True)),
                operating_system=str(item.get("operating_system") or ""),
                plugin_filter=str(item.get("plugin_filter") or "*"),
                definition=validated["definition"],
                scope=validated["scope"],
                reason=str(item.get("reason") or ""),
                config=validated["config"],
            )
            report["created"]["detection_rules"] += 1
        except (RuleValidationError, ValueError) as exc:
            report["errors"].append(f"detection rule '{name or slug}': {exc}")


def _import_playbooks(items, user, report) -> None:
    from orochi.website.models import Playbook
    from orochi.website.playbooks import create_custom_playbook

    for item in items:
        name = str(item.get("name") or "").strip()
        if Playbook.objects.filter(name=name, user=user).exists():
            report["skipped"].append(f"playbook '{name}': you already have one with this name")
            continue
        try:
            with transaction.atomic():
                create_custom_playbook(
                    name=name,
                    operating_system=str(item.get("operating_system") or "Windows"),
                    plugin_names=[str(p) for p in item.get("plugins") or []],
                    user=user,
                    description=str(item.get("description") or ""),
                    icon=str(item.get("icon") or "fa-bolt"),
                    color=str(item.get("color") or "indigo"),
                    tags=[str(t) for t in item.get("tags") or []],
                    workflow=item.get("workflow") or None,
                )
            report["created"]["playbooks"] += 1
        except Exception as exc:
            report["errors"].append(f"playbook '{name}': {exc}")


def _import_hunting_rules(items, user, report) -> None:
    from django.utils.text import slugify

    from orochi.website.detection.sigma_engine import parse_and_validate_sigma_rule
    from orochi.website.models import DetectionRule

    severities = {c[0] for c in DetectionRule.SEVERITY_CHOICES}
    for item in items:
        slug = slugify(str(item.get("slug") or item.get("name") or ""))[:120]
        if not slug:
            report["errors"].append("hunting rule without slug or name")
            continue
        if DetectionRule.objects.filter(slug=slug).exists():
            report["skipped"].append(f"hunting rule '{slug}': already present")
            continue
        try:
            parse_and_validate_sigma_rule(str(item.get("yaml_content") or ""))
            severity = item.get("severity") if item.get("severity") in severities else "High"
            DetectionRule.objects.create(
                slug=slug,
                name=str(item.get("name") or slug)[:255],
                description=str(item.get("description") or ""),
                mode=DetectionRule.MODE_TRIAGE,
                engine=DetectionRule.ENGINE_SIGMA,
                visibility=DetectionRule.VISIBILITY_GLOBAL,
                plugin_filter=str(item.get("plugin_filter") or "*")[:255],
                definition=str(item["yaml_content"]),
                owner=user,
                enabled=True,
                config={
                    "severity": severity,
                    "score": max(0, min(100, int(item.get("score") or 30))),
                    "mitre_technique": str(item.get("mitre_technique") or "")[:100],
                },
            )
            report["created"]["hunting_rules"] += 1
        except Exception as exc:
            report["errors"].append(f"hunting rule '{slug}': {exc}")


def _import_suppressions(items, user, report) -> None:
    from django.utils import timezone

    from orochi.website.models import DetectionRule

    for item in items:
        rule_id = str(item.get("rule_id") or "").strip()
        pattern = str(item.get("entity_pattern") or "")[:255]
        if not rule_id:
            report["errors"].append("suppression without rule_id")
            continue
        expires = parse_datetime(str(item["expires_at"])) if item.get("expires_at") else None
        if expires is not None and expires <= timezone.now():
            report["skipped"].append(f"suppression '{rule_id}': already expired")
            continue
        existing = DetectionRule.objects.filter(
            mode=DetectionRule.MODE_SUPPRESS,
            scope=DetectionRule.SCOPE_GLOBAL,
            definition=rule_id,
            enabled=True,
        )
        if any(r.entity_pattern == pattern for r in existing):
            report["skipped"].append(f"suppression '{rule_id}': already present")
            continue
        imported = DetectionRule.objects.create(
            name=str(item.get("name") or f"Suppress {rule_id}")[:255],
            mode=DetectionRule.MODE_SUPPRESS,
            engine=DetectionRule.ENGINE_SUPPRESSION,
            visibility=DetectionRule.VISIBILITY_GLOBAL,
            definition=rule_id[:100],
            scope=DetectionRule.SCOPE_GLOBAL,
            reason=str(item.get("reason") or "Imported from an automation pack"),
            expires_at=expires,
            owner=user,
            enabled=True,
            config={"entity_pattern": pattern},
        )
        from orochi.website.detection.suppressions import enqueue_reapply

        enqueue_reapply(imported.pk)  # on commit: a dry run rolls back and never applies it
        report["created"]["suppressions"] += 1


def _import_watchlists(items, user, report) -> None:
    from orochi.website.models import DetectionRule, Plugin

    kinds = {c[0] for c in DetectionRule.KIND_CHOICES}
    for item in items:
        name = str(item.get("name") or "").strip()[:150]
        kind = item.get("kind") if item.get("kind") in kinds else DetectionRule.ENGINE_TEXT
        if not name:
            report["errors"].append("watchlist without name")
            continue
        if DetectionRule.objects.filter(mode=DetectionRule.MODE_WATCH, owner=user, name=name).exists():
            report["skipped"].append(f"watchlist '{name}': you already have one with this name")
            continue
        query = str(item.get("query") or "")[:500]
        yara_source = str(item.get("yara_source") or "")
        if kind == DetectionRule.ENGINE_TEXT and not query.strip():
            report["errors"].append(f"watchlist '{name}': a text watchlist needs a query")
            continue
        if kind == DetectionRule.ENGINE_YARA:
            try:
                import yara_x

                yara_x.compile(yara_source)
            except Exception as exc:
                report["errors"].append(f"watchlist '{name}': invalid YARA source ({exc})")
                continue
        watchlist = DetectionRule.objects.create(
            owner=user,
            mode=DetectionRule.MODE_WATCH,
            visibility=DetectionRule.VISIBILITY_PRIVATE,
            name=name,
            engine=kind,
            definition=query if kind == DetectionRule.ENGINE_TEXT else yara_source,
            operating_system=str(item.get("operating_system") or ""),
            config={"notify": bool(item.get("notify", True))},
        )
        if plugins := item.get("plugins"):
            watchlist.plugins.set(Plugin.objects.filter(name__in=[str(p) for p in plugins]))
        report["created"]["watchlists"] += 1

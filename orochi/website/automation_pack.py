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

    from orochi.website.models import HuntingRule, Playbook, TriageSuppressionRule, Watchlist
    from orochi.website.playbooks import visible_playbooks_q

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
            for w in Watchlist.objects.filter(owner=user).prefetch_related("plugins").order_by("name")
        ],
        "hunting_rules": [],
        "suppressions": [],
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
            for r in HuntingRule.objects.filter(enabled=True).order_by("slug")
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
            for s in TriageSuppressionRule.objects.filter(scope=TriageSuppressionRule.SCOPE_GLOBAL, is_active=True)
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
    if not isinstance(pack, dict) or pack.get("format") != PACK_FORMAT:
        raise AutomationPackError(f"Not an automation pack: expected format '{PACK_FORMAT}'.")
    sections = {key: _items(pack, key) for key in ("playbooks", "hunting_rules", "suppressions", "watchlists")}
    if (sections["hunting_rules"] or sections["suppressions"]) and not user.is_superuser:
        raise AutomationPackError("Only administrators can import hunting rules and suppression rules.")

    report: dict[str, Any] = {
        "created": {"playbooks": 0, "hunting_rules": 0, "suppressions": 0, "watchlists": 0},
        "skipped": [],
        "errors": [],
        "dry_run": dry_run,
    }
    with transaction.atomic():
        _import_playbooks(sections["playbooks"], user, report)
        _import_hunting_rules(sections["hunting_rules"], user, report)
        _import_suppressions(sections["suppressions"], user, report)
        _import_watchlists(sections["watchlists"], user, report)
        if dry_run:
            transaction.set_rollback(True)
    return report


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
    from orochi.website.models import HuntingRule

    severities = {c[0] for c in HuntingRule._meta.get_field("severity").choices}
    for item in items:
        slug = slugify(str(item.get("slug") or item.get("name") or ""))[:120]
        if not slug:
            report["errors"].append("hunting rule without slug or name")
            continue
        if HuntingRule.objects.filter(slug=slug).exists():
            report["skipped"].append(f"hunting rule '{slug}': already present")
            continue
        try:
            parse_and_validate_sigma_rule(str(item.get("yaml_content") or ""))
            severity = item.get("severity") if item.get("severity") in severities else "High"
            HuntingRule.objects.create(
                slug=slug,
                name=str(item.get("name") or slug)[:255],
                description=str(item.get("description") or ""),
                severity=severity,
                score=max(0, min(100, int(item.get("score") or 30))),
                mitre_technique=str(item.get("mitre_technique") or "")[:100],
                plugin_filter=str(item.get("plugin_filter") or "*")[:255],
                yaml_content=str(item["yaml_content"]),
                author=user,
                enabled=True,
            )
            report["created"]["hunting_rules"] += 1
        except Exception as exc:
            report["errors"].append(f"hunting rule '{slug}': {exc}")


def _import_suppressions(items, user, report) -> None:
    from django.utils import timezone

    from orochi.website.models import TriageSuppressionRule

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
        if TriageSuppressionRule.objects.filter(
            scope=TriageSuppressionRule.SCOPE_GLOBAL, rule_id=rule_id, entity_pattern=pattern, is_active=True
        ).exists():
            report["skipped"].append(f"suppression '{rule_id}': already present")
            continue
        imported = TriageSuppressionRule.objects.create(
            name=str(item.get("name") or f"Suppress {rule_id}")[:255],
            rule_id=rule_id[:100],
            entity_pattern=pattern,
            scope=TriageSuppressionRule.SCOPE_GLOBAL,
            reason=str(item.get("reason") or "Imported from an automation pack"),
            expires_at=expires,
            created_by=user,
            is_active=True,
        )
        from orochi.website.detection.suppressions import enqueue_reapply

        enqueue_reapply(imported.pk)  # on commit: a dry run rolls back and never applies it
        report["created"]["suppressions"] += 1


def _import_watchlists(items, user, report) -> None:
    from orochi.website.models import Plugin, Watchlist

    kinds = {c[0] for c in Watchlist.KIND_CHOICES}
    for item in items:
        name = str(item.get("name") or "").strip()[:150]
        kind = item.get("kind") if item.get("kind") in kinds else Watchlist.KIND_TEXT
        if not name:
            report["errors"].append("watchlist without name")
            continue
        if Watchlist.objects.filter(owner=user, name=name).exists():
            report["skipped"].append(f"watchlist '{name}': you already have one with this name")
            continue
        query = str(item.get("query") or "")[:500]
        yara_source = str(item.get("yara_source") or "")
        if kind == Watchlist.KIND_TEXT and not query.strip():
            report["errors"].append(f"watchlist '{name}': a text watchlist needs a query")
            continue
        if kind == Watchlist.KIND_YARA:
            try:
                import yara_x

                yara_x.compile(yara_source)
            except Exception as exc:
                report["errors"].append(f"watchlist '{name}': invalid YARA source ({exc})")
                continue
        watchlist = Watchlist.objects.create(
            owner=user,
            name=name,
            kind=kind,
            query=query,
            yara_source=yara_source,
            operating_system=str(item.get("operating_system") or ""),
            notify=bool(item.get("notify", True)),
        )
        if plugins := item.get("plugins"):
            watchlist.plugins.set(Plugin.objects.filter(name__in=[str(p) for p in plugins]))
        report["created"]["watchlists"] += 1

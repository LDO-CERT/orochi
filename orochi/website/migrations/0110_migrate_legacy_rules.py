"""Data migration: copy legacy HuntingRule, Watchlist, TriageSuppressionRule & standing HuntRun into DetectionRule."""

from django.db import migrations
from django.utils.text import slugify


def _unique_slug(DetectionRule, base_name: str, fallback: str) -> str:
    base = slugify(base_name or fallback)[:120] or fallback
    candidate = base
    n = 1
    while DetectionRule.objects.filter(slug=candidate).exists():
        n += 1
        candidate = f"{base[:110]}-{n}"
    return candidate


def forwards(apps, schema_editor):
    DetectionRule = apps.get_model("website", "DetectionRule")
    HuntingRule = apps.get_model("website", "HuntingRule")
    Watchlist = apps.get_model("website", "Watchlist")
    TriageSuppressionRule = apps.get_model("website", "TriageSuppressionRule")
    HuntRun = apps.get_model("website", "HuntRun")

    for hr in HuntingRule.objects.all():
        if DetectionRule.objects.filter(legacy_kind="hunting_rule", legacy_id=hr.pk).exists():
            continue
        DetectionRule.objects.create(
            name=hr.name,
            slug=_unique_slug(DetectionRule, hr.slug or hr.name, f"hunting-{hr.pk}"),
            description=hr.description or "",
            engine="sigma",
            mode="triage",
            owner_id=hr.author_id,
            visibility="global",
            enabled=hr.enabled,
            plugin_filter=hr.plugin_filter or "*",
            definition=hr.yaml_content or "",
            scope="global",
            config={
                "severity": hr.severity,
                "score": hr.score,
                "mitre_technique": hr.mitre_technique or "",
            },
            legacy_kind="hunting_rule",
            legacy_id=hr.pk,
        )

    for wl in Watchlist.objects.all():
        if DetectionRule.objects.filter(legacy_kind="watchlist", legacy_id=wl.pk).exists():
            continue
        dr = DetectionRule.objects.create(
            name=wl.name,
            slug=_unique_slug(DetectionRule, f"wl-{wl.name}", f"watchlist-{wl.pk}"),
            engine=wl.kind or "text",
            mode="watch",
            owner_id=wl.owner_id,
            visibility="private",
            enabled=wl.enabled,
            operating_system=wl.operating_system or "",
            definition=wl.query if wl.kind == "text" else (wl.yara_source or ""),
            custom_rule_id=wl.custom_rule_id,
            scope="global",
            config={"notify": bool(wl.notify)},
            legacy_kind="watchlist",
            legacy_id=wl.pk,
        )
        plugin_ids = list(wl.plugins.values_list("pk", flat=True))
        if plugin_ids:
            dr.plugins.set(plugin_ids)

    for sr in TriageSuppressionRule.objects.all():
        if DetectionRule.objects.filter(legacy_kind="suppression", legacy_id=sr.pk).exists():
            continue
        DetectionRule.objects.create(
            name=sr.name,
            slug=_unique_slug(DetectionRule, f"sup-{sr.name}", f"suppression-{sr.pk}"),
            engine="suppression",
            mode="suppress",
            owner_id=sr.created_by_id,
            visibility="global" if sr.scope == "global" else "private",
            enabled=sr.is_active,
            definition=sr.rule_id or "*",
            scope=sr.scope or "global",
            host_id=sr.host_id,
            case_id=sr.case_id,
            reason=sr.reason or "",
            expires_at=sr.expires_at,
            config={"entity_pattern": sr.entity_pattern or ""},
            legacy_kind="suppression",
            legacy_id=sr.pk,
        )

    for run in HuntRun.objects.filter(schedule_hours__gt=0, rule__isnull=True):
        dr, _ = DetectionRule.objects.get_or_create(
            legacy_kind="hunt_run",
            legacy_id=run.pk,
            defaults={
                "name": run.name or f"Standing hunt #{run.pk}",
                "slug": _unique_slug(DetectionRule, run.name or f"hunt-{run.pk}", f"hunt-{run.pk}"),
                "engine": run.kind or "text",
                "mode": "hunt",
                "owner_id": run.owner_id,
                "visibility": "private",
                "enabled": True,
                "plugin_filter": run.plugin_filter or "*",
                "definition": run.query or "",
                "host_id": run.host_id,
                "case_id": run.case_id,
                "config": {"schedule_hours": run.schedule_hours},
            },
        )
        run.rule_id = dr.pk
        run.save(update_fields=["rule_id"])


def backwards(apps, schema_editor):
    DetectionRule = apps.get_model("website", "DetectionRule")
    DetectionRule.objects.filter(
        legacy_kind__in=("hunting_rule", "watchlist", "suppression", "hunt_run")
    ).delete()


class Migration(migrations.Migration):
    dependencies = [
        ("website", "0109_detection_rule"),
    ]

    operations = [
        migrations.RunPython(forwards, backwards),
    ]

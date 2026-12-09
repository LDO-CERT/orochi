"""Repoint WatchlistHit.watchlist and TriageFinding.suppressed_by_rule FKs to DetectionRule."""

import django.db.models.deletion
from django.db import migrations, models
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
    WatchlistHit = apps.get_model("website", "WatchlistHit")
    TriageFinding = apps.get_model("website", "TriageFinding")

    # Migrate any legacy rows created after 0110_migrate_legacy_rules
    for hr in HuntingRule.objects.all():
        if not DetectionRule.objects.filter(legacy_kind="hunting_rule", legacy_id=hr.pk).exists():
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
        if not DetectionRule.objects.filter(legacy_kind="watchlist", legacy_id=wl.pk).exists():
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
        if not DetectionRule.objects.filter(legacy_kind="suppression", legacy_id=sr.pk).exists():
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

    wl_map = dict(DetectionRule.objects.filter(legacy_kind="watchlist").values_list("legacy_id", "pk"))
    for hit in WatchlistHit.objects.all().only("pk", "watchlist_id"):
        new_id = wl_map.get(hit.watchlist_id)
        if new_id is not None:
            WatchlistHit.objects.filter(pk=hit.pk).update(new_watchlist_id=new_id)
        else:
            WatchlistHit.objects.filter(pk=hit.pk).delete()

    sup_map = dict(DetectionRule.objects.filter(legacy_kind="suppression").values_list("legacy_id", "pk"))
    for finding in TriageFinding.objects.filter(suppressed_by_rule__isnull=False).only("pk", "suppressed_by_rule_id"):
        new_id = sup_map.get(finding.suppressed_by_rule_id)
        TriageFinding.objects.filter(pk=finding.pk).update(new_suppressed_by_rule_id=new_id)


def backwards(apps, schema_editor):
    # Reverse FK mapping via legacy_id when rolling back to 0110
    DetectionRule = apps.get_model("website", "DetectionRule")
    WatchlistHit = apps.get_model("website", "WatchlistHit")
    TriageFinding = apps.get_model("website", "TriageFinding")

    wl_rev = dict(DetectionRule.objects.filter(legacy_kind="watchlist").values_list("pk", "legacy_id"))
    for hit in WatchlistHit.objects.all().only("pk", "new_watchlist_id"):
        old_id = wl_rev.get(hit.new_watchlist_id)
        if old_id is not None:
            WatchlistHit.objects.filter(pk=hit.pk).update(watchlist_id=old_id)

    sup_rev = dict(DetectionRule.objects.filter(legacy_kind="suppression").values_list("pk", "legacy_id"))
    for finding in TriageFinding.objects.filter(new_suppressed_by_rule__isnull=False).only(
        "pk", "new_suppressed_by_rule_id"
    ):
        old_id = sup_rev.get(finding.new_suppressed_by_rule_id)
        TriageFinding.objects.filter(pk=finding.pk).update(suppressed_by_rule_id=old_id)


class Migration(migrations.Migration):
    dependencies = [
        ("website", "0110_migrate_legacy_rules"),
    ]

    operations = [
        migrations.AddField(
            model_name="watchlisthit",
            name="new_watchlist",
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.CASCADE,
                related_name="+",
                to="website.detectionrule",
            ),
        ),
        migrations.AddField(
            model_name="triagefinding",
            name="new_suppressed_by_rule",
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name="+",
                to="website.detectionrule",
            ),
        ),
        migrations.RunPython(forwards, backwards),
        migrations.AlterUniqueTogether(
            name="watchlisthit",
            unique_together=set(),
        ),
        migrations.RemoveField(
            model_name="watchlisthit",
            name="watchlist",
        ),
        migrations.RenameField(
            model_name="watchlisthit",
            old_name="new_watchlist",
            new_name="watchlist",
        ),
        migrations.AlterField(
            model_name="watchlisthit",
            name="watchlist",
            field=models.ForeignKey(
                on_delete=django.db.models.deletion.CASCADE,
                related_name="hits",
                to="website.detectionrule",
            ),
        ),
        migrations.AlterUniqueTogether(
            name="watchlisthit",
            unique_together={("watchlist", "value")},
        ),
        migrations.RemoveField(
            model_name="triagefinding",
            name="suppressed_by_rule",
        ),
        migrations.RenameField(
            model_name="triagefinding",
            old_name="new_suppressed_by_rule",
            new_name="suppressed_by_rule",
        ),
        migrations.AlterField(
            model_name="triagefinding",
            name="suppressed_by_rule",
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name="suppressed_findings",
                to="website.detectionrule",
            ),
        ),
    ]

import hashlib
import json

import django.db.models.deletion
from django.db import migrations, models


def _fingerprint(rule_id, entity, raw_data):
    # Copy of orochi.website.detection.fingerprint.finding_fingerprint at the time of this migration
    payload = json.dumps([rule_id or "", entity or "", raw_data], sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def backfill(apps, schema_editor):
    TriageFinding = apps.get_model("website", "TriageFinding")
    kept: dict[tuple[int, str], tuple[int, bool]] = {}
    duplicates: list[int] = []
    rows = TriageFinding.objects.order_by("pk").values_list("pk", "dump_id", "rule_id", "entity", "raw_data", "status")
    for pk, dump_id, rule_id, entity, raw_data, status in rows.iterator(chunk_size=2000):
        fp = _fingerprint(rule_id, entity, raw_data)
        key = (dump_id, fp)
        decided = status != "open"
        if key in kept:
            # Keep the row an analyst already decided on, drop the other copy
            kept_pk, kept_decided = kept[key]
            if decided and not kept_decided:
                duplicates.append(kept_pk)
                kept[key] = (pk, True)
            else:
                duplicates.append(pk)
            continue
        kept[key] = (pk, decided)
    for (_dump_id, fp), (pk, _decided) in kept.items():
        TriageFinding.objects.filter(pk=pk).update(fingerprint=fp)
    if duplicates:
        TriageFinding.objects.filter(pk__in=duplicates).delete()


class Migration(migrations.Migration):
    dependencies = [
        ("website", "0099_case_shares_unique_hosts"),
    ]

    operations = [
        migrations.AddField(
            model_name="triagefinding",
            name="fingerprint",
            field=models.CharField(blank=True, default="", max_length=64),
        ),
        migrations.AddField(
            model_name="triagefinding",
            name="case_finding",
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name="triage_findings",
                to="website.finding",
            ),
        ),
        migrations.RunPython(backfill, migrations.RunPython.noop),
        migrations.AddConstraint(
            model_name="triagefinding",
            constraint=models.UniqueConstraint(fields=("dump", "fingerprint"), name="triagefinding_unique_fingerprint"),
        ),
    ]

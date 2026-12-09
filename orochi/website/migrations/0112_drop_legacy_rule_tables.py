"""Physically drop legacy Watchlist, HuntingRule and TriageSuppressionRule tables."""

from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ("website", "0111_repoint_rule_fks"),
    ]

    operations = [
        migrations.DeleteModel(name="HuntingRule"),
        migrations.DeleteModel(name="TriageSuppressionRule"),
        migrations.DeleteModel(name="Watchlist"),
    ]

from django.db import migrations


class Migration(migrations.Migration):
    """State-only removal of CTF models from ``website``; tables stay intact and are adopted by ``ctf.0001_initial``."""

    dependencies = [
        ("website", "0094_separate_thehive_cortex_services"),
    ]

    operations = [
        migrations.SeparateDatabaseAndState(
            database_operations=[],
            state_operations=[
                migrations.DeleteModel(name="CTFDiscoverySubmission"),
                migrations.DeleteModel(name="CTFObjectiveHint"),
                migrations.DeleteModel(name="CTFObjective"),
                migrations.DeleteModel(name="CTFSubmission"),
                migrations.DeleteModel(name="CTFHint"),
                migrations.DeleteModel(name="CTFQuestion"),
            ],
        ),
    ]

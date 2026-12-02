import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    """State-only adoption of existing ``website_ctf*`` tables into the dedicated ``ctf`` app."""

    initial = True

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
        ("website", "0095_move_ctf_models_to_ctf_app"),
    ]

    operations = [
        migrations.SeparateDatabaseAndState(
            database_operations=[],
            state_operations=[
                migrations.CreateModel(
                    name="CTFQuestion",
                    fields=[
                        ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                        ("question_text", models.TextField()),
                        ("points", models.PositiveIntegerField(default=100)),
                        ("answer_hash", models.CharField(max_length=64)),
                        ("order", models.PositiveIntegerField(default=1)),
                        ("created_at", models.DateTimeField(auto_now_add=True)),
                        (
                            "case",
                            models.ForeignKey(
                                on_delete=django.db.models.deletion.CASCADE,
                                related_name="ctf_questions",
                                to="website.case",
                            ),
                        ),
                    ],
                    options={
                        "db_table": "website_ctfquestion",
                        "ordering": ["order", "id"],
                    },
                ),
                migrations.CreateModel(
                    name="CTFHint",
                    fields=[
                        ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                        ("hint_text", models.TextField()),
                        ("cost", models.PositiveIntegerField(default=10)),
                        (
                            "question",
                            models.ForeignKey(
                                on_delete=django.db.models.deletion.CASCADE,
                                related_name="hints",
                                to="ctf.ctfquestion",
                            ),
                        ),
                        (
                            "unlocked_by",
                            models.ManyToManyField(
                                blank=True,
                                related_name="unlocked_ctf_hints",
                                to=settings.AUTH_USER_MODEL,
                            ),
                        ),
                    ],
                    options={
                        "db_table": "website_ctfhint",
                        "ordering": ["cost", "id"],
                    },
                ),
                migrations.CreateModel(
                    name="CTFSubmission",
                    fields=[
                        ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                        ("submitted_answer", models.CharField(max_length=500)),
                        ("is_correct", models.BooleanField(default=False)),
                        ("awarded_points", models.IntegerField(default=0)),
                        ("submitted_at", models.DateTimeField(auto_now_add=True)),
                        (
                            "question",
                            models.ForeignKey(
                                on_delete=django.db.models.deletion.CASCADE,
                                related_name="submissions",
                                to="ctf.ctfquestion",
                            ),
                        ),
                        (
                            "user",
                            models.ForeignKey(
                                on_delete=django.db.models.deletion.CASCADE,
                                related_name="ctf_submissions",
                                to=settings.AUTH_USER_MODEL,
                            ),
                        ),
                    ],
                    options={
                        "db_table": "website_ctfsubmission",
                        "ordering": ["-submitted_at"],
                        "indexes": [
                            models.Index(
                                fields=["question", "user", "is_correct"],
                                name="website_ctf_questio_6360f8_idx",
                            ),
                        ],
                        "constraints": [
                            models.UniqueConstraint(
                                condition=models.Q(("is_correct", True)),
                                fields=("question", "user"),
                                name="ctf_single_correct_submission",
                            ),
                        ],
                    },
                ),
                migrations.CreateModel(
                    name="CTFObjective",
                    fields=[
                        ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                        ("title", models.CharField(max_length=250)),
                        ("description", models.TextField(blank=True, default="")),
                        (
                            "entity_type",
                            models.CharField(
                                choices=[
                                    ("process", "Process"),
                                    ("network", "Network"),
                                    ("injection", "Memory Injection"),
                                    ("registry", "Registry / Persistence"),
                                    ("file", "File / Artifact"),
                                    ("yara", "YARA Match"),
                                    ("generic", "Generic / Regex"),
                                ],
                                default="generic",
                                max_length=20,
                            ),
                        ),
                        ("criteria", models.JSONField(blank=True, default=dict)),
                        ("points", models.PositiveIntegerField(default=100)),
                        ("required_mitre", models.CharField(blank=True, default="", max_length=50)),
                        ("mitre_bonus", models.PositiveIntegerField(default=25)),
                        ("order", models.PositiveIntegerField(default=1)),
                        ("created_at", models.DateTimeField(auto_now_add=True)),
                        (
                            "case",
                            models.ForeignKey(
                                on_delete=django.db.models.deletion.CASCADE,
                                related_name="ctf_objectives",
                                to="website.case",
                            ),
                        ),
                        (
                            "source_evidence",
                            models.ForeignKey(
                                blank=True,
                                null=True,
                                on_delete=django.db.models.deletion.SET_NULL,
                                related_name="ctf_objectives",
                                to="website.evidence",
                            ),
                        ),
                    ],
                    options={
                        "db_table": "website_ctfobjective",
                        "ordering": ["order", "id"],
                    },
                ),
                migrations.CreateModel(
                    name="CTFObjectiveHint",
                    fields=[
                        ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                        ("hint_text", models.TextField()),
                        ("cost", models.PositiveIntegerField(default=10)),
                        (
                            "objective",
                            models.ForeignKey(
                                on_delete=django.db.models.deletion.CASCADE,
                                related_name="hints",
                                to="ctf.ctfobjective",
                            ),
                        ),
                        (
                            "unlocked_by",
                            models.ManyToManyField(
                                blank=True,
                                related_name="unlocked_ctf_objective_hints",
                                to=settings.AUTH_USER_MODEL,
                            ),
                        ),
                    ],
                    options={
                        "db_table": "website_ctfobjectivehint",
                        "ordering": ["cost", "id"],
                    },
                ),
                migrations.CreateModel(
                    name="CTFDiscoverySubmission",
                    fields=[
                        ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                        ("plugin", models.CharField(blank=True, default="", max_length=250)),
                        ("result_row", models.JSONField(blank=True, default=dict)),
                        ("canonical_entity", models.JSONField(blank=True, default=dict)),
                        ("submitted_mitre", models.CharField(blank=True, default="", max_length=50)),
                        ("is_tp", models.BooleanField(default=False)),
                        ("is_fp", models.BooleanField(default=False)),
                        ("is_duplicate", models.BooleanField(default=False)),
                        ("is_first_blood", models.BooleanField(default=False)),
                        ("mitre_matched", models.BooleanField(default=False)),
                        ("awarded_points", models.IntegerField(default=0)),
                        ("submitted_at", models.DateTimeField(auto_now_add=True)),
                        (
                            "case",
                            models.ForeignKey(
                                on_delete=django.db.models.deletion.CASCADE,
                                related_name="ctf_discovery_submissions",
                                to="website.case",
                            ),
                        ),
                        (
                            "evidence",
                            models.ForeignKey(
                                blank=True,
                                null=True,
                                on_delete=django.db.models.deletion.SET_NULL,
                                related_name="ctf_discovery_submissions",
                                to="website.evidence",
                            ),
                        ),
                        (
                            "objective",
                            models.ForeignKey(
                                blank=True,
                                null=True,
                                on_delete=django.db.models.deletion.SET_NULL,
                                related_name="submissions",
                                to="ctf.ctfobjective",
                            ),
                        ),
                        (
                            "user",
                            models.ForeignKey(
                                on_delete=django.db.models.deletion.CASCADE,
                                related_name="ctf_discovery_submissions",
                                to=settings.AUTH_USER_MODEL,
                            ),
                        ),
                    ],
                    options={
                        "db_table": "website_ctfdiscoverysubmission",
                        "ordering": ["-submitted_at"],
                        "indexes": [
                            models.Index(
                                fields=["case", "user", "is_tp"],
                                name="website_ctf_case_id_cf1e1d_idx",
                            ),
                            models.Index(
                                fields=["case", "objective", "is_tp"],
                                name="website_ctf_case_id_91de61_idx",
                            ),
                        ],
                    },
                ),
            ],
        ),
    ]

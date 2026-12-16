import hashlib
import hmac

from django.conf import settings
from django.db import models
from django.db.models.functions import Lower


class CTFQuestion(models.Model):
    """Jeopardy question of a CTF case; only the SHA-256 of the normalized answer is stored."""

    case = models.ForeignKey("website.Case", on_delete=models.CASCADE, related_name="ctf_questions")
    question_text = models.TextField()
    points = models.PositiveIntegerField(default=100)
    answer_hash = models.CharField(max_length=64)
    order = models.PositiveIntegerField(default=1)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "website_ctfquestion"
        ordering = ["order", "id"]

    def __str__(self):
        try:
            case_label = self.case.name if self.case_id else "unassigned"
        except Exception:
            case_label = f"case #{self.case_id}"
        return f"CTF Q{self.order} ({self.points} pts) - {case_label}"

    @staticmethod
    def normalize_answer(raw_answer: str) -> str:
        """Answers are compared case-insensitively, ignoring surrounding whitespace."""
        cleaned = (raw_answer or "").strip().lower()
        return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()

    def set_answer(self, raw_answer: str) -> None:
        """Store the hash of ``raw_answer`` (normalized: stripped and lower-cased)."""
        self.answer_hash = self.normalize_answer(raw_answer)

    def check_answer(self, candidate: str) -> bool:
        """Constant-time comparison of a candidate answer with the stored hash."""
        return hmac.compare_digest(self.answer_hash, self.normalize_answer(candidate))


class CTFHint(models.Model):
    """Hint of a question; unlocking it costs ``cost`` points on that question."""

    question = models.ForeignKey(CTFQuestion, on_delete=models.CASCADE, related_name="hints")
    hint_text = models.TextField()
    cost = models.PositiveIntegerField(default=10)
    unlocked_by = models.ManyToManyField(
        settings.AUTH_USER_MODEL,
        related_name="unlocked_ctf_hints",
        blank=True,
    )

    class Meta:
        db_table = "website_ctfhint"
        ordering = ["cost", "id"]

    def __str__(self):
        return f"Hint (-{self.cost} pts) for Q{self.question_id}"


class CTFSubmission(models.Model):
    """Answer submitted to a question, with verdict and points (one correct submission per user)."""

    question = models.ForeignKey(CTFQuestion, on_delete=models.CASCADE, related_name="submissions")
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="ctf_submissions",
    )
    submitted_answer = models.CharField(max_length=500)
    is_correct = models.BooleanField(default=False)
    awarded_points = models.IntegerField(default=0)
    submitted_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "website_ctfsubmission"
        ordering = ["-submitted_at"]
        indexes = [
            models.Index(fields=["question", "user", "is_correct"], name="website_ctf_questio_6360f8_idx"),
        ]
        constraints = [
            # A question is scored once per user, even with concurrent submissions
            models.UniqueConstraint(
                fields=["question", "user"],
                condition=models.Q(is_correct=True),
                name="ctf_single_correct_submission",
            ),
        ]

    def __str__(self):
        status = "CORRECT" if self.is_correct else "WRONG"
        return f"{self.user} -> Q{self.question_id} [{status}] ({self.awarded_points} pts)"


class CTFCategory(models.Model):
    """Category of the taxonomy an instructor defines for one exercise.

    It only groups the ground-truth objectives to report the score by category: it never changes the points.
    """

    case = models.ForeignKey("website.Case", on_delete=models.CASCADE, related_name="ctf_categories")
    name = models.CharField(max_length=100)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["id"]
        verbose_name = "CTF category"
        verbose_name_plural = "CTF categories"
        constraints = [
            models.UniqueConstraint(models.F("case"), Lower("name"), name="ctf_category_unique_name_per_case"),
        ]

    def __str__(self):
        return self.name


class CTFObjective(models.Model):
    """Ground-truth forensic artifact to discover, matched on canonical entity criteria."""

    ENTITY_PROCESS = "process"
    ENTITY_NETWORK = "network"
    ENTITY_INJECTION = "injection"
    ENTITY_REGISTRY = "registry"
    ENTITY_FILE = "file"
    ENTITY_YARA = "yara"
    ENTITY_GENERIC = "generic"
    ENTITY_TYPE_CHOICES = (
        (ENTITY_PROCESS, "Process"),
        (ENTITY_NETWORK, "Network"),
        (ENTITY_INJECTION, "Memory Injection"),
        (ENTITY_REGISTRY, "Registry / Persistence"),
        (ENTITY_FILE, "File / Artifact"),
        (ENTITY_YARA, "YARA Match"),
        (ENTITY_GENERIC, "Generic / Regex"),
    )

    case = models.ForeignKey("website.Case", on_delete=models.CASCADE, related_name="ctf_objectives")
    title = models.CharField(max_length=250)
    description = models.TextField(blank=True, default="")
    entity_type = models.CharField(max_length=20, choices=ENTITY_TYPE_CHOICES, default=ENTITY_GENERIC)
    category = models.ForeignKey(
        CTFCategory,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="objectives",
        help_text="Category of the exercise taxonomy, used only to report the score by category.",
    )
    criteria = models.JSONField(default=dict, blank=True)
    points = models.PositiveIntegerField(default=100)
    required_mitre = models.CharField(max_length=50, blank=True, default="")
    mitre_bonus = models.PositiveIntegerField(default=25)
    order = models.PositiveIntegerField(default=1)
    source_evidence = models.ForeignKey(
        "website.Evidence",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="ctf_objectives",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "website_ctfobjective"
        ordering = ["order", "id"]

    def __str__(self):
        return f"Objective #{self.order}: {self.title} [{self.entity_type}] ({self.points} pts)"


class CTFObjectiveHint(models.Model):
    """Hint of a discovery objective; unlocking it costs ``cost`` points on that objective."""

    objective = models.ForeignKey(CTFObjective, on_delete=models.CASCADE, related_name="hints")
    hint_text = models.TextField()
    cost = models.PositiveIntegerField(default=10)
    unlocked_by = models.ManyToManyField(
        settings.AUTH_USER_MODEL,
        related_name="unlocked_ctf_objective_hints",
        blank=True,
    )

    class Meta:
        db_table = "website_ctfobjectivehint"
        ordering = ["cost", "id"]

    def __str__(self):
        return f"Hint (-{self.cost} pts) for objective {self.objective_id}"


class CTFDiscoverySubmission(models.Model):
    """Artifact submitted against the objectives: TP, FP or duplicate, with points and bonuses."""

    case = models.ForeignKey("website.Case", on_delete=models.CASCADE, related_name="ctf_discovery_submissions")
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="ctf_discovery_submissions",
    )
    objective = models.ForeignKey(
        CTFObjective,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="submissions",
    )
    evidence = models.ForeignKey(
        "website.Evidence",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="ctf_discovery_submissions",
    )
    plugin = models.CharField(max_length=250, blank=True, default="")
    result_row = models.JSONField(default=dict, blank=True)
    canonical_entity = models.JSONField(default=dict, blank=True)
    submitted_mitre = models.CharField(max_length=50, blank=True, default="")
    is_tp = models.BooleanField(default=False)
    is_fp = models.BooleanField(default=False)
    is_duplicate = models.BooleanField(default=False)
    is_first_blood = models.BooleanField(default=False)
    mitre_matched = models.BooleanField(default=False)
    awarded_points = models.IntegerField(default=0)
    submitted_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "website_ctfdiscoverysubmission"
        ordering = ["-submitted_at"]
        indexes = [
            models.Index(fields=["case", "user", "is_tp"], name="website_ctf_case_id_cf1e1d_idx"),
            models.Index(fields=["case", "objective", "is_tp"], name="website_ctf_case_id_91de61_idx"),
        ]

    def __str__(self):
        label = "TP" if self.is_tp else ("DUP" if self.is_duplicate else "FP")
        return f"{self.user} -> Case {self.case_id} [{label}] ({self.awarded_points:+d} pts)"

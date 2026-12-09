import contextlib
import logging
import random
import shutil
from pathlib import Path

from colorfield.fields import ColorField
from django.conf import settings
from django.contrib.postgres.fields import ArrayField
from django.contrib.postgres.indexes import GinIndex
from django.contrib.postgres.search import SearchVector, SearchVectorField
from django.db import models
from django.db.models.signals import post_save, pre_delete
from django.dispatch import receiver
from django.utils import timezone

from orochi.website.defaults import (
    COLOR_PALETTE,
    DUMP_STATUS_COMPLETED,
    DUMP_STATUS_DELETED,
    RESULT,
    SERVICES,
    STATUS,
    IconEnum,
    OSEnum,
    SymbolStatus,
)
from orochi.website.roles import ROLE_ANALYST, ROLE_CHOICES
from orochi.website.tlp import PAP_CHOICES, TLP_CHOICES, default_pap, default_tlp

logger = logging.getLogger(__name__)


class Service(models.Model):
    """External service configuration (VirusTotal, MISP, Ollama, SIEM, TheHive, CAPE, notifications...).

    The ``key`` is stored encrypted with the Django secret key (``enc:`` prefix).
    """

    name = models.PositiveIntegerField(choices=SERVICES, unique=True)
    url = models.CharField(max_length=250)
    key = models.CharField(max_length=500)
    proxy = models.JSONField(null=True, blank=True)
    verify_ssl = models.BooleanField(
        default=True,
        help_text="Verify the TLS certificate of the service. Disable only for self-hosted instances "
        "with self-signed certificates.",
    )
    event_types = models.JSONField(
        default=list,
        blank=True,
        help_text='SIEM and webhook services: orochi.event/v1 types to send, e.g. ["triage.findings", '
        '"watchlist.*"]. Empty = every type.',
    )

    def __str__(self):
        return f"{self.get_name_display()}"

    @property
    def decrypted_key(self) -> str:
        """Returns the decrypted plaintext key if encrypted, or the raw key."""
        if not self.key:
            return ""
        if self.key.startswith("enc:"):
            try:
                from orochi.website.crypto import decrypt_secret

                return decrypt_secret(self.key[4:])
            except Exception:
                # Never hand the ciphertext out as if it were the credential.
                logger.error(
                    "Cannot decrypt key of service %s: SECRET_KEY changed? "
                    "Add the old key to DJANGO_SECRET_KEY_FALLBACKS or re-enter the key.",
                    self.get_name_display(),
                )
                return ""
        return self.key

    def set_encrypted_key(self, raw_key: str):
        """Encrypts and stores a raw key with AES-GCM."""
        if not raw_key:
            self.key = ""
        else:
            from orochi.website.crypto import encrypt_secret

            self.key = f"enc:{encrypt_secret(raw_key)}"

    def save(self, *args, **kwargs):
        """Encrypt a plaintext ``key`` before saving."""
        if self.key and not self.key.startswith("enc:"):
            self.set_encrypted_key(self.key)
        super().save(*args, **kwargs)


class Plugin(models.Model):
    """Volatility plugin known to Orochi, with OS, enable state and execution options."""

    name = models.CharField(max_length=250, unique=True)
    operating_system = models.CharField(choices=OSEnum.choices, default=OSEnum.LINUX, max_length=10)
    disabled = models.BooleanField(default=False)
    comment = models.TextField(blank=True, null=True)
    local_dump = models.BooleanField(default=False)
    vt_check = models.BooleanField(default=False)
    clamav_check = models.BooleanField(default=False)
    regipy_check = models.BooleanField(default=False)
    maxmind_check = models.BooleanField(default=False)
    local = models.BooleanField(default=False)
    local_date = models.DateField(blank=True, null=True)
    min_role = models.CharField(max_length=20, choices=ROLE_CHOICES, default=ROLE_ANALYST)

    def __str__(self):
        return self.name


class UserPlugin(models.Model):
    """Per-user plugin preference: whether the plugin runs automatically on new dumps."""

    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="plugins")
    automatic = models.BooleanField(default=False)
    can_execute = models.BooleanField(
        null=True,
        blank=True,
        default=None,
        help_text="Override execution permission (None = follow role, True = allow, False = deny)",
    )

    class Meta:
        ordering = ("plugin__name",)

    def __str__(self):
        return self.plugin.name


class Folder(models.Model):
    """User folder grouping dumps and cases."""

    name = models.CharField(max_length=250)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="folders")

    class Meta:
        unique_together = ["name", "user"]

    def __str__(self):
        return self.name


class CaseQuerySet(models.QuerySet):
    """Querysets shared by the views and the API."""

    def visible_to(self, user, all_for_superuser=False):
        """Cases the user owns or collaborates on, each once.

        The collaborators join returns the owner's case once per collaborator, so ``distinct()`` is
        what keeps ``get()`` / ``get_object_or_404()`` from raising ``MultipleObjectsReturned``.
        With ``all_for_superuser`` a superuser sees every case.
        """
        if all_for_superuser and user.is_superuser:
            return self.all()
        return self.filter(models.Q(user=user) | models.Q(collaborators=user)).distinct()


class Case(models.Model):
    """Investigation case: evidence, findings, timeline and collaborators.

    With ``is_ctf`` the case is also a CTF challenge (questions, discovery objectives, scoring settings);
    ``ctf_template`` marks a participant's private copy of a published challenge.
    """

    STATUS_OPEN = "Open"
    STATUS_IN_PROGRESS = "In Progress"
    STATUS_CLOSED = "Closed"
    STATUS_CHOICES = (
        (STATUS_OPEN, "Open"),
        (STATUS_IN_PROGRESS, "In Progress"),
        (STATUS_CLOSED, "Closed"),
    )
    CTF_MODE_PRACTICE = "practice"
    CTF_MODE_COMPETITION = "competition"
    CTF_MODE_CHOICES = (
        (CTF_MODE_PRACTICE, "Practice (Live Feedback)"),
        (CTF_MODE_COMPETITION, "Competition (Blind)"),
    )

    name = models.CharField(max_length=250)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="cases")
    collaborators = models.ManyToManyField(settings.AUTH_USER_MODEL, related_name="collaborating_cases", blank=True)
    folder = models.ForeignKey(Folder, on_delete=models.SET_NULL, blank=True, null=True, related_name="cases")
    description = models.TextField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    status = models.CharField(max_length=50, choices=STATUS_CHOICES, default=STATUS_OPEN)
    is_ctf = models.BooleanField(default=False)
    # TLP 2.0 / PAP marking (G4); exports use the most restrictive of the case and its dumps
    tlp = models.CharField("TLP", max_length=20, choices=TLP_CHOICES, default=default_tlp)
    pap = models.CharField("PAP", max_length=10, choices=PAP_CHOICES, default=default_pap)
    ctf_mode = models.CharField(max_length=20, choices=CTF_MODE_CHOICES, default=CTF_MODE_PRACTICE)
    ctf_fp_penalty = models.PositiveIntegerField(default=15)
    ctf_first_blood_bonus = models.PositiveIntegerField(default=0)
    ctf_dynamic_scoring = models.BooleanField(default=False)
    # Published challenge: any user can start a private copy (ctf_template points back here)
    ctf_published = models.BooleanField(default=False)
    ctf_template = models.ForeignKey(
        "self",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="ctf_participant_cases",
    )
    ctf_dumps = models.ManyToManyField("Dump", blank=True, related_name="ctf_challenges")
    search_vector = models.GeneratedField(
        expression=SearchVector("name", config="english") + SearchVector("description", config="english"),
        output_field=SearchVectorField(),
        db_persist=True,
    )

    objects = CaseQuerySet.as_manager()

    class Meta:
        unique_together = ["name", "user"]
        indexes = [GinIndex(fields=["search_vector"], name="case_gin_idx")]

    @property
    def effective_tlp(self) -> str:
        """Most restrictive TLP of the case and its dumps: the marking every export of the case carries (G4)."""
        from orochi.website.tlp import effective_case_tlp

        return effective_case_tlp(self)

    @property
    def effective_pap(self) -> str:
        from orochi.website.tlp import effective_case_pap

        return effective_case_pap(self)

    def __str__(self):
        return self.name


class Evidence(models.Model):
    """Artifact saved to a case: a plugin row (``result_row``) and/or an extracted file of a dump."""

    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="evidences")
    dump = models.ForeignKey(
        "Dump",
        on_delete=models.CASCADE,
        related_name="evidences",
        blank=True,
        null=True,
    )
    plugin = models.CharField(max_length=250, blank=True, null=True)
    result_row = models.JSONField(blank=True, null=True)
    extracted_file = models.CharField(max_length=250, blank=True, null=True)

    name = models.CharField(max_length=250, blank=True, null=True)
    description = models.TextField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name or f"Evidence {self.pk}"


class Finding(models.Model):
    """Analyst conclusion on an Evidence, with severity and optional MITRE ATT&CK technique."""

    SEVERITY_CHOICES = (
        ("Low", "Low"),
        ("Medium", "Medium"),
        ("High", "High"),
        ("Critical", "Critical"),
    )
    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="findings")
    evidence = models.ForeignKey(
        Evidence,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="findings",
    )
    severity = models.CharField(max_length=20, choices=SEVERITY_CHOICES, default="Medium")
    tags = ArrayField(models.CharField(max_length=50), blank=True, null=True, default=list)
    note = models.TextField(blank=True, null=True)
    mitre_attack_technique = models.CharField(max_length=50, blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        try:
            case_name = self.case.name if self.case else "Unknown"
        except Exception:
            case_name = "Unknown"
        return f"Finding {self.pk} for Case {case_name}"


class TimelineEvent(models.Model):
    """Case timeline entry, created automatically for new evidence and findings or added by analysts."""

    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="timeline_events")
    timestamp = models.DateTimeField()
    event_type = models.CharField(max_length=50)
    description = models.TextField()
    source_evidence = models.ForeignKey(Evidence, on_delete=models.SET_NULL, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    # Who recorded the event (manual entries, imports); activity events are attributed in the custody log
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )

    class Meta:
        ordering = ["-timestamp"]

    def __str__(self):
        return f"{self.timestamp} - {self.event_type}"


class ReportTemplate(models.Model):
    """Report template (DOCX for docxtpl or HTML Django template) used by the case report."""

    name = models.CharField(max_length=250, unique=True)
    description = models.TextField(blank=True, null=True)
    template = models.FileField(upload_to="report_templates/")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name


@receiver(post_save, sender=Finding)
def create_finding_timeline_event(sender, instance, created, **kwargs):
    """Add a ``Finding Created`` timeline event to the case of a new Finding."""
    if created:
        TimelineEvent.objects.create(
            case=instance.case,
            timestamp=timezone.now(),
            event_type="Finding Created",
            description=f"A new {instance.severity} finding was added.",
            source_evidence=instance.evidence,
        )


@receiver(post_save, sender=Evidence)
def create_evidence_timeline_event(sender, instance, created, **kwargs):
    """Add an ``Evidence Added`` timeline event to the case of a new Evidence."""
    if created and instance.case:
        TimelineEvent.objects.create(
            case=instance.case,
            timestamp=timezone.now(),
            event_type="Evidence Added",
            description=f"Evidence '{instance.name}' was added to the case.",
            source_evidence=instance,
        )


@receiver(pre_delete, sender=Evidence)
def delete_evidence_timeline_event(sender, instance, **kwargs):
    """Remove the ``Evidence Added`` timeline events of an Evidence being deleted."""
    TimelineEvent.objects.filter(source_evidence=instance, event_type="Evidence Added").delete()


def random_color():
    """Random color from the palette, used as default dump color."""
    return random.choice(COLOR_PALETTE)[0]


class Host(models.Model):
    """Host a memory dump was taken from (several dumps of the same host enable temporal diffs)."""

    CRITICALITY_CHOICES = (("low", "Low"), ("medium", "Medium"), ("high", "High"))

    # unique: concurrent uploads naming the same host share one row (get_or_create retries on IntegrityError)
    name = models.CharField(max_length=250, unique=True)
    description = models.TextField(blank=True, null=True)
    criticality = models.CharField(max_length=10, choices=CRITICALITY_CHOICES, default="medium")
    tags = models.JSONField(default=list, blank=True)
    baseline_dump = models.ForeignKey(
        "Dump",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
        help_text="Golden-image baseline dump for drift comparison (PR-3).",
    )

    def __str__(self):
        return self.name

    class Meta:
        verbose_name_plural = "Hosts"


class DumpManager(models.Manager):
    """Default manager: dumps in the recycle bin are hidden from every list, lookup and relation."""

    def get_queryset(self):
        return super().get_queryset().exclude(status=DUMP_STATUS_DELETED)


class Dump(models.Model):
    """Uploaded memory image with its processing status, symbols diagnosis, hashes and risk score.

    Deleting a dump moves it to the recycle bin (status Deleted, see :mod:`orochi.website.recycle_bin`): ``objects``
    hides it, ``all_objects`` still sees it until it is restored or purged.
    """

    host = models.ForeignKey(Host, on_delete=models.SET_NULL, null=True, blank=True, related_name="dumps")
    operating_system = models.CharField(choices=OSEnum.choices, default=OSEnum.LINUX, max_length=10)
    banner = models.CharField(max_length=500, blank=True, null=True)
    upload = models.FileField(upload_to="uploads")
    regipy_plugins = ArrayField(models.JSONField(blank=True, null=True), blank=True, null=True, default=list)
    folder = models.ForeignKey(Folder, on_delete=models.SET_NULL, blank=True, null=True)
    comment = models.TextField(blank=True, null=True)
    description = models.TextField(blank=True, null=True)
    name = models.CharField(max_length=250)
    index = models.CharField(max_length=250, unique=True)
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    created_at = models.DateTimeField(auto_now_add=True)
    color = ColorField(default=random_color, samples=COLOR_PALETTE, format="hex")
    status = models.PositiveSmallIntegerField(choices=STATUS, default=1)
    symbol_status = models.CharField(
        max_length=20,
        choices=SymbolStatus.choices,
        default=SymbolStatus.UNKNOWN,
        blank=True,
        null=True,
    )
    plugins = models.ManyToManyField(Plugin, through="Result")
    risk_score = models.IntegerField(default=0)
    tlp = models.CharField("TLP", max_length=20, choices=TLP_CHOICES, default=default_tlp)
    pap = models.CharField("PAP", max_length=10, choices=PAP_CHOICES, default=default_pap)
    md5 = models.CharField(max_length=32, blank=True, null=True)
    sha256 = models.CharField(max_length=64, blank=True, null=True)
    size = models.BigIntegerField(null=True)
    suggested_symbols_path = ArrayField(models.CharField(max_length=1000, blank=True, null=True), blank=True, null=True)
    search_vector = models.GeneratedField(
        expression=SearchVector("name", config="english")
        + SearchVector("comment", config="english")
        + SearchVector("description", config="english")
        + SearchVector("banner", config="english")
        + SearchVector("md5", config="english")
        + SearchVector("sha256", config="english"),
        output_field=SearchVectorField(),
        db_persist=True,
    )
    deleted_at = models.DateTimeField(null=True, blank=True)
    deleted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    status_before_delete = models.PositiveSmallIntegerField(choices=STATUS, null=True, blank=True)
    # Evidence as received, before any processing (#1674 FR-1)
    received_name = models.CharField(max_length=255, blank=True, default="")
    received_size = models.BigIntegerField(null=True, blank=True)
    received_sha256 = models.CharField(max_length=64, blank=True, default="")
    original_path = models.CharField(max_length=500, blank=True, default="")

    objects = DumpManager()
    all_objects = models.Manager()

    def __str__(self):
        return self.name

    @property
    def is_deleted(self) -> bool:
        """True while the dump is in the recycle bin."""
        return self.status == DUMP_STATUS_DELETED

    def soft_delete(self, user=None) -> None:
        """Move the dump to the recycle bin, remembering the status to restore."""
        if self.status != DUMP_STATUS_DELETED:
            self.status_before_delete = self.status
        self.status = DUMP_STATUS_DELETED
        self.deleted_at = timezone.now()
        self.deleted_by = user
        self._lifecycle_change = True
        self.save(update_fields=["status", "status_before_delete", "deleted_at", "deleted_by"])

    def restore(self) -> None:
        """Take the dump out of the recycle bin with the status it had (or reached) when deleted."""
        self.status = self.status_before_delete or DUMP_STATUS_COMPLETED
        self.status_before_delete = None
        self.deleted_at = None
        self.deleted_by = None
        self._lifecycle_change = True
        self.save(update_fields=["status", "status_before_delete", "deleted_at", "deleted_by"])

    def save(self, *args, **kwargs):
        """Keep a dump in the recycle bin when a stale instance (e.g. a running upload task) saves it.

        The status the task wanted to set becomes the status restored later.
        """
        lifecycle_change = getattr(self, "_lifecycle_change", False)
        self._lifecycle_change = False
        if self.pk and not lifecycle_change and self.status != DUMP_STATUS_DELETED:
            row = (
                Dump.all_objects.filter(pk=self.pk, status=DUMP_STATUS_DELETED)
                .values("deleted_at", "deleted_by_id")
                .first()
            )
            if row:
                self.status_before_delete = self.status
                self.status = DUMP_STATUS_DELETED
                self.deleted_at = row["deleted_at"]
                self.deleted_by_id = row["deleted_by_id"]
                if kwargs.get("update_fields") is not None:
                    kwargs["update_fields"] = set(kwargs["update_fields"]) | {
                        "status",
                        "status_before_delete",
                        "deleted_at",
                        "deleted_by",
                    }
        super().save(*args, **kwargs)

    class Meta:
        base_manager_name = "all_objects"
        default_manager_name = "objects"
        permissions = (("can_see", "Can See"),)
        verbose_name_plural = "Dumps"
        unique_together = ["name", "author"]
        indexes = [GinIndex(fields=["search_vector"], name="dump_gin_idx")]


class IntegrityCheck(models.Model):
    """Hash of a dump's evidence taken at a point in time (#1674 FR-1, FR-2): on receipt, after extraction, on demand."""

    KIND_CHOICES = (("received", "As received"), ("image", "Memory image"), ("verify", "Verification"))
    dump = models.ForeignKey(Dump, on_delete=models.CASCADE, related_name="integrity_checks")
    kind = models.CharField(max_length=20, choices=KIND_CHOICES)
    checked_at = models.DateTimeField(auto_now_add=True)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    target = models.CharField(max_length=500, blank=True, default="")
    expected_sha256 = models.CharField(max_length=64, blank=True, default="")
    actual_sha256 = models.CharField(max_length=64, blank=True, default="")
    ok = models.BooleanField(null=True)
    detail = models.TextField(blank=True, default="")

    class Meta:
        ordering = ("-checked_at",)

    def __str__(self):
        return f"{self.dump} {self.kind} {'ok' if self.ok else 'MISMATCH' if self.ok is False else ''}"


class ResultManager(models.Manager):
    """Manager resolving Results by natural key ``(dump name, plugin name)`` for fixtures."""

    def get_by_natural_key(self, dump_name, plugin_name):
        """Result of the named plugin on the named dump."""
        dump = Dump.objects.get(name=dump_name)
        plugin = Plugin.objects.get(name=plugin_name)
        return self.get(dump=dump, plugin=plugin)


class Result(models.Model):
    """Run of one plugin on one dump: status, description and parameters."""

    dump = models.ForeignKey(Dump, on_delete=models.CASCADE)
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE)
    result = models.PositiveSmallIntegerField(choices=RESULT, default=0)
    description = models.TextField(blank=True, null=True)
    parameter = models.JSONField(blank=True, null=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = ResultManager()

    class Meta:
        unique_together = (
            "dump",
            "plugin",
        )

    def __str__(self):
        try:
            dump_name = self.dump.name if self.dump_id else "Unknown"
        except Dump.DoesNotExist:
            dump_name = "Unknown"
        try:
            plugin_name = self.plugin.name if self.plugin_id else "Unknown"
        except Exception:
            plugin_name = "Unknown"
        return f"{dump_name} [{plugin_name}]"

    def natural_key(self):
        """``(dump name, plugin name)``."""
        return (self.dump.name, self.plugin.name)


class ResultRun(models.Model):
    """One execution of a plugin on a dump: who, when, with which tools, symbols and parameters (#1674).

    Re-running a plugin replaces the rows of its Result; the previous rows are first archived as a gzipped
    JSON snapshot referenced here, so every run stays retrievable (FR-4) and attributable (FR-5, FR-8).
    """

    result = models.ForeignKey(Result, on_delete=models.CASCADE, related_name="runs")
    number = models.PositiveIntegerField()
    status = models.PositiveSmallIntegerField(choices=RESULT, default=1)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    reason = models.CharField(max_length=100, blank=True, default="")
    parameters = models.JSONField(default=dict, blank=True)
    volatility_version = models.CharField(max_length=40, blank=True, default="")
    plugin_version = models.CharField(max_length=40, blank=True, default="")
    symbols = models.JSONField(default=list, blank=True)
    row_count = models.PositiveIntegerField(default=0)
    rows_sha256 = models.CharField(max_length=64, blank=True, default="")
    snapshot_path = models.CharField(max_length=500, blank=True, default="")
    snapshot_sha256 = models.CharField(max_length=64, blank=True, default="")
    snapshot_size = models.BigIntegerField(default=0)
    snapshot_deleted_at = models.DateTimeField(null=True, blank=True)
    snapshot_deleted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )

    class Meta:
        ordering = ("-number",)
        unique_together = ("result", "number")

    def __str__(self):
        return f"{self.result} run {self.number}"

    @property
    def has_snapshot(self) -> bool:
        """True while the archived rows of this run can be downloaded."""
        return bool(self.snapshot_path) and self.snapshot_deleted_at is None


class Value(models.Model):
    """One output row of a plugin Result (JSON), full-text indexed for the global search."""

    # ``value_result_idx`` below already indexes the column: no second automatic FK index (audit N2)
    result = models.ForeignKey(Result, on_delete=models.CASCADE, db_index=False)
    value = models.JSONField(blank=True, null=True)
    search_vector = models.GeneratedField(
        expression=SearchVector("value", config="english"),
        output_field=SearchVectorField(),
        db_persist=True,
    )

    class Meta:
        indexes = [
            GinIndex(fields=["search_vector"], name="value_gin_idx"),
            GinIndex(fields=["value"], name="value_jsonb_gin_idx"),
            models.Index(fields=["result"], name="value_result_idx"),
        ]


class ValueAnnotation(models.Model):
    """Analyst note on a plugin row: comment, false positive, suspicious or verified threat."""

    STATUS_CHOICES = (
        ("comment", "Comment"),
        ("false_positive", "False Positive"),
        ("suspicious", "Suspicious"),
        ("verified_threat", "Verified Threat"),
        ("resolved", "Resolved"),
    )
    # U3: a re-run replaces the rows of a Result. Annotations are detached first (value -> NULL, row kept),
    # then re-attached by ``row_sha256`` to the identical new row; those left without a match are ``orphaned``.
    value = models.ForeignKey(Value, on_delete=models.SET_NULL, null=True, blank=True, related_name="annotations")
    result = models.ForeignKey(Result, on_delete=models.CASCADE, null=True, blank=True, related_name="annotations")
    row_sha256 = models.CharField(max_length=64, blank=True, default="", db_index=True)
    row = models.JSONField(null=True, blank=True)
    orphaned = models.BooleanField(default=False)
    parent = models.ForeignKey(
        "self",
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="replies",
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="value_annotations",
    )
    status = models.CharField(max_length=30, choices=STATUS_CHOICES, default="comment")
    comment = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("-created_at",)
        indexes = [
            models.Index(fields=["value", "created_at"]),
        ]

    def save(self, *args, **kwargs):
        if self.value_id and (not self.result_id or not self.row_sha256):
            from orochi.website.result_history import row_hash

            row = Value.objects.filter(pk=self.value_id).values_list("result_id", "value").first()
            if row:
                self.result_id = self.result_id or row[0]
                self.row_sha256 = self.row_sha256 or row_hash(row[1])
        super().save(*args, **kwargs)

    def __str__(self):
        return f"Annotation #{self.pk} on Value {self.value_id} by {self.user}"


class DumpSecret(models.Model):
    """Secret or credential found by the secrets scanner: matched value, masked copy for display, PID and offset."""

    CATEGORY_CHOICES = (
        ("aws", "AWS Credentials"),
        ("private_key", "Private Key (PEM/SSH)"),
        ("jwt", "JWT Token"),
        ("api_key", "API Key / Token"),
        ("db_uri", "Database Connection URI"),
        ("password", "Password / Generic Credential"),
    )
    dump = models.ForeignKey(Dump, on_delete=models.CASCADE, related_name="secrets")
    category = models.CharField(max_length=50, choices=CATEGORY_CHOICES)
    rule_name = models.CharField(max_length=150)
    matched_data = models.TextField()
    masked_data = models.TextField()
    offset = models.CharField(max_length=50, blank=True, null=True)
    pid = models.IntegerField(blank=True, null=True)
    process_name = models.CharField(max_length=255, blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-created_at",)
        indexes = [
            models.Index(fields=["dump", "category"]),
        ]

    def __str__(self):
        return f"Secret [{self.category}] in {self.dump.name} ({self.rule_name})"


class TriageFinding(models.Model):
    """Detection rule hit on a dump, with severity, MITRE technique, disposition and the matching row."""

    SEVERITY_CHOICES = (
        ("Critical", "Critical"),
        ("High", "High"),
        ("Medium", "Medium"),
        ("Low", "Low"),
        ("Info", "Info"),
    )
    STATUS_OPEN = "open"
    STATUS_FALSE_POSITIVE = "false_positive"
    STATUS_ACCEPTED = "accepted"
    STATUS_ESCALATED = "escalated"
    STATUS_CHOICES = (
        (STATUS_OPEN, "Open"),
        (STATUS_FALSE_POSITIVE, "False Positive"),
        (STATUS_ACCEPTED, "Accepted Risk"),
        (STATUS_ESCALATED, "Escalated"),
    )
    dump = models.ForeignKey(Dump, on_delete=models.CASCADE, related_name="triage_findings")
    rule_id = models.CharField(max_length=100)
    rule_name = models.CharField(max_length=255)
    category = models.CharField(max_length=100)
    severity = models.CharField(max_length=20, choices=SEVERITY_CHOICES)
    score = models.IntegerField(default=10)
    mitre_technique = models.CharField(max_length=255, blank=True, null=True)
    description = models.TextField()
    evidence_snippet = models.TextField(blank=True, null=True)
    entity = models.CharField(max_length=255, blank=True, null=True)
    raw_data = models.JSONField(blank=True, null=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default=STATUS_OPEN)
    disposition_note = models.TextField(blank=True, default="")
    disposition_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="triage_dispositions",
    )
    disposition_at = models.DateTimeField(null=True, blank=True)
    suppressed_by_rule = models.ForeignKey(
        "DetectionRule",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="suppressed_findings",
    )
    # sha256 of (rule_id, entity, canonical raw_data): the finding's identity across re-evaluations (R1/U2)
    fingerprint = models.CharField(max_length=64, default="", blank=True)
    # Case finding this triage finding was promoted to (U2)
    case_finding = models.ForeignKey(
        Finding,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="triage_findings",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-score", "-created_at")
        indexes = [
            models.Index(fields=["dump", "severity"]),
            models.Index(fields=["dump", "status"]),
        ]
        constraints = [
            models.UniqueConstraint(fields=["dump", "fingerprint"], name="triagefinding_unique_fingerprint"),
        ]

    @property
    def is_suppressed(self) -> bool:
        return self.status in (self.STATUS_FALSE_POSITIVE, self.STATUS_ACCEPTED)

    def save(self, *args, **kwargs):
        if not self.fingerprint:
            from orochi.website.detection.fingerprint import finding_fingerprint

            self.fingerprint = finding_fingerprint(self.rule_id, self.entity, self.raw_data)
        super().save(*args, **kwargs)

    def __str__(self):
        try:
            dump_label = self.dump.name if self.dump_id else "unassigned"
        except Dump.DoesNotExist:
            dump_label = f"dump #{self.dump_id}"
        return f"[{self.severity}] {self.rule_name} on {dump_label}"


class DumpNarrative(models.Model):
    """AI triage narrative of a dump, with the evidence hash, citations and the hallucination check."""

    dump = models.ForeignKey(Dump, on_delete=models.CASCADE, related_name="narratives")
    author = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="dump_narratives",
    )
    model_name = models.CharField(max_length=100, default="llama3.2:1b")
    raw_narrative = models.TextField()
    formatted_narrative = models.TextField()
    evidence_hash = models.CharField(max_length=64, blank=True, null=True)
    citations = models.JSONField(default=list, blank=True)
    hallucination_check = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-created_at",)
        indexes = [
            models.Index(fields=["dump", "-created_at"]),
        ]

    def __str__(self):
        return f"AI Narrative for {self.dump.name} ({self.model_name}) at {self.created_at}"


class Indicator(models.Model):
    """Global indicator archive shared across dumps with TTL-cached threat intelligence enrichment (B2)."""

    IOC_TYPE_CHOICES = (
        ("ip", "IP Address"),
        ("domain", "Domain Name"),
        ("url", "URL"),
        ("hash_sha256", "SHA256 Hash"),
        ("hash_md5", "MD5 Hash"),
        ("yara", "YARA Rule Match"),
    )
    ioc_type = models.CharField(max_length=30, choices=IOC_TYPE_CHOICES)
    value = models.CharField(max_length=500)
    enrichment = models.JSONField(default=dict, blank=True)
    is_malicious = models.BooleanField(default=False)
    threat_score = models.IntegerField(default=0)
    enriched_at = models.DateTimeField(null=True, blank=True)
    source = models.CharField(max_length=120, blank=True, default="", db_index=True)
    valid_until = models.DateTimeField(null=True, blank=True, db_index=True)
    tlp = models.CharField(max_length=20, choices=TLP_CHOICES, default=default_tlp)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("-threat_score", "-updated_at")
        unique_together = ("ioc_type", "value")
        indexes = [
            models.Index(fields=["ioc_type", "value"]),
            models.Index(fields=["is_malicious", "threat_score"]),
        ]

    def __str__(self):
        return f"[{self.get_ioc_type_display()}] {self.value}"


class DumpIOC(models.Model):
    """Indicator of compromise extracted from a dump (IP, domain, URL, hash...) with enrichment data."""

    IOC_TYPE_CHOICES = Indicator.IOC_TYPE_CHOICES
    dump = models.ForeignKey(Dump, on_delete=models.CASCADE, related_name="iocs")
    indicator = models.ForeignKey(
        Indicator,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="dump_iocs",
    )
    ioc_type = models.CharField(max_length=30, choices=IOC_TYPE_CHOICES)
    value = models.CharField(max_length=500)
    source_plugin = models.CharField(max_length=150)
    context = models.JSONField(default=dict, blank=True)
    enrichment = models.JSONField(default=dict, blank=True)
    is_malicious = models.BooleanField(default=False)
    threat_score = models.IntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-threat_score", "-created_at")
        indexes = [
            models.Index(fields=["dump", "ioc_type"]),
            models.Index(fields=["dump", "is_malicious"]),
        ]
        unique_together = ("dump", "ioc_type", "value")

    def __str__(self):
        return f"[{self.get_ioc_type_display()}] {self.value} ({self.dump.name})"


class Bookmark(models.Model):
    """Saved plugin view (plugin, dumps, search query) of a user."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="bookmarks")
    indexes = models.ManyToManyField(Dump)
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE)
    name = models.CharField(max_length=250)
    icon = models.CharField(choices=IconEnum.choices, default=IconEnum.SS_ORI, max_length=50)
    star = models.BooleanField(default=False)
    query = models.CharField(max_length=500, blank=True, null=True)

    class Meta:
        unique_together = ["name", "user"]

    @property
    def indexes_list(self):
        """Comma separated indexes of the bookmarked dumps (for URLs)."""
        return ",".join([p.index for p in self.indexes.all()])

    @property
    def indexes_names_list(self):
        """Comma separated names of the bookmarked dumps (for display)."""
        return ", ".join([p.name for p in self.indexes.all()])

    def __str__(self):
        return f"{self.name}"


@receiver(pre_delete, sender=Dump)
def delete_dump_related(sender, instance, **kwargs):
    """Before deleting a dump, remove its bookmarks, results, media folder and uploaded file."""
    Bookmark.objects.filter(indexes=instance).delete()
    instance.result_set.all().delete()
    dump_dir = Path(settings.MEDIA_ROOT) / instance.index
    if dump_dir.exists():
        shutil.rmtree(dump_dir, ignore_errors=True)
    if instance.upload:
        with contextlib.suppress(Exception):
            instance.upload.delete(save=False)


def user_directory_path(instance, filename):
    """Upload path helper kept only because migration 0033 references it; no current field uses it."""
    return "user_{0}/{1}"


class CustomRule(models.Model):
    """User YARA rule file, private or public to all users."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="rules")
    name = models.CharField(max_length=250)
    public = models.BooleanField(default=False)
    path = models.CharField(max_length=255)
    default = models.BooleanField(default=False)


class TaskLog(models.Model):
    """Background task tracked from submission to completion (status, result, error, owner)."""

    task_id = models.CharField(max_length=255, unique=True)
    name = models.CharField(max_length=255)
    status = models.CharField(max_length=50, default="Submitted")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    error = models.TextField(blank=True, null=True)
    result = models.TextField(blank=True, null=True)

    def __str__(self):
        return f"{self.name} ({self.task_id})"


class EventDelivery(models.Model):
    """Outbox row: one orochi.event/v1 event to deliver to one organisation service (SIEM, webhook) (A2).

    The unique ``(event_id, service)`` pair makes delivery idempotent: an occurrence reaches each service once,
    whatever the number of users who can see it. Failed attempts are retried by the scheduler with backoff.
    """

    STATUS_PENDING = "pending"
    STATUS_DELIVERED = "delivered"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = (
        (STATUS_PENDING, "Pending"),
        (STATUS_DELIVERED, "Delivered"),
        (STATUS_FAILED, "Failed"),
    )

    event_id = models.CharField(max_length=64)
    event_type = models.CharField(max_length=64)
    service = models.ForeignKey(Service, on_delete=models.CASCADE, related_name="event_deliveries")
    payload = models.JSONField(default=dict)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING)
    attempts = models.PositiveSmallIntegerField(default=0)
    last_status_code = models.PositiveSmallIntegerField(null=True, blank=True)
    last_error = models.CharField(max_length=500, blank=True, default="")
    next_attempt_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    delivered_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["event_id", "service"], name="event_delivery_once")]
        indexes = [models.Index(fields=["status", "next_attempt_at"], name="event_delivery_due")]
        ordering = ["-created_at"]
        verbose_name_plural = "event deliveries"

    def __str__(self):
        return f"{self.event_type} {self.event_id} -> {self.service} ({self.status})"


class Playbook(models.Model):
    """Named set of plugins to run together on a dump for an incident response scenario."""

    playbook_id = models.SlugField(max_length=100, unique=True)
    name = models.CharField(max_length=255)
    description = models.TextField(blank=True, null=True)
    operating_system = models.CharField(choices=OSEnum.choices, default=OSEnum.WINDOWS, max_length=10)
    plugins = models.ManyToManyField(Plugin, related_name="playbooks", blank=True)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="custom_playbooks",
        null=True,
        blank=True,
    )
    icon = models.CharField(max_length=50, default="fa-bolt")
    color = models.CharField(max_length=50, default="blue")
    tags = models.JSONField(default=list, blank=True)
    # Graph of blocks (start, run_plugins, has_result, filter, if, ...) run as plugins finish; see
    # orochi.website.workflows. When empty the playbook is the plain list of ``plugins``.
    workflow = models.JSONField(null=True, blank=True)
    version = models.PositiveIntegerField(default=1)
    # Who sees the playbook (P4): its author only, every user of the instance, or the platform library (admins)
    VISIBILITY_PRIVATE = "private"
    VISIBILITY_TEAM = "team"
    VISIBILITY_GLOBAL = "global"
    VISIBILITY_CHOICES = (
        (VISIBILITY_PRIVATE, "Private"),
        (VISIBILITY_TEAM, "Team"),
        (VISIBILITY_GLOBAL, "Global"),
    )
    visibility = models.CharField(max_length=10, choices=VISIBILITY_CHOICES, default=VISIBILITY_PRIVATE)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.name} ({self.operating_system})"

    @property
    def plugin_names(self):
        """Names of the plugins of the playbook."""
        return list(self.plugins.values_list("name", flat=True))


class UserPlaybookPreference(models.Model):
    """Per-user auto-run preference for any playbook (built-in or custom), mirroring UserPlugin.automatic."""

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="playbook_preferences",
    )
    playbook_id = models.SlugField(max_length=100)
    auto_run = models.BooleanField(default=False)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ("user", "playbook_id")

    def __str__(self):
        return f"{self.user} -> {self.playbook_id} (auto_run={self.auto_run})"


class ForensicNode(models.Model):
    """Node of the case forensic graph (process, socket, user, hash...) built from plugin results."""

    NODE_TYPES = (
        ("process", "Process"),
        ("socket", "Network Socket"),
        ("user", "User / Token"),
        ("hash", "File Hash / IOC"),
        ("file", "File / Artifact"),
        ("registry", "Registry Key"),
    )
    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="graph_nodes")
    dump = models.ForeignKey(Dump, on_delete=models.CASCADE, related_name="nodes")
    node_type = models.CharField(max_length=30, choices=NODE_TYPES)
    label = models.CharField(max_length=255)
    canonical_id = models.CharField(max_length=255)
    attributes = models.JSONField(default=dict, blank=True)
    first_seen = models.DateTimeField(null=True, blank=True)
    is_malicious = models.BooleanField(default=False)

    class Meta:
        unique_together = ("case", "canonical_id")
        indexes = [
            models.Index(fields=["case", "node_type"]),
            models.Index(fields=["canonical_id"]),
        ]

    def __str__(self):
        return f"{self.label} ({self.node_type})"


class ForensicEdge(models.Model):
    """Relation between two forensic graph nodes (spawns, injects, connects, authenticates...)."""

    EDGE_TYPES = (
        ("spawns", "Spawned Process"),
        ("injects", "Memory Injection"),
        ("connects", "Network Connection"),
        ("authenticates", "Authentication / Token"),
        ("writes", "File Write"),
    )
    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="graph_edges")
    source = models.ForeignKey(ForensicNode, on_delete=models.CASCADE, related_name="out_edges")
    target = models.ForeignKey(ForensicNode, on_delete=models.CASCADE, related_name="in_edges")
    edge_type = models.CharField(max_length=30, choices=EDGE_TYPES)
    timestamp = models.DateTimeField(null=True, blank=True)
    metadata = models.JSONField(default=dict, blank=True)

    class Meta:
        indexes = [models.Index(fields=["case", "edge_type"])]

    def __str__(self):
        return f"{self.source.label} --[{self.edge_type}]--> {self.target.label}"


class CaseNote(models.Model):
    """Markdown note written by an analyst on a case."""

    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="notes")
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="case_notes")
    title = models.CharField(max_length=255)
    content = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.title} by {self.author}"


class HostDiff(models.Model):
    """Temporal diff between two consecutive dumps of the same host, computed when the later one completes."""

    host = models.ForeignKey(Host, on_delete=models.CASCADE, related_name="diffs")
    dump_before = models.ForeignKey(Dump, on_delete=models.CASCADE, related_name="+")
    dump_after = models.ForeignKey(Dump, on_delete=models.CASCADE, related_name="host_diffs")
    summary = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        unique_together = ("dump_before", "dump_after")

    def __str__(self):
        return f"{self.host} {self.dump_before} -> {self.dump_after}"

    @property
    def has_changes(self) -> bool:
        """True when the later dump has new processes, injected regions or connections."""
        s = self.summary or {}
        return bool(s.get("new_processes") or s.get("new_injected") or s.get("new_connections"))


class WatchlistHit(models.Model):
    """Plugin row matched by a watchlist (resilient to plugin re-runs via row_sha256 + row JSON snapshot)."""

    watchlist = models.ForeignKey("DetectionRule", on_delete=models.CASCADE, related_name="hits")
    dump = models.ForeignKey(Dump, on_delete=models.CASCADE, related_name="watchlist_hits")
    result = models.ForeignKey(Result, on_delete=models.CASCADE, related_name="+")
    value = models.ForeignKey(Value, on_delete=models.SET_NULL, null=True, blank=True, related_name="+")
    row_sha256 = models.CharField(max_length=64, blank=True, default="", db_index=True)
    row = models.JSONField(default=dict, blank=True)
    preview = models.CharField(max_length=400, blank=True, default="")
    matches = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        unique_together = ("watchlist", "value")

    def __str__(self):
        return f"{self.watchlist} @ {self.dump}"


class DetectionRule(models.Model):
    """Unified detection, watchlist, standing-hunt and suppression rule definition."""

    ENGINE_TEXT = "text"
    ENGINE_YARA = "yara"
    ENGINE_SIGMA = "sigma"
    ENGINE_IOC = "ioc"
    ENGINE_SUPPRESSION = "suppression"
    ENGINE_CHOICES = (
        (ENGINE_TEXT, "Text"),
        (ENGINE_YARA, "YARA"),
        (ENGINE_SIGMA, "Sigma"),
        (ENGINE_IOC, "IOC"),
        (ENGINE_SUPPRESSION, "Suppression"),
    )

    MODE_TRIAGE = "triage"
    MODE_WATCH = "watch"
    MODE_HUNT = "hunt"
    MODE_SUPPRESS = "suppress"
    MODE_CHOICES = (
        (MODE_TRIAGE, "Triage Detection"),
        (MODE_WATCH, "Reactive Watchlist"),
        (MODE_HUNT, "Reusable / Standing Hunt"),
        (MODE_SUPPRESS, "Triage Suppression"),
    )

    VISIBILITY_PRIVATE = "private"
    VISIBILITY_TEAM = "team"
    VISIBILITY_GLOBAL = "global"
    VISIBILITY_CHOICES = (
        (VISIBILITY_PRIVATE, "Private"),
        (VISIBILITY_TEAM, "Team"),
        (VISIBILITY_GLOBAL, "Global"),
    )

    SCOPE_GLOBAL = "global"
    SCOPE_HOST = "host"
    SCOPE_CASE = "case"
    SCOPE_CHOICES = (
        (SCOPE_GLOBAL, "Global"),
        (SCOPE_HOST, "Host"),
        (SCOPE_CASE, "Case"),
    )

    SEVERITY_CHOICES = (
        ("Low", "Low"),
        ("Medium", "Medium"),
        ("High", "High"),
        ("Critical", "Critical"),
    )

    KIND_TEXT = ENGINE_TEXT
    KIND_YARA = ENGINE_YARA
    KIND_CHOICES = (
        (ENGINE_TEXT, "Text"),
        (ENGINE_YARA, "YARA"),
    )

    name = models.CharField(max_length=255)
    slug = models.SlugField(max_length=140, unique=True)
    description = models.TextField(blank=True, default="")
    engine = models.CharField(max_length=16, choices=ENGINE_CHOICES)
    mode = models.CharField(max_length=16, choices=MODE_CHOICES)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="detection_rules",
    )
    visibility = models.CharField(max_length=16, choices=VISIBILITY_CHOICES, default=VISIBILITY_PRIVATE)
    enabled = models.BooleanField(default=True)

    operating_system = models.CharField(choices=OSEnum.choices, max_length=10, blank=True, default="")
    plugin_filter = models.CharField(max_length=255, blank=True, default="*")
    plugins = models.ManyToManyField(Plugin, blank=True, related_name="+")
    definition = models.TextField(blank=True, default="")
    custom_rule = models.ForeignKey(CustomRule, on_delete=models.SET_NULL, null=True, blank=True, related_name="+")

    scope = models.CharField(max_length=20, choices=SCOPE_CHOICES, default=SCOPE_GLOBAL)
    host = models.ForeignKey(Host, on_delete=models.CASCADE, null=True, blank=True, related_name="detection_rules")
    case = models.ForeignKey(Case, on_delete=models.CASCADE, null=True, blank=True, related_name="detection_rules")
    reason = models.TextField(blank=True, default="")
    expires_at = models.DateTimeField(null=True, blank=True)

    config = models.JSONField(default=dict, blank=True)
    legacy_kind = models.CharField(max_length=32, blank=True, default="")
    legacy_id = models.PositiveIntegerField(null=True, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("name",)
        indexes = [
            models.Index(fields=["mode", "enabled"]),
            models.Index(fields=["engine", "enabled"]),
            models.Index(fields=["scope", "enabled"]),
            models.Index(fields=["legacy_kind", "legacy_id"]),
        ]

    def __str__(self):
        return f"[{self.get_mode_display()}/{self.get_engine_display()}] {self.name}"

    def save(self, *args, **kwargs):
        if not self.slug:
            from orochi.website.rules_engine import unique_rule_slug

            self.slug = unique_rule_slug(self.name or self.mode or "rule", exclude_pk=self.pk)
        super().save(*args, **kwargs)

    # Lightweight compatibility properties for templates and legacy consumers
    @property
    def kind(self) -> str:
        return self.engine

    @kind.setter
    def kind(self, value: str) -> None:
        self.engine = value

    def get_kind_display(self) -> str:
        return self.get_engine_display()

    @property
    def query(self) -> str:
        return self.definition if self.engine == self.ENGINE_TEXT else ""

    @query.setter
    def query(self, value: str) -> None:
        if self.engine in ("", self.ENGINE_TEXT):
            self.definition = value or ""

    @property
    def yara_source(self) -> str:
        return self.definition if self.engine == self.ENGINE_YARA else ""

    @yara_source.setter
    def yara_source(self, value: str) -> None:
        if self.engine == self.ENGINE_YARA:
            self.definition = value or ""

    @property
    def yaml_content(self) -> str:
        return self.definition if self.engine == self.ENGINE_SIGMA else ""

    @yaml_content.setter
    def yaml_content(self, value: str) -> None:
        if self.engine in ("", self.ENGINE_SIGMA):
            self.definition = value or ""

    @property
    def rule_id(self) -> str:
        return self.definition if self.engine == self.ENGINE_SUPPRESSION else ""

    @rule_id.setter
    def rule_id(self, value: str) -> None:
        if self.engine in ("", self.ENGINE_SUPPRESSION):
            self.definition = value or ""

    @property
    def is_active(self) -> bool:
        return self.enabled

    @is_active.setter
    def is_active(self, value: bool) -> None:
        self.enabled = bool(value)

    @property
    def notify(self) -> bool:
        return bool((self.config or {}).get("notify", True))

    @notify.setter
    def notify(self, value: bool) -> None:
        cfg = dict(self.config or {})
        cfg["notify"] = bool(value)
        self.config = cfg

    @property
    def severity(self) -> str:
        return str((self.config or {}).get("severity") or "High")

    @severity.setter
    def severity(self, value: str) -> None:
        cfg = dict(self.config or {})
        cfg["severity"] = value
        self.config = cfg

    @property
    def score(self) -> int:
        val = (self.config or {}).get("score")
        return int(val) if val is not None else 30

    @score.setter
    def score(self, value: int) -> None:
        cfg = dict(self.config or {})
        cfg["score"] = int(value)
        self.config = cfg

    @property
    def mitre_technique(self) -> str:
        return str((self.config or {}).get("mitre_technique") or "")

    @mitre_technique.setter
    def mitre_technique(self, value: str) -> None:
        cfg = dict(self.config or {})
        cfg["mitre_technique"] = value or ""
        self.config = cfg

    @property
    def entity_pattern(self) -> str:
        return str((self.config or {}).get("entity_pattern") or "")

    @entity_pattern.setter
    def entity_pattern(self, value: str) -> None:
        cfg = dict(self.config or {})
        cfg["entity_pattern"] = value or ""
        self.config = cfg

    @property
    def created_by(self):
        return self.owner

    @created_by.setter
    def created_by(self, value) -> None:
        self.owner = value

    @property
    def created_by_id(self):
        return self.owner_id

    @created_by_id.setter
    def created_by_id(self, value) -> None:
        self.owner_id = value

    @property
    def author(self):
        return self.owner

    @author.setter
    def author(self, value) -> None:
        self.owner = value

    @property
    def author_id(self):
        return self.owner_id

    @author_id.setter
    def author_id(self, value) -> None:
        self.owner_id = value

    def matches(self, rule_id: str, entity: str | None = None) -> bool:
        """Return True if this active, non-expired suppression rule matches ``(rule_id, entity)``."""
        from orochi.website.rules_engine.matchers import rule_matches_finding

        return rule_matches_finding(self, rule_id, entity)


class PlaybookRun(models.Model):
    """One execution of a workflow playbook on a dump: the graph snapshot, what ran and what it waits for."""

    STATUS_RUNNING = "running"
    STATUS_COMPLETED = "completed"
    STATUS_ABORTED = "aborted"
    STATUS_CHOICES = ((STATUS_RUNNING, "Running"), (STATUS_COMPLETED, "Completed"), (STATUS_ABORTED, "Aborted"))

    dump = models.ForeignKey(Dump, on_delete=models.CASCADE, related_name="playbook_runs")
    playbook_id = models.CharField(max_length=100)
    playbook_name = models.CharField(max_length=255, blank=True, default="")
    version = models.PositiveIntegerField(default=1)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    workflow = models.JSONField(default=dict)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default=STATUS_RUNNING)
    node_log = models.JSONField(default=list, blank=True)
    # node id -> plugin names the node still waits for
    waiting = models.JSONField(default=dict, blank=True)
    # node id -> values passed downstream by a filter node
    context = models.JSONField(default=dict, blank=True)
    steps = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["dump", "status"])]

    def __str__(self):
        return f"{self.playbook_id} on {self.dump} ({self.status})"


class CaseDumpShare(models.Model):
    """``can_see`` on a dump granted to a collaborator by sharing the dumps of a case (audit N1).

    Kept so the permission can be taken back when the collaborator leaves the case, the dump is no longer
    linked to it or the case is deleted; see ``orochi.website.case_sharing``.
    """

    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="dump_shares")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="+")
    dump = models.ForeignKey(Dump, on_delete=models.CASCADE, related_name="case_shares")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ("case", "user", "dump")

    def __str__(self):
        return f"{self.user} sees {self.dump} through {self.case}"


class HuntRun(models.Model):
    """Retro-hunt over every dump its owner can see, with a text, YARA or Sigma query (P2).

    Runs asynchronously, records its progress and stores every hit up to ``MAX_HITS``: when the cap is reached
    the run says so (``truncated``) instead of silently stopping.
    """

    KIND_TEXT = "text"
    KIND_YARA = "yara"
    KIND_SIGMA = "sigma"
    KIND_CHOICES = ((KIND_TEXT, "Text"), (KIND_YARA, "YARA"), (KIND_SIGMA, "Sigma"))
    STATUS_QUEUED = "queued"
    STATUS_RUNNING = "running"
    STATUS_DONE = "done"
    STATUS_ERROR = "error"
    STATUS_CANCELLED = "cancelled"
    STATUS_CHOICES = (
        (STATUS_QUEUED, "Queued"),
        (STATUS_RUNNING, "Running"),
        (STATUS_DONE, "Done"),
        (STATUS_ERROR, "Error"),
        (STATUS_CANCELLED, "Cancelled"),
    )
    MAX_HITS = 10000
    SCHEDULE_CHOICES = (
        (0, "One-shot"),
        (1, "Every 1 hour"),
        (6, "Every 6 hours"),
        (24, "Every 24 hours"),
    )

    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="hunt_runs")
    rule = models.ForeignKey(DetectionRule, on_delete=models.SET_NULL, null=True, blank=True, related_name="hunt_runs")
    name = models.CharField(max_length=200, blank=True, default="")
    kind = models.CharField(max_length=10, choices=KIND_CHOICES, default=KIND_TEXT)
    query = models.TextField()
    host = models.ForeignKey(Host, on_delete=models.SET_NULL, null=True, blank=True, related_name="+")
    case = models.ForeignKey(Case, on_delete=models.SET_NULL, null=True, blank=True, related_name="+")
    plugin_filter = models.CharField(max_length=255, blank=True, default="")
    schedule_hours = models.PositiveIntegerField(default=0, choices=SCHEDULE_CHOICES)
    last_scanned_dump_id = models.PositiveIntegerField(default=0)
    next_run_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default=STATUS_QUEUED)
    dumps_total = models.PositiveIntegerField(default=0)
    dumps_done = models.PositiveIntegerField(default=0)
    rows_scanned = models.BigIntegerField(default=0)
    hits_count = models.PositiveIntegerField(default=0)
    truncated = models.BooleanField(default=False)
    error = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-created_at",)

    def __str__(self):
        return f"Hunt {self.pk} ({self.kind}) by {self.owner_id}"

    @property
    def is_active(self) -> bool:
        return self.status in (self.STATUS_QUEUED, self.STATUS_RUNNING)

    @property
    def progress(self) -> int:
        return int(100 * self.dumps_done / self.dumps_total) if self.dumps_total else (0 if self.is_active else 100)


class HuntHit(models.Model):
    """One matching plugin row of a hunt; the row is copied so the hit survives a re-run of the plugin."""

    run = models.ForeignKey(HuntRun, on_delete=models.CASCADE, related_name="hits")
    dump = models.ForeignKey(Dump, on_delete=models.CASCADE, related_name="+")
    plugin = models.CharField(max_length=250)
    value_id = models.BigIntegerField(null=True, blank=True)
    row = models.JSONField(default=dict)
    matches = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("pk",)
        indexes = [models.Index(fields=["run", "dump"])]

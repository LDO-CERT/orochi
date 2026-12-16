from django import forms
from django.contrib import admin
from django_admin_listfilter_dropdown.filters import RelatedDropdownFilter

from orochi.ctf.matcher import criteria_regex_error
from orochi.ctf.models import (
    CTFCategory,
    CTFDiscoverySubmission,
    CTFHint,
    CTFObjective,
    CTFObjectiveHint,
    CTFQuestion,
    CTFSubmission,
)


class CTFQuestionAdminForm(forms.ModelForm):
    """Admin form for CTF questions taking the answer in clear and storing only its hash."""

    answer = forms.CharField(
        required=False,
        help_text="Expected answer, compared case-insensitively. Only its SHA-256 is stored: "
        "leave empty to keep the current one.",
    )

    class Meta:
        model = CTFQuestion
        fields = ("case", "question_text", "points", "order", "answer")

    def clean(self):
        """Require an answer for new questions (existing ones keep their hash when left blank)."""
        cleaned = super().clean()
        if not cleaned.get("answer") and not (self.instance and self.instance.answer_hash):
            self.add_error("answer", "An answer is required for a new question.")
        return cleaned

    def save(self, commit=True):
        """Hash the new answer, when given, before saving."""
        question = super().save(commit=False)
        if answer := self.cleaned_data.get("answer"):
            question.set_answer(answer)
        if commit:
            question.save()
        return question


class CTFHintInline(admin.TabularInline):
    """Inline editor for question hints."""

    model = CTFHint
    fields = ("hint_text", "cost")
    extra = 0


@admin.register(CTFQuestion)
class CTFQuestionAdmin(admin.ModelAdmin):
    """Admin for CTF questions with their hints."""

    form = CTFQuestionAdminForm
    inlines = [CTFHintInline]
    list_display = ("case", "order", "question_text", "points")
    list_filter = (("case", RelatedDropdownFilter),)
    search_fields = ("question_text", "case__name")


@admin.register(CTFSubmission)
class CTFSubmissionAdmin(admin.ModelAdmin):
    """Read-only audit of Jeopardy answers."""

    list_display = ("question", "user", "is_correct", "awarded_points", "submitted_at")
    list_filter = ("is_correct", ("question__case", RelatedDropdownFilter))
    readonly_fields = ("question", "user", "submitted_answer", "is_correct", "awarded_points", "submitted_at")


class CTFObjectiveHintInline(admin.TabularInline):
    """Inline editor for objective hints."""

    model = CTFObjectiveHint
    fields = ("hint_text", "cost")
    extra = 0


class CTFObjectiveAdminForm(forms.ModelForm):
    """Admin form for discovery objectives refusing criteria regexes the matcher would not run."""

    class Meta:
        model = CTFObjective
        # The admin page shows exactly these fields: one left out here cannot be edited
        fields = (
            "case",
            "title",
            "description",
            "entity_type",
            "category",
            "criteria",
            "points",
            "required_mitre",
            "mitre_bonus",
            "order",
            "source_evidence",
        )

    def clean_criteria(self):
        """Apply the same regex guard as the instructor form, the API and the scenario import."""
        criteria = self.cleaned_data.get("criteria")
        if error := criteria_regex_error(criteria or {}):
            raise forms.ValidationError(error)
        return criteria

    def clean(self):
        """The category must belong to the exercise of the objective."""
        cleaned = super().clean()
        category, case = cleaned.get("category"), cleaned.get("case")
        if category and case and category.case_id != case.pk:
            self.add_error("category", "The category belongs to another exercise.")
        return cleaned


@admin.register(CTFCategory)
class CTFCategoryAdmin(admin.ModelAdmin):
    """Admin for the categories of each exercise."""

    list_display = ("case", "name")
    list_filter = (("case", RelatedDropdownFilter),)
    search_fields = ("name", "case__name")

    def get_readonly_fields(self, request, obj=None):
        """A category cannot move to another exercise: its objectives would stay behind."""
        return ("case",) if obj else ()


@admin.register(CTFObjective)
class CTFObjectiveAdmin(admin.ModelAdmin):
    """Admin for discovery objectives with their hints."""

    form = CTFObjectiveAdminForm
    inlines = [CTFObjectiveHintInline]
    list_display = ("case", "order", "title", "entity_type", "category", "points", "required_mitre")
    list_select_related = ("case", "category")
    list_filter = ("entity_type", ("case", RelatedDropdownFilter))
    search_fields = ("title", "description", "required_mitre", "case__name")


@admin.register(CTFDiscoverySubmission)
class CTFDiscoverySubmissionAdmin(admin.ModelAdmin):
    """Read-only audit of discovery submissions and verdicts."""

    list_display = (
        "case",
        "user",
        "objective",
        "plugin",
        "is_tp",
        "is_fp",
        "is_duplicate",
        "is_first_blood",
        "mitre_matched",
        "awarded_points",
        "submitted_at",
    )
    list_filter = ("is_tp", "is_fp", "is_first_blood", "mitre_matched", ("case", RelatedDropdownFilter))
    readonly_fields = (
        "case",
        "user",
        "objective",
        "evidence",
        "plugin",
        "result_row",
        "canonical_entity",
        "submitted_mitre",
        "is_tp",
        "is_fp",
        "is_duplicate",
        "is_first_blood",
        "mitre_matched",
        "awarded_points",
        "submitted_at",
    )

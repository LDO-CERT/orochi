import json

from django import forms

from orochi.ctf.matcher import criteria_regex_error
from orochi.ctf.models import CTFCategory


def parse_hint_lines(raw: str, default_cost: int = 10) -> list[tuple[str, int]]:
    """Parse CTF hints, one per line with an optional cost before a "|": "25 | Look at netscan"."""
    hints = []
    for line in (raw or "").splitlines():
        if not line.strip():
            continue
        cost, sep, text = line.partition("|")
        if not sep:
            cost, text = str(default_cost), line
        try:
            cost = int(cost.strip())
        except ValueError as exc:
            raise forms.ValidationError(f'Invalid hint cost in "{line.strip()}".') from exc
        if cost < 0 or not text.strip():
            raise forms.ValidationError(f'Invalid hint "{line.strip()}".')
        hints.append((text.strip(), cost))
    return hints


class CTFQuestionForm(forms.Form):
    """Question form of the case CTF panel (#1542)."""

    DEFAULT_HINT_COST = 10

    question_text = forms.CharField(widget=forms.Textarea(attrs={"rows": 2}), max_length=2000)
    answer = forms.CharField(max_length=500, help_text="Compared case-insensitively. Only its hash is stored.")
    points = forms.IntegerField(min_value=0, initial=100)
    order = forms.IntegerField(min_value=0, initial=1)
    hints = forms.CharField(
        widget=forms.Textarea(attrs={"rows": 2}),
        required=False,
        help_text='One hint per line, optional cost before a "|": "25 | Look at netscan".',
    )

    def clean_question_text(self):
        """Reject blank questions."""
        if not (value := self.cleaned_data["question_text"].strip()):
            raise forms.ValidationError("The question cannot be blank.")
        return value

    def clean_answer(self):
        """Reject blank answers."""
        if not (value := self.cleaned_data["answer"].strip()):
            raise forms.ValidationError("The answer cannot be blank.")
        return value

    def clean_hints(self):
        """Parse the hint lines into ``(text, cost)`` pairs."""
        return parse_hint_lines(self.cleaned_data.get("hints", ""), self.DEFAULT_HINT_COST)


class CTFObjectiveForm(forms.Form):
    """Ground-truth forensic discovery objective form for CTF mode."""

    ENTITY_CHOICES = (
        ("process", "Process (PID / Name)"),
        ("network", "Network (Foreign IP / Port / Proto)"),
        ("injection", "Memory Injection (PID / Base Address)"),
        ("registry", "Registry / Persistence (Key Path / Value)"),
        ("file", "File / Artifact (Name / Path / Hash)"),
        ("yara", "YARA Match (Rule / PID)"),
        ("generic", "Generic / Regex / JSON Predicate"),
    )

    title = forms.CharField(max_length=250)
    description = forms.CharField(widget=forms.Textarea(attrs={"rows": 2}), required=False)
    entity_type = forms.ChoiceField(choices=ENTITY_CHOICES, initial="process")
    category = forms.ModelChoiceField(
        queryset=CTFCategory.objects.none(),
        required=False,
        empty_label="No category",
        help_text="Only groups the score: it adds no points.",
    )
    criteria = forms.CharField(
        widget=forms.Textarea(attrs={"rows": 3}),
        help_text='JSON criteria, e.g. {"pid": 4820, "name": "svchost.exe"} or {"foreign_ip": "198.51.100.23", "foreign_port": 4444}',
    )
    points = forms.IntegerField(min_value=0, initial=100)
    required_mitre = forms.CharField(
        max_length=50, required=False, help_text="Optional MITRE ATT&CK ID for bonus points (e.g. T1055)."
    )
    mitre_bonus = forms.IntegerField(min_value=0, initial=25, required=False)
    order = forms.IntegerField(min_value=1, initial=1)
    hints = forms.CharField(
        widget=forms.Textarea(attrs={"rows": 2}),
        required=False,
        help_text='One hint per line, optional cost before a "|": "25 | Check netscan for unusual ports".',
    )

    def __init__(self, *args, case=None, **kwargs):
        """Offer the categories of ``case``; without any, the field is left out."""
        super().__init__(*args, **kwargs)
        categories = CTFCategory.objects.filter(case=case) if case is not None else CTFCategory.objects.none()
        if categories.exists():
            self.fields["category"].queryset = categories
        else:
            del self.fields["category"]

    def clean_hints(self):
        """Parse the hint lines into ``(text, cost)`` pairs."""
        return parse_hint_lines(self.cleaned_data.get("hints", ""))

    def clean_title(self):
        """Reject blank titles."""
        value = self.cleaned_data["title"].strip()
        if not value:
            raise forms.ValidationError("Title cannot be blank.")
        return value

    def clean_criteria(self):
        """Require a non-empty JSON object."""
        raw = (self.cleaned_data.get("criteria") or "").strip()
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise forms.ValidationError(f"Criteria must be valid JSON: {exc}") from exc
        if not isinstance(parsed, dict) or not parsed:
            raise forms.ValidationError("Criteria must be a non-empty JSON object.")
        regex_error = criteria_regex_error(parsed)
        if regex_error:
            raise forms.ValidationError(regex_error)
        return parsed

    def clean_mitre_bonus(self):
        """Default the MITRE bonus to 25 points when left empty."""
        val = self.cleaned_data.get("mitre_bonus")
        return 25 if val is None else val

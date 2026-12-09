"""UX-2: Shared {% row_chips %} forensic renderer and idempotent default ReportTemplate seeding."""

import pytest
from django.template import Context, Template

from orochi.website.management.commands.seed_report_templates import ensure_default_report_templates
from orochi.website.models import ReportTemplate

pytestmark = pytest.mark.django_db


def test_row_chips_renders_dict_with_highlight_and_json_toggle():
    tpl = Template("{% load custom_tags %}{% row_chips row query %}")
    html = tpl.render(
        Context(
            {
                "row": {"PID": 132, "ImageFileName": "powershell.exe", "CommandLine": "powershell -enc AAA"},
                "query": "powershell",
            }
        )
    )
    assert "PID" in html
    assert "ImageFileName" in html
    assert "<mark" in html
    assert "<details" in html and "JSON" in html


def test_row_chips_parses_legacy_python_dict_repr_and_escapes_xss():
    tpl = Template("{% load custom_tags %}{% row_chips row query %}")
    legacy_preview = "{'PID': 42, 'ImageFileName': '<script>alert(1)</script>'}"
    html = tpl.render(Context({"row": legacy_preview, "query": "alert"}))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "PID" in html


def test_row_chips_falls_back_safely_for_plain_strings():
    tpl = Template("{% load custom_tags %}{% row_chips row %}")
    html = tpl.render(Context({"row": "plain <b>text</b> preview"}))
    assert "<b>text</b>" not in html
    assert "&lt;b&gt;text&lt;/b&gt;" in html


def test_ensure_default_report_templates_is_idempotent():
    ReportTemplate.objects.all().delete()
    assert ensure_default_report_templates() == 2
    assert ReportTemplate.objects.filter(name="Default Word Report (.docx)").exists()
    assert ReportTemplate.objects.filter(name="Default HTML Report (.html)").exists()
    # Second run does not overwrite or duplicate when templates already exist
    assert ensure_default_report_templates() == 0

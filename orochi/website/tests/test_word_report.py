"""Word case reports: the default template renders any text, and a template cannot run code or change data."""

import io

import pytest
from django.core.files.base import ContentFile
from django.urls import reverse
from docx import Document

from orochi.website.management.commands.seed_report_templates import create_default_docx_bytes
from orochi.website.models import Case, Finding, ReportTemplate

pytestmark = pytest.mark.django_db


@pytest.fixture
def case(admin):
    case = Case.objects.create(name="Incident <7> & co", user=admin)
    Finding.objects.create(case=case, severity="High", note='cmd.exe /c "a < b && c > d"')
    return case


@pytest.fixture
def report(client, admin, case, settings, tmp_path):
    """Generate the report of ``case`` from the bytes of a Word template."""
    settings.MEDIA_ROOT = str(tmp_path)
    client.force_login(admin)

    def _report(template_bytes):
        template = ReportTemplate.objects.create(name="Test")
        template.template.save("test.docx", ContentFile(template_bytes), save=True)
        return client.post(reverse("website:case_report", args=[case.pk]), {"template_id": template.pk})

    return _report


def _template(text):
    document = Document()
    document.add_paragraph(text)
    buffer = io.BytesIO()
    document.save(buffer)
    return buffer.getvalue()


def _text(response):
    document = Document(io.BytesIO(response.content))
    cells = [cell.text for table in document.tables for row in table.rows for cell in row.cells]
    return "\n".join([p.text for p in document.paragraphs] + cells)


def test_default_word_report_keeps_special_characters(report):
    response = report(create_default_docx_bytes())
    assert response.status_code == 200
    text = _text(response)
    assert "Case: Incident <7> & co" in text
    assert 'cmd.exe /c "a < b && c > d"' in text


@pytest.mark.parametrize(
    "expression",
    [
        "{{ ''.__class__.__mro__[1].__subclasses__() }}",
        "{{ cycler.__init__.__globals__.os.getcwd() }}",
        "{{ case.delete() }}",
        "{{ findings.delete() }}",
    ],
)
def test_template_cannot_run_code_or_change_data(report, case, expression):
    response = report(_template(expression))
    assert response.status_code == 500
    assert Case.objects.filter(pk=case.pk).exists()
    assert case.findings.count() == 1

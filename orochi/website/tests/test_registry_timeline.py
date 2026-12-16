"""Registry artefacts on the case timeline and in the report (#1691)."""

import pytest

from orochi.website.case_reporting import export_case_to_markdown
from orochi.website.defaults import RESULT_STATUS_SUCCESS
from orochi.website.models import Case, Evidence, ForensicNode, Plugin, Result, Value
from orochi.website.tasks import build_case_forensic_graph

pytestmark = pytest.mark.django_db

RUN = r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"


def _result(dump, name, rows):
    plugin, _ = Plugin.objects.get_or_create(name=name, defaults={"operating_system": "Windows"})
    result, _ = Result.objects.update_or_create(dump=dump, plugin=plugin, defaults={"result": RESULT_STATUS_SUCCESS})
    Value.objects.bulk_create([Value(result=result, value=row) for row in rows])


def test_registry_artefacts_reach_timeline_and_report(client, admin, dump):
    """Dated keys and UserAssist programs are registry events at their time; a rebuild does not repeat them."""
    case = Case.objects.create(name="Registry", user=admin)
    Evidence.objects.create(case=case, dump=dump, name="dump")
    key = {"Hive Offset": "0xe1", "Last Write Time": "2024-03-02T10:11:12+00:00"}
    _result(
        dump,
        "windows.registry.printkey.PrintKey",
        [
            {**key, "Type": "REG_SZ", "Key": RUN, "Name": "updater", "Data": "evil.exe"},
            {**key, "Type": "REG_SZ", "Key": RUN, "Name": "other", "Data": "x.exe"},
            {**key, "Type": "Key", "Key": RUN, "Name": "Sub", "Last Write Time": "2024-03-03T00:00:00+00:00"},
            {**key, "Type": "Key", "Key": RUN, "Name": "Null", "Last Write Time": "1601-01-01T00:00:00+00:00"},
            {**key, "Type": "Key", "Key": RUN, "Name": "Undated", "Last Write Time": None},
        ],
    )
    _result(
        dump,
        "windows.registry.userassist.UserAssist",
        [
            {
                **key,
                "Path": "ntuser\\Count",
                "Type": "Value",
                "Name": "cmd.exe",
                "Last Updated": "2024-03-04 05:06:07 UTC",
            }
        ],
    )

    build_case_forensic_graph.func(case.pk)
    build_case_forensic_graph.func(case.pk)

    assert ForensicNode.objects.filter(case=case, node_type="registry").count() == 3
    client.force_login(admin)
    items = client.get(f"/api/cases/{case.pk}/timeline/").json()
    events = {i["metadata"]["key"]: i for i in items if i["event_type"] == "Artifact First Seen (registry)"}
    assert set(events) == {RUN, rf"{RUN}\Sub", "UserAssist: cmd.exe"}
    assert events[RUN]["timestamp"].startswith("2024-03-02T10:11:12")
    assert events["UserAssist: cmd.exe"]["timestamp"].startswith("2024-03-04T05:06:07")

    report = export_case_to_markdown(case)
    assert f"**2024-03-02 10:11:12 UTC** `[Artifact (registry)]`: {RUN}" in report

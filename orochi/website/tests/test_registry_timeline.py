"""Registry artefacts on the case timeline, and the case events in the super-timeline (#1691)."""

import json
from datetime import UTC, datetime

import pytest
from guardian.shortcuts import assign_perm

from orochi.utils.timeliner import build_timeline_feed
from orochi.website.case_reporting import export_case_to_markdown
from orochi.website.defaults import RESULT_STATUS_SUCCESS
from orochi.website.models import Case, Dump, Evidence, ForensicEdge, ForensicNode, Plugin, Result, TimelineEvent, Value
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


def test_registry_artefacts_do_not_need_the_graph(client, admin, dump, monkeypatch):
    """The case page, the API and the report list the registry of a case whose graph was never built."""
    monkeypatch.setattr("orochi.website.case_timeline.REGISTRY_EVENTS_PER_DUMP", 1)
    case = Case.objects.create(name="No graph", user=admin)
    Evidence.objects.create(case=case, dump=dump, name="dump")
    _result(
        dump,
        "windows.registry.printkey.PrintKey",
        [
            {"Type": "REG_SZ", "Key": "Old", "Name": "v", "Last Write Time": "2020-01-01T00:00:00+00:00"},
            {"Type": "REG_SZ", "Key": RUN, "Name": "v", "Last Write Time": "2024-03-02T10:11:12+00:00"},
        ],
    )
    client.force_login(admin)
    items = client.get(f"/api/cases/{case.pk}/timeline/").json()
    # Over the limit the most recent keys are kept
    assert [i["metadata"]["key"] for i in items if "registry" in i["event_type"]] == [RUN]
    assert RUN in client.get(f"/case/{case.pk}").content.decode()
    assert RUN in export_case_to_markdown(case)
    assert not ForensicNode.objects.filter(case=case).exists()


@pytest.fixture
def shared_case(admin, django_user_model, dump):
    """Case of ``owner`` with a manual event, artefacts of a visible and of a hidden dump, and Timeliner results."""
    owner = django_user_model.objects.create_user(username="owner", password="x")
    outsider = django_user_model.objects.create_user(username="outsider", password="x")
    hidden = Dump.objects.create(name="hidden-dump", index="hidden-idx", author=admin)
    for who in (owner, outsider):
        assign_perm("website.can_see", who, dump)
    case = Case.objects.create(name="Shared case", user=owner)
    for evidence_dump in (dump, hidden):
        Evidence.objects.create(case=case, dump=evidence_dump, name="dump")
    when = datetime(2024, 5, 1, 12, tzinfo=UTC)
    TimelineEvent.objects.create(
        case=case, timestamp=when, event_type="Phishing');alert(1)//", description="Mail opened <b>PID 400</b>"
    )
    nodes = [
        ForensicNode.objects.create(case=case, dump=d, node_type=kind, label=label, canonical_id=label, first_seen=when)
        for d, kind, label in ((dump, "process", "seen.exe (1)"), (hidden, "registry", "Hidden\\Key"))
    ]
    ForensicEdge.objects.create(case=case, source=nodes[0], target=nodes[1], edge_type="spawns", timestamp=when)
    _result(
        dump,
        "timeliner.Timeliner",
        [{"Plugin": "windows.pslist.PsList", "Description": "PID 400", "Created Date": "2024-05-01T11:00:00Z"}],
    )
    return {"case": case, "owner": owner, "outsider": outsider, "hidden": hidden}


def _ui_events(client, dump):
    response = client.get(
        "/analysis",
        {"indexes[]": [dump.index], "plugin": "timeliner.Timeliner"},
        HTTP_X_REQUESTED_WITH="XMLHttpRequest",
    )
    assert response.status_code == 200
    html = response.content.decode()
    data = html.split('<script id="timeline-events-data" type="application/json">')[1].split("</script>")[0]
    return html, sorted((ev["src"], ev["desc"]) for ev in json.loads(data))


def test_super_timeline_follows_case_and_dump_permissions(client, dump, shared_case):
    """Case events go to who can open the case, artefacts to who can see their dump, the same in the API and UI."""
    timeliner, manual = ("timeliner", "PID 400"), ("manual", "Mail opened <b>PID 400</b>")
    artefact = ("artefact", "seen.exe (1)")
    url = f"/api/dumps/{dump.index}/timeline"
    for who, expected in (
        (shared_case["outsider"], [timeliner]),
        (shared_case["owner"], [artefact, manual, timeliner]),
    ):
        client.force_login(who)
        data = client.get(url).json()
        assert sorted((ev["source"], ev["description"]) for ev in data["events"]) == expected
        html, shown = _ui_events(client, dump)
        assert shown == expected
        assert "Hidden" not in html

    event = next(ev for ev in data["events"] if ev["source"] == "manual")
    assert event["timestamp_iso"] == "2024-05-01T12:00:00"
    assert (event["case_id"], event["case_name"]) == (shared_case["case"].pk, "Shared case")
    assert event["category"] == "manual"
    assert "Evidence Added" not in json.dumps(data)
    # Text written by analysts cannot leave the inline handlers
    assert "Phishing&#x27;);alert(1)" in html  # only as text
    assert "filterTimelineByText('Phishing&#x27;" not in html

    assign_perm("website.can_see", shared_case["owner"], shared_case["hidden"])
    data = client.get(url).json()
    assert {"Hidden\\Key", "seen.exe (1) -> Hidden\\Key"} <= {ev["description"] for ev in data["events"]}


def test_super_timeline_lists_an_artefact_of_two_cases_once(client, dump, shared_case):
    """The same process in two cases is one event, and case events are there without Timeliner results."""
    owner = shared_case["owner"]
    other = Case.objects.create(name="Second", user=owner)
    Evidence.objects.create(case=other, dump=dump, name="dump")
    first = ForensicNode.objects.get(label="seen.exe (1)")
    ForensicNode.objects.create(
        case=other, dump=dump, node_type="process", label=first.label, canonical_id="x", first_seen=first.first_seen
    )
    Result.objects.filter(plugin__name="timeliner.Timeliner").delete()
    client.force_login(owner)
    events = client.get(f"/api/dumps/{dump.index}/timeline").json()["events"]
    assert sorted(ev["source"] for ev in events) == ["artefact", "manual"]


def test_feed_limit_keeps_the_case_events():
    """A long Timeliner result does not push the case events out of the limited feed."""
    entries = [{"Plugin": "p", "Description": str(i), "Date": 1700000000 + i} for i in range(20)]
    entries.append({"Plugin": "Manual Entry", "Description": "late", "Date": 1800000000, "source": "manual"})
    events = build_timeline_feed(entries, limit=5)["events"]
    assert [ev["description"] for ev in events] == ["0", "1", "2", "3", "late"]

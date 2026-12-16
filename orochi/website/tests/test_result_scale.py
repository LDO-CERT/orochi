"""Scale work on the result workbench: SQL sorting/filtering in generate(), streamed exports,
FileResponse dump download and the capped plugin diff."""

import csv
import hashlib
import io
import json
from uuid import uuid4
from xml.etree import ElementTree as ET

import pytest
from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from guardian.shortcuts import assign_perm

from orochi.website.defaults import RESULT_STATUS_SUCCESS
from orochi.website.models import Dump, Result, Value
from orochi.website.result_export import (
    export_rows_json,
    export_rows_xml,
    iter_rows_csv,
    iter_rows_json,
    iter_rows_xml,
)

pytestmark = pytest.mark.django_db


def _generate(client, dump, plugin, columns, **extra):
    params = {
        "columns[]": columns,
        "indexes[]": [dump.index],
        "plugin": plugin.name,
        "start": "0",
        "length": "100",
        "draw": "1",
        "search[value]": "",
    }
    params.update(extra)
    resp = client.get(reverse("website:generate"), params, HTTP_X_REQUESTED_WITH="XMLHttpRequest")
    assert resp.status_code == 200
    return resp.json()


def _seed(dump, plugin, values):
    res = Result.objects.create(dump=dump, plugin=plugin, result=RESULT_STATUS_SUCCESS)
    return Value.objects.bulk_create([Value(result=res, value=v) for v in values])


def _legacy_sort_key(v):
    """The former in-Python sort key of generate(), kept here as the reference behaviour."""
    if v is None or v == "-":
        return (2, 0.0, "")
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return (0, float(v), "")
    s = str(v)
    try:
        return (0, float(s), "")
    except ValueError:
        return (1, 0.0, s.lower())


MIXED_VALUES = [
    {"Name": "beta", "Size": 10},
    {"Name": "Alpha", "Size": "9"},
    {"Name": "-", "Size": 2.5},
    {"Size": None},
    {"Name": "gamma", "Size": "n/a"},
    {"Name": "42", "Size": -3},
    {"Name": "alpha", "Size": "  7 "},
    {"Name": "Zeta", "Size": "1e2"},
    {"Name": "", "Size": "-"},
    {"Name": "7", "Size": "abc"},
]


@pytest.mark.parametrize("direction", ["asc", "desc"])
@pytest.mark.parametrize("column", ["Name", "Size"])
def test_generate_sql_sort_matches_legacy_python_sort(client, admin, dump, plugin, column, direction):
    """Numbers (JSON or numeric strings) < text (case-insensitive) < empty, reversed for desc, ties by id."""
    client.force_login(admin)
    _seed(dump, plugin, MIXED_VALUES)
    columns = ["Name", "Size"]
    data = _generate(
        client, dump, plugin, columns, **{"order[0][column]": str(columns.index(column)), "order[0][dir]": direction}
    )

    # Reference: rows in insertion order, stable-sorted by the legacy key
    reference = [[v.get("Name", "-"), v.get("Size", "-")] for v in MIXED_VALUES]
    expected = sorted(
        reference, key=lambda row: _legacy_sort_key(row[columns.index(column)]), reverse=direction == "desc"
    )
    assert data["recordsFiltered"] == len(MIXED_VALUES)
    assert data["data"] == expected


def test_generate_sorts_large_addresses_exactly(client, admin, dump, plugin):
    """64-bit addresses beyond float precision still sort numerically and exactly."""
    client.force_login(admin)
    big = 2**63 - 1
    _seed(dump, plugin, [{"Base": big}, {"Base": big - 1}, {"Base": 16}, {"Base": 9}])
    data = _generate(client, dump, plugin, ["Base"], **{"order[0][column]": "0", "order[0][dir]": "asc"})
    assert [row[0] for row in data["data"]] == [hex(9), hex(16), hex(big - 1), hex(big)]


def test_generate_sorts_dump_metadata_and_actions_columns(client, admin, dump, plugin, folder):
    client.force_login(admin)
    dump2 = Dump.objects.create(
        operating_system="Linux",
        name="aaa_first",
        index=str(uuid4()),
        author=admin,
        folder=folder,
        upload=SimpleUploadedFile("t2.raw", b"x"),
    )
    _seed(dump, plugin, [{"PID": 1}])
    _seed(dump2, plugin, [{"PID": 2}])
    params = {
        "columns[]": ["orochi_name", "PID"],
        "indexes[]": [dump.index, dump2.index],
        "plugin": plugin.name,
        "start": "0",
        "length": "10",
        "draw": "1",
        "search[value]": "",
        "order[0][column]": "0",
        "order[0][dir]": "asc",
    }
    resp = client.get(reverse("website:generate"), params, HTTP_X_REQUESTED_WITH="XMLHttpRequest")
    assert [row[0] for row in resp.json()["data"]] == sorted([dump.name, "aaa_first"], key=str.lower)

    # Sorting on the actions column keeps row (id) order instead of failing
    params["columns[]"] = ["PID", "actions"]
    params["order[0][column]"] = "1"
    params["order[0][dir]"] = "desc"
    resp = client.get(reverse("website:generate"), params, HTTP_X_REQUESTED_WITH="XMLHttpRequest")
    assert [row[0] for row in resp.json()["data"]] == [1, 2]


def test_generate_sql_sort_paginates_in_database(client, admin, dump, plugin, django_assert_max_num_queries):
    client.force_login(admin)
    _seed(dump, plugin, [{"PID": i, "Proc": f"p{i}"} for i in range(300)])
    with django_assert_max_num_queries(20):
        data = _generate(
            client,
            dump,
            plugin,
            ["PID", "Proc"],
            start="20",
            length="10",
            **{"order[0][column]": "0", "order[0][dir]": "desc"},
        )
    assert data["recordsTotal"] == 300
    assert data["recordsFiltered"] == 300
    assert [row[0] for row in data["data"]] == list(range(279, 269, -1))


def test_generate_json_column_filter_in_sql(client, admin, dump, plugin):
    """Per-column filters match the key's value only, case-sensitively, never falsy values."""
    client.force_login(admin)
    _seed(
        dump,
        plugin,
        [
            {"Image Name": "svchost.exe", "Other": "x", "Count": 10},
            {"Image Name": "SVCHOST.EXE", "Other": "x", "Count": 0},
            {"Image Name": "lsass.exe", "Other": "svchost", "Count": 100},
            {"Other": "svchost", "Count": 1},
            {"Image Name": None, "Count": 0},
        ],
    )
    cols = ["Image Name", "Count"]
    data = _generate(client, dump, plugin, cols, **{"filters[]": ["Image Name___svchost"]})
    assert data["recordsFiltered"] == 1
    assert data["data"] == [["svchost.exe", 10]]

    # Numbers are matched on their text; 0 is falsy and never matches
    data = _generate(client, dump, plugin, cols, **{"filters[]": ["Count___0"]})
    assert sorted(row[1] for row in data["data"]) == [10, 100]

    # Filter combined with sort and paging
    data = _generate(
        client,
        dump,
        plugin,
        cols,
        start="1",
        length="1",
        **{"filters[]": ["Count___1"], "order[0][column]": "1", "order[0][dir]": "desc"},
    )
    assert data["recordsFiltered"] == 3
    assert data["data"] == [["svchost.exe", 10]]


# ---------------------------------------------------------------- exports


def _legacy_json(columns, rows):
    ordered = [{col: row.get(col) for col in columns} for row in rows]
    return json.dumps(ordered, ensure_ascii=False, indent=2, default=str).encode("utf-8")


def _legacy_xml(columns, rows):
    from orochi.website.result_export import _clean_xml_text, _safe_xml_tag

    root = ET.Element("data")
    for row in rows:
        row_el = ET.SubElement(root, "row")
        for idx, col in enumerate(columns):
            ET.SubElement(row_el, _safe_xml_tag(col, idx)).text = _clean_xml_text(row.get(col))
    return b'<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="utf-8")


@pytest.mark.parametrize(
    "rows",
    [
        [],
        [{"a": 1}],
        [{"a": 1, "b": {"nested": [1, 2]}}, {"a": "é\n<x>", "c": None}, {"b": True}],
    ],
)
def test_streamed_json_and_xml_are_byte_identical_to_buffered(rows):
    columns = ["a", "b", "c"]
    assert export_rows_json(columns, rows) == _legacy_json(columns, rows)
    assert export_rows_xml(columns, rows) == _legacy_xml(columns, rows)
    # Generators really yield per row, not one blob
    assert len(list(iter_rows_json(columns, rows))) == len(rows) + 1
    assert len(list(iter_rows_xml(columns, rows))) == len(rows) + 2


def test_streamed_csv_neutralizes_formulas_per_chunk():
    rows = [{"Cmd": "=HYPERLINK(1)", "N": -1}, {"Cmd": "@SUM(A1)", "N": "-"}, {"Cmd": "ok", "N": "+cmd"}]
    chunks = list(iter_rows_csv(["Cmd", "N"], iter(rows)))
    assert len(chunks) == 4
    parsed = list(csv.reader(io.StringIO(b"".join(chunks).decode("utf-8"))))
    assert parsed == [["Cmd", "N"], ["'=HYPERLINK(1)", "-1"], ["'@SUM(A1)", "-"], ["ok", "'+cmd"]]


def _export(client, indexes, plugin, fmt):
    resp = client.get(reverse("website:export_plugin_result"), {"indexes[]": indexes, "plugin": plugin, "format": fmt})
    assert resp.status_code == 200
    assert resp.streaming
    return b"".join(resp.streaming_content)


def test_export_streams_union_of_columns_in_first_seen_order(client, admin, dump, plugin, folder):
    client.force_login(admin)
    assign_perm("website.can_see", admin, dump)
    dump2 = Dump.objects.create(
        operating_system="Linux",
        name="zz_second",
        index=str(uuid4()),
        author=admin,
        folder=folder,
        upload=SimpleUploadedFile("t3.raw", b"x"),
        sha256=hashlib.sha256(b"x").hexdigest(),
    )
    assign_perm("website.can_see", admin, dump2)
    _seed(dump, plugin, [{"PID": 1, "Name": "=cmd|' /C calc'!A0", "down_path": "/x", "__children": []}])
    _seed(dump2, plugin, [{"PID": 2, "Extra": "e"}, ["not", "a", "dict"]])

    rows = list(csv.reader(io.StringIO(_export(client, [dump.index], plugin.name, "csv").decode("utf-8"))))
    assert rows == [["PID", "Name"], ["1", "'=cmd|' /C calc'!A0"]]

    content = _export(client, [dump.index, dump2.index], plugin.name, "csv")
    rows = list(csv.reader(io.StringIO(content.decode("utf-8"))))
    assert rows[0] == ["dump", "PID", "Name", "Extra"]
    assert rows[1:] == [
        [dump.name, "1", "'=cmd|' /C calc'!A0", ""],
        ["zz_second", "2", "", "e"],
        ["zz_second", "", "", ""],
    ]

    parsed = json.loads(_export(client, [dump.index, dump2.index], plugin.name, "json"))
    assert [r["PID"] for r in parsed] == [1, 2, None]
    assert list(parsed[0]) == ["dump", "PID", "Name", "Extra"]

    root = ET.fromstring(_export(client, [dump.index, dump2.index], plugin.name, "xml"))
    assert [r.find("Extra").text for r in root.findall("row")] == [None, "e", None]


def test_export_of_empty_result_is_well_formed(client, admin, dump, plugin):
    client.force_login(admin)
    assign_perm("website.can_see", admin, dump)
    assert json.loads(_export(client, [dump.index], plugin.name, "json")) == []
    assert ET.fromstring(_export(client, [dump.index], plugin.name, "xml")).tag == "data"
    assert _export(client, [dump.index], plugin.name, "csv") == b"\r\n"


# ---------------------------------------------------------------- download


def test_download_streams_file_from_disk(client, admin, dump):
    client.force_login(admin)
    from pathlib import Path

    path = Path(settings.MEDIA_ROOT) / dump.index / "big_dump.raw"
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = bytes(range(256)) * 4096  # 1 MiB
    path.write_bytes(payload)
    try:
        resp = client.get(reverse("website:download"), {"path": str(path)})
        assert resp.status_code == 200
        assert resp.streaming
        assert resp["Content-Disposition"] == 'inline; filename="big_dump.raw"'
        assert resp["Content-Type"] == "application/force-download"
        assert int(resp["Content-Length"]) == len(payload)
        assert b"".join(resp.streaming_content) == payload
        resp.close()
    finally:
        path.unlink()


# ---------------------------------------------------------------- diff view


def _diff_setup(admin, dump, plugin, folder, rows_a, rows_b):
    dump2 = Dump.objects.create(
        operating_system="Linux",
        name="diff_b",
        index=str(uuid4()),
        author=admin,
        folder=folder,
        upload=SimpleUploadedFile("t4.raw", b"x"),
    )
    _seed(dump, plugin, rows_a)
    _seed(dump2, plugin, rows_b)
    return reverse("website:diff_view", kwargs={"index_a": dump.index, "index_b": dump2.index, "plugin": plugin.name})


def test_diff_view_caps_rendered_rows_with_notice(client, admin, dump, plugin, folder, monkeypatch):
    monkeypatch.setattr("orochi.website.views.hubs.DIFF_VIEW_PAGE_SIZE", 3)
    client.force_login(admin)
    url = _diff_setup(admin, dump, plugin, folder, [{"PID": i} for i in range(7)], [{"PID": i} for i in range(5)])

    resp = client.get(url)
    assert resp.status_code == 200
    page = resp.context["diff_page"]
    assert [r["PID"] for r in json.loads(resp.context["info_a"])] == [0, 1, 2]
    assert (page["total_a"], page["total_b"], page["capped"], page["next_page"]) == (7, 5, True, 2)
    html = resp.content.decode()
    assert 'id="diff-cap-notice"' in html
    assert "3 of 7 rows" in html and "3 of 5 rows" in html
    assert "?page=2" in html

    resp = client.get(url, {"page": "3"})
    page = resp.context["diff_page"]
    assert [r["PID"] for r in json.loads(resp.context["info_a"])] == [6]
    assert json.loads(resp.context["info_b"]) == []
    assert (page["first_row"], page["last_row"], page["next_page"], page["prev_page"]) == (7, 7, None, 2)

    # Garbage page numbers fall back to the first page
    assert client.get(url, {"page": "abc"}).context["diff_page"]["page"] == 1


def test_diff_view_small_result_has_no_notice_and_escapes_script(client, admin, dump, plugin, folder):
    client.force_login(admin)
    url = _diff_setup(admin, dump, plugin, folder, [{"Name": "</script><b>x</b>"}], [{"Name": "ok"}])
    resp = client.get(url)
    html = resp.content.decode()
    assert resp.context["diff_page"]["capped"] is False
    assert 'id="diff-cap-notice"' not in html
    assert "</script><b>" not in html
    assert json.loads(resp.context["info_a"])[0]["Name"] == "</script><b>x</b>"

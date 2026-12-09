"""Watchlists: text and YARA matches on completed results, filters, visibility, retro-run, UI and API (audit B3)."""

import json
from unittest.mock import patch
from uuid import uuid4

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from guardian.shortcuts import assign_perm

from orochi.website.defaults import RESULT_STATUS_ERROR, RESULT_STATUS_RUNNING, RESULT_STATUS_SUCCESS
from orochi.website.models import DetectionRule, Dump, Plugin, Result, Value, WatchlistHit
from orochi.website.watchlists import evaluate_result, retro_run, run_watchlist_on_result

pytestmark = pytest.mark.django_db

YARA_EVIL = 'rule EvilPS { strings: $a = "Invoke-Mimikatz" nocase condition: $a }'


def _dump(owner, os="Windows"):
    dump = Dump.objects.create(
        operating_system=os,
        name=f"wl_{uuid4().hex[:6]}",
        index=str(uuid4()),
        author=owner,
        upload=SimpleUploadedFile("t.raw", b"x"),
    )
    assign_perm("can_see", owner, dump)
    return dump


def _result(dump, rows, plugin_name="windows.cmdline.CmdLine", status=RESULT_STATUS_SUCCESS):
    plugin, _ = Plugin.objects.get_or_create(name=plugin_name, defaults={"operating_system": dump.operating_system})
    result, _ = Result.objects.update_or_create(dump=dump, plugin=plugin, defaults={"result": status})
    Value.objects.bulk_create([Value(result=result, value=row) for row in rows])
    return result


ROWS = [
    {"PID": 10, "Process": "explorer.exe", "Args": "C:\\Windows\\explorer.exe"},
    {"PID": 66, "Process": "powershell.exe", "Args": "powershell -enc Invoke-Mimikatz"},
]


@pytest.fixture(autouse=True)
def quiet_notifications():
    with (
        patch("orochi.website.watchlists.notify_user") as notify,
        patch("orochi.website.notifications.send_external_notifications"),
    ):
        yield notify


def _wl(owner, name="ps", *, kind=DetectionRule.ENGINE_TEXT, query="", yara_source="", **kwargs):
    return DetectionRule.objects.create(
        owner=owner,
        mode=DetectionRule.MODE_WATCH,
        visibility=DetectionRule.VISIBILITY_PRIVATE,
        name=name,
        engine=kind,
        definition=query if kind == DetectionRule.ENGINE_TEXT else yara_source,
        **kwargs,
    )


def test_text_watchlist_matches_rows_and_notifies_once(admin, quiet_notifications):
    result = _result(_dump(admin), ROWS)
    wl = _wl(admin, name="ps", query="powershell")

    assert evaluate_result(result) == 1
    hit = WatchlistHit.objects.get(watchlist=wl)
    assert "powershell" in hit.preview and hit.dump == result.dump
    quiet_notifications.assert_called_once()
    # the same rows are not stored or notified twice
    assert evaluate_result(result) == 0
    assert quiet_notifications.call_count == 1


def test_yara_watchlist_matches_rows(admin):
    result = _result(_dump(admin), ROWS)
    wl = _wl(admin, name="mimi", kind=DetectionRule.ENGINE_YARA, yara_source=YARA_EVIL)

    assert run_watchlist_on_result(wl, result) == 1
    hit = WatchlistHit.objects.get(watchlist=wl)
    assert hit.matches[0]["rule"] == "EvilPS"


def test_filters_disabled_and_failed_results(admin):
    win = _result(_dump(admin), ROWS)
    _wl(admin, name="linux only", query="powershell", operating_system="Linux")
    _wl(admin, name="off", query="powershell", enabled=False)
    other_plugin = _wl(admin, name="pslist only", query="powershell")
    other_plugin.plugins.add(Plugin.objects.create(name="windows.pslist.PsList", operating_system="Windows"))
    assert evaluate_result(win) == 0

    failed = _result(_dump(admin), ROWS, status=RESULT_STATUS_ERROR)
    _wl(admin, name="any", query="powershell")
    assert evaluate_result(failed) == 0


def test_no_hits_on_dumps_the_owner_cannot_see(admin, analyst_user):
    result = _result(_dump(admin), ROWS)
    _wl(analyst_user, name="ps", query="powershell")
    assert evaluate_result(result) == 0
    assert not WatchlistHit.objects.exists()


def test_retro_run_covers_existing_visible_results(admin, quiet_notifications):
    _result(_dump(admin), ROWS)
    _result(_dump(admin), ROWS, plugin_name="windows.cmdline.CmdLine")
    wl = _wl(admin, name="ps", query="powershell")

    assert retro_run(wl) == 2
    assert quiet_notifications.call_count == 1  # one summary notification


def test_completed_result_queues_the_follow_up_task(admin, django_capture_on_commit_callbacks):
    dump = _dump(admin)
    plugin = Plugin.objects.create(name="windows.info.Info", operating_system="Windows")
    result = Result.objects.create(dump=dump, plugin=plugin, result=RESULT_STATUS_RUNNING)
    with patch("orochi.website.tasks.on_result_finished_task") as task:
        with django_capture_on_commit_callbacks(execute=True):
            result.result = RESULT_STATUS_SUCCESS
            result.save()
        with django_capture_on_commit_callbacks(execute=True):
            result.save()  # same status again: nothing queued
    task.enqueue.assert_called_once_with(result.pk)


def test_page_create_retro_and_hits(client, admin):
    _result(_dump(admin), ROWS)
    client.force_login(admin)
    url = reverse("website:watchlists")
    resp = client.post(
        url, {"action": "save", "name": "ps", "kind": "text", "query": "powershell", "enabled": "on", "notify": "on"}
    )
    assert resp.status_code == 302
    wl = DetectionRule.objects.get(mode=DetectionRule.MODE_WATCH, owner=admin, name="ps")

    client.post(url, {"action": "retro", "id": wl.pk})
    html = client.get(url, {"watchlist": wl.pk}).content.decode()
    assert 'id="watchlist-hits"' in html and "Invoke-Mimikatz" in html

    # a YARA watchlist that does not compile is refused
    resp = client.post(url, {"action": "save", "name": "bad", "kind": "yara", "yara_source": "rule {"})
    assert (
        resp.status_code == 200 and not DetectionRule.objects.filter(mode=DetectionRule.MODE_WATCH, name="bad").exists()
    )


def test_global_search_offers_save_as_watchlist(client, admin):
    client.force_login(admin)
    html = client.get(reverse("website:global_search"), {"q": "powershell"}).content.decode()
    assert 'id="save-as-watchlist"' in html and "query=powershell" in html


def test_readonly_cannot_create(client, readonly_user):
    client.force_login(readonly_user)
    resp = client.post(reverse("website:watchlists"), {"action": "save", "name": "x", "kind": "text", "query": "x"})
    assert resp.status_code == 302 and not DetectionRule.objects.filter(mode=DetectionRule.MODE_WATCH).exists()
    resp = client.post(
        "/api/watchlists/", data=json.dumps({"name": "x", "query": "x"}), content_type="application/json"
    )
    assert resp.status_code == 403


def test_api_crud_and_hits(client, admin, analyst_user):
    result = _result(_dump(admin), ROWS)
    client.force_login(admin)
    resp = client.post(
        "/api/watchlists/",
        data=json.dumps({"name": "ps", "query": "powershell", "plugins": ["windows.cmdline.CmdLine"]}),
        content_type="application/json",
    )
    assert resp.status_code == 201, resp.content
    wl_id = resp.json()["id"]
    assert resp.json()["plugins"] == ["windows.cmdline.CmdLine"]

    bad = client.post(
        "/api/watchlists/",
        data=json.dumps({"name": "y", "kind": "yara", "yara_source": "rule {"}),
        content_type="application/json",
    )
    assert bad.status_code == 400

    evaluate_result(result)
    hits = client.get(f"/api/watchlists/{wl_id}/hits").json()
    assert hits["count"] == 1 and hits["items"][0]["dump_index"] == result.dump.index

    # another user cannot read it
    client.force_login(analyst_user)
    assert client.get(f"/api/watchlists/{wl_id}").status_code == 404


def test_watchlists_page_handles_non_integer_ids(client, admin):
    client.force_login(admin)
    url = reverse("website:watchlists")
    assert client.get(url, {"edit": "not-an-int"}).status_code == 404
    assert client.get(url, {"watchlist": "not-an-int"}).status_code == 200
    assert client.post(url, {"action": "toggle", "id": "not-an-int"}).status_code == 404


def test_single_word_text_watchlist_matches_file_names(admin, quiet_notifications):
    """Full-text indexes powershell.exe as one token: a single word also matches as a substring."""
    result = _result(_dump(admin), [{"ImageFileName": "powershell.exe", "PID": 1}, {"ImageFileName": "cmd.exe"}])
    single = _wl(admin, name="word", query="powershell")
    phrase = _wl(admin, name="excl", query="powershell -cmd")
    evaluate_result(result)
    assert WatchlistHit.objects.filter(watchlist=single).count() == 1
    assert WatchlistHit.objects.filter(watchlist=phrase).count() == 0


class TestTextWatchlistSubstringMatchesValuesOnly:
    """The single-term substring match looks at row values, never at column names (audit QA, Phase 1)."""

    def _hits(self, owner, query, rows):
        result = _result(_dump(owner), rows)
        wl = _wl(owner, name=f"q_{uuid4().hex[:4]}", query=query)
        run_watchlist_on_result(wl, result)
        return list(WatchlistHit.objects.filter(watchlist=wl).values_list("value_id", flat=True)), result

    def test_column_name_alone_does_not_match(self, admin):
        for query in ("PID", "Offset", "Process"):
            hits, _ = self._hits(admin, query, ROWS)
            assert hits == [], query

    def test_substring_of_a_value_still_matches(self, admin):
        hits, result = self._hits(admin, "powershell", ROWS)
        assert hits == [Value.objects.get(result=result, value__Process="powershell.exe").pk]
        hits, _ = self._hits(admin, "PowerShell.EXE", ROWS)
        assert len(hits) == 1

    def test_backslash_value_is_found_as_typed(self, admin):
        hits, result = self._hits(admin, "C:\\Windows\\explorer", ROWS)
        assert hits == [Value.objects.get(result=result, value__Process="explorer.exe").pk]

    def test_numbers_and_nested_children_values_match(self, admin):
        rows = [{"PID": 4242, "Process": "svchost.exe", "__children": [{"PID": 7, "Process": "evil_child.exe"}]}]
        assert len(self._hits(admin, "4242", rows)[0]) == 1
        assert len(self._hits(admin, "evil_child", rows)[0]) == 1

    def test_like_wildcards_are_literal(self, admin):
        assert self._hits(admin, "%", ROWS)[0] == []
        assert self._hits(admin, "power_hell", ROWS)[0] == []
        rows = [{"Name": "100%_done"}]
        assert len(self._hits(admin, "0%_d", rows)[0]) == 1

    def test_full_text_part_ignores_column_names_too(self, admin):
        # multi-word queries skip the substring part: only the full-text part runs
        assert self._hits(admin, "PID Process", ROWS)[0] == []
        assert len(self._hits(admin, "Invoke-Mimikatz -explorer", ROWS)[0]) == 1
        assert len(self._hits(admin, "windows OR mimikatz", ROWS)[0]) == 2


def test_watchlists_post_redirects_to_canonical_url(client, admin):
    """The post-save redirect is built from the route name, never from the request path (CodeQL open redirect)."""
    client.force_login(admin)
    url = reverse("website:watchlists")
    resp = client.post(url, {"action": "save", "name": "ps", "kind": "text", "query": "powershell"})
    watchlist = DetectionRule.objects.get(mode=DetectionRule.MODE_WATCH, owner=admin, name="ps")
    assert resp.status_code == 302
    assert resp["Location"] == f"{url}?watchlist={watchlist.pk}"
    resp = client.post(url, {"action": "toggle", "id": str(watchlist.pk)})
    assert resp.status_code == 302 and resp["Location"] == f"{url}?watchlist={watchlist.pk}"

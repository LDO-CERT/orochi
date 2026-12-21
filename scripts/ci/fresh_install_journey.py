"""Release gate (#1672): an Analyst uploads a real memory image to a fresh stack and gets the plugin results.

    fresh_install_journey.py <base url> <memory image>

The API tokens come from ANALYST_TOKEN, READONLY_TOKEN and OUTSIDER_TOKEN.
"""

import os
import sys
import time

from orochi_client.client import OrochiAPIError, OrochiClient

PLUGIN = "linux.pslist.PsList"
RESULT_SUCCESS = 3
DUMP_COMPLETED = 3
DUMP_FAILED = {5, 6}  # error, missing symbols
ANALYSIS_TIMEOUT = 2400

base, image = sys.argv[1:]
analyst = OrochiClient(base, os.environ["ANALYST_TOKEN"], timeout=300)
readonly = OrochiClient(base, os.environ["READONLY_TOKEN"], timeout=300)
outsider = OrochiClient(base, os.environ["OUTSIDER_TOKEN"])


def refused(codes, call, *args, **kwargs):
    """Check that the API answers ``call`` with one of ``codes``."""
    try:
        call(*args, **kwargs)
    except OrochiAPIError as exc:
        assert exc.status_code in codes, exc
    else:
        raise AssertionError(f"{call.__name__}{args} was allowed")


index = analyst.upload_dump(image, name="release-gate", operating_system="Linux")["index"]
print("uploaded", index, flush=True)
assert analyst.get_dump(index)["name"] == "release-gate"
assert any(p["name"] == PLUGIN for p in analyst.list_dump_plugins(index))

# Permissions: ReadOnly may not upload, another Analyst does not see the dump
refused({403}, readonly.upload_dump, __file__, name="release-gate-ro", operating_system="Linux")
refused({400, 403, 404}, outsider.get_dump, index)
assert outsider.get_plugin_status(index, PLUGIN) == []

# The workers unzip the image, find the symbols of its kernel and run the automatic plugin
deadline = time.monotonic() + ANALYSIS_TIMEOUT
while (dump := analyst.get_dump(index))["status"] != DUMP_COMPLETED:
    assert dump["status"] not in DUMP_FAILED, dump
    assert time.monotonic() < deadline, f"analysis not completed in {ANALYSIS_TIMEOUT}s: {dump}"
    time.sleep(5)
result = analyst.wait_for_plugin(index, PLUGIN, timeout=60)
assert result["result"] == RESULT_SUCCESS, result
assert result["row_count"] > 0, result
print(f"{PLUGIN}: {result['row_count']} rows")


def _require(condition: bool, message: str = "fresh-install gate assertion failed") -> None:
    if not condition:
        raise RuntimeError(message)


# Investigation results & case work smoke checks
tree = analyst.get_dump_process_tree(index)
_require(tree["dump"]["total_processes"] > 0, str(tree))
_require(analyst.get_dump_iocs(index)["dump_index"] == index, "IOC dump index mismatch")
_require(analyst.get_dump_network(index)["dump"]["index"] == index, "Network dump index mismatch")
_require(analyst.get_dump_timeline(index, limit=10)["dump_index"] == index, "Timeline dump index mismatch")
search_res = analyst.search("release-gate", scope="dumps")
_require(any(d["index"] == index for d in search_res["dumps"]), str(search_res))
refused({403, 404}, outsider.get_dump_process_tree, index)

case_id = analyst.create_case("release-gate-case")["id"]
note = analyst.create_case_note(case_id, "Gate note", "Automated check")
_require(any(n["id"] == note["id"] for n in analyst.list_case_notes(case_id)), "Created note not found")
_require(analyst.update_case_note(case_id, note["id"], content="Updated")["content"] == "Updated", "Note update failed")
analyst.delete_case_note(case_id, note["id"])
event = analyst.create_case_timeline_event(case_id, "2026-01-01T00:00:00Z", "Gate event")
_require(
    any(e.get("id") == event["id"] for e in analyst.get_case_timeline(case_id)), "Created timeline event not found"
)
analyst.delete_case_timeline_event(case_id, event["id"])
graph = analyst.get_case_graph(case_id)
_require("nodes" in graph and "edges" in graph, "Case graph missing nodes/edges")
refused({403, 404}, readonly.create_case_note, case_id, "RO", "denied")

print("fresh-install gate passed")

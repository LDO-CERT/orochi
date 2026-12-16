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
print("fresh-install gate passed")

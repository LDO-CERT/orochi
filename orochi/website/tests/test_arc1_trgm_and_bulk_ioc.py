"""ARC-1: PostgreSQL pg_trgm GIN index on scalar JSONB values and bulk IOC upserts."""

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from orochi.website.defaults import RESULT_STATUS_SUCCESS
from orochi.website.ioc import extract_result_iocs
from orochi.website.models import Dump, Indicator, Plugin, Result, Value
from orochi.website.search import execute_vector_search
from orochi.website.watchlists import value_substring_filter

pytestmark = pytest.mark.django_db


def test_trgm_function_and_index_match_scalar_values_not_json_keys(admin_user):
    with connection.cursor() as cur:
        cur.execute(
            "SELECT indexname FROM pg_indexes WHERE tablename = 'website_value' AND indexname = %s",
            ["value_values_trgm_idx"],
        )
        assert cur.fetchone() is not None

    dump = Dump.objects.create(name="trgm_dump", index="trgm-dump-001", operating_system="Windows", author=admin_user)
    plugin, _ = Plugin.objects.get_or_create(name="windows.pslist.PsList", defaults={"operating_system": "Windows"})
    result = Result.objects.create(dump=dump, plugin=plugin, result=RESULT_STATUS_SUCCESS)
    val = Value.objects.create(
        result=result,
        value={"ImageFileName": "powershell.exe", "CommandLine": "powershell -nop -w hidden", "PID": 4444},
    )

    assert Value.objects.filter(pk=val.pk).filter(value_substring_filter("powershell")).exists()
    assert Value.objects.filter(pk=val.pk).filter(value_substring_filter("4444")).exists()
    # Key name must NOT match scalar values
    assert not Value.objects.filter(pk=val.pk).filter(value_substring_filter("ImageFileName")).exists()

    search_res = execute_vector_search(admin_user, "powershell", scope="results")
    assert search_res["plugin_results_count"] >= 1


def test_extract_result_iocs_uses_bulk_upsert_and_inherits_fresh_enrichment(admin_user):
    dump = Dump.objects.create(
        name="bulk_ioc_dump", index="bulk-ioc-001", operating_system="Windows", author=admin_user
    )
    plugin, _ = Plugin.objects.get_or_create(name="windows.netscan.NetScan", defaults={"operating_system": "Windows"})
    result = Result.objects.create(dump=dump, plugin=plugin, result=RESULT_STATUS_SUCCESS)

    cached_ip = "185.220.101.42"
    Indicator.objects.create(
        ioc_type="ip",
        value=cached_ip,
        enrichment={"vt": {"malicious": 9}},
        is_malicious=True,
        threat_score=90,
        enriched_at=timezone.now(),
    )

    Value.objects.bulk_create(
        [
            Value(result=result, value={"ForeignAddr": f"185.220.101.{i}", "PID": 100 + i, "Owner": "svchost.exe"})
            for i in range(1, 51)
        ]
    )

    with CaptureQueriesContext(connection) as ctx:
        saved = extract_result_iocs(result)

    assert len(saved) == 50
    # Bulk upsert + bulk indicator sync should take O(1) queries (< 15), not 2N-3N (100-150+)
    assert len(ctx) < 15, f"Expected O(1) bulk queries, got {len(ctx)}"

    enriched_ioc = next(i for i in saved if i.value == cached_ip)
    assert enriched_ioc.indicator is not None
    assert enriched_ioc.is_malicious is True
    assert enriched_ioc.threat_score == 90
    assert enriched_ioc.enrichment == {"vt": {"malicious": 9}}

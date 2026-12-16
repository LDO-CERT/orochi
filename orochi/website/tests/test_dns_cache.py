"""#1557: DNS names in the network view, from the dnscache plugin of the community catalogue."""

import pytest
from django.urls import reverse

from orochi.website.defaults import RESULT_STATUS_EMPTY, RESULT_STATUS_SUCCESS
from orochi.website.models import Dump, Plugin, Result, Value
from orochi.website.network import extract_network_report


@pytest.fixture
def dump(admin):
    return Dump.objects.create(
        index="dns-cache", name="dns.raw", author=admin, operating_system="Windows", color="#06b6d4"
    )


def _result(dump, plugin, rows, status=RESULT_STATUS_SUCCESS):
    plugin, _ = Plugin.objects.get_or_create(name=plugin, defaults={"operating_system": "Windows"})
    result = Result.objects.create(dump=dump, plugin=plugin, result=status)
    Value.objects.bulk_create(Value(result=result, value=row) for row in rows)


def _socket(address):
    return {
        "Proto": "TCPv4",
        "LocalAddr": "10.0.0.5",
        "LocalPort": 50000,
        "ForeignAddr": address,
        "ForeignPort": 443,
        "State": "ESTABLISHED",
        "PID": 10,
        "Owner": "a.exe",
    }


@pytest.mark.django_db
def test_connections_show_the_name_that_was_resolved(client, admin, dump):
    _result(dump, "windows.netscan.NetScan", [_socket("8.8.4.4"), _socket("9.9.9.9")])
    _result(
        dump,
        "custom.dnscache.DnsCache",
        [
            {"Domain": "edge.cdn.example", "Type": "A", "Address": "8.8.4.4", "TTL": 1},
            {"Domain": "www.evil.example", "Type": "CNAME", "Address": "edge.cdn.example", "TTL": 1},
            # A loop of aliases must not hang the page
            {"Domain": "edge.cdn.example", "Type": "CNAME", "Address": "www.evil.example", "TTL": 1},
        ],
    )
    client.force_login(admin)

    report = client.get(f"/api/dumps/{dump.index}/network").json()
    names = ["www.evil.example", "edge.cdn.example"]
    assert {s["foreign_addr"]: s["domains"] for s in report["sockets"]} == {"8.8.4.4": names, "9.9.9.9": []}
    assert {n["name"]: n["domains"] for n in report["nodes"] if n["type"] == "external_ip"} == {
        "8.8.4.4": names,
        "9.9.9.9": [],
    }
    assert report["stats"]["dns_records_count"] == len(report["dns_records"]) == 3
    assert report["dns_records"][0] == {"domain": "edge.cdn.example", "ip": "8.8.4.4", "record_type": "A"}

    html = client.get(reverse("website:dump_network", args=[dump.index])).content.decode()
    assert 'title="www.evil.example, edge.cdn.example"' in html


@pytest.mark.django_db
def test_an_empty_dns_section_says_why(dump):
    assert "install the dnscache plugin" in extract_network_report(dump)["dns_status_message"]
    Plugin.objects.create(name="custom.dnscache.DnsCache", operating_system="Windows")
    assert "run the dnscache plugin" in extract_network_report(dump)["dns_status_message"]
    _result(dump, "custom.dnscache.DnsCache", [], RESULT_STATUS_EMPTY)
    assert "found no answers" in extract_network_report(dump)["dns_status_message"]
    dump.operating_system = "Linux"
    assert "Windows images only" in extract_network_report(dump)["dns_status_message"]

"""Regression tests for network socket CSV export filtering (#1713)."""

import pytest
from django.contrib.auth import get_user_model
from django.template.loader import render_to_string

from orochi.website.defaults import DUMP_STATUS_COMPLETED
from orochi.website.models import Dump

pytestmark = pytest.mark.django_db


def test_network_partial_exports_only_filtered_sockets():
    """Socket table binds each row to its socket index and CSV exports the filtered set."""
    user = get_user_model().objects.create_user(username="net_csv_analyst", password="pw")
    dump = Dump.objects.create(
        name="NetCsvDump",
        operating_system="Windows",
        author=user,
        status=DUMP_STATUS_COMPLETED,
    )
    network_data = {
        "dump": {"index": dump.index, "name": dump.name, "operating_system": dump.operating_system},
        "stats": {
            "total_sockets": 2,
            "external_connections": 2,
            "listening_ports": 0,
            "suspicious_connections": 0,
            "unique_countries": 0,
            "unique_remote_hosts": 2,
        },
        "geoip_available": False,
        "geoip_status_message": "GeoIP not configured",
        "geo_points": [],
        "dns_records": [{"domain": "beacon.example.test", "ip": "198.51.100.10", "record_type": "A"}],
        "dns_status_message": "",
        "sockets": [
            {
                "proto": "TCP",
                "local_addr": "10.0.0.5",
                "local_port": 51000,
                "foreign_addr": "198.51.100.10",
                "foreign_port": 443,
                "domains": ["beacon.example.test"],
                "state": "ESTABLISHED",
                "pid": 1234,
                "process": "client.exe",
                "country_code": "",
                "country_name": "",
                "asn": "",
                "asn_org": "",
                "is_external": True,
                "is_listening": False,
                "is_suspicious": False,
            },
            {
                "proto": "UDP",
                "local_addr": "10.0.0.5",
                "local_port": 52000,
                "foreign_addr": "203.0.113.20",
                "foreign_port": 53,
                "domains": [],
                "state": "OPEN",
                "pid": 2345,
                "process": "dns.exe",
                "country_code": "",
                "country_name": "",
                "asn": "",
                "asn_org": "",
                "is_external": True,
                "is_listening": False,
                "is_suspicious": False,
            },
        ],
    }

    html = render_to_string(
        "website/partial_dump_network.html",
        {"dump": dump, "network_data": network_data, "is_standalone": True},
    )

    assert 'data-socket-index="0"' in html
    assert 'data-socket-index="1"' in html
    assert "beacon.example.test" in html
    assert 'id="net-empty-filter-row"' in html
    assert "Export filtered sockets to CSV" in html
    assert "getMatchingSockets()" in html
    # Search haystack includes protocol and state alongside addresses/domains.
    assert "TCP ESTABLISHED 10.0.0.5:51000 198.51.100.10:443" in html

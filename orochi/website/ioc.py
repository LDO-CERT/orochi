import ipaddress
import logging
import re
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import requests
from pymisp import MISPEvent, PyMISP

from orochi.website.defaults import (
    SERVICE_ABUSEIPDB,
    SERVICE_GREYNOISE,
    SERVICE_MISP,
    SERVICE_NETAPI,
    SERVICE_OTX,
    SERVICE_VIRUSTOTAL,
)
from orochi.website.models import Dump, DumpIOC, DumpSecret, Service, Value

logger = logging.getLogger(__name__)

# Private and reserved networks to exclude from network IOCs
EXCLUDED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.88.99.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]

URL_REGEX = re.compile(r"https?://[a-zA-Z0-9\.\-_~:/?#\[\]@!$&'()*+,;=%]+", re.IGNORECASE)
DOMAIN_REGEX = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|xyz|ru|cn|cc|top|me|info|biz|co|live|club|online|site|pro|cloud|ai)\b",
    re.IGNORECASE,
)


def is_public_ip(ip_str: str) -> bool:
    """Verify whether a string is a valid public, routable IP address."""
    if not ip_str or ip_str in {"-", "*", "None", "0.0.0.0", "::"}:
        return False
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        if (
            ip.is_loopback
            or ip.is_private
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_link_local
            or ip.is_unspecified
        ):
            return False
        for net in EXCLUDED_NETWORKS:
            if ip in net:
                return False
        return True
    except ValueError:
        return False


def clean_address(raw_addr: Any) -> tuple[str | None, int | None]:
    """Parse raw address string into (ip, port)."""
    if not raw_addr or not isinstance(raw_addr, str):
        return None, None
    raw_addr = raw_addr.strip()
    if ":" in raw_addr:
        # IPv4 with port or IPv6
        if raw_addr.startswith("[") and "]" in raw_addr:
            ip = raw_addr[1 : raw_addr.index("]")]
            port_str = raw_addr.split("]:")[-1] if "]:" in raw_addr else None
            try:
                port = int(port_str) if port_str else None
            except ValueError:
                port = None
            return ip, port
        parts = raw_addr.split(":")
        if len(parts) == 2:
            ip = parts[0]
            try:
                port = int(parts[1])
            except ValueError:
                port = None
            return ip, port
    return raw_addr, None


def _iocs_from_row(plugin_name: str, row: dict):
    """Yield ``(ioc_type, value, defaults)`` for the indicators in one plugin row (network, hashes, YARA, URLs)."""
    plugin = plugin_name.lower()

    # 1. Network IOCs
    if "netscan" in plugin or "sockstat" in plugin or "netstat" in plugin:
        foreign_addr_raw = (
            row.get("ForeignAddr")
            or row.get("Foreign Address")
            or row.get("Destination Addr")
            or row.get("Remote Address")
            or row.get("foreign_ip")
        )
        foreign_ip, parsed_port = clean_address(foreign_addr_raw)
        foreign_port = row.get("ForeignPort") or row.get("Foreign Port") or parsed_port
        local_addr = row.get("LocalAddr") or row.get("Local Address") or row.get("Source Addr")
        local_port = row.get("LocalPort") or row.get("Local Port")
        proto = row.get("Proto") or row.get("Protocol") or "TCP"
        pid = row.get("Pid") or row.get("PID")
        process = row.get("Owner") or row.get("Process") or row.get("ImageFileName")

        if foreign_ip and is_public_ip(foreign_ip):
            context = {
                "pid": pid,
                "process": process,
                "foreign_port": foreign_port,
                "local_addr": local_addr,
                "local_port": local_port,
                "proto": str(proto),
            }
            yield (
                "ip",
                foreign_ip,
                {
                    "source_plugin": plugin_name,
                    "context": context,
                },
            )

    # 2. Dumped File Hashes & ClamAV
    down_path = row.get("down_path")
    sha256 = row.get("sha256") or row.get("File SHA256") or row.get("SHA256")
    md5 = row.get("md5") or row.get("File MD5") or row.get("MD5")
    clamav = row.get("clamav") or row.get("ClamAV")
    filename = (
        row.get("File output") or row.get("Filename") or row.get("FileName") or row.get("file_name") or row.get("Name")
    )
    pid = row.get("Pid") or row.get("PID")
    process = row.get("Owner") or row.get("Process") or row.get("ImageFileName")

    if sha256 and isinstance(sha256, str) and len(sha256) == 64 and sha256 != "-" and not sha256.startswith("0000"):
        context = {
            "pid": pid,
            "process": process,
            "filename": filename,
            "down_path": down_path if down_path != "-" else None,
            "clamav": clamav if clamav != "-" else None,
        }
        is_mal = bool(clamav and clamav != "-")
        threat_score = 90 if is_mal else 0
        yield (
            "hash_sha256",
            sha256.lower(),
            {
                "source_plugin": plugin_name,
                "context": context,
                "is_malicious": is_mal,
                "threat_score": threat_score,
            },
        )

    if md5 and isinstance(md5, str) and len(md5) == 32 and md5 != "-" and not md5.startswith("0000"):
        context = {
            "pid": pid,
            "process": process,
            "filename": filename,
            "down_path": down_path if down_path != "-" else None,
            "clamav": clamav if clamav != "-" else None,
        }
        is_mal = bool(clamav and clamav != "-")
        threat_score = 90 if is_mal else 0
        yield (
            "hash_md5",
            md5.lower(),
            {
                "source_plugin": plugin_name,
                "context": context,
                "is_malicious": is_mal,
                "threat_score": threat_score,
            },
        )

    # 3. YARA Rules
    if "yara" in plugin:
        rule_name = row.get("Rule") or row.get("rule")
        offset = row.get("Offset") or row.get("offset")
        hexdump = row.get("Hexdump") or row.get("Value") or ""
        pid = row.get("Pid") or row.get("PID")
        process = row.get("Process") or row.get("ImageFileName")

        if rule_name and isinstance(rule_name, str) and len(rule_name) > 1:
            context = {
                "pid": pid,
                "process": process,
                "offset": hex(offset) if isinstance(offset, int) else str(offset),
                "hexdump": str(hexdump)[:120],
            }
            yield (
                "yara",
                rule_name,
                {
                    "source_plugin": plugin_name,
                    "context": context,
                    "is_malicious": True,
                    "threat_score": 80,
                },
            )

    # 4. Command line URLs & Domains
    if "cmdline" in plugin or "consoles" in plugin:
        args = row.get("Args") or row.get("args") or row.get("CommandLine") or ""
        if isinstance(args, str) and len(args) > 5:
            pid = row.get("Pid") or row.get("PID")
            process = row.get("Process") or row.get("ImageFileName")

            for url in URL_REGEX.findall(args):
                if len(url) < 500:
                    yield (
                        "url",
                        url,
                        {
                            "source_plugin": plugin_name,
                            "context": {"pid": pid, "process": process},
                        },
                    )

            for dom in DOMAIN_REGEX.findall(args):
                dom_clean = dom.lower()
                if not dom_clean.endswith(".exe") and not dom_clean.endswith(".dll") and len(dom_clean) < 250:
                    yield (
                        "domain",
                        dom_clean,
                        {
                            "source_plugin": plugin_name,
                            "context": {"pid": pid, "process": process},
                        },
                    )


def _save_iocs(dump: Dump, found) -> list[DumpIOC]:
    """Bulk-upsert indicators for ``dump`` (ARC-1): one write batch per (type, value), last row wins."""
    from django.db.models import Q

    unique = {(ioc_type, value): defaults for ioc_type, value, defaults in found}
    if not unique:
        return []
    # Like update_or_create(defaults=...): a field is overwritten only when the extractor supplied it (YARA hits
    # carry is_malicious/threat_score, network rows do not), so rows are upserted in groups of identical fields.
    groups: dict[tuple[str, ...], list[DumpIOC]] = {}
    for (ioc_type, value), defaults in unique.items():
        fields = tuple(sorted({"source_plugin", "context", *defaults}))
        attrs = {"source_plugin": "", **defaults}
        attrs["context"] = attrs.get("context") or {}
        groups.setdefault(fields, []).append(DumpIOC(dump=dump, ioc_type=ioc_type, value=value, **attrs))
    for fields, rows in groups.items():
        DumpIOC.objects.bulk_create(
            rows,
            batch_size=500,
            update_conflicts=True,
            unique_fields=["dump", "ioc_type", "value"],
            update_fields=list(fields),
        )
    saved: list[DumpIOC] = []
    keys = list(unique.keys())
    for i in range(0, len(keys), 200):
        q = Q()
        for ioc_type, value in keys[i : i + 200]:
            q |= Q(ioc_type=ioc_type, value=value)
        saved.extend(DumpIOC.objects.filter(dump=dump).filter(q).select_related("indicator"))
    return saved


def bulk_sync_dump_ioc_indicators(iocs: list[DumpIOC]) -> None:
    """Link a batch of DumpIOC rows to their canonical global Indicator and inherit fresh enrichment (ARC-1)."""
    from django.db.models import Q

    from orochi.website.models import Indicator

    if not iocs:
        return
    pairs = {(ioc.ioc_type, ioc.value): ioc for ioc in iocs}
    Indicator.objects.bulk_create(
        [
            Indicator(
                ioc_type=ioc_type,
                value=value,
                enrichment=ioc.enrichment or {},
                is_malicious=bool(ioc.is_malicious),
                threat_score=int(ioc.threat_score or 0),
            )
            for (ioc_type, value), ioc in pairs.items()
        ],
        batch_size=500,
        ignore_conflicts=True,
    )
    indicators: dict[tuple[str, str], Indicator] = {}
    keys = list(pairs.keys())
    for i in range(0, len(keys), 200):
        q = Q()
        for ioc_type, value in keys[i : i + 200]:
            q |= Q(ioc_type=ioc_type, value=value)
        for ind in Indicator.objects.filter(q):
            indicators[(ind.ioc_type, ind.value)] = ind

    to_update: list[DumpIOC] = []
    for ioc in iocs:
        indicator = indicators.get((ioc.ioc_type, ioc.value))
        if indicator is None:
            continue
        changed = False
        if ioc.indicator_id != indicator.pk:
            ioc.indicator = indicator
            changed = True
        if _indicator_cache_is_fresh(indicator) and not ioc.enrichment:
            ioc.enrichment = dict(indicator.enrichment)
            ioc.is_malicious = bool(ioc.is_malicious or indicator.is_malicious)
            ioc.threat_score = max(int(ioc.threat_score or 0), int(indicator.threat_score or 0))
            changed = True
        if changed:
            to_update.append(ioc)
    if to_update:
        DumpIOC.objects.bulk_update(
            to_update,
            fields=["indicator", "enrichment", "is_malicious", "threat_score"],
            batch_size=500,
        )


def extract_result_iocs(result) -> list[DumpIOC]:
    """Extract the indicators of one plugin result (P1 phase 0: run when the result finishes, so workflows and
    automations see the IOCs without anyone opening the IOC Hub). Returns the new or updated DumpIOCs."""
    plugin_name = result.plugin.name
    found = []
    for row in Value.objects.filter(result=result).values_list("value", flat=True).iterator(chunk_size=1000):
        if isinstance(row, dict):
            found.extend(_iocs_from_row(plugin_name, row))
    saved = _save_iocs(result.dump, found)
    bulk_sync_dump_ioc_indicators(saved)
    if saved:
        try:
            from orochi.website.ioc_feeds import match_ioc_watchlists_on_dump

            match_ioc_watchlists_on_dump(result.dump, result=result)
        except Exception:
            logger.debug("IOC watchlist matching skipped for result %s", result.pk, exc_info=True)
    return saved


def extract_dump_iocs(dump: Dump) -> list[DumpIOC]:
    """Extract IOCs across network, dumped files, YARA hits, and command lines for a dump."""
    values_qs = Value.objects.filter(result__dump=dump).select_related("result__plugin")
    found = []
    for val in values_qs.iterator(chunk_size=1000):
        if isinstance(val.value, dict):
            found.extend(_iocs_from_row(val.result.plugin.name, val.value))

    # 5. Extract URLs/Domains from DumpSecret records
    for secret in DumpSecret.objects.filter(dump=dump):
        if secret.matched_data:
            for url in URL_REGEX.findall(secret.matched_data):
                if len(url) < 500:
                    found.append(
                        (
                            "url",
                            url,
                            {
                                "source_plugin": f"Secrets Scanner ({secret.rule_name})",
                                "context": {
                                    "pid": secret.pid,
                                    "process": secret.process_name,
                                    "category": secret.category,
                                },
                            },
                        )
                    )

    _save_iocs(dump, found)
    all_iocs = list(DumpIOC.objects.filter(dump=dump).select_related("indicator"))
    bulk_sync_dump_ioc_indicators(all_iocs)
    return all_iocs


def _ioc_enrichment_ttl_hours() -> int:
    from orochi.website.settings_registry import get_runtime_setting

    raw = get_runtime_setting("IOC_ENRICHMENT_TTL_HOURS", 24)
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return 24


def _indicator_cache_is_fresh(indicator) -> bool:
    from datetime import timedelta

    from django.utils import timezone

    ttl_hours = _ioc_enrichment_ttl_hours()
    if ttl_hours <= 0 or not indicator.enriched_at or not indicator.enrichment:
        return False
    return (timezone.now() - indicator.enriched_at) < timedelta(hours=ttl_hours)


def sync_dump_ioc_indicator(ioc: DumpIOC):
    """Ensure ``ioc`` is linked to its canonical global Indicator and inherit fresh cached enrichment (B2)."""
    from orochi.website.models import Indicator

    indicator = ioc.indicator
    if indicator is None:
        indicator, _ = Indicator.objects.get_or_create(
            ioc_type=ioc.ioc_type,
            value=ioc.value,
            defaults={
                "enrichment": ioc.enrichment or {},
                "is_malicious": bool(ioc.is_malicious),
                "threat_score": int(ioc.threat_score or 0),
            },
        )
        ioc.indicator = indicator
        update_fields = ["indicator"]
    else:
        update_fields = []

    if _indicator_cache_is_fresh(indicator) and not ioc.enrichment:
        ioc.enrichment = dict(indicator.enrichment)
        ioc.is_malicious = bool(ioc.is_malicious or indicator.is_malicious)
        ioc.threat_score = max(int(ioc.threat_score or 0), int(indicator.threat_score or 0))
        update_fields.extend(["enrichment", "is_malicious", "threat_score"])

    if update_fields:
        ioc.save(update_fields=update_fields)
    return indicator


def compute_ioc_cross_correlations(user, iocs: list[DumpIOC]) -> dict[int, dict[str, int]]:
    """Compute visible dump & accessible case counts for each DumpIOC without leaking unauthorized dumps (B2)."""
    from collections import defaultdict

    from django.db.models import Q
    from guardian.shortcuts import get_objects_for_user

    from orochi.website.models import Case, Evidence

    if not iocs:
        return {}

    visible_dump_ids = set(get_objects_for_user(user, "website.can_see", klass=Dump).values_list("pk", flat=True))
    if not visible_dump_ids:
        return {ioc.pk: {"dump_count": 0, "case_count": 0} for ioc in iocs}

    keys = {(ioc.ioc_type, ioc.value) for ioc in iocs}
    values_only = {val for _, val in keys}

    # 1. Batch query: which visible dumps contain each (ioc_type, value)?
    key_to_dumps: dict[tuple[str, str], set[int]] = defaultdict(set)
    for row_type, row_val, row_dump_id in DumpIOC.objects.filter(
        dump_id__in=visible_dump_ids,
        value__in=values_only,
    ).values_list("ioc_type", "value", "dump_id"):
        if (row_type, row_val) in keys:
            key_to_dumps[(row_type, row_val)].add(row_dump_id)

    # 2. Batch query: which user-accessible cases reference those dumps (via Evidence or Folder)?
    all_matched_dump_ids = set().union(*key_to_dumps.values()) if key_to_dumps else set()
    dump_to_cases: dict[int, set[int]] = defaultdict(set)
    if all_matched_dump_ids:
        cases_qs = (
            Case.objects.all()
            if getattr(user, "is_superuser", False)
            else Case.objects.filter(Q(user=user) | Q(collaborators=user)).distinct()
        )
        accessible_case_ids = set(cases_qs.values_list("pk", flat=True))
        if accessible_case_ids:
            for dump_id, case_id in Evidence.objects.filter(
                case_id__in=accessible_case_ids,
                dump_id__in=all_matched_dump_ids,
            ).values_list("dump_id", "case_id"):
                dump_to_cases[dump_id].add(case_id)
            folder_cases: dict[int, set[int]] = defaultdict(set)
            for case_id, folder_id in Case.objects.filter(
                pk__in=accessible_case_ids, folder_id__isnull=False
            ).values_list("pk", "folder_id"):
                folder_cases[folder_id].add(case_id)
            if folder_cases:
                for dump_id, folder_id in Dump.objects.filter(
                    pk__in=all_matched_dump_ids, folder_id__in=folder_cases.keys()
                ).values_list("pk", "folder_id"):
                    dump_to_cases[dump_id].update(folder_cases[folder_id])

    correlations: dict[int, dict[str, int]] = {}
    for ioc in iocs:
        d_ids = key_to_dumps.get((ioc.ioc_type, ioc.value), set())
        c_ids = set()
        for d_id in d_ids:
            c_ids.update(dump_to_cases.get(d_id, set()))
        correlations[ioc.pk] = {"dump_count": len(d_ids), "case_count": len(c_ids)}
    return correlations


def ioc_pivot(user, ioc_type: str, value: str, *, limit: int = 500) -> dict[str, Any]:
    """Every sighting of one IOC in the dumps ``user`` can see, with host, cases and row context (P3).

    Dumps the user cannot see are left out entirely, not counted: the pivot never reveals that an IOC exists
    elsewhere on the platform.
    """
    from collections import defaultdict

    from django.db.models import Q
    from guardian.shortcuts import get_objects_for_user

    from orochi.website.models import Case, Evidence

    visible = get_objects_for_user(user, "website.can_see", klass=Dump)
    sightings = list(
        DumpIOC.objects.filter(ioc_type=ioc_type, value=value, dump__in=visible)
        .select_related("dump", "dump__host")
        .order_by("-dump__created_at", "source_plugin")[:limit]
    )
    dump_ids = {s.dump_id for s in sightings}

    cases_qs = (
        Case.objects.all()
        if getattr(user, "is_superuser", False)
        else Case.objects.filter(Q(user=user) | Q(collaborators=user)).distinct()
    )
    dump_cases: dict[int, set[int]] = defaultdict(set)
    cases_by_id = {}
    if dump_ids:
        for case in cases_qs.filter(Q(evidences__dump_id__in=dump_ids) | Q(folder__dump__pk__in=dump_ids)).distinct():
            cases_by_id[case.pk] = case
        for dump_id, case_id in Evidence.objects.filter(case_id__in=cases_by_id, dump_id__in=dump_ids).values_list(
            "dump_id", "case_id"
        ):
            dump_cases[dump_id].add(case_id)
        for case in cases_by_id.values():
            if case.folder_id:
                for dump_id in Dump.objects.filter(pk__in=dump_ids, folder_id=case.folder_id).values_list(
                    "pk", flat=True
                ):
                    dump_cases[dump_id].add(case.pk)

    for s in sightings:
        s.cases = sorted((cases_by_id[c] for c in dump_cases.get(s.dump_id, ())), key=lambda c: c.name)

    hosts = sorted({s.dump.host.name for s in sightings if s.dump.host_id})
    return {
        "ioc_type": ioc_type,
        "value": value,
        "sightings": sightings,
        "dump_count": len(dump_ids),
        "host_names": hosts,
        "cases": sorted(cases_by_id.values(), key=lambda c: c.name),
        "malicious": any(s.is_malicious for s in sightings),
        "truncated": len(sightings) >= limit,
    }


def _get_with_rate_limit_retry(
    url: str, *, headers: dict, proxies=None, params=None, attempts: int = 4, timeout: int = 8
):
    """GET that waits and retries on HTTP 429 (e.g. VirusTotal free API: 4 requests/minute), honouring Retry-After."""
    resp = None
    for attempt in range(attempts):
        resp = requests.get(url, headers=headers, params=params, proxies=proxies, timeout=timeout)
        if resp.status_code != 429 or attempt == attempts - 1:
            return resp
        try:
            wait = min(65, int(resp.headers.get("Retry-After") or 0)) or 16 * (attempt + 1)
        except ValueError:
            wait = 16 * (attempt + 1)
        logger.info("[IOC] rate limited by %s, retrying in %ss", url.split("/api")[0], wait)
        time.sleep(wait)
    return resp


# NetAPI compromised-check (no key). Published per-client-IP limits: 30 requests a minute and 1,000 a day (the day
# resets at 00:00 UTC). Data: NetAPI (https://netapi.com/), CC BY 4.0.
NETAPI_DEFAULT_URL = "https://netapi.com/api-json/"
NETAPI_PER_MINUTE = 30
NETAPI_PER_DAY = 1000
NETAPI_ATTRIBUTION = "Data: NetAPI, CC BY 4.0"
NETAPI_LIST_PAGES = {
    "ip": "https://netapi.com/compromised-ips/",
    "domain": "https://netapi.com/compromised-urls/",
}
NETAPI_PRIVACY_NOTICE = (
    "NetAPI is an external service. Each lookup sends the indicator value (a public IPv4 address or a host name, "
    "never a full URL, path or any case or dump context) to netapi.com through Cloudflare. NetAPI keeps the time, "
    "the queried value and the client IP of each request for 30 days for its rate limits and abuse protection."
)
NETAPI_TEST_VALUE = "8.8.8.8"
# the only endpoint indicator values are sent to; an empty Service.url means this one as well
_NETAPI_ALLOWED_URLS = (NETAPI_DEFAULT_URL, NETAPI_DEFAULT_URL.rstrip("/"))
_NETAPI_COOLDOWN_KEY = "orochi:netapi:cooldown_until"
# the same deadline kept in this process too: a cooldown whose cache write failed still holds here
_netapi_local_state = {"cooldown_until": 0.0}
_NETAPI_ERROR_CODE_RE = re.compile(r"^[a-z_]{1,40}$")
_NETAPI_DEFAULT_COOLDOWN = 60
_NETAPI_LOCAL_SUFFIXES = (".local", ".localhost", ".localdomain", ".internal", ".lan", ".home.arpa", ".intranet")
_NETAPI_HOST_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
_NETAPI_TEXT_FIELDS = ("threat_type", "block_reason", "first_seen", "last_seen", "note")


class NetAPIRefused(Exception):
    """No request was made: wrong endpoint, a local limit, a 429 cooldown or rate-limit state that cannot be read."""


class NetAPIResponseError(ValueError):
    """NetAPI answered, but not with a consistent compromised-check result for the queried value."""


def netapi_query_value(ioc_type: str, value: str) -> tuple[str, str] | None:
    """Return ``(value_to_send, kind)`` for an indicator NetAPI covers, or None when nothing may be sent.

    Only public IPv4 addresses (``is_public_ip``) and public host names leave Orochi. A URL contributes its host
    alone, never the scheme, credentials, port, path or query. NetAPI's lists are IPv4, so IPv6 is skipped.
    """
    host = _netapi_host(ioc_type, value)
    if host is None:
        return None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        if address.version != 4 or not is_public_ip(host):
            return None
        return str(address), "ip"
    if ioc_type == "ip" or not _netapi_is_public_host(host):
        return None
    return host, "domain"


def _netapi_host(ioc_type: str, value: str) -> str | None:
    """The normalized value to check: the IP or domain itself, or the host alone of a URL; None for other types."""
    raw = (value or "").strip()
    if ioc_type == "url":
        try:
            raw = urlsplit(raw).hostname or ""
        except ValueError:
            return None
    elif ioc_type not in ("ip", "domain"):
        return None
    return raw.strip().strip("[]").rstrip(".").lower() or None


def _netapi_is_public_host(host: str) -> bool:
    """A syntactically valid, fully qualified host name outside ``localhost`` and the internal suffixes."""
    if host == "localhost" or host.endswith(_NETAPI_LOCAL_SUFFIXES) or "." not in host:
        return False
    return len(host) <= 253 and bool(_NETAPI_HOST_RE.match(host))


def _netapi_endpoint_refusal(service: Service) -> str | None:
    """Why the configured URL may not be used, or None: only the fixed compromised-check endpoint is accepted."""
    url = (service.url or "").strip()
    if url and url not in _NETAPI_ALLOWED_URLS:
        return f"NetAPI endpoint must be {NETAPI_DEFAULT_URL}, lookup skipped"
    return None


def netapi_endpoint(service: Service) -> str:
    """The fixed compromised-check endpoint; any other configured URL is refused, so no value goes elsewhere."""
    refusal = _netapi_endpoint_refusal(service)
    if refusal:
        raise NetAPIRefused(refusal)
    return NETAPI_DEFAULT_URL


def _netapi_budget_refusal() -> str | None:
    """Keep inside NetAPI's limits; counts one outbound request. The counters live in the shared Django cache.

    A cache that cannot be read or written refuses the lookup: without the counters the limits cannot be kept.
    """
    from django.core.cache import cache

    try:
        now = time.time()
        until = max(cache.get(_NETAPI_COOLDOWN_KEY) or 0, _netapi_local_state["cooldown_until"])
        if until > now:
            resume = datetime.fromtimestamp(until, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
            return f"rate limited: NetAPI asked to wait (HTTP 429), lookups paused until {resume}"
        minute_key = f"orochi:netapi:minute:{int(now // 60)}"
        day_key = "orochi:netapi:day:" + datetime.fromtimestamp(now, UTC).strftime("%Y-%m-%d")
        if _netapi_count(minute_key, 120) > NETAPI_PER_MINUTE:
            return f"rate limited: {NETAPI_PER_MINUTE} NetAPI lookups in this minute, try again in a minute"
        if _netapi_count(day_key, 90000) > NETAPI_PER_DAY:
            return f"rate limited: {NETAPI_PER_DAY} NetAPI lookups today, the limit resets at 00:00 UTC"
    except Exception as e:
        logger.warning(f"[IOC] NetAPI rate-limit state unavailable: {type(e).__name__}")
        return "rate-limit state unavailable (cache error), NetAPI lookup skipped"
    return None


def _netapi_count(key: str, ttl: int) -> int:
    """Atomic counter in the shared cache (a key that expired between add and incr starts again at 1).

    A cache that drops operations silently (django-redis with ``IGNORE_EXCEPTIONS``) answers ``None`` or
    ``False`` instead of raising: such an answer raises here, so the caller refuses the lookup.
    """
    from django.core.cache import cache

    cache.add(key, 0, ttl)
    try:
        count = cache.incr(key)
    except ValueError:
        # 1 only when this call really created the counter, never on a silent failure of the add
        if cache.add(key, 1, ttl) is True:
            return 1
        raise RuntimeError("NetAPI counter could not be created") from None
    if isinstance(count, bool) or not isinstance(count, int):
        raise RuntimeError("NetAPI counter could not be read")
    return count


def _netapi_cool_down(resp) -> None:
    """Pause NetAPI lookups (only NetAPI) for the Retry-After of a 429, in the shared cache and in this process."""
    from django.core.cache import cache

    wait = None
    try:
        wait = int(resp.headers.get("Retry-After") or 0) or None
    except (TypeError, ValueError):
        wait = None
    if wait is None:
        try:
            wait = int(resp.json().get("error", {}).get("retry_after") or 0) or None
        except Exception:
            wait = None
    wait = max(1, min(wait or _NETAPI_DEFAULT_COOLDOWN, 86400))
    until = time.time() + wait
    _netapi_local_state["cooldown_until"] = max(_netapi_local_state["cooldown_until"], until)
    # the in-process deadline above pauses this worker whatever happens to the shared write below
    try:
        cache.set(_NETAPI_COOLDOWN_KEY, until, wait)
        stored = cache.get(_NETAPI_COOLDOWN_KEY)
    except Exception as e:
        logger.warning(f"[IOC] NetAPI cooldown not stored in the cache: {type(e).__name__}")
        return
    # a cache that drops writes silently (IGNORE_EXCEPTIONS) raises nothing: read the value back to know
    if not isinstance(stored, (int, float)) or stored < until:
        logger.warning("[IOC] NetAPI cooldown not stored in the cache: the write did not persist")


def _netapi_get(service: Service, value: str, proxies=None):
    """Exactly one outbound request, made only after the endpoint, the cooldown and both counters allow it.

    Redirects are never followed and the TLS certificate is always verified (``Service.verify_ssl`` is not used).
    """
    refusal = _netapi_refusal(service)
    if refusal:
        raise NetAPIRefused(refusal)
    return _netapi_send(value, proxies)


def _netapi_refusal(service: Service) -> str | None:
    """Why no request may be made now (endpoint, cooldown, limits), or None; a None counts one outbound request."""
    return _netapi_endpoint_refusal(service) or _netapi_budget_refusal()


def _netapi_send(value: str, proxies=None):
    """The request itself, once ``_netapi_refusal`` allowed it; a 429 starts the cooldown."""
    resp = requests.get(
        NETAPI_DEFAULT_URL,
        params={"method": "compromised-check", "value": value},
        headers={"Accept": "application/json", "User-Agent": "Orochi"},
        proxies=proxies,
        timeout=8,
        verify=True,
        allow_redirects=False,
    )
    if resp.status_code == 429:
        _netapi_cool_down(resp)
    return resp


def _netapi_lookup(service: Service, value: str, proxies=None):
    """GET compromised-check; one retry after a connection error, a timeout or a 5xx, never after a 429.

    Every attempt, the retry included, goes through ``_netapi_get`` and so through the limits.
    """
    for attempt in range(2):
        try:
            resp = _netapi_get(service, value, proxies)
        except (requests.ConnectionError, requests.Timeout):
            if attempt == 1:
                raise
            time.sleep(1)
            continue
        if resp.status_code >= 500 and attempt == 0:
            time.sleep(1)
            continue
        return resp
    return resp


def netapi_parse_answer(data: Any, value: str, kind: str) -> dict:
    """Check that a compromised-check answer is consistent and belongs to ``value``; return its fields.

    Rules: ``value`` and ``type`` echo the query; ``listed_now`` / ``listed_ever`` are booleans and "now" implies
    "ever"; a listed value has a ``matched_value`` that is the value itself (IPs) or the host or one of its parent
    domains (domains); a value that is not listed has none. Error texts never contain the queried value.
    """
    fields, problem = _netapi_check_answer(data, value, kind)
    if problem is not None:
        raise NetAPIResponseError(problem)
    return fields


def _netapi_check_answer(data: Any, value: str, kind: str) -> tuple[dict | None, str | None]:
    """``(fields, None)`` for a consistent answer, ``(None, problem)`` otherwise (rules in ``netapi_parse_answer``)."""
    problem = _netapi_check_flags(data, value, kind)
    if problem is not None:
        return None, problem
    matched, problem = _netapi_check_match(data.get("matched_value"), data["listed_ever"], value, kind)
    if problem is not None:
        return None, problem
    fields, problem = _netapi_text_fields(data)
    if problem is not None:
        return None, problem
    return {
        "listed_now": data["listed_now"],
        "listed_ever": data["listed_ever"],
        "matched_value": matched,
        **fields,
    }, None


def _netapi_check_flags(data: Any, value: str, kind: str) -> str | None:
    """A JSON object for the queried value and type, with boolean flags where "now" implies "ever"."""
    if not isinstance(data, dict):
        return "unexpected NetAPI response (not a JSON object)"
    now, ever = data.get("listed_now"), data.get("listed_ever")
    if not isinstance(now, bool) or not isinstance(ever, bool):
        return "unexpected NetAPI response (listed_now / listed_ever missing)"
    if not isinstance(data.get("value"), str) or data["value"].lower() != value:
        return "unexpected NetAPI response (the answer is for another value)"
    if data.get("type") != kind:
        return "unexpected NetAPI response (type does not match the query)"
    if now and not ever:
        return "unexpected NetAPI response (listed_now without listed_ever)"
    return None


def _netapi_check_match(matched: Any, ever: bool, value: str, kind: str) -> tuple[str | None, str | None]:
    """``(normalized matched_value, None)``: the value or a parent domain when listed, nothing when not listed."""
    if not ever:
        if matched not in (None, ""):
            return None, "unexpected NetAPI response (matched_value on a value that is not listed)"
        return None, None
    if not isinstance(matched, str) or not matched.strip():
        return None, "unexpected NetAPI response (listed without matched_value)"
    matched = matched.strip().rstrip(".").lower()
    if matched != value and (kind == "ip" or not value.endswith("." + matched)):
        return None, "unexpected NetAPI response (matched_value is not the value or a parent of it)"
    return matched, None


def _netapi_text_fields(data: dict) -> tuple[dict | None, str | None]:
    """The optional text fields; any of them present with another type makes the answer inconsistent."""
    fields = {}
    for key in _NETAPI_TEXT_FIELDS:
        v = data.get(key)
        if v is not None and not isinstance(v, str):
            return None, f"unexpected NetAPI response ({key} is not text)"
        fields[key] = v
    return fields, None


def _netapi_http_error_text(resp) -> str:
    """Status and NetAPI's error code only: an error page may echo the request URL, so its body is never kept."""
    code = None
    try:
        code = (resp.json() or {}).get("error", {}).get("code")
    except Exception:
        code = None
    if isinstance(code, str) and _NETAPI_ERROR_CODE_RE.match(code):
        return f"HTTP {resp.status_code}: NetAPI error {code}"
    return f"HTTP {resp.status_code}: NetAPI request failed"


def _netapi_error_text(exc: Exception) -> str:
    """Error detail without the request URL (requests exceptions quote it) or any indicator data."""
    if isinstance(exc, (NetAPIRefused, NetAPIResponseError)):
        return str(exc)
    if isinstance(exc, requests.RequestException):
        return f"{type(exc).__name__}: NetAPI request failed"
    return f"{type(exc).__name__}: unexpected NetAPI error"


def _netapi_enrich(ioc: DumpIOC, service: Service, results: dict, proxies=None) -> None:
    """Informational NetAPI lookup: never changes ``is_malicious`` or ``threat_score``.

    Nothing here can stop the other providers: every failure, a cache failure included, ends as an error entry.
    """
    from django.utils import timezone

    target = netapi_query_value(ioc.ioc_type, ioc.value)
    if target is None:
        return
    value, kind = target
    try:
        resp = _netapi_lookup(service, value, proxies)
        if resp.status_code != 200:
            if 300 <= resp.status_code < 400:
                raise NetAPIResponseError(f"unexpected NetAPI redirect (HTTP {resp.status_code}), not followed")
            raise NetAPIResponseError(_netapi_http_error_text(resp))
        answer = netapi_parse_answer(resp.json(), value, kind)
        matched = answer["matched_value"]
        ioc.enrichment["netapi"] = {
            # "found" follows the list membership: a negative lookup is "not listed", never "benign"
            "found": bool(answer["listed_now"] or answer["listed_ever"]),
            "listed_now": answer["listed_now"],
            "listed_ever": answer["listed_ever"],
            "queried": value,
            "matched_value": matched,
            "parent_match": bool(matched and matched != value),
            "threat_type": answer["threat_type"],
            "block_reason": answer["block_reason"],
            "first_seen": answer["first_seen"],
            "last_seen": answer["last_seen"],
            "note": answer["note"],
            "permalink": NETAPI_LIST_PAGES[kind],
            "attribution": NETAPI_ATTRIBUTION,
            # NetAPI's own age: enriched_at also moves when only another provider is refreshed
            "checked_at": timezone.now().isoformat(),
        }
        results["netapi"] = ioc.enrichment["netapi"]
    except Exception as e:
        detail = _netapi_error_text(e)
        # the sanitized value only (an IP or a host name), never ioc.value: a URL may carry credentials or tokens
        logger.warning(f"[IOC] NetAPI lookup of {value} failed: {detail}")
        ioc.enrichment["netapi"] = {"error": detail}
        results["netapi"] = ioc.enrichment["netapi"]


def _netapi_entry_is_fresh(entry: dict) -> bool:
    """A cached NetAPI answer counts only within the enrichment TTL of its own lookup (``checked_at``)."""
    from datetime import timedelta

    from django.utils import timezone

    ttl_hours = _ioc_enrichment_ttl_hours()
    try:
        checked = datetime.fromisoformat(entry["checked_at"])
    except (KeyError, TypeError, ValueError):
        return False
    if ttl_hours <= 0 or checked.tzinfo is None:
        return False
    return timezone.now() - checked < timedelta(hours=ttl_hours)


def _netapi_fill_from_cache(ioc: DumpIOC, indicator) -> dict | None:
    """Look up NetAPI alone when the fresh global cache has no NetAPI answer; return the new entry or None.

    ``Indicator.enriched_at`` is shared by every provider, so a cache filled while NetAPI failed, was rate limited
    or was not configured yet would otherwise hide NetAPI until the TTL ends, and a refresh of another provider
    alone would make an old NetAPI answer look fresh: a NetAPI answer older than the TTL (``checked_at``) is
    asked again too. Only a successful answer is merged
    into the cache, and ``enriched_at`` is left as it is (the other providers are not refreshed here).
    """
    cached = (indicator.enrichment or {}).get("netapi")
    if isinstance(cached, dict) and "error" not in cached and _netapi_entry_is_fresh(cached):
        return None
    if netapi_query_value(ioc.ioc_type, ioc.value) is None:
        return None
    service = Service.objects.filter(name=SERVICE_NETAPI).first()
    if service is None:
        return None
    results: dict[str, Any] = {}
    proxy_dict = service.proxy if (service.proxy and isinstance(service.proxy, dict)) else None
    _netapi_enrich(ioc, service, results, proxy_dict)
    ioc.save(update_fields=["enrichment"])
    entry = results.get("netapi")
    _netapi_store_in_indicator(indicator, entry)
    return entry


def _netapi_store_in_indicator(indicator, entry) -> None:
    """Merge a successful NetAPI answer into the global cache; after a failure drop the old one, if any."""
    if isinstance(entry, dict) and "error" not in entry:
        indicator.enrichment = {**(indicator.enrichment or {}), "netapi": entry}
        indicator.save(update_fields=["enrichment", "updated_at"])
    elif "netapi" in (indicator.enrichment or {}):
        # the lookup failed: an expired answer is dropped, never kept as if it were current
        indicator.enrichment = {k: v for k, v in indicator.enrichment.items() if k != "netapi"}
        indicator.save(update_fields=["enrichment", "updated_at"])


def netapi_test_connection(service: Service, proxies=None) -> tuple[bool, str]:
    """Admin connection test: one lookup of 8.8.8.8 through the same endpoint, limits and answer checks.

    The message shown to the admin is never built from an exception object (CodeQL py/stack-trace-exposure):
    refusals and answer problems come back as plain strings, request failures are logged by type only.
    """
    refusal = _netapi_refusal(service)
    if refusal:
        return False, refusal
    try:
        resp = _netapi_send(NETAPI_TEST_VALUE, proxies)
    except requests.RequestException as e:
        logger.warning(f"[IOC] NetAPI connection test failed: {type(e).__name__}")
        return False, "NetAPI request failed (connection error or timeout)"
    if resp.status_code != 200:
        return False, _netapi_http_error_text(resp)
    try:
        data = resp.json()
    except ValueError:
        return False, "unexpected NetAPI response (not JSON)"
    _, problem = _netapi_check_answer(data, NETAPI_TEST_VALUE, "ip")
    if problem is not None:
        return False, problem
    return True, "Connected to NetAPI compromised-check successfully."


def _record_failure(ioc: DumpIOC, results: dict, key: str, resp=None, exc: Exception | None = None) -> None:
    """Keep a failed lookup visible on the indicator instead of dropping it (counted as failed by enrich_iocs)."""
    detail = f"HTTP {resp.status_code}: {resp.text[:120]}" if resp is not None else f"{type(exc).__name__}: {exc}"
    ioc.enrichment[key] = {"error": detail}
    results[key] = ioc.enrichment[key]


def _enrich_abuseipdb(ioc: DumpIOC, service: Service, results: dict, proxy_dict=None) -> None:
    """AbuseIPDB check of an IP: confidence score (25 and above marks it malicious), country, ISP, reports."""
    if ioc.ioc_type != "ip":
        return
    try:
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Key": service.decrypted_key, "Accept": "application/json"}
        params = {"ipAddress": ioc.value, "maxAgeInDays": "90"}
        resp = _get_with_rate_limit_retry(url, headers=headers, params=params, proxies=proxy_dict)
        if resp.status_code != 200:
            _record_failure(ioc, results, "abuseipdb", resp)
        else:
            data = resp.json().get("data", {})
            score = int(data.get("abuseConfidenceScore", 0))
            ioc.enrichment["abuseipdb"] = {
                "found": True,
                "abuse_score": score,
                "country": data.get("countryCode"),
                "isp": data.get("isp"),
                "total_reports": data.get("totalReports", 0),
                "is_whitelisted": data.get("isWhitelisted", False),
                "is_tor": data.get("isTor", False),
                "permalink": f"https://www.abuseipdb.com/check/{ioc.value}",
            }
            if score >= 25:
                ioc.is_malicious = True
            ioc.threat_score = max(ioc.threat_score, score)
            results["abuseipdb"] = ioc.enrichment["abuseipdb"]
    except Exception as e:
        logger.warning(f"[IOC] AbuseIPDB error on {ioc.value}: {e}")
        _record_failure(ioc, results, "abuseipdb", exc=e)


def _enrich_otx(ioc: DumpIOC, service: Service, results: dict, proxy_dict=None) -> None:
    """AlienVault OTX general section of an IP, domain or hash: pulses, tags and malware families."""
    try:
        otx_type = None
        if ioc.ioc_type == "ip":
            otx_type = "IPv4"
        elif ioc.ioc_type == "domain":
            otx_type = "domain"
        elif ioc.ioc_type in ["hash_sha256", "hash_md5"]:
            otx_type = "file"

        if otx_type:
            url = f"https://otx.alienvault.com/api/v1/indicators/{otx_type}/{ioc.value}/general"
            headers = {"X-OTX-API-KEY": service.decrypted_key, "Accept": "application/json"}
            resp = _get_with_rate_limit_retry(url, headers=headers, proxies=proxy_dict, timeout=15)
            if resp.status_code != 200:
                _record_failure(ioc, results, "otx", resp)
            else:
                data = resp.json()
                pulses = data.get("pulse_info", {}).get("pulses", [])
                pulse_count = data.get("pulse_info", {}).get("count", 0)
                tags = list({t for p in pulses for t in p.get("tags", [])})[:8]
                malware_families = list(
                    {
                        m.get("display_name")
                        for p in pulses
                        for m in p.get("malware_families", [])
                        if m.get("display_name")
                    }
                )[:4]

                ioc.enrichment["otx"] = {
                    # OTX answers 200 for any indicator: no pulses means no community reports
                    "found": True,
                    "pulse_count": pulse_count,
                    "tags": tags,
                    "malware_families": malware_families,
                    "permalink": f"https://otx.alienvault.com/indicator/{otx_type.lower()}/{ioc.value}",
                }
                if pulse_count > 0:
                    ioc.is_malicious = True
                    ioc.threat_score = max(ioc.threat_score, min(100, pulse_count * 25))
                results["otx"] = ioc.enrichment["otx"]
    except Exception as e:
        logger.warning(f"[IOC] AlienVault OTX error on {ioc.value}: {e}")
        _record_failure(ioc, results, "otx", exc=e)


def _enrich_greynoise(ioc: DumpIOC, service: Service, results: dict, proxy_dict=None) -> None:
    """GreyNoise community lookup of an IP: classification, noise / RIOT; a 404 means unknown, not an error."""
    if ioc.ioc_type != "ip":
        return
    try:
        url = f"https://api.greynoise.io/v3/community/{ioc.value}"
        headers = {"key": service.decrypted_key, "Accept": "application/json"}
        resp = _get_with_rate_limit_retry(url, headers=headers, proxies=proxy_dict)
        if resp.status_code == 404:
            # "IP not observed scanning the internet": unknown to GreyNoise, not an error
            ioc.enrichment["greynoise"] = {
                "found": False,
                "message": (resp.json() if resp.content else {}).get("message", ""),
                "permalink": f"https://viz.greynoise.io/ip/{ioc.value}",
            }
            results["greynoise"] = ioc.enrichment["greynoise"]
        elif resp.status_code != 200:
            _record_failure(ioc, results, "greynoise", resp)
        else:
            data = resp.json()
            classification = data.get("classification", "unknown")
            noise = data.get("noise", False)
            riot = data.get("riot", False)
            name = data.get("name", "")

            ioc.enrichment["greynoise"] = {
                "found": True,
                "classification": classification,
                "noise": noise,
                "riot": riot,
                "actor": name,
                "last_seen": data.get("last_seen"),
                "permalink": data.get("link") or f"https://viz.greynoise.io/ip/{ioc.value}",
            }
            if classification == "malicious":
                ioc.is_malicious = True
                ioc.threat_score = max(ioc.threat_score, 90)
            elif riot or classification == "benign":
                ioc.threat_score = min(ioc.threat_score, 15)
            results["greynoise"] = ioc.enrichment["greynoise"]
    except Exception as e:
        logger.warning(f"[IOC] GreyNoise error on {ioc.value}: {e}")
        _record_failure(ioc, results, "greynoise", exc=e)


def _enrich_virustotal(ioc: DumpIOC, service: Service, results: dict, proxy_dict=None) -> None:
    """VirusTotal v3 report of a hash, IP or domain: positives over the last analysis; a 404 means unknown."""
    try:
        endpoint = None
        if ioc.ioc_type in ["hash_sha256", "hash_md5"]:
            endpoint = f"files/{ioc.value}"
        elif ioc.ioc_type == "ip":
            endpoint = f"ip_addresses/{ioc.value}"
        elif ioc.ioc_type == "domain":
            endpoint = f"domains/{ioc.value}"

        if endpoint:
            url = f"https://www.virustotal.com/api/v3/{endpoint}"
            headers = {"x-apikey": service.decrypted_key, "Accept": "application/json"}
            resp = _get_with_rate_limit_retry(url, headers=headers, proxies=proxy_dict)
            if resp.status_code == 404:
                # Unknown to VirusTotal is a result too (never-seen file or host)
                ioc.enrichment["virustotal"] = {
                    "found": False,
                    "permalink": f"https://www.virustotal.com/gui/{endpoint}",
                }
                results["virustotal"] = ioc.enrichment["virustotal"]
            elif resp.status_code != 200:
                ioc.enrichment["virustotal"] = {"error": f"HTTP {resp.status_code}: {resp.text[:120]}"}
                results["virustotal"] = ioc.enrichment["virustotal"]
            if resp.status_code == 200:
                attrs = resp.json().get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                positives = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
                total = sum(stats.values()) if stats else 0

                ioc.enrichment["virustotal"] = {
                    "found": True,
                    "positives": positives,
                    "total": total,
                    "last_analysis_stats": stats,
                    "permalink": f"https://www.virustotal.com/gui/{endpoint}",
                }
                if positives >= 3:
                    ioc.is_malicious = True
                    ioc.threat_score = max(ioc.threat_score, min(100, positives * 10))
                results["virustotal"] = ioc.enrichment["virustotal"]
    except Exception as e:
        logger.warning(f"[IOC] VirusTotal error on {ioc.value}: {e}")
        _record_failure(ioc, results, "virustotal", exc=e)


# provider of each configured service; NetAPI is informational only (see _netapi_enrich)
_ENRICHERS = {
    SERVICE_ABUSEIPDB: _enrich_abuseipdb,
    SERVICE_OTX: _enrich_otx,
    SERVICE_GREYNOISE: _enrich_greynoise,
    SERVICE_VIRUSTOTAL: _enrich_virustotal,
    SERVICE_NETAPI: _netapi_enrich,
}


def _enrich_from_cache(ioc: DumpIOC, indicator) -> dict[str, Any]:
    """Copy the fresh global cache onto this DumpIOC; NetAPI alone is asked again when its answer is missing."""
    ioc.enrichment = dict(indicator.enrichment)
    ioc.is_malicious = bool(ioc.is_malicious or indicator.is_malicious)
    ioc.threat_score = max(int(ioc.threat_score or 0), int(indicator.threat_score or 0))
    ioc.save(update_fields=["enrichment", "is_malicious", "threat_score"])
    cached = dict(indicator.enrichment)
    netapi_entry = _netapi_fill_from_cache(ioc, indicator)
    if netapi_entry is not None:
        cached["netapi"] = netapi_entry
    return cached


def _is_answer(entry) -> bool:
    """A provider result that is an answer (found or not), as opposed to a failed lookup."""
    return isinstance(entry, dict) and "error" not in entry


def _merge_into_indicator(indicator, ioc: DumpIOC, results: dict) -> None:
    """Store the successful answers in the global Indicator cache (failed ones are not cached)."""
    from django.utils import timezone

    # A failed NetAPI lookup drops the earlier NetAPI answer from the shared cache (only that provider's entry):
    # otherwise an old listed_now would come back as fresh once enriched_at moves on with the other providers.
    netapi_failed = isinstance(results.get("netapi"), dict) and "error" in results["netapi"]
    if not any(_is_answer(v) for v in results.values()):
        if netapi_failed:
            _netapi_store_in_indicator(indicator, results["netapi"])
        return
    merged = dict(indicator.enrichment or {})
    merged.update({k: v for k, v in results.items() if _is_answer(v)})
    if netapi_failed:
        merged.pop("netapi", None)
    indicator.enrichment = merged
    indicator.is_malicious = bool(indicator.is_malicious or ioc.is_malicious)
    indicator.threat_score = max(int(indicator.threat_score or 0), int(ioc.threat_score or 0))
    indicator.enriched_at = timezone.now()
    indicator.save(update_fields=["enrichment", "is_malicious", "threat_score", "enriched_at", "updated_at"])


def enrich_ioc(ioc: DumpIOC, service_type: int | None = None, *, force_refresh: bool = False) -> dict[str, Any]:
    """Enrich an IOC using configured Threat Intelligence services (with global Indicator TTL cache, B2)."""
    indicator = sync_dump_ioc_indicator(ioc)
    if not force_refresh and service_type is None and _indicator_cache_is_fresh(indicator):
        return _enrich_from_cache(ioc, indicator)

    results: dict[str, Any] = {}
    services = Service.objects.all()
    if service_type:
        services = services.filter(name=service_type)

    for s in services:
        enricher = _ENRICHERS.get(s.name)
        if enricher is not None:
            proxy_dict = s.proxy if (s.proxy and isinstance(s.proxy, dict)) else None
            enricher(ioc, s, results, proxy_dict)

    ioc.save()
    _merge_into_indicator(indicator, ioc, results)
    return results


def enrich_iocs(iocs, enrich=None) -> dict[str, Any]:
    """Enrich every IOC and say what actually came back (a failed lookup is not an enrichment)."""
    enrich = enrich or enrich_ioc
    count = answered = not_found = failed = 0
    for ioc in iocs:
        results = enrich(ioc) or {}
        count += 1
        values = [r for r in results.values() if isinstance(r, dict)]
        if any(r.get("error") for r in values):
            failed += 1
        elif values and all(r.get("found") is False for r in values):
            not_found += 1
        elif values:
            answered += 1
    message = f"{count} indicators checked: {answered} with provider data, {not_found} unknown to the providers"
    message += f", {failed} failed (rate limit or provider error, see each indicator)." if failed else "."
    return {
        "success": not failed,
        "message": message,
        "count": count,
        "answered": answered,
        "not_found": not_found,
        "failed": failed,
    }


def export_iocs_to_misp(dump: Dump, iocs: list[DumpIOC], author: Any = None) -> dict[str, Any]:
    """Export a collection of DumpIOC objects to a MISP instance."""
    from orochi.website.integrity import verify_dump_for_use

    verify_dump_for_use(dump, user=author)
    try:
        misp_info = Service.objects.get(name=SERVICE_MISP)
    except Service.DoesNotExist:
        raise ValueError("MISP service is not configured in Admin > Services.")

    from orochi.website.tlp import guard_external_export, misp_distribution, misp_tags

    guard_external_export(dump.tlp, "MISP", user=author, target=f"dump:{dump.index}", iocs=len(iocs))
    proxy_dict = misp_info.proxy if (misp_info.proxy and isinstance(misp_info.proxy, dict)) else None
    misp = PyMISP(misp_info.url, misp_info.decrypted_key, ssl=misp_info.verify_ssl, proxies=proxy_dict)

    event = MISPEvent()
    event.info = f"[Orochi] Threat Intel IOC Report: {dump.name}"
    event.distribution = misp_distribution(dump.tlp)  # MISP_EVENT_DISTRIBUTION, capped by the TLP
    event.threat_level_id = 1 if dump.risk_score >= 75 else 2 if dump.risk_score >= 50 else 3
    event.analysis = 2  # Completed

    event.add_tag("orochi")
    event.add_tag("memory-forensics")
    event.add_tag("threat-intel")
    for tag in misp_tags(dump.tlp, dump.pap):
        event.add_tag(tag)
    if dump.operating_system:
        event.add_tag(f"os:{dump.operating_system}")

    exported_count = 0
    for ioc in iocs:
        comment = f"From {ioc.source_plugin}"
        if ioc.context.get("pid"):
            comment += f" | PID: {ioc.context['pid']}"
        if ioc.context.get("process"):
            comment += f" ({ioc.context['process']})"

        if ioc.ioc_type == "ip":
            event.add_attribute("ip-dst", value=ioc.value, to_ids=ioc.is_malicious, comment=comment)
            exported_count += 1
        elif ioc.ioc_type == "hash_sha256":
            event.add_attribute("sha256", value=ioc.value, to_ids=ioc.is_malicious, comment=comment)
            exported_count += 1
        elif ioc.ioc_type == "hash_md5":
            event.add_attribute("md5", value=ioc.value, to_ids=ioc.is_malicious, comment=comment)
            exported_count += 1
        elif ioc.ioc_type == "domain":
            event.add_attribute("domain", value=ioc.value, to_ids=ioc.is_malicious, comment=comment)
            exported_count += 1
        elif ioc.ioc_type == "url":
            event.add_attribute("url", value=ioc.value, to_ids=ioc.is_malicious, comment=comment)
            exported_count += 1
        elif ioc.ioc_type == "yara":
            # The IOC holds the rule *name*, not its source: MISP "yara" attributes carry rule text (#1674 FR-9)
            event.add_attribute(
                "text",
                value=f"YARA rule match: {ioc.value}",
                category="Artifacts dropped",
                to_ids=False,
                comment=comment,
            )
            exported_count += 1

    res = misp.add_event(event)
    event_id = None
    event_uuid = None
    if isinstance(res, dict):
        event_id = res.get("Event", {}).get("id") or res.get("id")
        event_uuid = res.get("Event", {}).get("uuid") or res.get("uuid")
    elif hasattr(res, "id"):
        event_id = getattr(res, "id", None)
        event_uuid = getattr(res, "uuid", None)

    return {
        "success": True,
        "message": f"Successfully exported {exported_count} IOCs to MISP",
        "event_id": event_id,
        "event_uuid": event_uuid,
        "exported_count": exported_count,
    }


def _escape_stix_pattern_value(value: str) -> str:
    """Escape backslashes and single quotes for STIX 2.1 pattern string literals."""
    return str(value).replace("\\", "\\\\").replace("'", "\\'")


def export_iocs_to_stix(dump: Dump, iocs: list[DumpIOC], user=None) -> dict[str, Any]:
    """Export DumpIOC records to a strict OASIS STIX 2.1 JSON bundle (allow_custom=False)."""
    import json

    import stix2

    from orochi.website.integrity import verify_dump_for_use

    verify_dump_for_use(dump, user=user)
    identity = stix2.Identity(
        id="identity--e1a2f3b4-5c6d-7e8f-9a0b-1c2d3e4f5a6b",
        name="Orochi Collaborative Forensics Platform",
        identity_class="system",
    )
    objects: list[Any] = [identity]

    for ioc in iocs:
        raw_val = str(ioc.value or "").strip()
        if not raw_val:
            continue
        escaped = _escape_stix_pattern_value(raw_val)
        pattern = None
        name = f"Indicator: {raw_val}"

        if ioc.ioc_type == "ip":
            try:
                ip_obj = ipaddress.ip_address(raw_val)
                stix_ip_type = "ipv6-addr" if ip_obj.version == 6 else "ipv4-addr"
            except ValueError:
                stix_ip_type = "ipv6-addr" if ":" in raw_val else "ipv4-addr"
            pattern = f"[{stix_ip_type}:value = '{escaped}']"
            name = f"Malicious IP: {raw_val}"
        elif ioc.ioc_type == "hash_sha256":
            pattern = f"[file:hashes.'SHA-256' = '{escaped}']"
            name = f"File Hash SHA256: {raw_val}"
        elif ioc.ioc_type == "hash_md5":
            pattern = f"[file:hashes.'MD5' = '{escaped}']"
            name = f"File Hash MD5: {raw_val}"
        elif ioc.ioc_type == "domain":
            pattern = f"[domain-name:value = '{escaped}']"
            name = f"C2 Domain: {raw_val}"
        elif ioc.ioc_type == "url":
            pattern = f"[url:value = '{escaped}']"
            name = f"Malicious URL: {raw_val}"
        elif ioc.ioc_type == "yara":
            # YARA rule-name matches are exported as STIX Note SDOs rather than
            # wildcard file-name patterns like [file:name MATCHES '.*'].
            ctx_parts = [f"Dump: {dump.name}", f"Source plugin: {ioc.source_plugin}"]
            if isinstance(ioc.context, dict):
                if ioc.context.get("pid"):
                    ctx_parts.append(f"PID: {ioc.context['pid']}")
                if ioc.context.get("process"):
                    ctx_parts.append(f"Process: {ioc.context['process']}")
                if ioc.context.get("offset"):
                    ctx_parts.append(f"Offset: {ioc.context['offset']}")
            note_obj = stix2.Note(
                abstract=f"YARA Signature Match: {raw_val}",
                content=f"YARA rule '{raw_val}' matched in memory dump '{dump.name}'. " + " | ".join(ctx_parts),
                created_by_ref=identity.id,
                object_refs=[identity.id],
                labels=["malicious-activity" if ioc.is_malicious else "anomalous-activity"],
            )
            objects.append(note_obj)
            continue

        if pattern:
            confidence = int(ioc.threat_score) if ioc.threat_score and ioc.threat_score > 0 else 50
            confidence = max(0, min(100, confidence))
            indicator_obj = stix2.Indicator(
                created_by_ref=identity.id,
                name=name,
                description=f"Extracted by Orochi from memory dump '{dump.name}' via {ioc.source_plugin}",
                pattern=pattern,
                pattern_type="stix",
                confidence=confidence,
                labels=["malicious-activity" if ioc.is_malicious else "anomalous-activity"],
            )
            objects.append(indicator_obj)

    from orochi.website.tlp import apply_stix_marking

    bundle = stix2.Bundle(objects=objects, allow_custom=False)
    return apply_stix_marking(json.loads(bundle.serialize()), dump.tlp)

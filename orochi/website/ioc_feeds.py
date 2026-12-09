"""PR-1: Threat Intelligence IOC Watchlists (MISP / STIX 2.1 / CSV) with Aging & TLP Propagation."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import logging
import re
from datetime import timedelta
from typing import Any

from django.db.models import Q
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from orochi.website.models import DetectionRule, Dump, DumpIOC, Indicator, Result, WatchlistHit
from orochi.website.rules_engine.matchers import row_hash
from orochi.website.tlp import TLP_GREEN, TLP_RANK, most_restrictive_tlp

logger = logging.getLogger(__name__)

_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
MAX_FEED_BYTES = 20 * 1024 * 1024
_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")
_STIX_PATTERN_RE = re.compile(
    r"(ipv4-addr:value|ipv6-addr:value|domain-name:value|url:value|file:hashes\.'SHA-256'|file:hashes\.MD5)\s*=\s*'([^']+)'",
    re.IGNORECASE,
)

_MISP_TYPE_MAP = {
    "ip-dst": "ip",
    "ip-src": "ip",
    "domain": "domain",
    "hostname": "domain",
    "url": "url",
    "sha256": "hash_sha256",
    "md5": "hash_md5",
}

_STIX_MARKING_TLP = {
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9": "clear",
    "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487": "clear",
    "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da": "green",
    "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb": "green",
    "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82": "amber",
    "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421": "amber",
    "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003": "amber+strict",
    "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed": "red",
    "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1": "red",
}


def _normalize_tlp(raw: str | None, default: str = TLP_GREEN) -> str:
    val = (raw or "").strip().lower()
    if val.startswith("tlp:"):
        val = val[4:]
    if val == "white":
        val = "clear"
    return val if val in TLP_RANK else default


def _infer_ioc_type(value: str) -> str | None:
    v = value.strip()
    if not v or v.startswith("#"):
        return None
    if _URL_RE.match(v):
        return "url"
    if _SHA256_RE.match(v):
        return "hash_sha256"
    if _MD5_RE.match(v):
        return "hash_md5"
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if _DOMAIN_RE.match(v):
        return "domain"
    return None


def _parse_valid_until(raw: str | None, default_dt) -> Any:
    if not raw:
        return default_dt
    dt = parse_datetime(str(raw).strip())
    if dt is None:
        return default_dt
    if timezone.is_naive(dt):
        dt = timezone.make_aware(dt)
    return dt


def parse_ioc_feed(
    content: str,
    *,
    fmt: str = "auto",
    default_source: str = "feed",
    default_tlp: str = TLP_GREEN,
    ttl_days: int = 30,
) -> list[dict[str, Any]]:
    """Parse IOC indicators from STIX 2.1 JSON, MISP JSON, CSV or plain newline-separated text."""
    text = (content or "").strip()
    if not text:
        return []

    default_tlp = _normalize_tlp(default_tlp, TLP_GREEN)
    default_until = timezone.now() + timedelta(days=ttl_days) if ttl_days and ttl_days > 0 else None
    items: list[dict[str, Any]] = []

    if fmt in ("auto", "stix", "misp") and text.startswith("{"):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            doc = None
        if isinstance(doc, dict):
            # STIX 2.1 Bundle
            if doc.get("type") == "bundle" and isinstance(doc.get("objects"), list):
                for obj in doc["objects"]:
                    if not isinstance(obj, dict) or obj.get("type") != "indicator":
                        continue
                    pattern = str(obj.get("pattern") or "")
                    marking_tlps = [
                        _STIX_MARKING_TLP[ref]
                        for ref in (obj.get("object_marking_refs") or [])
                        if ref in _STIX_MARKING_TLP
                    ]
                    tlp = most_restrictive_tlp(marking_tlps) if marking_tlps else default_tlp
                    until = _parse_valid_until(obj.get("valid_until"), default_until)
                    for field_key, val in _STIX_PATTERN_RE.findall(pattern):
                        fk = field_key.lower()
                        if "ipv4" in fk or "ipv6" in fk:
                            ioc_type = "ip"
                        elif "domain" in fk:
                            ioc_type = "domain"
                        elif "url" in fk:
                            ioc_type = "url"
                        elif "sha-256" in fk:
                            ioc_type = "hash_sha256"
                        else:
                            ioc_type = "hash_md5"
                        items.append(
                            {
                                "ioc_type": ioc_type,
                                "value": val.strip(),
                                "source": default_source,
                                "tlp": tlp,
                                "valid_until": until,
                            }
                        )
                return items

            # MISP JSON (Event or Attribute search response)
            attrs = None
            if isinstance(doc.get("response"), dict) and isinstance(doc["response"].get("Attribute"), list):
                attrs = doc["response"]["Attribute"]
            elif isinstance(doc.get("Event"), dict) and isinstance(doc["Event"].get("Attribute"), list):
                attrs = doc["Event"]["Attribute"]
            elif isinstance(doc.get("Attribute"), list):
                attrs = doc["Attribute"]

            if attrs is not None:
                for attr in attrs:
                    if not isinstance(attr, dict):
                        continue
                    ioc_type = _MISP_TYPE_MAP.get(str(attr.get("type") or "").lower())
                    val = str(attr.get("value") or "").strip()
                    if not ioc_type or not val:
                        continue
                    tags = [str(t.get("name") or "") for t in (attr.get("Tag") or []) if isinstance(t, dict)]
                    tlps = [_normalize_tlp(t, "") for t in tags if t.lower().startswith("tlp:")]
                    tlp = most_restrictive_tlp([t for t in tlps if t]) if any(tlps) else default_tlp
                    items.append(
                        {
                            "ioc_type": ioc_type,
                            "value": val,
                            "source": default_source,
                            "tlp": tlp,
                            "valid_until": default_until,
                        }
                    )
                return items

    # CSV or plain line-by-line list
    valid_types = {c[0] for c in Indicator.IOC_TYPE_CHOICES}
    reader = csv.reader(io.StringIO(text))
    for row in reader:
        if not row:
            continue
        first = row[0].strip()
        if not first or first.startswith("#"):
            continue
        if first.lower() in ("type", "ioc_type", "indicator", "value"):
            continue
        if len(row) >= 2 and first.lower() in valid_types:
            ioc_type = first.lower()
            val = row[1].strip()
            tlp = _normalize_tlp(row[2] if len(row) >= 3 else "", default_tlp)
            until = _parse_valid_until(row[3] if len(row) >= 4 else None, default_until)
        else:
            val = first
            ioc_type = _infer_ioc_type(val)
            tlp = _normalize_tlp(row[1] if len(row) >= 2 else "", default_tlp)
            until = _parse_valid_until(row[2] if len(row) >= 3 else None, default_until)
        if ioc_type and val:
            items.append(
                {
                    "ioc_type": ioc_type,
                    "value": val[:500],
                    "source": default_source,
                    "tlp": tlp,
                    "valid_until": until,
                }
            )
    return items


def ingest_ioc_indicators(
    items: list[dict[str, Any]],
    *,
    source: str = "feed",
    default_tlp: str = TLP_GREEN,
    ttl_days: int = 30,
) -> dict[str, int]:
    """Bulk-upsert Threat Intelligence indicators into the canonical Indicator table (PR-1)."""
    if not items:
        return {"ingested": 0}
    default_until = timezone.now() + timedelta(days=ttl_days) if ttl_days and ttl_days > 0 else None
    dedup: dict[tuple[str, str], Indicator] = {}
    for item in items:
        ioc_type = item.get("ioc_type")
        val = (item.get("value") or "").strip()[:500]
        if not ioc_type or not val:
            continue
        tlp = _normalize_tlp(item.get("tlp"), default_tlp)
        key = (ioc_type, val)
        existing = dedup.get(key)
        if existing is not None:
            existing.tlp = most_restrictive_tlp([existing.tlp, tlp])
            continue
        dedup[key] = Indicator(
            ioc_type=ioc_type,
            value=val,
            is_malicious=True,
            threat_score=max(70, int(item.get("threat_score") or 70)),
            source=(item.get("source") or source)[:120],
            valid_until=item.get("valid_until") if "valid_until" in item else default_until,
            tlp=tlp,
        )
    rows = list(dedup.values())
    if rows:
        Indicator.objects.bulk_create(
            rows,
            batch_size=500,
            update_conflicts=True,
            unique_fields=["ioc_type", "value"],
            update_fields=["is_malicious", "threat_score", "source", "valid_until", "tlp"],
        )
    return {"ingested": len(rows)}


def pull_ioc_feed_for_rule(rule: DetectionRule) -> dict[str, Any]:
    """Ingest inline indicators and/or pull remote feed URL for an IOC DetectionRule."""
    from orochi.website.notifications import redact_error

    cfg = rule.config or {}
    source = str(cfg.get("source") or f"rule:{rule.slug}")[:120]
    default_tlp = _normalize_tlp(cfg.get("tlp"), TLP_GREEN)
    ttl_days = int(cfg.get("ttl_days") or 30)
    fmt = str(cfg.get("format") or "auto")

    total = 0
    error = ""
    if (rule.definition or "").strip():
        parsed = parse_ioc_feed(
            rule.definition, fmt=fmt, default_source=source, default_tlp=default_tlp, ttl_days=ttl_days
        )
        total += ingest_ioc_indicators(parsed, source=source, default_tlp=default_tlp, ttl_days=ttl_days)["ingested"]

    feed_url = str(cfg.get("feed_url") or "").strip()
    if feed_url:
        import requests

        from orochi.api.security import validate_public_https_url

        try:
            # Re-checked at fetch time (DNS may have changed since the rule was saved); redirects are not
            # followed so a public URL cannot bounce the request to an internal host, and the body is capped.
            feed_url = validate_public_https_url(feed_url)
            with requests.get(
                feed_url,
                timeout=15,
                verify=bool(cfg.get("verify_ssl", True)),
                allow_redirects=False,
                stream=True,
            ) as resp:
                if resp.is_redirect:
                    raise ValueError(f"feed redirects ({resp.status_code}); use the final URL")
                resp.raise_for_status()
                chunks, size = [], 0
                for chunk in resp.iter_content(chunk_size=65536):
                    size += len(chunk)
                    if size > MAX_FEED_BYTES:
                        raise ValueError(f"feed larger than {MAX_FEED_BYTES // (1024 * 1024)} MiB")
                    chunks.append(chunk)
                body = b"".join(chunks).decode(resp.encoding or "utf-8", errors="replace")
            parsed = parse_ioc_feed(body, fmt=fmt, default_source=source, default_tlp=default_tlp, ttl_days=ttl_days)
            total += ingest_ioc_indicators(parsed, source=source, default_tlp=default_tlp, ttl_days=ttl_days)[
                "ingested"
            ]
        except Exception as exc:
            error = redact_error(f"{type(exc).__name__}: {exc}", feed_url)
            logger.warning("IOC feed pull failed for rule %s: %s", rule.slug, error)

    return {"rule": rule.slug, "ingested": total, "error": error}


def pull_all_ioc_feeds() -> dict[str, int]:
    """Periodic job (feed_pull): refresh all enabled IOC watchlist feeds."""
    rules = list(
        DetectionRule.objects.filter(
            mode=DetectionRule.MODE_WATCH,
            engine=DetectionRule.ENGINE_IOC,
            enabled=True,
        )
    )
    summary = {"rules": len(rules), "ingested": 0, "errors": 0}
    for rule in rules:
        res = pull_ioc_feed_for_rule(rule)
        summary["ingested"] += res["ingested"]
        if res["error"]:
            summary["errors"] += 1
    return summary


def match_ioc_watchlists_on_dump(
    dump: Dump, *, result: Result | None = None, notify: bool = True
) -> dict[str, int | str]:
    """Match a dump's extracted DumpIOCs against active non-expired IOC watchlists via SQL join & propagate TLP (PR-1)."""
    rules = list(
        DetectionRule.objects.filter(
            mode=DetectionRule.MODE_WATCH,
            engine=DetectionRule.ENGINE_IOC,
            enabled=True,
        ).select_related("owner")
    )
    if not rules:
        return {"hits": 0, "tlp_upgraded": 0}

    now = timezone.now()
    active_filter = Q(indicator__valid_until__isnull=True) | Q(indicator__valid_until__gt=now)
    dump_iocs = list(
        DumpIOC.objects.filter(dump=dump, indicator__isnull=False).filter(active_filter).select_related("indicator")
    )
    if not dump_iocs:
        return {"hits": 0, "tlp_upgraded": 0}

    anchor_result = result or Result.objects.filter(dump=dump).order_by("-updated_at").first()
    if anchor_result is None:
        return {"hits": 0, "tlp_upgraded": 0}

    total_hits = 0
    max_tlp = dump.tlp or TLP_GREEN

    for rule in rules:
        if rule.operating_system and rule.operating_system != dump.operating_system:
            continue
        source_tag = str((rule.config or {}).get("source") or f"rule:{rule.slug}")
        matched_iocs = [
            di
            for di in dump_iocs
            if di.indicator.source == source_tag or (source_tag == "*" and di.indicator.is_malicious)
        ]
        if not matched_iocs:
            continue

        new_hits: list[WatchlistHit] = []
        existing_hashes = set(
            WatchlistHit.objects.filter(watchlist=rule, dump=dump).values_list("row_sha256", flat=True)
        )
        for di in matched_iocs:
            ind = di.indicator
            row_dict = {
                "ioc_type": di.ioc_type,
                "value": di.value,
                "source": ind.source,
                "tlp": ind.tlp,
                "source_plugin": di.source_plugin,
            }
            rhash = row_hash(row_dict)
            if rhash in existing_hashes:
                continue
            existing_hashes.add(rhash)
            new_hits.append(
                WatchlistHit(
                    watchlist=rule,
                    dump=dump,
                    result=anchor_result,
                    value=None,
                    row_sha256=rhash,
                    row=row_dict,
                    preview=json.dumps(row_dict)[:400],
                    matches=[{"rule": rule.name, "source": ind.source, "tlp": ind.tlp}],
                )
            )
            max_tlp = most_restrictive_tlp([max_tlp, ind.tlp])

        if new_hits:
            WatchlistHit.objects.bulk_create(new_hits, ignore_conflicts=True)
            total_hits += len(new_hits)
            if notify and rule.notify and rule.owner:
                from orochi.website.watchlists import _notify

                _notify(rule, anchor_result, len(new_hits))

    tlp_upgraded = 0
    if TLP_RANK.get(max_tlp, 0) > TLP_RANK.get(dump.tlp or TLP_GREEN, 0):
        old_tlp = dump.tlp
        dump.tlp = max_tlp
        dump.save(update_fields=["tlp"])
        tlp_upgraded = 1
        try:
            from orochi.website.audit import record_audit

            record_audit(
                "tlp.propagated",
                actor=None,
                target=f"dump:{dump.index}",
                details={"from": old_tlp, "to": max_tlp, "reason": "ioc_watchlist_match"},
            )
        except Exception:
            logger.debug("TLP propagation audit skipped", exc_info=True)

    return {"hits": total_hits, "tlp_upgraded": tlp_upgraded, "tlp": dump.tlp}

"""Canonical forensic entity normalizer and multi-tier matcher for Orochi CTF Discovery mode.

The same malicious artifact shows up in several Volatility 3 plugins (a process in ``pslist``, ``pstree``,
``cmdline`` and as the owner of a ``netscan`` socket). This module turns any plugin row into a *canonical
entity* (``process``, ``network``, ``injection``, ``registry``, ``yara``, ``file`` or ``generic``) so a
ground-truth :class:`~orochi.website.models.CTFObjective` authored from one plugin matches a discovery
submitted from another.

All normalized string values are lower-cased (protocols and page protections are upper-cased), integers are
parsed from decimal or ``0x`` strings and addresses are compared as canonical hex strings.
"""

from __future__ import annotations

import fnmatch
import json
import re
from typing import Any

_MAX_REGEX_LEN = 256
_MAX_HAYSTACK_LEN = 65536


def _has_nested_quantifier(subpattern, in_repeat: bool = False) -> bool:
    """Return True when a parsed regex AST nests quantifiers (catastrophic backtracking risk)."""
    repeat_ops = tuple(
        op
        for op in (
            getattr(re._constants, "MAX_REPEAT", None),
            getattr(re._constants, "MIN_REPEAT", None),
            getattr(re._constants, "POSSESSIVE_REPEAT", None),
        )
        if op is not None
    )
    subpattern_op = getattr(re._constants, "SUBPATTERN", None)
    branch_op = getattr(re._constants, "BRANCH", None)
    assert_ops = tuple(
        op for op in (getattr(re._constants, "ASSERT", None), getattr(re._constants, "ASSERT_NOT", None)) if op
    )
    for op, av in subpattern:
        if op in repeat_ops:
            if in_repeat:
                return True
            if _has_nested_quantifier(av[2], in_repeat=True):
                return True
        elif op == subpattern_op and _has_nested_quantifier(av[-1], in_repeat=in_repeat):
            return True
        elif op == branch_op and any(_has_nested_quantifier(alt, in_repeat=in_repeat) for alt in av[1]):
            return True
        elif op in assert_ops and _has_nested_quantifier(av[1], in_repeat=in_repeat):
            return True
    return False


def _safe_regex_search(pattern: str, haystack: str) -> bool:
    """Compile and execute an instructor-configured regex safely (bounds length and nested quantifiers)."""
    if not pattern or len(pattern) > _MAX_REGEX_LEN:
        return False
    parser = getattr(re, "_parser", None)
    if parser is not None and hasattr(parser, "parse"):
        try:
            if _has_nested_quantifier(parser.parse(pattern)):
                return False
        except re.error:
            return False
    try:
        compiled = re.compile(pattern, re.IGNORECASE)
    except re.error:
        return False
    return bool(compiled.search(haystack[:_MAX_HAYSTACK_LEN]))


def _ci_get(row: dict[str, Any], *keys: str) -> Any:
    """Return the first non-empty value among ``keys``, matching row keys case- and whitespace-insensitively."""
    if not isinstance(row, dict):
        return None
    lowered = {str(k).strip().lower(): v for k, v in row.items()}
    for key in keys:
        val = lowered.get(key.strip().lower())
        if val is not None and val != "":
            return val
    return None


def _to_int(val: Any) -> int | None:
    """Parse decimal or ``0x`` hex values into ``int``; booleans, blanks and garbage give ``None``."""
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    text = str(val).strip()
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except (ValueError, TypeError):
        return None


def _to_hex(val: Any) -> str | None:
    """Normalize an address (int, decimal or hex string) to a lower-case ``0x`` string.

    Values that are not numbers are returned lower-cased as they are, so they still compare as text.
    """
    if val is None or val == "":
        return None
    if isinstance(val, int):
        return hex(val).lower()
    text = str(val).strip().lower()
    if text.startswith("0x"):
        try:
            return hex(int(text, 16)).lower()
        except ValueError:
            return text
    try:
        return hex(int(text)).lower()
    except ValueError:
        return text


def _clean_str(val: Any) -> str | None:
    """Stringify and strip ``val``; empty results become ``None``."""
    if val is None:
        return None
    text = str(val).strip()
    return text if text else None


def extract_canonical_entity(
    plugin_name: str,
    row: dict[str, Any] | None,
    extracted_file: str = "",
) -> dict[str, Any]:
    """Normalize a Volatility 3 plugin row into a canonical forensic entity dictionary.

    The plugin family is picked from substrings of ``plugin_name`` (first match wins: injection, network,
    registry, YARA, process, file, then generic). Only the fields present in the row are set.

    Args:
        plugin_name: Volatility plugin name, e.g. ``windows.pstree.PsTree``.
        row: one result row as stored in the index (column name -> value).
        extracted_file: name of a dumped file, which also selects the ``file`` family.

    Returns:
        A dict with ``entity_type`` plus the normalized fields of that family, e.g.
        ``{"entity_type": "process", "pid": 4820, "name": "svchost.exe"}``.
    """
    row = row if isinstance(row, dict) else {}
    plugin = (plugin_name or "").lower()

    pid = _to_int(_ci_get(row, "PID", "Process ID", "ProcessId", "OwningPID", "pid"))
    ppid = _to_int(_ci_get(row, "PPID", "ParentPID", "ppid"))
    proc_name = _clean_str(
        _ci_get(row, "ImageFileName", "Process", "ProcessName", "COMM", "Name", "Owner", "process_name")
    )

    # 1. Memory Injection family
    if any(k in plugin for k in ("malfind", "hollowprocesses", "processghosting", "ldrmodules")):
        base_addr = _to_hex(
            _ci_get(row, "Start VPN", "StartVPN", "Start", "Base", "BaseAddress", "Offset", "base_address")
        )
        protection = _clean_str(_ci_get(row, "Protection", "Perms", "protection"))
        entity: dict[str, Any] = {"entity_type": "injection"}
        if pid is not None:
            entity["pid"] = pid
        if proc_name:
            entity["name"] = proc_name.lower()
        if base_addr:
            entity["base_address"] = base_addr
        if protection:
            entity["protection"] = protection.upper()
        return entity

    # 2. Network family
    if any(k in plugin for k in ("netscan", "netstat", "sockstat")):
        foreign_ip = _clean_str(
            _ci_get(row, "ForeignAddr", "ForeignAddress", "RemoteAddress", "RemoteAddr", "DstAddr", "foreign_ip")
        )
        foreign_port = _to_int(_ci_get(row, "ForeignPort", "RemotePort", "DstPort", "foreign_port"))
        local_ip = _clean_str(_ci_get(row, "LocalAddr", "LocalAddress", "SrcAddr", "local_ip"))
        local_port = _to_int(_ci_get(row, "LocalPort", "SrcPort", "local_port"))
        proto = _clean_str(_ci_get(row, "Proto", "Protocol", "proto"))
        entity = {"entity_type": "network"}
        if foreign_ip:
            entity["foreign_ip"] = foreign_ip.lower()
        if foreign_port is not None:
            entity["foreign_port"] = foreign_port
        if local_ip:
            entity["local_ip"] = local_ip.lower()
        if local_port is not None:
            entity["local_port"] = local_port
        if proto:
            entity["proto"] = proto.upper()
        if pid is not None:
            entity["pid"] = pid
        if proc_name:
            entity["name"] = proc_name.lower()
        return entity

    # 3. Registry / Persistence family
    if any(k in plugin for k in ("printkey", "userassist", "hivelist", "registry", "regipy")):
        key_path = _clean_str(_ci_get(row, "Key", "KeyPath", "Hive", "Path", "key_path"))
        value_name = _clean_str(_ci_get(row, "Name", "ValueName", "value_name"))
        value_data = _clean_str(_ci_get(row, "Data", "Value", "ValueData", "value_data"))
        entity = {"entity_type": "registry"}
        if key_path:
            entity["key_path"] = key_path.lower()
        if value_name:
            entity["value_name"] = value_name.lower()
        if value_data:
            entity["value_data"] = value_data.lower()
        return entity

    # 4. YARA family
    if "yara" in plugin:
        rule = _clean_str(_ci_get(row, "Rule", "RuleName", "rule"))
        offset = _to_hex(_ci_get(row, "Offset", "offset"))
        entity = {"entity_type": "yara"}
        if rule:
            entity["rule"] = rule.lower()
        if pid is not None:
            entity["pid"] = pid
        if offset:
            entity["offset"] = offset
        return entity

    # 5. Process family (pslist, pstree, psscan, cmdline, dlllist, handles, envars, privileges, bash)
    if any(
        k in plugin
        for k in (
            "pslist",
            "pstree",
            "psscan",
            "psaux",
            "cmdline",
            "dlllist",
            "handles",
            "envars",
            "privileges",
            "bash",
        )
    ):
        cmdline = _clean_str(_ci_get(row, "Args", "Command", "Cmdline", "CommandLine", "cmdline"))
        entity = {"entity_type": "process"}
        if pid is not None:
            entity["pid"] = pid
        if ppid is not None:
            entity["ppid"] = ppid
        if proc_name:
            entity["name"] = proc_name.lower()
        if cmdline:
            entity["cmdline"] = cmdline.lower()
        return entity

    # 6. File / Artifact family
    if any(k in plugin for k in ("filescan", "dumpfiles", "mftscan", "elfs")) or extracted_file:
        file_name = _clean_str(_ci_get(row, "Name", "FileName", "Filename", "name")) or _clean_str(extracted_file)
        file_path = _clean_str(_ci_get(row, "FilePath", "Path", "Name", "path")) or _clean_str(extracted_file)
        file_hash = _clean_str(_ci_get(row, "SHA256", "MD5", "Hash", "hash"))
        entity = {"entity_type": "file"}
        if file_name:
            entity["name"] = file_name.lower()
        if file_path:
            entity["path"] = file_path.lower()
        if file_hash:
            entity["hash"] = file_hash.lower()
        if pid is not None:
            entity["pid"] = pid
        return entity

    # 7. Generic fallback
    entity = {"entity_type": "generic"}
    if pid is not None:
        entity["pid"] = pid
    if proc_name:
        entity["name"] = proc_name.lower()
    return entity


def build_criteria_from_evidence(
    plugin_name: str,
    row: dict[str, Any] | None,
    extracted_file: str = "",
) -> tuple[str, dict[str, Any]]:
    """Distill an instructor Evidence row into ``(entity_type, criteria)`` for a Golden Case CTFObjective.

    Only the identifying fields of each family are kept (e.g. ``pid`` + ``name`` for processes,
    ``foreign_ip`` + ``foreign_port`` + ``proto`` for sockets) so that volatile columns such as timestamps
    or offsets do not prevent a match from another plugin. When nothing canonical is found, the first three
    non-empty raw fields are used as criteria.
    """
    canonical = extract_canonical_entity(plugin_name, row, extracted_file=extracted_file)
    entity_type = canonical.get("entity_type", "generic")

    if entity_type == "process":
        criteria = {k: v for k, v in canonical.items() if k in ("pid", "name") and v is not None}
    elif entity_type == "network":
        criteria = {
            k: v for k, v in canonical.items() if k in ("foreign_ip", "foreign_port", "proto") and v is not None
        }
    elif entity_type == "injection":
        criteria = {k: v for k, v in canonical.items() if k in ("pid", "base_address") and v is not None}
    elif entity_type == "registry":
        criteria = {k: v for k, v in canonical.items() if k in ("key_path", "value_name") and v is not None}
    elif entity_type == "yara":
        criteria = {k: v for k, v in canonical.items() if k in ("rule", "pid") and v is not None}
    elif entity_type == "file":
        criteria = {k: v for k, v in canonical.items() if k in ("hash", "name", "path") and v is not None}
    else:
        criteria = {k: v for k, v in canonical.items() if k != "entity_type" and v is not None}

    if not criteria and isinstance(row, dict):
        # Fall back to first 3 non-empty scalar fields from raw row
        for k, v in row.items():
            if not str(k).startswith("__") and v not in (None, "", [], {}):
                criteria[str(k)] = v
                if len(criteria) >= 3:
                    break

    return entity_type, criteria


def _values_match(expected: Any, actual: Any) -> bool:
    """Compare an expected criteria value with an actual row value.

    Rules, in order: booleans by truthiness, integers numerically (``"4820"`` == ``4820``), ``0x`` values as
    addresses, ``*``/``?`` as case-insensitive globs, digit strings numerically, everything else as
    case-insensitive text.
    """
    if actual is None:
        return False
    if isinstance(expected, bool):
        return bool(actual) is expected
    if isinstance(expected, int):
        actual_int = _to_int(actual)
        return actual_int is not None and actual_int == expected

    exp_str = str(expected).strip().lower()
    act_str = str(actual).strip().lower()

    # Hex address normalization
    if exp_str.startswith("0x"):
        exp_hex = _to_hex(exp_str)
        act_hex = _to_hex(act_str)
        if exp_hex and act_hex and exp_hex == act_hex:
            return True

    # Wildcard / glob matching (e.g. "*\\CurrentVersion\\Run" or "*mimikatz*")
    if "*" in exp_str or "?" in exp_str:
        return fnmatch.fnmatch(act_str, exp_str)

    # Numeric string equivalence (e.g. "4820" == 4820)
    exp_int = _to_int(exp_str)
    act_int = _to_int(act_str)
    if exp_int is not None and act_int is not None and exp_str.isdigit():
        return exp_int == act_int

    return exp_str == act_str


def matches_objective(
    objective_entity_type: str,
    criteria: dict[str, Any] | None,
    plugin_name: str,
    row: dict[str, Any] | None,
    extracted_file: str = "",
    canonical_entity: dict[str, Any] | None = None,
) -> bool:
    """Evaluate a submitted artifact against a CTFObjective using 3-tier matching.

    Tier 1: cross-plugin canonical entity matching (a PID found in pstree matches a pslist objective).
    Tier 2: raw JSON row predicate matching (case-insensitive keys, wildcard values).
    Tier 3: regex / pattern matching across the serialized row and the extracted file name.

    Every criteria key must match (logical AND). Reserved keys: ``regex`` / ``pattern`` (Tier 3),
    ``plugin_contains`` (the plugin name must contain this text). Common aliases such as ``process_name``,
    ``remote_ip`` or ``sha256`` map to the canonical field names.

    Args:
        objective_entity_type: entity type of the objective (kept for API symmetry, matching is by criteria).
        criteria: the objective criteria; empty criteria never match.
        plugin_name / row / extracted_file: the submitted artifact.
        canonical_entity: pre-computed :func:`extract_canonical_entity` result, to avoid recomputing it
            for every objective.
    """
    if not criteria or not isinstance(criteria, dict):
        return False

    row = row if isinstance(row, dict) else {}
    canonical = canonical_entity or extract_canonical_entity(plugin_name, row, extracted_file=extracted_file)
    plugin_lower = (plugin_name or "").lower()

    # Optional plugin constraint
    if plugin_contains := criteria.get("plugin_contains"):
        if str(plugin_contains).lower() not in plugin_lower:
            return False

    # Tier 3: Regex / pattern match
    regex_pattern = criteria.get("regex") or criteria.get("pattern")
    if regex_pattern:
        haystack = json.dumps(row, default=str) + " " + (extracted_file or "")
        if not _safe_regex_search(str(regex_pattern), haystack):
            return False

    # Tier 1 & Tier 2: Canonical + raw row field matching
    field_criteria = {
        k: v
        for k, v in criteria.items()
        if k not in ("regex", "pattern", "plugin_contains") and v is not None and v != ""
    }

    if not field_criteria:
        return bool(regex_pattern)

    # Alias map so e.g. criteria {"process_name": "svchost.exe"} matches canonical {"name": "svchost.exe"}
    aliases = {
        "process_name": "name",
        "imagefilename": "name",
        "remote_ip": "foreign_ip",
        "remote_port": "foreign_port",
        "vad_base": "base_address",
        "start_vpn": "base_address",
        "rule_name": "rule",
        "file_name": "name",
        "file_path": "path",
        "sha256": "hash",
    }

    # Build a lookup combining canonical entity fields and raw row fields
    lowered_row = {str(k).strip().lower(): v for k, v in row.items()}
    if extracted_file:
        lowered_row.setdefault("extracted_file", extracted_file)

    for key, expected in field_criteria.items():
        norm_key = str(key).strip().lower()
        canonical_key = aliases.get(norm_key, norm_key)

        matched = False
        # Tier 1: check canonical entity first
        if canonical_key in canonical and _values_match(expected, canonical[canonical_key]):
            matched = True
        elif norm_key in canonical and _values_match(expected, canonical[norm_key]):
            matched = True
        # Tier 2: fallback to raw row field lookup
        elif norm_key in lowered_row and _values_match(expected, lowered_row[norm_key]):
            matched = True
        elif canonical_key in lowered_row and _values_match(expected, lowered_row[canonical_key]):
            matched = True

        if not matched:
            return False

    return True

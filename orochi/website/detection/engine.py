import logging
from collections import Counter
from typing import Any

from django.db import connection, transaction

from orochi.website.defaults import RESULT_STATUS_SUCCESS
from orochi.website.detection.fingerprint import finding_fingerprint
from orochi.website.detection.rules import (
    DetectionResult,
    evaluate_code_injection,
    evaluate_dkom_unlinked,
    evaluate_linux_threats,
    evaluate_parent_child_incoherence,
    evaluate_process_masquerading,
    evaluate_suspicious_cmdlines,
    evaluate_suspicious_dlls,
    evaluate_suspicious_network,
    evaluate_unbacked_exec_images,
    evaluate_unexpected_drivers,
    evaluate_yara_and_extracted_files,
)
from orochi.website.models import Dump, DumpIOC, Result, TriageFinding, Value

logger = logging.getLogger(__name__)


SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
# Highest risk score reachable for each worst-finding severity (keeps get_risk_level consistent)
SEVERITY_SCORE_CAP = {0: 0, 1: 24, 2: 49, 3: 74, 4: 100}


def get_risk_level(score: int) -> str:
    """Classifies risk score into severity level."""
    if score >= 75:
        return "Critical"
    elif score >= 50:
        return "High"
    elif score >= 25:
        return "Medium"
    elif score > 0:
        return "Low"
    return "Clean"


def get_plugin_rows(dump: Dump, plugin_suffixes: list[str]) -> list[dict[str, Any]]:
    """
    Fetches structured Value dictionaries for a dump matching any of the given plugin suffixes.
    e.g. ['pslist.PsList', 'pstree.PsTree']
    """
    results = Result.objects.filter(
        dump=dump,
        result=RESULT_STATUS_SUCCESS,
    ).select_related("plugin")
    if matching_result_ids := [
        r.id for r in results if any(r.plugin.name.endswith(suffix) for suffix in plugin_suffixes)
    ]:
        return list(Value.objects.filter(result_id__in=matching_result_ids).values_list("value", flat=True))
    else:
        return []


NOTIFY_SEVERITIES = ("Critical", "High")
# Hosts marked high criticality (U1): Medium findings are notified too, and messages are flagged as priority
NOTIFY_SEVERITIES_CRITICAL_HOST = ("Critical", "High", "Medium")


def notify_severities_for(dump: Dump) -> tuple[str, ...]:
    host = dump.host if dump.host_id else None
    return NOTIFY_SEVERITIES_CRITICAL_HOST if host is not None and host.criticality == "high" else NOTIFY_SEVERITIES


def notify_new_serious_findings(dump: Dump, detections: list) -> None:
    """Tell the users who can see the dump about new High/Critical triage findings (#1566), once per evaluation.

    One summary message per evaluation, not one per finding; re-evaluating triage does not repeat findings
    already reported. External channels follow each user's preferences (``finding`` events).
    """
    try:
        from django.utils.html import escape
        from guardian.shortcuts import get_users_with_perms

        from orochi.website.notifier import bold, notify_user
        from orochi.website.signals import notify_external_safely

        counts = Counter(d.severity for d in detections)
        summary = ", ".join(f"{counts[s]} {s}" for s in NOTIFY_SEVERITIES_CRITICAL_HOST if counts.get(s))
        top = sorted(detections, key=lambda d: (d.severity != "Critical", -d.score))[:3]
        lines = "".join(f"<br>• {escape(d.rule_name)}: {escape(d.entity or '')}" for d in top)
        critical_host = dump.host if dump.host_id and dump.host.criticality == "high" else None
        prefix = f"[PRIORITY] high-criticality host {bold(critical_host.name)}: " if critical_host else ""
        message = f"{prefix}Triage of {bold(dump.name)}: {escape(summary)} new finding(s).{lines}"
        title = ("[PRIORITY] " if critical_host else "") + f"Triage: {summary} finding(s)"
        from django.urls import reverse

        from orochi.website.events import build_event, emit_event

        # One event for the organisation stream (SIEM), not one per user who can see the dump (R4)
        event = emit_event(
            build_event(
                "triage.findings",
                title=title,
                message=message,
                severity=next((s for s in NOTIFY_SEVERITIES_CRITICAL_HOST if counts.get(s)), "Medium"),
                dump=dump,
                findings=sorted(detections, key=lambda d: (d.severity != "Critical", -d.score)),
                url=reverse("website:dump_triage", args=[dump.index]),
                data={"counts": dict(counts), "priority": bool(critical_host)},
            )
        )
        users = list(get_users_with_perms(dump, only_with_perms_in=["can_see"]))
        for user in users:
            notify_user(user, message, html=True, kind="finding")
        notify_external_safely(users, title, message, "finding", event=event)
    except Exception as exc:
        logger.warning("Triage finding notification for dump %s not sent: %s", dump.pk, exc)


def active_suppression_rules_for_dump(dump: Dump) -> list:
    """Return active, non-expired suppression DetectionRules scoped to ``dump`` (global, host, or linked cases)."""
    from django.db.models import Q
    from django.utils import timezone

    from orochi.website.case_sharing import dump_case_ids
    from orochi.website.models import DetectionRule

    now = timezone.now()
    case_ids = dump_case_ids(dump)

    scope_q = Q(scope=DetectionRule.SCOPE_GLOBAL)
    if dump.host_id:
        scope_q |= Q(scope=DetectionRule.SCOPE_HOST, host_id=dump.host_id)
    if case_ids:
        scope_q |= Q(scope=DetectionRule.SCOPE_CASE, case_id__in=case_ids)

    return list(
        DetectionRule.objects.filter(mode=DetectionRule.MODE_SUPPRESS, enabled=True)
        .filter(Q(expires_at__isnull=True) | Q(expires_at__gt=now))
        .filter(scope_q)
    )


def recalculate_dump_risk_score(dump: Dump) -> int:
    """Recompute and persist ``dump.risk_score`` from active (non-suppressed) TriageFindings."""
    active = list(
        TriageFinding.objects.filter(
            dump=dump,
            status__in=[TriageFinding.STATUS_OPEN, TriageFinding.STATUS_ESCALATED],
        )
    )
    raw_score = sum(f.score for f in active)
    worst = max((SEVERITY_RANK.get(f.severity, 0) for f in active), default=0)
    final_score = min(100, raw_score, SEVERITY_SCORE_CAP[worst])
    dump.risk_score = final_score
    dump.save(update_fields=["risk_score"])
    return final_score


UPSERT_FIELDS = [
    "rule_id",
    "rule_name",
    "category",
    "severity",
    "score",
    "mitre_technique",
    "description",
    "evidence_snippet",
    "entity",
    "raw_data",
    "status",
    "disposition_note",
    "disposition_by",
    "disposition_at",
    "suppressed_by_rule",
    "case_finding",
]
TRIAGE_LOCK_NAMESPACE = 0x0726  # pg_advisory_xact_lock(namespace, dump.pk)


def _lock_dump_triage(dump: Dump) -> None:
    """Serialize triage evaluations of one dump until the current transaction ends (R1).

    An advisory lock rather than ``SELECT ... FOR UPDATE`` so status and risk updates of the dump row from other
    code paths are not blocked while the rules run.
    """
    if connection.vendor == "postgresql":
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(%s, %s)", [TRIAGE_LOCK_NAMESPACE, int(dump.pk)])


def evaluate_dump_triage(dump: Dump) -> dict[str, Any]:
    """
    Executes the full forensic behavioral detection engine across dump Volatility plugin outputs,
    persists TriageFinding records, updates dump.risk_score, and returns a detailed report.

    Runs in one transaction under a per-dump lock: two evaluations of the same dump (two plugins finishing
    together, a manual re-run during auto-triage) run one after the other, the second on the first's findings.
    """
    with transaction.atomic():
        _lock_dump_triage(dump)
        return _evaluate_dump_triage(dump)


TRIAGE_PENDING_KEY = "orochi:triage:pending:{}"
TRIAGE_RUNNING_KEY = "orochi:triage:running:{}"


def request_triage(dump: Dump | int) -> bool:
    """Coalesce automatic triage requests for a dump (R1).

    Plugins of one upload finish in bursts. Each request marks the dump as pending; only one caller at a time
    evaluates, and it repeats while new requests arrived during its run, so the last evaluation always sees every
    finished plugin. Returns True if this caller ran at least one evaluation.
    """
    from django.core.cache import cache

    dump_pk = dump.pk if isinstance(dump, Dump) else dump
    pending, running = TRIAGE_PENDING_KEY.format(dump_pk), TRIAGE_RUNNING_KEY.format(dump_pk)
    cache.set(pending, 1, timeout=3600)
    ran = False
    while cache.get(pending):
        if not cache.add(running, 1, timeout=900):
            return ran  # the evaluator holding the lock re-checks ``pending`` after its run
        try:
            cache.delete(pending)
            target = Dump.objects.filter(pk=dump_pk).first()
            if target is None:
                return ran
            evaluate_dump_triage(target)
            ran = True
        finally:
            cache.delete(running)
    return ran


def _evaluate_dump_triage(dump: Dump) -> dict[str, Any]:
    # 1. Fetch relevant plugin outputs
    pslist_rows = get_plugin_rows(dump, ["pslist.PsList", "pstree.PsTree", "linux.pslist.PsList"])
    psscan_rows = get_plugin_rows(dump, ["psscan.PsScan", "linux.psscan.PsScan"])
    cmdline_rows = get_plugin_rows(dump, ["cmdline.CmdLine", "consoles.Consoles"])
    netscan_rows = get_plugin_rows(
        dump,
        [
            "netscan.NetScan",
            "netstat.NetStat",
            "linux.netscan.NetScan",
            "linux.sockstat.Sockstat",
        ],
    )
    malfind_rows = get_plugin_rows(dump, ["malfind.Malfind", "linux.malfind.Malfind"])
    check_syscall_rows = get_plugin_rows(dump, ["check_syscall.Check_syscall"])
    bash_rows = get_plugin_rows(dump, ["bash.Bash"])
    dll_rows = get_plugin_rows(dump, ["dlllist.DllList", "ldrmodules.LdrModules"])
    yara_rows = get_plugin_rows(
        dump,
        ["yarascan.YaraScan", "vadyarascan.VadYaraScan", "vmayarascan.VmaYaraScan"],
    )
    dumpfiles_rows = get_plugin_rows(dump, ["dumpfiles.DumpFiles"])
    module_rows = get_plugin_rows(dump, ["windows.modules.Modules"])
    driverscan_rows = get_plugin_rows(dump, ["windows.driverscan.DriverScan"])
    vad_rows = get_plugin_rows(dump, ["windows.vadinfo.VadInfo"])
    malicious_hash_iocs = list(
        DumpIOC.objects.filter(dump=dump, ioc_type__in=["hash_sha256", "hash_md5"], is_malicious=True)
    )

    all_detections: list[DetectionResult] = []

    # 2. Run rule evaluations
    if pslist_rows:
        all_detections.extend(evaluate_parent_child_incoherence(pslist_rows, psscan_rows))
        all_detections.extend(evaluate_process_masquerading(pslist_rows, cmdline_rows))

    # Without the active process list (not run yet, or being re-run) every scanned process would look unlinked
    if psscan_rows and pslist_rows:
        all_detections.extend(evaluate_dkom_unlinked(pslist_rows, psscan_rows))

    if cmdline_rows:
        all_detections.extend(evaluate_suspicious_cmdlines(cmdline_rows))

    if netscan_rows:
        all_detections.extend(evaluate_suspicious_network(netscan_rows))

    if malfind_rows:
        unbacked = evaluate_unbacked_exec_images(malfind_rows, vad_rows)
        # One finding per region: the unbacked-image finding replaces the generic malfind one
        unbacked_regions = {
            (d.raw_data["malfind"].get("PID"), d.raw_data["malfind"].get("Start VPN")) for d in unbacked
        }
        all_detections.extend(
            d
            for d in evaluate_code_injection(malfind_rows)
            if (d.raw_data.get("PID"), d.raw_data.get("Start VPN")) not in unbacked_regions
        )
        all_detections.extend(unbacked)

    # Driver checks need the module list: without it every scanned driver would look unlinked
    if module_rows:
        all_detections.extend(evaluate_unexpected_drivers(driverscan_rows, module_rows))

    if check_syscall_rows or bash_rows:
        all_detections.extend(evaluate_linux_threats(check_syscall_rows, bash_rows))

    if dll_rows:
        all_detections.extend(evaluate_suspicious_dlls(dll_rows))

    if yara_rows or dumpfiles_rows or malicious_hash_iocs:
        all_detections.extend(evaluate_yara_and_extracted_files(yara_rows, dumpfiles_rows, malicious_hash_iocs))

    # Declarative Sigma-style hunting rules (#1545)
    from orochi.website.detection.sigma_engine import evaluate_hunting_rules

    all_detections.extend(evaluate_hunting_rules(dump))

    # 3. Upsert findings by fingerprint: a finding seen again keeps its pk, disposition and case link (R1/U2)
    suppression_rules = active_suppression_rules_for_dump(dump)
    existing = {f.fingerprint: f for f in TriageFinding.objects.filter(dump=dump)}
    notify_severities = notify_severities_for(dump)
    previous_serious = {
        (f.rule_id, f.entity)
        for f in existing.values()
        if f.severity in notify_severities and f.status in (TriageFinding.STATUS_OPEN, TriageFinding.STATUS_ESCALATED)
    }
    # Manual dispositions also follow a finding whose row changed slightly (same rule and entity)
    preserved_dispositions: dict[tuple[str, str], TriageFinding] = {
        (f.rule_id, f.entity or ""): f
        for f in existing.values()
        if f.status != TriageFinding.STATUS_OPEN and f.suppressed_by_rule_id is None
    }

    to_create: list[TriageFinding] = []
    to_update: list[TriageFinding] = []
    seen: set[str] = set()
    active_detections: list[DetectionResult] = []
    for d in all_detections:
        fingerprint = finding_fingerprint(d.rule_id, d.entity, d.raw_data)
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        finding = existing.get(fingerprint)
        is_new = finding is None
        if is_new:
            finding = TriageFinding(dump=dump, fingerprint=fingerprint)

        matched_rule = next((r for r in suppression_rules if r.matches(d.rule_id, d.entity)), None)
        manual = finding if (not is_new and finding.status != TriageFinding.STATUS_OPEN) else None
        if manual is not None and manual.suppressed_by_rule_id is not None:
            manual = None  # set by a suppression rule, not by an analyst: re-decided below
        if manual is None and is_new:
            manual = preserved_dispositions.get((d.rule_id, d.entity or ""))

        if matched_rule is not None:
            finding.status = TriageFinding.STATUS_FALSE_POSITIVE
            finding.disposition_note = matched_rule.reason or f"Suppressed by rule: {matched_rule.name}"
            finding.disposition_by_id = matched_rule.created_by_id
            finding.disposition_at = None
            finding.suppressed_by_rule = matched_rule
        elif manual is not None:
            if manual is not finding:
                finding.status = manual.status
                finding.disposition_note = manual.disposition_note
                finding.disposition_by_id = manual.disposition_by_id
                finding.disposition_at = manual.disposition_at
                finding.case_finding_id = getattr(manual, "case_finding_id", None)
            finding.suppressed_by_rule = None
        else:
            finding.status = TriageFinding.STATUS_OPEN
            finding.disposition_note = ""
            finding.disposition_by_id = None
            finding.disposition_at = None
            finding.suppressed_by_rule = None

        finding.rule_id = d.rule_id
        finding.rule_name = d.rule_name
        finding.category = d.category
        finding.severity = d.severity
        finding.score = d.score
        finding.mitre_technique = d.mitre_technique
        finding.description = d.description
        finding.evidence_snippet = d.evidence_snippet
        finding.entity = d.entity
        finding.raw_data = d.raw_data

        if finding.status in (TriageFinding.STATUS_OPEN, TriageFinding.STATUS_ESCALATED):
            active_detections.append(d)
        (to_create if is_new else to_update).append(finding)

    stale = [f.pk for fp, f in existing.items() if fp not in seen]
    if stale:
        TriageFinding.objects.filter(pk__in=stale).delete()
    if to_update:
        TriageFinding.objects.bulk_update(to_update, UPSERT_FIELDS, batch_size=500)
    if to_create:
        TriageFinding.objects.bulk_create(to_create, batch_size=500)

    # 4. Calculate & Update Dump risk score from active (non-suppressed) findings only
    raw_score = sum(d.score for d in active_detections)
    worst = max((SEVERITY_RANK.get(d.severity, 0) for d in active_detections), default=0)
    final_score = min(100, raw_score, SEVERITY_SCORE_CAP[worst])
    risk_level = get_risk_level(final_score)
    dump.risk_score = final_score
    dump.save(update_fields=["risk_score"])

    new_serious = [
        d
        for d in active_detections
        if d.severity in notify_severities and (d.rule_id, d.entity) not in previous_serious
    ]
    if new_serious:
        notify_new_serious_findings(dump, new_serious)

    # 5. Aggregate KPIs (active detections)
    severity_counts = Counter(d.severity for d in active_detections)
    category_counts = Counter(d.category for d in active_detections)
    mitre_set = sorted({d.mitre_technique for d in active_detections if d.mitre_technique})

    persisted_findings = list(TriageFinding.objects.filter(dump=dump))

    return {
        "dump_index": str(dump.index),
        "dump_name": dump.name,
        "risk_score": final_score,
        "risk_level": risk_level,
        "total_findings": len(persisted_findings),
        "active_findings": len(active_detections),
        "suppressed_findings": len(persisted_findings) - len(active_detections),
        "findings": persisted_findings,
        "severity_kpis": {
            "critical": severity_counts.get("Critical", 0),
            "high": severity_counts.get("High", 0),
            "medium": severity_counts.get("Medium", 0),
            "low": severity_counts.get("Low", 0),
        },
        "category_kpis": dict(category_counts),
        "mitre_techniques": mitre_set,
    }

"""Triage dispositions, single or in bulk, and promotion of triage findings to case findings (U2).

Every path (dump page, bulk bar, REST API) goes through :func:`set_disposition`, which updates any number of
findings and recalculates the dump's risk score once.
"""

from __future__ import annotations

from django.db import transaction
from django.db.models import Q
from django.utils import timezone


class DispositionError(ValueError):
    pass


INVALID_STATUS = "Invalid disposition status."
GLOBAL_SCOPE_ADMIN_ONLY = "Only administrators create global suppression rules: choose the host or case scope."
DUMP_WITHOUT_HOST = "This dump has no host: choose the global or case scope."
CASE_REQUIRED = "Choose the case the suppression rule applies to."
CASE_NOT_LINKED = "The case is not linked to this dump."
_PUBLIC_MESSAGES = (INVALID_STATUS, GLOBAL_SCOPE_ADMIN_ONLY, DUMP_WITHOUT_HOST, CASE_REQUIRED, CASE_NOT_LINKED)


def public_error_message(exc: Exception) -> str:
    """The user-facing text of a :class:`DispositionError`: one of the fixed messages above, never raw text."""
    text = str(exc)
    return next((msg for msg in _PUBLIC_MESSAGES if msg == text), "Disposition not applied.")


def _valid_statuses():
    from orochi.website.models import TriageFinding

    return {c[0] for c in TriageFinding.STATUS_CHOICES}


def set_disposition(
    dump,
    findings,
    *,
    status: str,
    user,
    note: str = "",
    create_suppression: bool = False,
    suppression_scope: str = "global",
    suppression_case=None,
) -> dict:
    """Apply ``status`` to ``findings`` (TriageFinding of ``dump``); returns counts, rule ids and the new score.

    With ``create_suppression`` a false positive also creates a suppression rule: ``global``, ``host`` (the dump's
    host) or ``case`` (``suppression_case``, which must be linked to the dump, so the rule covers its other dumps).
    """
    from orochi.website.detection.engine import recalculate_dump_risk_score
    from orochi.website.models import DetectionRule, TriageFinding

    if status not in _valid_statuses():
        raise DispositionError(INVALID_STATUS)
    scopes = {c[0] for c in DetectionRule.SCOPE_CHOICES}
    scope = suppression_scope if suppression_scope in scopes else DetectionRule.SCOPE_GLOBAL
    from orochi.website.detection.suppressions import can_use_scope, default_expires_at, enqueue_reapply

    if create_suppression and status == TriageFinding.STATUS_FALSE_POSITIVE:
        if not can_use_scope(user, scope):
            raise DispositionError(GLOBAL_SCOPE_ADMIN_ONLY)
        if scope == DetectionRule.SCOPE_HOST and not dump.host_id:
            raise DispositionError(DUMP_WITHOUT_HOST)
        if scope == DetectionRule.SCOPE_CASE:
            from orochi.website.case_sharing import dump_case_ids

            if suppression_case is None:
                raise DispositionError(CASE_REQUIRED)
            if suppression_case.pk not in dump_case_ids(dump):
                raise DispositionError(CASE_NOT_LINKED)
    note = (note or "").strip()
    now = timezone.now()
    rule_ids: list[int] = []
    updated = []
    with transaction.atomic():
        for finding in findings:
            if finding.dump_id != dump.pk:
                continue
            finding.status = status
            finding.disposition_note = note
            finding.disposition_by = user
            finding.disposition_at = now
            if create_suppression and status == TriageFinding.STATUS_FALSE_POSITIVE:
                entity_pattern = (finding.entity or "")[:255]
                host = dump.host if scope == DetectionRule.SCOPE_HOST else None
                case = suppression_case if scope == DetectionRule.SCOPE_CASE else None
                # An identical active rule is reused instead of piling up duplicates.
                existing_qs = DetectionRule.objects.filter(
                    mode=DetectionRule.MODE_SUPPRESS,
                    engine=DetectionRule.ENGINE_SUPPRESSION,
                    enabled=True,
                    definition=finding.rule_id,
                    scope=scope,
                    host=host,
                    case=case,
                ).filter(Q(expires_at__isnull=True) | Q(expires_at__gt=now))
                rule = next((r for r in existing_qs if r.entity_pattern == entity_pattern), None)
                if rule is None:
                    rule = DetectionRule.objects.create(
                        name=f"Suppress {finding.rule_id}" + (f" ({finding.entity[:40]})" if finding.entity else ""),
                        mode=DetectionRule.MODE_SUPPRESS,
                        engine=DetectionRule.ENGINE_SUPPRESSION,
                        visibility=(
                            DetectionRule.VISIBILITY_GLOBAL
                            if scope == DetectionRule.SCOPE_GLOBAL
                            else DetectionRule.VISIBILITY_PRIVATE
                        ),
                        definition=finding.rule_id,
                        scope=scope,
                        host=host,
                        case=case,
                        reason=note or f"Marked false positive on dump {dump.name}",
                        owner=user,
                        enabled=True,
                        expires_at=default_expires_at(),
                        config={"entity_pattern": entity_pattern},
                    )
                finding.suppressed_by_rule = rule
                if rule.pk not in rule_ids:
                    rule_ids.append(rule.pk)
            elif status == TriageFinding.STATUS_OPEN:
                finding.suppressed_by_rule = None
            updated.append(finding)
        TriageFinding.objects.bulk_update(
            updated, ["status", "disposition_note", "disposition_by", "disposition_at", "suppressed_by_rule"]
        )
    score = recalculate_dump_risk_score(dump) if updated else dump.risk_score
    for rule_pk in rule_ids:  # the rule also covers the other dumps of its scope
        enqueue_reapply(rule_pk)
    return {"updated": len(updated), "suppression_rule_ids": rule_ids, "risk_score": score}


def promote_triage_finding(tf, case, user, *, severity=None, mitre_technique=None, note=None, tags=None):
    """Save a triage finding as evidence and finding of ``case``, link it back and mark it escalated."""
    from orochi.website.models import Evidence, Finding, TriageFinding

    with transaction.atomic():
        evidence = Evidence.objects.create(
            case=case,
            dump=tf.dump,
            plugin=tf.category,
            result_row=tf.raw_data,
            name=f"Triage: {tf.rule_name}"[:250],
            description=tf.description,
        )
        severity_choices = {c[0] for c in Finding.SEVERITY_CHOICES}
        finding = Finding.objects.create(
            case=case,
            evidence=evidence,
            severity=severity or (tf.severity if tf.severity in severity_choices else "Medium"),
            mitre_attack_technique=mitre_technique if mitre_technique is not None else (tf.mitre_technique or "")[:50],
            note=note if note is not None else f"{tf.rule_name}: {tf.description}",
            tags=tags if tags is not None else ["triage", tf.rule_id],
        )
        tf.case_finding = finding
        fields = ["case_finding"]
        if tf.status == TriageFinding.STATUS_OPEN:
            tf.status, tf.disposition_by, tf.disposition_at = TriageFinding.STATUS_ESCALATED, user, timezone.now()
            tf.disposition_note = tf.disposition_note or f"Promoted to case {case.name}"
            fields += ["status", "disposition_by", "disposition_at", "disposition_note"]
        tf.save(update_fields=fields)
    return finding


def promote_triage_findings(dump, findings, case, user) -> dict:
    """Promote several findings to ``case`` (those already in a case are skipped); one risk recalculation."""
    from orochi.website.detection.engine import recalculate_dump_risk_score

    promoted = skipped = 0
    for tf in findings:
        if tf.dump_id != dump.pk or tf.case_finding_id:
            skipped += 1
            continue
        promote_triage_finding(tf, case, user)
        promoted += 1
    score = recalculate_dump_risk_score(dump) if promoted else dump.risk_score
    return {"promoted": promoted, "skipped": skipped, "risk_score": score}

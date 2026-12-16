"""Graded exercise / CTF mode (#1542): Jeopardy + Forensic Discovery engine shared by Web UI, REST API, and Channels."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import yaml
from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer
from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from django.db.models import Count, Q
from django.utils import timezone
from guardian.shortcuts import assign_perm

from orochi.ctf.matcher import (
    build_criteria_from_evidence,
    criteria_regex_error,
    extract_canonical_entity,
    matches_objective,
)
from orochi.ctf.models import (
    CTFCategory,
    CTFDiscoverySubmission,
    CTFHint,
    CTFObjective,
    CTFObjectiveHint,
    CTFQuestion,
    CTFSubmission,
)
from orochi.website.attack import get_technique_info, parse_technique_ids
from orochi.website.models import (
    Case,
    Dump,
    Evidence,
)

logger = logging.getLogger(__name__)

MAX_WRONG_ATTEMPTS_PER_MINUTE = 10
DYNAMIC_SCORING_MIN_RATIO = 0.5
DYNAMIC_SCORING_DECAY = 0.85


class TooManyAttempts(Exception):
    """Raised when a user submits too many wrong answers to the same question."""


class ScenarioImportError(Exception):
    """Raised when a YAML/JSON CTF scenario payload is invalid."""


class CategoryError(ValueError):
    """Raised when a category name is blank, too long or already used, or the category is of another exercise."""


@dataclass
class SubmissionResult:
    """Outcome of a Jeopardy answer: correctness, points awarded and First Blood flag."""

    is_correct: bool
    already_solved: bool
    awarded_points: int
    submission_id: int | None = None
    is_first_blood: bool = False


@dataclass
class DiscoverySubmissionResult:
    """Outcome of a discovery submission: TP / FP / duplicate verdict, points, matched objective.

    ``blind`` is True when the verdict must be hidden from the solver (Competition mode).
    """

    is_tp: bool
    is_fp: bool
    is_duplicate: bool
    is_first_blood: bool
    mitre_matched: bool
    awarded_points: int
    objective_id: int | None = None
    objective_title: str | None = None
    submission_id: int | None = None
    blind: bool = False


def get_case_for_user(case_id: int, user) -> Case | None:
    """Case visible to the user: owner, collaborator or superuser."""
    return Case.objects.visible_to(user, all_for_superuser=True).filter(pk=case_id).first()


def get_ctf_case_for_user(case_id: int, user) -> Case | None:
    """Scoring (challenge) case reachable by the user for CTF purposes.

    A private participant case resolves to the challenge it was started from, and the challenge itself is
    reachable by its participants for the CTF panel only (it is not added to their accessible cases).
    """
    case = get_case_for_user(case_id, user)
    if case is not None:
        return case.ctf_template if case.ctf_template_id else case
    return (
        Case.objects.filter(
            Q(ctf_participant_cases__user=user) | Q(ctf_participant_cases__collaborators=user),
            pk=case_id,
            is_ctf=True,
        )
        .distinct()
        .first()
    )


def workspace_case_for_user(challenge: Case, user) -> Case | None:
    """Case holding the user's own Evidence for a challenge.

    Managers and challenge collaborators work in the challenge itself; participants in their private copy
    (owned, or shared with them). Nobody else gets a workspace, so the challenge Golden Case Evidence never leaks.
    """
    if can_manage(challenge, user) or challenge.collaborators.filter(pk=user.pk).exists():
        return challenge
    private = Case.objects.filter(ctf_template=challenge)
    return private.filter(user=user).order_by("pk").first() or private.filter(collaborators=user).order_by("pk").first()


def published_challenges():
    """Challenges that any user can start: published CTF cases that are not private copies."""
    return Case.objects.filter(is_ctf=True, ctf_published=True, ctf_template__isnull=True).select_related("user")


def challenge_dumps(challenge: Case) -> list[Dump]:
    """Dumps of a challenge: the explicit ones plus those referenced by the challenge Evidence."""
    dumps = {d.pk: d for d in challenge.ctf_dumps.all()}
    for dump in Dump.objects.filter(evidences__case=challenge).distinct():
        dumps.setdefault(dump.pk, dump)
    return list(dumps.values())


def start_challenge(challenge: Case, user) -> Case:
    """Create (or return) the user's private case for a published challenge and grant access to its dumps."""
    if not challenge.is_ctf or challenge.ctf_template_id:
        raise ValueError("This case is not a CTF challenge.")
    if can_manage(challenge, user):
        return challenge
    if not challenge.ctf_published and not challenge.collaborators.filter(pk=user.pk).exists():
        raise PermissionError("This challenge is not published.")

    with transaction.atomic():
        existing = Case.objects.filter(ctf_template=challenge, user=user).order_by("pk").first()
        if existing is not None:
            case = existing
        else:
            base_name = f"{challenge.name} - CTF"[:240]
            name, suffix = base_name, 2
            while Case.objects.filter(user=user, name=name).exists():
                name = f"{base_name} ({suffix})"
                suffix += 1
            case = Case.objects.create(
                name=name,
                user=user,
                description=f"Private workspace for the CTF challenge '{challenge.name}'.",
                is_ctf=True,
                ctf_template=challenge,
            )
        for dump in challenge_dumps(challenge):
            assign_perm("website.can_see", user, dump)
    return case


def can_manage(case: Case, user) -> bool:
    """Only the case owner (the instructor) or a superuser defines questions/objectives and sees all hints."""
    return user.is_superuser or case.user_id == user.pk


def compute_effective_points(base_points: int, prior_solves: int, dynamic_scoring: bool) -> int:
    """Compute effective base points with optional CTFd-style decay as more analysts solve the item."""
    if not dynamic_scoring or prior_solves <= 0 or base_points <= 0:
        return base_points
    ratio = DYNAMIC_SCORING_MIN_RATIO + (1.0 - DYNAMIC_SCORING_MIN_RATIO) * (DYNAMIC_SCORING_DECAY**prior_solves)
    return max(1, round(base_points * ratio))


def compute_first_blood_bonus(base_points: int, bonus_pct: int, prior_solves: int) -> tuple[bool, int]:
    """Return (is_first_blood, bonus_points) when the user is the first solver and bonus_pct > 0."""
    if prior_solves == 0 and bonus_pct > 0 and base_points > 0:
        return True, round(base_points * bonus_pct / 100)
    return False, 0


def _mitre_matches(required_mitre: str, submitted_mitre: str) -> bool:
    """Check whether submitted MITRE ATT&CK technique(s) satisfy required_mitre (supports sub-technique match)."""
    req_ids = parse_technique_ids(required_mitre)
    if not req_ids:
        return False
    sub_ids = parse_technique_ids(submitted_mitre)
    if not sub_ids:
        return False
    for req in req_ids:
        for sub in sub_ids:
            if sub == req or sub.startswith(f"{req}."):
                return True
    return False


def broadcast_ctf_leaderboard(case: Case) -> None:
    """Push a real-time leaderboard refresh event to connected CTF WebSocket clients."""
    try:
        channel_layer = get_channel_layer()
        if channel_layer is None:
            return
        rows = leaderboard(case)
        serialized = [
            {
                **row,
                "last_solve_at": row["last_solve_at"].isoformat() if row.get("last_solve_at") else None,
            }
            for row in rows
        ]
        async_to_sync(channel_layer.group_send)(
            f"ctf_case_{case.pk}",
            {
                "type": "ctf_leaderboard_update",
                "case_id": case.pk,
                "leaderboard": serialized,
            },
        )
    except Exception:
        logger.debug("CTF WebSocket broadcast skipped for case %s", case.pk, exc_info=True)


# ------------------------------------------------------------------ Jeopardy Questions


def questions_for_user(case: Case, user) -> list[dict]:
    """Questions with solve state and hints; hint text is hidden until unlocked (except for managers)."""
    manager = can_manage(case, user)
    blind = case.ctf_mode == Case.CTF_MODE_COMPETITION and not manager
    solved = {
        s.question_id: s.awarded_points
        for s in CTFSubmission.objects.filter(question__case=case, user=user, is_correct=True)
    }
    attempted_ids = set(
        CTFSubmission.objects.filter(question__case=case, user=user).values_list("question_id", flat=True)
    )
    unlocked_ids = set(CTFHint.objects.filter(question__case=case, unlocked_by=user).values_list("pk", flat=True))

    wrong_counts = {}
    unlock_counts = {}
    if manager:
        wrong_counts = dict(
            CTFSubmission.objects.filter(question__case=case, is_correct=False)
            .values_list("question_id")
            .annotate(c=Count("id"))
        )
        unlock_counts = dict(
            CTFHint.objects.filter(question__case=case)
            .values("question_id")
            .annotate(c=Count("unlocked_by"))
            .values_list("question_id", "c")
        )

    out = []
    for q in CTFQuestion.objects.filter(case=case).prefetch_related("hints"):
        hints = []
        hints_lines = []
        for h in q.hints.all():
            unlocked = manager or h.pk in unlocked_ids
            hints.append(
                {"id": h.pk, "cost": h.cost, "unlocked": unlocked, "hint_text": h.hint_text if unlocked else None}
            )
            if manager:
                hints_lines.append(f"{h.cost} | {h.hint_text}")
        out.append(
            {
                "id": q.pk,
                "order": q.order,
                "question_text": q.question_text,
                "points": q.points,
                "solved": False if blind else (q.pk in solved),
                "attempted": q.pk in attempted_ids,
                "awarded_points": None if blind else solved.get(q.pk),
                "hints": hints,
                "hints_text": "\n".join(hints_lines),
                "wrong_attempts_count": wrong_counts.get(q.pk, 0),
                "hint_unlocks_count": unlock_counts.get(q.pk, 0),
            }
        )
    return out


def update_question(
    question: CTFQuestion,
    *,
    question_text: str,
    points: int,
    order: int,
    answer: str | None = None,
    hints=None,
) -> CTFQuestion:
    """Update an existing CTF question's text, points, order, optional answer, and optional hints."""
    with transaction.atomic():
        question.question_text = question_text
        question.points = points
        question.order = order
        if answer:
            question.set_answer(answer)
        question.save()
        if hints is not None:
            question.hints.all().delete()
            for hint_text, cost in hints:
                CTFHint.objects.create(question=question, hint_text=hint_text, cost=cost)
    return question


def reset_submissions(case: Case) -> int:
    """Clear all CTF submissions (Jeopardy + Discovery) and hint unlocks for a case."""
    with transaction.atomic():
        deleted_q, _ = CTFSubmission.objects.filter(question__case=case).delete()
        deleted_d, _ = CTFDiscoverySubmission.objects.filter(case=case).delete()
        for hint in CTFHint.objects.filter(question__case=case):
            hint.unlocked_by.clear()
        for obj_hint in CTFObjectiveHint.objects.filter(objective__case=case):
            obj_hint.unlocked_by.clear()
    broadcast_ctf_leaderboard(case)
    return deleted_q + deleted_d


def create_question(
    case: Case, question_text: str, answer: str, points: int = 100, order: int = 1, hints=()
) -> CTFQuestion:
    """Create a question (storing only the answer hash) and turn the case into CTF mode."""
    with transaction.atomic():
        if not case.is_ctf:
            case.is_ctf = True
            case.save(update_fields=["is_ctf"])
        question = CTFQuestion(case=case, question_text=question_text, points=points, order=order)
        question.set_answer(answer)
        question.save()
        for hint_text, cost in hints:
            CTFHint.objects.create(question=question, hint_text=hint_text, cost=cost)
    return question


def submit_answer(question: CTFQuestion, user, answer: str) -> SubmissionResult:
    """Score a Jeopardy answer once per user, net of unlocked hints, with optional dynamic scoring & First Blood."""
    if solved := CTFSubmission.objects.filter(question=question, user=user, is_correct=True).first():
        return SubmissionResult(True, True, solved.awarded_points)

    # Throttle brute forcing of short answers (IPs, PIDs, ports, ...)
    recent_wrong = CTFSubmission.objects.filter(
        question=question,
        user=user,
        is_correct=False,
        submitted_at__gte=timezone.now() - timedelta(minutes=1),
    ).count()
    if recent_wrong >= MAX_WRONG_ATTEMPTS_PER_MINUTE:
        raise TooManyAttempts("Too many wrong answers, retry in a minute")

    answer = answer.strip()
    is_correct = question.check_answer(answer)
    awarded_points = 0
    is_first_blood = False
    case = question.case
    if is_correct:
        prior_solves = CTFSubmission.objects.filter(question=question, is_correct=True).count()
        effective_base = compute_effective_points(question.points, prior_solves, case.ctf_dynamic_scoring)
        is_first_blood, fb_bonus = compute_first_blood_bonus(effective_base, case.ctf_first_blood_bonus, prior_solves)
        hint_penalty = sum(h.cost for h in question.hints.filter(unlocked_by=user))
        awarded_points = max(0, effective_base + fb_bonus - hint_penalty)

    try:
        with transaction.atomic():
            submission = CTFSubmission.objects.create(
                question=question,
                user=user,
                submitted_answer=answer,
                is_correct=is_correct,
                awarded_points=awarded_points,
            )
    except IntegrityError:
        solved = CTFSubmission.objects.get(question=question, user=user, is_correct=True)
        return SubmissionResult(True, True, solved.awarded_points)

    if is_correct:
        broadcast_ctf_leaderboard(case)
        import threading

        threading.Thread(
            target=emit_ctf_progress_webhook,
            args=(case, user),
            kwargs={"submission_id": f"q-{submission.pk}"},
            daemon=True,
        ).start()
    return SubmissionResult(is_correct, False, awarded_points, submission.pk, is_first_blood=is_first_blood)


def unlock_hint(hint: CTFHint, user) -> None:
    """Record that the user unlocked a question hint (its cost is applied when the question is solved)."""
    hint.unlocked_by.add(user)


# ------------------------------------------------------------------ Exercise taxonomy (categories)


def _category_name(case: Case, name: str, *, exclude_pk: int | None = None) -> str:
    """Return the cleaned ``name`` or raise ``CategoryError`` when the exercise cannot use it."""
    name = " ".join((name or "").split())
    if not name:
        raise CategoryError("The category name cannot be blank.")
    max_length = CTFCategory._meta.get_field("name").max_length
    if len(name) > max_length:
        raise CategoryError(f"The category name is longer than {max_length} characters.")
    if CTFCategory.objects.filter(case=case, name__iexact=name).exclude(pk=exclude_pk).exists():
        raise CategoryError(f"The category '{name}' already exists in this exercise.")
    return name


def _save_category(category: CTFCategory) -> CTFCategory:
    """Save ``category``; a name taken by a concurrent request is reported like any other duplicate."""
    try:
        with transaction.atomic():
            category.save()
    except IntegrityError as exc:
        raise CategoryError(f"The category '{category.name}' already exists in this exercise.") from exc
    return category


def create_category(case: Case, name: str) -> CTFCategory:
    """Add a category to the taxonomy of an exercise (names are unique, ignoring case)."""
    return _save_category(CTFCategory(case=case, name=_category_name(case, name)))


def rename_category(category: CTFCategory, name: str) -> CTFCategory:
    """Rename a category; its objectives and scores follow it."""
    category.name = _category_name(category.case, name, exclude_pk=category.pk)
    _save_category(category)
    broadcast_ctf_leaderboard(category.case)
    return category


def delete_category(category: CTFCategory) -> None:
    """Delete a category: its objectives and the points earned on them stay, without a category."""
    case = category.case
    category.delete()
    broadcast_ctf_leaderboard(case)


def category_for_case(case: Case, category_id: int | None) -> CTFCategory | None:
    """Category ``category_id`` of the exercise, or None for no category."""
    if category_id is None:
        return None
    category = CTFCategory.objects.filter(case=case, pk=category_id).first()
    if category is None:
        raise CategoryError("The category does not belong to this exercise.")
    return category


def set_objective_category(objective: CTFObjective, category_id: int | None) -> CTFObjective:
    """Assign the objective to a category of its exercise (None removes it). Points already given do not change."""
    objective.category = category_for_case(objective.case, category_id)
    objective.save(update_fields=["category"])
    broadcast_ctf_leaderboard(objective.case)
    return objective


def categories_for_case(case: Case) -> list[dict[str, Any]]:
    """Taxonomy of the exercise with the number of objectives of each category."""
    return list(
        CTFCategory.objects.filter(case=case)
        .annotate(objectives_count=Count("objectives"))
        .order_by("pk")
        .values("id", "name", "objectives_count")
    )


def category_scores(categories: list[dict], submissions, raw_total: int) -> list[dict[str, Any]]:
    """Split the score of one user by category.

    ``submissions`` are the user's discovery submissions and ``raw_total`` the sum of all the points, before it is
    raised to zero. The last entry, without id, holds the rest: questions, objectives without a category and false
    positive penalties, so the entries always add up to ``raw_total``. Empty when the exercise has no taxonomy.
    """
    if not categories:
        return []
    rows = {c["id"]: {**c, "solved_count": 0, "points": 0} for c in categories}
    for sub in submissions:
        row = rows.get(sub.objective.category_id) if sub.is_tp and sub.objective else None
        if row is not None:
            row["solved_count"] += 1
            row["points"] += sub.awarded_points
    other = raw_total - sum(row["points"] for row in rows.values())
    return [
        *rows.values(),
        {"id": None, "name": "Other", "objectives_count": None, "solved_count": None, "points": other},
    ]


# ------------------------------------------------------------------ Forensic Discovery (Ground Truth)


def create_objective(
    case: Case,
    *,
    title: str,
    entity_type: str = CTFObjective.ENTITY_GENERIC,
    criteria: dict[str, Any] | None = None,
    description: str = "",
    points: int = 100,
    required_mitre: str = "",
    mitre_bonus: int = 25,
    order: int = 1,
    source_evidence: Evidence | None = None,
    hints=(),
    category: CTFCategory | None = None,
) -> CTFObjective:
    """Create a ground-truth forensic discovery objective (with optional hints) and enable CTF mode."""
    with transaction.atomic():
        if not case.is_ctf:
            case.is_ctf = True
            case.save(update_fields=["is_ctf"])
        obj = CTFObjective.objects.create(
            case=case,
            title=title.strip(),
            description=(description or "").strip(),
            entity_type=entity_type or CTFObjective.ENTITY_GENERIC,
            criteria=criteria or {},
            points=points,
            required_mitre=(required_mitre or "").strip().upper(),
            mitre_bonus=mitre_bonus,
            order=order,
            source_evidence=source_evidence,
            category=category,
        )
        for hint_text, cost in hints:
            CTFObjectiveHint.objects.create(objective=obj, hint_text=hint_text, cost=cost)
        return obj


def promote_evidences_to_objectives(
    case: Case,
    *,
    points: int = 100,
    mitre_bonus: int = 25,
) -> list[CTFObjective]:
    """Golden Case authoring: convert existing Case Evidences (and linked Finding MITRE IDs) into CTFObjectives."""
    created: list[CTFObjective] = []
    existing_evidence_ids = set(
        CTFObjective.objects.filter(case=case, source_evidence__isnull=False).values_list(
            "source_evidence_id", flat=True
        )
    )
    next_order = (CTFObjective.objects.filter(case=case).count()) + 1

    for ev in case.evidences.prefetch_related("findings").all():
        if ev.pk in existing_evidence_ids:
            continue
        row = ev.result_row if isinstance(ev.result_row, dict) else {}
        plugin_name = ev.plugin or ""
        extracted_file = ev.extracted_file or ""
        if not row and not extracted_file:
            continue
        entity_type, criteria = build_criteria_from_evidence(plugin_name, row, extracted_file=extracted_file)
        if not criteria:
            continue

        # Pull first MITRE technique from any linked Finding
        required_mitre = ""
        for finding in ev.findings.all():
            techs = parse_technique_ids(finding.mitre_attack_technique)
            if techs:
                required_mitre = techs[0]
                break

        title = ev.name or f"Discover {entity_type} artifact ({plugin_name or 'evidence'})"
        obj = create_objective(
            case,
            title=title,
            description=ev.description or "",
            entity_type=entity_type,
            criteria=criteria,
            points=points,
            required_mitre=required_mitre,
            mitre_bonus=mitre_bonus,
            order=next_order,
            source_evidence=ev,
        )
        created.append(obj)
        next_order += 1
        if ev.dump_id:
            case.ctf_dumps.add(ev.dump_id)

    return created


def objectives_for_user(case: Case, user) -> list[dict]:
    """Return CTF discovery objectives with solve state; hides ground-truth criteria from non-managers."""
    manager = can_manage(case, user)
    blind = case.ctf_mode == Case.CTF_MODE_COMPETITION and not manager
    solved_map = {
        s.objective_id: s
        for s in CTFDiscoverySubmission.objects.filter(case=case, user=user, is_tp=True, objective__isnull=False)
    }
    solve_counts = dict(
        CTFDiscoverySubmission.objects.filter(case=case, is_tp=True, objective__isnull=False)
        .values_list("objective_id")
        .annotate(c=Count("user_id", distinct=True))
    )

    unlocked_ids = set(
        CTFObjectiveHint.objects.filter(objective__case=case, unlocked_by=user).values_list("pk", flat=True)
    )

    out = []
    for obj in CTFObjective.objects.filter(case=case).select_related("category").prefetch_related("hints"):
        sub = solved_map.get(obj.pk)
        hints = []
        for h in obj.hints.all():
            unlocked = manager or h.pk in unlocked_ids
            hints.append(
                {"id": h.pk, "cost": h.cost, "unlocked": unlocked, "hint_text": h.hint_text if unlocked else None}
            )
        out.append(
            {
                "id": obj.pk,
                "order": obj.order,
                "title": obj.title,
                "description": obj.description,
                "entity_type": obj.entity_type,
                "category": {"id": obj.category_id, "name": obj.category.name} if obj.category_id else None,
                "points": obj.points,
                "required_mitre": obj.required_mitre if (manager or (sub and not blind)) else "",
                "has_mitre_bonus": bool(obj.required_mitre),
                "mitre_bonus": obj.mitre_bonus if obj.required_mitre else 0,
                "criteria": obj.criteria if manager else None,
                "criteria_json": json.dumps(obj.criteria, sort_keys=True) if manager else "",
                "solved": False if blind else (sub is not None),
                "awarded_points": None if blind else (sub.awarded_points if sub else None),
                "mitre_matched": False if blind else (sub.mitre_matched if sub else False),
                "is_first_blood": False if blind else (sub.is_first_blood if sub else False),
                "solves_count": solve_counts.get(obj.pk, 0),
                "hints": hints,
                "hints_text": "\n".join(f"{h.cost} | {h.hint_text}" for h in obj.hints.all()) if manager else "",
            }
        )
    return out


def unlock_objective_hint(hint: CTFObjectiveHint, user) -> None:
    """Record that the user unlocked an objective hint (its cost is applied when the objective is discovered)."""
    hint.unlocked_by.add(user)


def submit_discovery(
    case: Case,
    user,
    *,
    plugin: str = "",
    result_row: dict[str, Any] | None = None,
    extracted_file: str = "",
    submitted_mitre: str = "",
    evidence: Evidence | None = None,
) -> DiscoverySubmissionResult:
    """Evaluate a submitted forensic artifact against the case's ground-truth CTFObjectives."""
    row = result_row if isinstance(result_row, dict) else {}
    canonical = extract_canonical_entity(plugin, row, extracted_file=extracted_file)
    mitre_clean = (submitted_mitre or "").strip().upper()
    blind = case.ctf_mode == Case.CTF_MODE_COMPETITION and not can_manage(case, user)

    objectives = list(CTFObjective.objects.filter(case=case))
    matched_obj: CTFObjective | None = None
    for obj in objectives:
        if matches_objective(
            obj.entity_type,
            obj.criteria,
            plugin,
            row,
            extracted_file=extracted_file,
            canonical_entity=canonical,
        ):
            matched_obj = obj
            break

    with transaction.atomic():
        if matched_obj is not None:
            already = CTFDiscoverySubmission.objects.filter(
                case=case, user=user, objective=matched_obj, is_tp=True
            ).exists()
            if already:
                sub = CTFDiscoverySubmission.objects.create(
                    case=case,
                    user=user,
                    objective=matched_obj,
                    evidence=evidence,
                    plugin=plugin,
                    result_row=row,
                    canonical_entity=canonical,
                    submitted_mitre=mitre_clean,
                    is_tp=False,
                    is_fp=False,
                    is_duplicate=True,
                    awarded_points=0,
                )
                return DiscoverySubmissionResult(
                    is_tp=False,
                    is_fp=False,
                    is_duplicate=True,
                    is_first_blood=False,
                    mitre_matched=False,
                    awarded_points=0,
                    objective_id=matched_obj.pk,
                    objective_title=matched_obj.title,
                    submission_id=sub.pk,
                    blind=blind,
                )

            prior_solves = CTFDiscoverySubmission.objects.filter(case=case, objective=matched_obj, is_tp=True).count()
            effective_base = compute_effective_points(matched_obj.points, prior_solves, case.ctf_dynamic_scoring)
            is_fb, fb_bonus = compute_first_blood_bonus(effective_base, case.ctf_first_blood_bonus, prior_solves)
            mitre_ok = _mitre_matches(matched_obj.required_mitre, mitre_clean)
            mitre_pts = matched_obj.mitre_bonus if mitre_ok else 0
            hint_penalty = sum(h.cost for h in matched_obj.hints.filter(unlocked_by=user))
            total_awarded = max(0, effective_base + fb_bonus + mitre_pts - hint_penalty)

            sub = CTFDiscoverySubmission.objects.create(
                case=case,
                user=user,
                objective=matched_obj,
                evidence=evidence,
                plugin=plugin,
                result_row=row,
                canonical_entity=canonical,
                submitted_mitre=mitre_clean,
                is_tp=True,
                is_fp=False,
                is_duplicate=False,
                is_first_blood=is_fb,
                mitre_matched=mitre_ok,
                awarded_points=total_awarded,
            )
            broadcast_ctf_leaderboard(case)
            emit_ctf_progress_webhook(case, user, submission_id=f"d-{sub.pk}")
            return DiscoverySubmissionResult(
                is_tp=True,
                is_fp=False,
                is_duplicate=False,
                is_first_blood=is_fb,
                mitre_matched=mitre_ok,
                awarded_points=total_awarded,
                objective_id=matched_obj.pk,
                objective_title=matched_obj.title,
                submission_id=sub.pk,
                blind=blind,
            )

        # No match -> False Positive penalty
        penalty = -int(case.ctf_fp_penalty) if case.ctf_fp_penalty else 0
        sub = CTFDiscoverySubmission.objects.create(
            case=case,
            user=user,
            objective=None,
            evidence=evidence,
            plugin=plugin,
            result_row=row,
            canonical_entity=canonical,
            submitted_mitre=mitre_clean,
            is_tp=False,
            is_fp=True,
            is_duplicate=False,
            awarded_points=penalty,
        )

    broadcast_ctf_leaderboard(case)
    return DiscoverySubmissionResult(
        is_tp=False,
        is_fp=True,
        is_duplicate=False,
        is_first_blood=False,
        mitre_matched=False,
        awarded_points=penalty,
        submission_id=sub.pk,
        blind=blind,
    )


def user_discovery_metrics(case: Case, user) -> dict[str, Any]:
    """Compute IR quality metrics (TP, FP, FN, Precision, Recall, F1) and the score by category for a user."""
    total_objectives = CTFObjective.objects.filter(case=case).count()
    subs = list(CTFDiscoverySubmission.objects.filter(case=case, user=user).select_related("objective"))
    tp = sum(1 for s in subs if s.is_tp)
    fp = sum(1 for s in subs if s.is_fp)
    duplicates = sum(1 for s in subs if s.is_duplicate)
    fn = max(0, total_objectives - tp)
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) > 0 else 0.0
    raw_points = sum(s.awarded_points for s in subs)
    question_points = sum(
        CTFSubmission.objects.filter(question__case=case, user=user, is_correct=True).values_list(
            "awarded_points", flat=True
        )
    )
    return {
        "total_objectives": total_objectives,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "duplicates": duplicates,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "precision_pct": round(precision * 100, 1),
        "recall_pct": round(recall * 100, 1),
        "f1_pct": round(f1 * 100, 1),
        "discovery_points": max(0, raw_points),
        "raw_discovery_points": raw_points,
        "first_blood_count": sum(1 for s in subs if s.is_first_blood),
        "mitre_bonus_count": sum(1 for s in subs if s.mitre_matched),
        "total_points": max(0, question_points + raw_points),
        "category_scores": category_scores(categories_for_case(case), subs, question_points + raw_points),
    }


# ------------------------------------------------------------------ Combined Leaderboard


def leaderboard(case: Case) -> list[dict]:
    """Users ranked by combined (Jeopardy + Discovery) points, solved count, and earliest last solve."""
    total_objectives = CTFObjective.objects.filter(case=case).count()
    categories = categories_for_case(case)
    stats: dict[int, dict[str, Any]] = {}

    def _entry(uid: int, username: str) -> dict[str, Any]:
        """Return the stats accumulator of a user, creating it on first use."""
        if uid not in stats:
            stats[uid] = {
                "user_id": uid,
                "username": username,
                "question_points": 0,
                "discovery_points_raw": 0,
                "solved_questions": 0,
                "tp_count": 0,
                "fp_count": 0,
                "first_blood_count": 0,
                "mitre_bonus_count": 0,
                "last_solve_at": None,
                "discoveries": [],
            }
        return stats[uid]

    # 1. Jeopardy correct submissions
    q_subs = CTFSubmission.objects.filter(question__case=case, is_correct=True).select_related("user")
    for s in q_subs:
        entry = _entry(s.user_id, s.user.username)
        entry["question_points"] += s.awarded_points
        entry["solved_questions"] += 1
        if entry["last_solve_at"] is None or s.submitted_at > entry["last_solve_at"]:
            entry["last_solve_at"] = s.submitted_at

    # 2. Discovery submissions
    d_subs = CTFDiscoverySubmission.objects.filter(case=case).select_related("user", "objective")
    for s in d_subs:
        entry = _entry(s.user_id, s.user.username)
        entry["discovery_points_raw"] += s.awarded_points
        if s.is_tp:
            entry["discoveries"].append(s)
            entry["tp_count"] += 1
            if entry["last_solve_at"] is None or s.submitted_at > entry["last_solve_at"]:
                entry["last_solve_at"] = s.submitted_at
        elif s.is_fp:
            entry["fp_count"] += 1
        if s.is_first_blood:
            entry["first_blood_count"] += 1
        if s.mitre_matched:
            entry["mitre_bonus_count"] += 1

    # Fallback timestamp for users who only submitted FPs
    now = timezone.now()
    rows = []
    for entry in stats.values():
        tp = entry["tp_count"]
        fp = entry["fp_count"]
        fn = max(0, total_objectives - tp)
        precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
        recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
        f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) > 0 else 0.0
        raw_total = entry["question_points"] + entry["discovery_points_raw"]
        total_pts = max(0, raw_total)
        solved_count = entry["solved_questions"] + tp
        rows.append(
            {
                "user_id": entry["user_id"],
                "username": entry["username"],
                "total_points": total_pts,
                "question_points": entry["question_points"],
                "discovery_points": max(0, entry["discovery_points_raw"]),
                "solved_count": solved_count,
                "tp_count": tp,
                "fp_count": fp,
                "fn_count": fn,
                "precision": precision,
                "recall": recall,
                "f1_score": f1,
                "precision_pct": round(precision * 100, 1),
                "recall_pct": round(recall * 100, 1),
                "f1_pct": round(f1 * 100, 1),
                "first_blood_count": entry["first_blood_count"],
                "mitre_bonus_count": entry["mitre_bonus_count"],
                "last_solve_at": entry["last_solve_at"] or now,
                "category_scores": category_scores(categories, entry["discoveries"], raw_total),
            }
        )

    rows.sort(key=lambda r: (-r["total_points"], -r["solved_count"], r["last_solve_at"]))
    for idx, row in enumerate(rows, start=1):
        row["rank"] = idx
    return rows


def attack_progress(case: Case, user) -> dict[str, Any]:
    """ATT&CK coverage of the challenge objectives that carry a required technique.

    Managers see every required technique with the number of analysts who attributed it correctly;
    participants only see the techniques they attributed themselves (unsolved ones would leak answers).
    """
    from orochi.website.attack import ATTACK_TACTICS, TACTIC_METADATA

    manager = can_manage(case, user)
    objectives = [o for o in CTFObjective.objects.filter(case=case) if parse_technique_ids(o.required_mitre)]
    matched = CTFDiscoverySubmission.objects.filter(case=case, is_tp=True, mitre_matched=True, objective__isnull=False)
    mine = set(matched.filter(user=user).values_list("objective_id", flat=True))
    counts = dict(matched.values_list("objective_id").annotate(c=Count("user_id", distinct=True)))

    by_tactic: dict[str, dict[str, dict[str, Any]]] = {}
    for obj in objectives:
        attributed = obj.pk in mine
        if not manager and not attributed:
            continue
        for tech_id in parse_technique_ids(obj.required_mitre):
            info = get_technique_info(tech_id)
            for tactic in info["tactics"]:
                tech = by_tactic.setdefault(tactic, {}).setdefault(
                    tech_id,
                    {"id": tech_id, "name": info["name"], "url": info["url"], "attributed": False, "solves": 0},
                )
                tech["attributed"] = tech["attributed"] or attributed
                tech["solves"] = max(tech["solves"], counts.get(obj.pk, 0))

    order = {name: idx for idx, name in enumerate(ATTACK_TACTICS)}
    tactics = [
        {
            "tactic": tactic,
            "short": TACTIC_METADATA.get(tactic, {}).get("short", tactic),
            "techniques": sorted(techs.values(), key=lambda t: t["id"]),
        }
        for tactic, techs in sorted(by_tactic.items(), key=lambda kv: (order.get(kv[0], len(order)), kv[0]))
    ]
    total = len(objectives)
    attributed_count = sum(1 for o in objectives if o.pk in mine)
    return {
        "total": total,
        "attributed": attributed_count,
        "pct": round(attributed_count * 100 / total, 1) if total else 0.0,
        "tactics": tactics,
    }


def solve_timeline(case: Case, limit: int = 200) -> list[dict[str, Any]]:
    """Chronological solves (objectives and questions) for the scoreboard, newest first."""
    events: list[dict[str, Any]] = []
    for s in (
        CTFDiscoverySubmission.objects.filter(case=case, is_tp=True)
        .select_related("user", "objective")
        .order_by("-submitted_at")[:limit]
    ):
        events.append(
            {
                "at": s.submitted_at,
                "username": s.user.username,
                "kind": "objective",
                "title": s.objective.title if s.objective else "Objective",
                "points": s.awarded_points,
                "first_blood": s.is_first_blood,
                "mitre": s.mitre_matched,
            }
        )
    for s in (
        CTFSubmission.objects.filter(question__case=case, is_correct=True)
        .select_related("user", "question")
        .order_by("-submitted_at")[:limit]
    ):
        events.append(
            {
                "at": s.submitted_at,
                "username": s.user.username,
                "kind": "question",
                "title": f"Q{s.question.order}",
                "points": s.awarded_points,
                "first_blood": False,
                "mitre": False,
            }
        )
    events.sort(key=lambda e: e["at"], reverse=True)
    return events[:limit]


# ------------------------------------------------------------------ Settings & YAML/JSON Scenario I/O


def update_settings(
    case: Case,
    *,
    ctf_mode: str | None = None,
    ctf_fp_penalty: int | None = None,
    ctf_first_blood_bonus: int | None = None,
    ctf_dynamic_scoring: bool | None = None,
    ctf_published: bool | None = None,
    ctf_dumps=None,
) -> Case:
    """Update CTF grading settings on a Case (ctf_dumps: iterable of Dump, replaces the current set)."""
    valid_modes = {Case.CTF_MODE_PRACTICE, Case.CTF_MODE_COMPETITION}
    if ctf_mode is not None:
        if ctf_mode not in valid_modes:
            raise ValueError(f"Invalid CTF mode '{ctf_mode}'. Must be one of {sorted(valid_modes)}.")
        case.ctf_mode = ctf_mode
    if ctf_fp_penalty is not None:
        if ctf_fp_penalty < 0:
            raise ValueError("False positive penalty must be >= 0.")
        case.ctf_fp_penalty = int(ctf_fp_penalty)
    if ctf_first_blood_bonus is not None:
        if ctf_first_blood_bonus < 0 or ctf_first_blood_bonus > 200:
            raise ValueError("First blood bonus percentage must be between 0 and 200.")
        case.ctf_first_blood_bonus = int(ctf_first_blood_bonus)
    if ctf_dynamic_scoring is not None:
        case.ctf_dynamic_scoring = bool(ctf_dynamic_scoring)
    if ctf_published is not None:
        if ctf_published and case.ctf_template_id:
            raise ValueError("A private participant case cannot be published as a challenge.")
        case.ctf_published = bool(ctf_published)
    if not case.is_ctf:
        case.is_ctf = True
    case.save(
        update_fields=[
            "is_ctf",
            "ctf_mode",
            "ctf_fp_penalty",
            "ctf_first_blood_bonus",
            "ctf_dynamic_scoring",
            "ctf_published",
        ]
    )
    if ctf_dumps is not None:
        case.ctf_dumps.set(ctf_dumps)
    return case


def export_scenario(case: Case, fmt: str = "yaml") -> str:
    """Export a Case's CTF configuration, questions (with hashes), and discovery objectives to YAML or JSON."""
    categories = list(CTFCategory.objects.filter(case=case).values_list("name", flat=True))
    payload = {
        "schema_version": 1,
        "title": case.name,
        "description": case.description or "",
        "settings": {
            "mode": case.ctf_mode,
            "fp_penalty": case.ctf_fp_penalty,
            "first_blood_bonus": case.ctf_first_blood_bonus,
            "dynamic_scoring": case.ctf_dynamic_scoring,
            "published": case.ctf_published,
        },
        **({"categories": categories} if categories else {}),
        "objectives": [
            {
                "order": obj.order,
                "title": obj.title,
                "description": obj.description,
                "entity_type": obj.entity_type,
                **({"category": obj.category.name} if obj.category_id else {}),
                "criteria": obj.criteria,
                "points": obj.points,
                "required_mitre": obj.required_mitre,
                "mitre_bonus": obj.mitre_bonus,
                "hints": [{"hint_text": h.hint_text, "cost": h.cost} for h in obj.hints.all()],
            }
            for obj in CTFObjective.objects.filter(case=case).select_related("category").prefetch_related("hints")
        ],
        "questions": [
            {
                "order": q.order,
                "question_text": q.question_text,
                "answer_hash": q.answer_hash,
                "points": q.points,
                "hints": [{"hint_text": h.hint_text, "cost": h.cost} for h in q.hints.all()],
            }
            for q in CTFQuestion.objects.filter(case=case).prefetch_related("hints")
        ],
    }
    if fmt.lower() == "json":
        return json.dumps(payload, indent=2)
    return yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)


def _parse_scenario_hints(raw_hints, label: str) -> list[tuple[str, int]]:
    """Accept hints as mappings ({hint_text|text, cost}) or plain strings (default cost 10)."""
    if raw_hints in (None, ""):
        return []
    if not isinstance(raw_hints, list):
        raise ScenarioImportError(f"{label} hints must be a list.")
    hints = []
    for h in raw_hints:
        if isinstance(h, str) and h.strip():
            hints.append((h.strip(), 10))
            continue
        if not isinstance(h, dict):
            raise ScenarioImportError(f"{label} has an invalid hint entry.")
        text = str(h.get("hint_text") or h.get("text") or "").strip()
        if not text:
            continue
        try:
            cost = int(h.get("cost", 10))
        except (TypeError, ValueError) as exc:
            raise ScenarioImportError(f"{label} has an invalid hint cost.") from exc
        if cost < 0:
            raise ScenarioImportError(f"{label} has a negative hint cost.")
        hints.append((text, cost))
    return hints


def _import_category(case: Case, raw_name, label: str) -> CTFCategory:
    """Category named ``raw_name`` of the case, created when missing."""
    if not isinstance(raw_name, (str, int, float)):
        raise ScenarioImportError(f"{label} must be a name.")
    name = " ".join(str(raw_name).split())
    existing = CTFCategory.objects.filter(case=case, name__iexact=name).first()
    try:
        return existing or create_category(case, name)
    except CategoryError as exc:
        raise ScenarioImportError(f"{label}: {exc}") from exc


def import_scenario(case: Case, raw_content: str, *, replace_existing: bool = False) -> dict[str, int]:
    """Import a YAML or JSON CTF scenario definition into a Case."""
    if not raw_content or not raw_content.strip():
        raise ScenarioImportError("Scenario payload is empty.")
    try:
        data = yaml.safe_load(raw_content)
    except yaml.YAMLError as exc:
        raise ScenarioImportError(f"Invalid YAML/JSON syntax: {exc}") from exc

    if not isinstance(data, dict):
        raise ScenarioImportError("Scenario root must be a YAML/JSON mapping.")

    valid_entity_types = {choice[0] for choice in CTFObjective.ENTITY_TYPE_CHOICES}
    objectives_created = 0
    questions_created = 0

    with transaction.atomic():
        if replace_existing:
            CTFObjective.objects.filter(case=case).delete()
            CTFQuestion.objects.filter(case=case).delete()
            CTFCategory.objects.filter(case=case).delete()

        settings_data = data.get("settings") or {}
        if isinstance(settings_data, dict):
            try:
                update_settings(
                    case,
                    ctf_mode=settings_data.get("mode"),
                    ctf_fp_penalty=settings_data.get("fp_penalty"),
                    ctf_first_blood_bonus=settings_data.get("first_blood_bonus"),
                    ctf_dynamic_scoring=settings_data.get("dynamic_scoring"),
                    ctf_published=settings_data.get("published"),
                )
            except ValueError as exc:
                raise ScenarioImportError(str(exc)) from exc
        elif not case.is_ctf:
            case.is_ctf = True
            case.save(update_fields=["is_ctf"])

        category_names = data.get("categories") or []
        if not isinstance(category_names, list):
            raise ScenarioImportError("Scenario categories must be a list of names.")
        for idx, raw_name in enumerate(category_names, start=1):
            _import_category(case, raw_name, f"Category #{idx}")

        for idx, item in enumerate(data.get("objectives") or [], start=1):
            if not isinstance(item, dict) or not item.get("title"):
                raise ScenarioImportError(f"Objective #{idx} must be a mapping with a 'title'.")
            entity_type = str(item.get("entity_type") or CTFObjective.ENTITY_GENERIC).lower()
            if entity_type not in valid_entity_types:
                raise ScenarioImportError(f"Objective #{idx} has invalid entity_type '{entity_type}'.")
            criteria = item.get("criteria") or item.get("canonical_match") or {}
            if not isinstance(criteria, dict):
                raise ScenarioImportError(f"Objective #{idx} criteria must be a mapping.")
            regex_error = criteria_regex_error(criteria)
            if regex_error:
                raise ScenarioImportError(f"Objective #{idx}: {regex_error}")
            create_objective(
                case,
                title=str(item["title"]),
                description=str(item.get("description") or ""),
                entity_type=entity_type,
                criteria=criteria,
                points=int(item.get("points", 100)),
                required_mitre=str(item.get("required_mitre") or ""),
                mitre_bonus=int(item.get("mitre_bonus", 25)),
                order=int(item.get("order", idx)),
                hints=_parse_scenario_hints(item.get("hints"), f"Objective #{idx}"),
                category=(
                    _import_category(case, item["category"], f"Objective #{idx} category")
                    if item.get("category")
                    else None
                ),
            )
            objectives_created += 1

        for idx, item in enumerate(data.get("questions") or [], start=1):
            if not isinstance(item, dict) or not item.get("question_text"):
                raise ScenarioImportError(f"Question #{idx} must be a mapping with 'question_text'.")
            hints_list = _parse_scenario_hints(item.get("hints"), f"Question #{idx}")
            if item.get("answer"):
                create_question(
                    case,
                    question_text=str(item["question_text"]),
                    answer=str(item["answer"]),
                    points=int(item.get("points", 100)),
                    order=int(item.get("order", idx)),
                    hints=hints_list,
                )
                questions_created += 1
            elif item.get("answer_hash"):
                q = CTFQuestion.objects.create(
                    case=case,
                    question_text=str(item["question_text"]),
                    answer_hash=str(item["answer_hash"]).strip().lower(),
                    points=int(item.get("points", 100)),
                    order=int(item.get("order", idx)),
                )
                for hint_text, cost in hints_list:
                    CTFHint.objects.create(question=q, hint_text=hint_text, cost=cost)
                questions_created += 1
            else:
                raise ScenarioImportError(f"Question #{idx} requires either 'answer' or 'answer_hash'.")

    return {"objectives_created": objectives_created, "questions_created": questions_created}


def emit_ctf_progress_webhook(case: Case, user, *, submission_id: str = "") -> list[dict[str, Any]]:
    """Emit HMAC-signed CTF progress/completion events to configured Orochi Webhook services."""
    from django.db.models import Sum

    from orochi.website.defaults import SERVICE_WEBHOOK
    from orochi.website.models import Service
    from orochi.website.notifications import deliver_webhook_payload

    webhooks = list(Service.objects.filter(name=SERVICE_WEBHOOK))
    if not webhooks:
        return []

    total_q = CTFQuestion.objects.filter(case=case).count()
    solved_q = CTFSubmission.objects.filter(question__case=case, user=user, is_correct=True).count()
    total_o = CTFObjective.objects.filter(case=case).count()
    solved_o = CTFDiscoverySubmission.objects.filter(case=case, user=user, is_tp=True).count()
    total_count = total_q + total_o
    solved_count = solved_q + solved_o

    q_score = (
        CTFSubmission.objects.filter(question__case=case, user=user, is_correct=True).aggregate(
            total=Sum("awarded_points")
        )["total"]
        or 0
    )
    o_score = (
        CTFDiscoverySubmission.objects.filter(case=case, user=user, is_tp=True).aggregate(total=Sum("awarded_points"))[
            "total"
        ]
        or 0
    )
    q_max = CTFQuestion.objects.filter(case=case).aggregate(total=Sum("points"))["total"] or 0
    o_max = CTFObjective.objects.filter(case=case).aggregate(total=Sum("points"))["total"] or 0

    score = int(q_score + o_score)
    max_score = int(q_max + o_max)
    completion_pct = round((solved_count / total_count) * 100.0, 1) if total_count else 0.0
    completed = total_count > 0 and solved_count >= total_count
    event_type = "ctf.completed" if completed else "ctf.progress"

    payload = {
        "event_id": f"orochi-ctf-{case.pk}-{user.pk}-{submission_id or solved_count}",
        "event_type": event_type,
        "case_id": case.pk,
        "case_name": case.name,
        "external_ref": f"orochi:case:{case.pk}",
        "user_email": (getattr(user, "email", "") or "").strip().lower(),
        "username": getattr(user, "username", ""),
        "score": score,
        "max_score": max_score,
        "solved_count": solved_count,
        "total_count": total_count,
        "completion_pct": completion_pct,
        "completed": completed,
    }

    results: list[dict[str, Any]] = []
    for svc in webhooks:
        if not svc.url:
            continue
        try:
            verify_ssl = not svc.url.startswith(("http://", "https://localhost", "https://127.0.0.1"))
            res = deliver_webhook_payload(
                svc.url,
                payload,
                secret=svc.decrypted_key or "",
                event_type=event_type,
                verify_ssl=verify_ssl,
                max_attempts=1,
                backoff_base=0.0,
            )
            results.append(res)
        except Exception as exc:  # noqa: BLE001
            logger.warning("CTF progress webhook delivery failed for %s: %s", svc.url, exc)
    from django.db import close_old_connections

    close_old_connections()
    return results


__all__ = [
    "MAX_WRONG_ATTEMPTS_PER_MINUTE",
    "CategoryError",
    "DiscoverySubmissionResult",
    "ScenarioImportError",
    "SubmissionResult",
    "TooManyAttempts",
    "attack_progress",
    "broadcast_ctf_leaderboard",
    "categories_for_case",
    "category_for_case",
    "category_scores",
    "challenge_dumps",
    "can_manage",
    "compute_effective_points",
    "compute_first_blood_bonus",
    "create_category",
    "create_objective",
    "create_question",
    "delete_category",
    "export_scenario",
    "get_case_for_user",
    "get_ctf_case_for_user",
    "import_scenario",
    "leaderboard",
    "objectives_for_user",
    "promote_evidences_to_objectives",
    "published_challenges",
    "questions_for_user",
    "rename_category",
    "reset_submissions",
    "set_objective_category",
    "solve_timeline",
    "start_challenge",
    "submit_answer",
    "submit_discovery",
    "unlock_hint",
    "unlock_objective_hint",
    "update_question",
    "update_settings",
    "user_discovery_metrics",
    "workspace_case_for_user",
    "get_user_model",
]

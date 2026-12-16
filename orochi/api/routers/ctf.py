"""CTF Mode API endpoints mounted under ``/api/cases/`` when ``ENABLE_CTF_APP`` is enabled."""

from django.db.models import Q
from ninja import Router, Status

from orochi.api.models import (
    CTFAnswerIn,
    CTFCategoryIn,
    CTFCategoryOut,
    CTFDiscoveryIn,
    CTFObjectiveCategoryIn,
    CTFObjectiveIn,
    CTFQuestionIn,
    CTFScenarioImportIn,
    CTFSettingsIn,
    ErrorsOut,
    SuccessResponse,
)
from orochi.api.permissions import ninja_test_required
from orochi.api.security import dual_auth
from orochi.ctf import services as ctf
from orochi.ctf.matcher import criteria_regex_error
from orochi.ctf.models import (
    CTFCategory,
    CTFHint,
    CTFObjective,
    CTFObjectiveHint,
    CTFQuestion,
)
from orochi.website.models import Case, Evidence

router = Router()


def _get_case_for_user(case_id: int, user):
    if user.is_superuser:
        return Case.objects.filter(pk=case_id).first()
    return Case.objects.filter(pk=case_id).filter(Q(user=user) | Q(collaborators=user)).distinct().first()


def _managed_case(case_id: int, user):
    """Return ``(case, None)`` for the instructor of the exercise, else ``(None, error response)``."""
    case = ctf.get_ctf_case_for_user(case_id, user)
    if not case:
        return None, Status(404, {"errors": "Case not found"})
    if not ctf.can_manage(case, user):
        return None, Status(403, {"errors": "Only the case owner or superuser can manage the CTF taxonomy"})
    return case, None


@router.get(
    "/{int:case_id}/ctf/questions",
    auth=dual_auth,
    response={200: list[dict], 404: ErrorsOut},
    url_name="ctf_list_questions",
)
def ctf_list_questions(request, case_id: int):
    """List CTF challenge questions, hints (with unlock status), and user solve state for a Case (#1542)."""
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    return Status(
        200,
        [{k: v for k, v in q.items() if k != "awarded_points"} for q in ctf.questions_for_user(case, request.user)],
    )


@router.post(
    "/{int:case_id}/ctf/questions",
    auth=dual_auth,
    response={201: dict, 403: ErrorsOut, 404: ErrorsOut},
    url_name="ctf_create_question",
)
@ninja_test_required("is_not_readonly")
def ctf_create_question(request, case_id: int, payload: CTFQuestionIn):
    """Create a CTF challenge question (with optional hints) for a Case (#1542).

    Only the SHA-256 of the normalized answer is stored.
    """
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    if not ctf.can_manage(case, request.user):
        return Status(403, {"errors": "Only the case owner or superuser can create CTF questions"})

    question = ctf.create_question(
        case,
        question_text=payload.question_text,
        answer=payload.answer,
        points=payload.points,
        order=payload.order,
        hints=[(h.hint_text, h.cost) for h in payload.hints],
    )
    return Status(
        201,
        {
            "id": question.pk,
            "order": question.order,
            "question_text": question.question_text,
            "points": question.points,
            "hints": [{"id": h.pk, "cost": h.cost, "hint_text": h.hint_text} for h in question.hints.all()],
        },
    )


@router.delete(
    "/{int:case_id}/ctf/questions/{int:question_id}",
    auth=dual_auth,
    response={200: SuccessResponse, 403: ErrorsOut, 404: ErrorsOut},
    url_name="ctf_delete_question",
)
@ninja_test_required("is_not_readonly")
def ctf_delete_question(request, case_id: int, question_id: int):
    """Delete a CTF question with its hints and submissions (#1542)."""
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    if not ctf.can_manage(case, request.user):
        return Status(403, {"errors": "Only the case owner or superuser can delete CTF questions"})
    deleted, _ = CTFQuestion.objects.filter(case=case, pk=question_id).delete()
    if not deleted:
        return Status(404, {"errors": "CTF question not found"})
    return Status(200, {"message": "CTF question deleted"})


@router.post(
    "/{int:case_id}/ctf/questions/{int:question_id}/submit",
    auth=dual_auth,
    response={200: dict, 404: ErrorsOut, 429: ErrorsOut},
    url_name="ctf_submit_answer",
)
def ctf_submit_answer(request, case_id: int, question_id: int, payload: CTFAnswerIn):
    """Submit an answer to a CTF question and compute score net of unlocked hint costs (#1542)."""
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    question = CTFQuestion.objects.filter(case=case, pk=question_id).first()
    if not question:
        return Status(404, {"errors": "CTF question not found"})

    try:
        result = ctf.submit_answer(question, request.user, payload.answer)
    except ctf.TooManyAttempts as exc:
        return Status(429, {"errors": str(exc)})

    body = {
        "is_correct": result.is_correct,
        "already_solved": result.already_solved,
        "awarded_points": result.awarded_points,
    }
    if result.submission_id is not None:
        body["submission_id"] = result.submission_id
    return Status(200, body)


@router.post(
    "/{int:case_id}/ctf/hints/{int:hint_id}/unlock",
    auth=dual_auth,
    response={200: dict, 404: ErrorsOut},
    url_name="ctf_unlock_hint",
)
def ctf_unlock_hint(request, case_id: int, hint_id: int):
    """Unlock a CTF hint for the requesting user (#1542).

    The hint cost is subtracted from the points awarded when the question is solved afterwards.
    """
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    hint = CTFHint.objects.filter(question__case=case, pk=hint_id).first()
    if not hint:
        return Status(404, {"errors": "Hint not found"})
    ctf.unlock_hint(hint, request.user)
    return Status(200, {"id": hint.pk, "cost": hint.cost, "hint_text": hint.hint_text, "unlocked": True})


@router.post(
    "/{int:case_id}/ctf/objective-hints/{int:hint_id}/unlock",
    auth=dual_auth,
    response={200: dict, 404: ErrorsOut},
    url_name="ctf_unlock_objective_hint",
)
def ctf_unlock_objective_hint(request, case_id: int, hint_id: int):
    """Unlock a discovery objective hint; its cost is subtracted when the objective is discovered afterwards."""
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    hint = CTFObjectiveHint.objects.filter(objective__case=case, pk=hint_id).first()
    if not hint:
        return Status(404, {"errors": "Hint not found"})
    ctf.unlock_objective_hint(hint, request.user)
    return Status(200, {"id": hint.pk, "cost": hint.cost, "hint_text": hint.hint_text, "unlocked": True})


@router.get(
    "/{int:case_id}/ctf/attack-progress",
    auth=dual_auth,
    response={200: dict, 404: ErrorsOut},
    url_name="ctf_attack_progress",
)
def ctf_attack_progress(request, case_id: int):
    """ATT&CK coverage of the challenge objectives (participants only see the techniques they attributed)."""
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    if case.ctf_mode == Case.CTF_MODE_COMPETITION and not ctf.can_manage(case, request.user):
        return Status(200, {"blind": True})
    return Status(200, ctf.attack_progress(case, request.user))


@router.get(
    "/ctf/challenges",
    auth=dual_auth,
    response={200: list[dict]},
    url_name="ctf_list_challenges",
)
def ctf_list_challenges(request):
    """Published CTF challenges, with the requesting user's private case id when already started."""
    started = dict(
        Case.objects.filter(user=request.user, ctf_template__isnull=False).values_list("ctf_template_id", "pk")
    )
    return Status(
        200,
        [
            {
                "id": c.pk,
                "name": c.name,
                "description": c.description or "",
                "owner": c.user.username,
                "mode": c.ctf_mode,
                "private_case_id": started.get(c.pk),
            }
            for c in ctf.published_challenges().order_by("-created_at")
        ],
    )


@router.post(
    "/ctf/challenges/{int:case_id}/start",
    auth=dual_auth,
    response={201: dict, 403: ErrorsOut, 404: ErrorsOut},
    url_name="ctf_start_challenge",
)
def ctf_start_challenge(request, case_id: int):
    """Start a published challenge: create (or return) the user's private CTF case and grant dump access."""
    challenge = ctf.published_challenges().filter(pk=case_id).first() or _get_case_for_user(case_id, request.user)
    if challenge is None or not challenge.is_ctf or challenge.ctf_template_id:
        return Status(404, {"errors": "Challenge not found"})
    try:
        private_case = ctf.start_challenge(challenge, request.user)
    except PermissionError as exc:
        return Status(403, {"errors": str(exc)})
    return Status(201, {"case_id": private_case.pk, "name": private_case.name, "challenge_id": challenge.pk})


@router.get(
    "/{int:case_id}/ctf/leaderboard",
    auth=dual_auth,
    response={200: list[dict], 404: ErrorsOut},
    url_name="ctf_leaderboard",
)
def ctf_leaderboard(request, case_id: int):
    """Compute CTF leaderboard for a Case ordered by total score descending and earliest solve time (#1542)."""
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    if case.ctf_mode == Case.CTF_MODE_COMPETITION and not ctf.can_manage(case, request.user):
        return Status(200, [])
    return Status(200, [{**row, "last_solve_at": row["last_solve_at"].isoformat()} for row in ctf.leaderboard(case)])


@router.get(
    "/{int:case_id}/ctf/objectives",
    auth=dual_auth,
    response={200: list[dict], 404: ErrorsOut},
    url_name="ctf_list_objectives",
)
def ctf_list_objectives(request, case_id: int):
    """List forensic discovery ground-truth objectives for a Case (criteria hidden from non-managers)."""
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    return Status(200, ctf.objectives_for_user(case, request.user))


@router.post(
    "/{int:case_id}/ctf/objectives",
    auth=dual_auth,
    response={201: dict, 400: ErrorsOut, 403: ErrorsOut, 404: ErrorsOut},
    url_name="ctf_create_objective",
)
@ninja_test_required("is_not_readonly")
def ctf_create_objective(request, case_id: int, payload: CTFObjectiveIn):
    """Create a ground-truth forensic discovery objective for a Case."""
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    if not ctf.can_manage(case, request.user):
        return Status(403, {"errors": "Only the case owner or superuser can create CTF objectives"})
    valid_types = {c[0] for c in CTFObjective.ENTITY_TYPE_CHOICES}
    if payload.entity_type not in valid_types:
        return Status(400, {"errors": f"Invalid entity_type '{payload.entity_type}'"})
    if regex_error := criteria_regex_error(payload.criteria):
        return Status(400, {"errors": regex_error})
    try:
        category = ctf.category_for_case(case, payload.category_id)
    except ctf.CategoryError as exc:
        return Status(400, {"errors": str(exc)})
    obj = ctf.create_objective(
        case,
        title=payload.title,
        description=payload.description,
        entity_type=payload.entity_type,
        criteria=payload.criteria,
        points=payload.points,
        required_mitre=payload.required_mitre,
        mitre_bonus=payload.mitre_bonus,
        order=payload.order,
        hints=[(h.hint_text, h.cost) for h in payload.hints],
        category=category,
    )
    return Status(
        201,
        {
            "hints": [{"id": h.pk, "cost": h.cost, "hint_text": h.hint_text} for h in obj.hints.all()],
            "id": obj.pk,
            "order": obj.order,
            "title": obj.title,
            "entity_type": obj.entity_type,
            "category": {"id": category.pk, "name": category.name} if category else None,
            "criteria": obj.criteria,
            "points": obj.points,
            "required_mitre": obj.required_mitre,
            "mitre_bonus": obj.mitre_bonus,
        },
    )


@router.delete(
    "/{int:case_id}/ctf/objectives/{int:objective_id}",
    auth=dual_auth,
    response={200: SuccessResponse, 403: ErrorsOut, 404: ErrorsOut},
    url_name="ctf_delete_objective",
)
@ninja_test_required("is_not_readonly")
def ctf_delete_objective(request, case_id: int, objective_id: int):
    """Delete a CTF discovery objective."""
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    if not ctf.can_manage(case, request.user):
        return Status(403, {"errors": "Only the case owner or superuser can delete CTF objectives"})
    deleted, _ = CTFObjective.objects.filter(case=case, pk=objective_id).delete()
    if not deleted:
        return Status(404, {"errors": "CTF objective not found"})
    return Status(200, {"message": "CTF objective deleted"})


@router.patch(
    "/{int:case_id}/ctf/objectives/{int:objective_id}",
    auth=dual_auth,
    response={200: dict, 400: ErrorsOut, 403: ErrorsOut, 404: ErrorsOut},
    url_name="ctf_set_objective_category",
)
@ninja_test_required("is_not_readonly")
def ctf_set_objective_category(request, case_id: int, objective_id: int, payload: CTFObjectiveCategoryIn):
    """Assign an objective to a category of its exercise, or remove it with ``null``. Points do not change."""
    case, error = _managed_case(case_id, request.user)
    if error:
        return error
    objective = CTFObjective.objects.filter(case=case, pk=objective_id).first()
    if not objective:
        return Status(404, {"errors": "CTF objective not found"})
    try:
        ctf.set_objective_category(objective, payload.category_id)
    except ctf.CategoryError as exc:
        return Status(400, {"errors": str(exc)})
    category = objective.category
    return Status(
        200,
        {
            "id": objective.pk,
            "title": objective.title,
            "category": {"id": category.pk, "name": category.name} if category else None,
        },
    )


@router.get(
    "/{int:case_id}/ctf/categories",
    auth=dual_auth,
    response={200: list[CTFCategoryOut], 404: ErrorsOut},
    url_name="ctf_list_categories",
)
def ctf_list_categories(request, case_id: int):
    """Categories the instructor defined for this exercise."""
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    return Status(200, ctf.categories_for_case(case))


@router.post(
    "/{int:case_id}/ctf/categories",
    auth=dual_auth,
    response={201: CTFCategoryOut, 400: ErrorsOut, 403: ErrorsOut, 404: ErrorsOut},
    url_name="ctf_create_category",
)
@ninja_test_required("is_not_readonly")
def ctf_create_category(request, case_id: int, payload: CTFCategoryIn):
    """Add a category to the taxonomy of the exercise."""
    case, error = _managed_case(case_id, request.user)
    if error:
        return error
    try:
        category = ctf.create_category(case, payload.name)
    except ctf.CategoryError as exc:
        return Status(400, {"errors": str(exc)})
    return Status(201, {"id": category.pk, "name": category.name})


@router.patch(
    "/{int:case_id}/ctf/categories/{int:category_id}",
    auth=dual_auth,
    response={200: CTFCategoryOut, 400: ErrorsOut, 403: ErrorsOut, 404: ErrorsOut},
    url_name="ctf_rename_category",
)
@ninja_test_required("is_not_readonly")
def ctf_rename_category(request, case_id: int, category_id: int, payload: CTFCategoryIn):
    """Rename a category of the exercise."""
    case, error = _managed_case(case_id, request.user)
    if error:
        return error
    category = CTFCategory.objects.filter(case=case, pk=category_id).first()
    if not category:
        return Status(404, {"errors": "CTF category not found"})
    try:
        ctf.rename_category(category, payload.name)
    except ctf.CategoryError as exc:
        return Status(400, {"errors": str(exc)})
    return Status(200, {"id": category.pk, "name": category.name, "objectives_count": category.objectives.count()})


@router.delete(
    "/{int:case_id}/ctf/categories/{int:category_id}",
    auth=dual_auth,
    response={200: SuccessResponse, 403: ErrorsOut, 404: ErrorsOut},
    url_name="ctf_delete_category",
)
@ninja_test_required("is_not_readonly")
def ctf_delete_category(request, case_id: int, category_id: int):
    """Delete a category. Its objectives and the points earned on them stay, without a category."""
    case, error = _managed_case(case_id, request.user)
    if error:
        return error
    category = CTFCategory.objects.filter(case=case, pk=category_id).first()
    if not category:
        return Status(404, {"errors": "CTF category not found"})
    ctf.delete_category(category)
    return Status(200, {"message": "CTF category deleted"})


@router.post(
    "/{int:case_id}/ctf/objectives/from-evidences",
    auth=dual_auth,
    response={201: dict, 403: ErrorsOut, 404: ErrorsOut},
    url_name="ctf_promote_evidences",
)
@ninja_test_required("is_not_readonly")
def ctf_promote_evidences(request, case_id: int):
    """Golden Case authoring: auto-generate ground-truth CTF objectives from Case Evidences."""
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    if not ctf.can_manage(case, request.user):
        return Status(403, {"errors": "Only the case owner or superuser can promote Golden Case evidences"})
    created = ctf.promote_evidences_to_objectives(case)
    return Status(
        201,
        {
            "created_count": len(created),
            "objectives": [
                {
                    "id": o.pk,
                    "title": o.title,
                    "entity_type": o.entity_type,
                    "criteria": o.criteria,
                    "required_mitre": o.required_mitre,
                }
                for o in created
            ],
        },
    )


@router.post(
    "/{int:case_id}/ctf/discoveries/submit",
    auth=dual_auth,
    response={200: dict, 400: ErrorsOut, 404: ErrorsOut},
    url_name="ctf_submit_discovery",
)
def ctf_submit_discovery(request, case_id: int, payload: CTFDiscoveryIn):
    """Submit a Volatility plugin row or Case Evidence for canonical ground-truth evaluation."""
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})

    evidence = None
    plugin = payload.plugin
    result_row = payload.result_row
    extracted_file = payload.extracted_file
    submitted_mitre = payload.submitted_mitre

    if payload.evidence_id is not None:
        workspace = ctf.workspace_case_for_user(case, request.user)
        evidence = Evidence.objects.filter(case=workspace, pk=payload.evidence_id).first() if workspace else None
        if not evidence:
            return Status(404, {"errors": "Evidence not found in this case"})
        plugin = evidence.plugin or plugin
        extracted_file = evidence.extracted_file or extracted_file
        if isinstance(evidence.result_row, dict):
            result_row = evidence.result_row

    if not result_row and not extracted_file:
        return Status(400, {"errors": "Either result_row, extracted_file, or a valid evidence_id is required"})

    res = ctf.submit_discovery(
        case,
        request.user,
        plugin=plugin,
        result_row=result_row,
        extracted_file=extracted_file,
        submitted_mitre=submitted_mitre,
        evidence=evidence,
    )
    if res.blind:
        return Status(200, {"recorded": True, "blind": True, "submission_id": res.submission_id})
    return Status(
        200,
        {
            "is_tp": res.is_tp,
            "is_fp": res.is_fp,
            "is_duplicate": res.is_duplicate,
            "is_first_blood": res.is_first_blood,
            "mitre_matched": res.mitre_matched,
            "awarded_points": res.awarded_points,
            "objective_id": res.objective_id,
            "objective_title": res.objective_title,
            "submission_id": res.submission_id,
        },
    )


@router.get(
    "/{int:case_id}/ctf/metrics",
    auth=dual_auth,
    response={200: dict, 404: ErrorsOut},
    url_name="ctf_metrics",
)
def ctf_metrics(request, case_id: int):
    """Return IR quality metrics (TP, FP, FN, Precision, Recall, F1) and score by category for the requesting user."""
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    if case.ctf_mode == Case.CTF_MODE_COMPETITION and not ctf.can_manage(case, request.user):
        return Status(200, {"blind": True})
    return Status(200, ctf.user_discovery_metrics(case, request.user))


@router.patch(
    "/{int:case_id}/ctf/settings",
    auth=dual_auth,
    response={200: dict, 400: ErrorsOut, 403: ErrorsOut, 404: ErrorsOut},
    url_name="ctf_update_settings",
)
@ninja_test_required("is_not_readonly")
def ctf_update_settings(request, case_id: int, payload: CTFSettingsIn):
    """Update CTF grading settings (mode, FP penalty, First Blood bonus %, dynamic scoring)."""
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    if not ctf.can_manage(case, request.user):
        return Status(403, {"errors": "Only the case owner or superuser can update CTF settings"})
    try:
        ctf.update_settings(
            case,
            ctf_mode=payload.ctf_mode,
            ctf_fp_penalty=payload.ctf_fp_penalty,
            ctf_first_blood_bonus=payload.ctf_first_blood_bonus,
            ctf_dynamic_scoring=payload.ctf_dynamic_scoring,
            ctf_published=payload.ctf_published,
        )
    except ValueError as exc:
        return Status(400, {"errors": str(exc)})
    return Status(
        200,
        {
            "ctf_mode": case.ctf_mode,
            "ctf_fp_penalty": case.ctf_fp_penalty,
            "ctf_first_blood_bonus": case.ctf_first_blood_bonus,
            "ctf_dynamic_scoring": case.ctf_dynamic_scoring,
            "ctf_published": case.ctf_published,
        },
    )


@router.get(
    "/{int:case_id}/ctf/scenario/export",
    auth=dual_auth,
    response={200: dict, 403: ErrorsOut, 404: ErrorsOut},
    url_name="ctf_export_scenario",
)
def ctf_export_scenario(request, case_id: int, format: str = "yaml"):
    """Export CTF scenario (settings, objectives, questions) as YAML or JSON."""
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    if not ctf.can_manage(case, request.user):
        return Status(403, {"errors": "Only the case owner or superuser can export CTF scenarios"})
    fmt = format.lower() if format.lower() in ("yaml", "json") else "yaml"
    return Status(200, {"format": fmt, "content": ctf.export_scenario(case, fmt=fmt)})


@router.post(
    "/{int:case_id}/ctf/scenario/import",
    auth=dual_auth,
    response={201: dict, 400: ErrorsOut, 403: ErrorsOut, 404: ErrorsOut},
    url_name="ctf_import_scenario",
)
@ninja_test_required("is_not_readonly")
def ctf_import_scenario(request, case_id: int, payload: CTFScenarioImportIn):
    """Import a YAML or JSON CTF scenario into a Case."""
    case = ctf.get_ctf_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    if not ctf.can_manage(case, request.user):
        return Status(403, {"errors": "Only the case owner or superuser can import CTF scenarios"})
    try:
        summary = ctf.import_scenario(case, payload.payload, replace_existing=payload.replace_existing)
    except ctf.ScenarioImportError as exc:
        return Status(400, {"errors": str(exc)})
    return Status(201, summary)

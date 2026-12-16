import logging

from django.contrib.auth import get_user_model
from django.http import HttpResponse, JsonResponse
from ninja import File, Router, Status, UploadedFile

from orochi.api.models import (
    CaseFullSchema,
    CaseGraphEdgeOut,
    CaseGraphNodeOut,
    CaseGraphOut,
    CaseNoteIn,
    CaseNoteOut,
    CaseNoteUpdateIn,
    CaseSchema,
    CaseTimelineEventIn,
    CaseTimelineItemOut,
    CaseUpdateSchema,
    ErrorsOut,
    SuccessResponse,
)
from orochi.api.permissions import ninja_test_required
from orochi.api.security import dual_auth
from orochi.website.case_reporting import (
    export_case_to_html,
    export_case_to_markdown,
    export_case_to_pdf,
    export_case_to_stix,
)
from orochi.website.models import (
    Case,
    CaseNote,
    Evidence,
    ForensicEdge,
    ForensicNode,
    TimelineEvent,
)
from orochi.website.tasks import build_case_forensic_graph

logger = logging.getLogger(__name__)
router = Router()


def _get_case_for_user(case_id: int, user):
    """Retrieve case if accessible by the requesting user."""
    return Case.objects.visible_to(user, all_for_superuser=True).filter(pk=case_id).first()


@router.get("/", auth=dual_auth, response=list[CaseFullSchema])
def list_cases(request, limit: int | None = None, offset: int = 0):
    """
    Summary:
    Retrieve a list of cases accessible to the user (supports optional ``limit`` and ``offset`` pagination).
    """
    qs = Case.objects.visible_to(request.user, all_for_superuser=True).order_by("name")
    if limit is not None:
        safe_offset = max(0, int(offset or 0))
        safe_limit = max(1, min(int(limit), 500))
        return qs[safe_offset : safe_offset + safe_limit]
    return qs


@router.post(
    "/",
    response={201: CaseFullSchema, 200: CaseFullSchema, 400: ErrorsOut},
    auth=dual_auth,
    url_name="case_create",
)
@ninja_test_required("is_not_readonly")
def create_case(request, case_in: CaseSchema):
    """
    Summary:
    Create a new case or return existing case with the provided name for current user.
    """
    name = case_in.name.strip() if case_in.name else ""
    if not name:
        return Status(400, {"errors": "Case name cannot be empty"})
    try:
        defaults = {}
        if case_in.description is not None:
            defaults["description"] = case_in.description
        case, created = Case.objects.get_or_create(name=name, user=request.user, defaults=defaults)
        return Status(201 if created else 200, case)
    except Exception as excp:
        return Status(400, {"errors": str(excp)})


@router.patch(
    "/{int:case_id}",
    auth=dual_auth,
    response={200: CaseFullSchema, 400: ErrorsOut, 404: ErrorsOut},
)
@ninja_test_required("is_not_readonly")
def update_case(request, case_id: int, case_in: CaseUpdateSchema):
    """
    Summary:
    Update case attributes (status, collaborators, name, description, is_ctf).
    """
    try:
        case = _get_case_for_user(case_id, request.user)
        if not case:
            return Status(404, {"errors": "Case not found"})

        if case_in.name is not None:
            if name := case_in.name.strip():
                case.name = name
            else:
                return Status(400, {"errors": "Case name cannot be empty"})
        if case_in.description is not None:
            case.description = case_in.description
        if case_in.status is not None:
            valid_statuses = [choice[0] for choice in Case.STATUS_CHOICES]
            if case_in.status not in valid_statuses:
                return Status(400, {"errors": f"Invalid status. Must be one of {valid_statuses}"})
            case.status = case_in.status
        if case_in.is_ctf is not None:
            case.is_ctf = case_in.is_ctf
        if case_in.tlp is not None:
            case.tlp = case_in.tlp
        if case_in.pap is not None:
            case.pap = case_in.pap

        case.save()

        if case_in.collaborators is not None:
            User = get_user_model()
            users = User.objects.filter(pk__in=case_in.collaborators).exclude(pk=case.user.pk)
            case.collaborators.set(users)

        if case_in.share_dumps:
            from orochi.website.views.cases import share_case_dumps_with_collaborators

            share_case_dumps_with_collaborators(case, request.user)

        return Status(200, case)
    except Exception as excp:
        return Status(400, {"errors": str(excp)})


@router.delete(
    "/{int:case_id}",
    auth=dual_auth,
    response={200: SuccessResponse, 400: ErrorsOut, 404: ErrorsOut},
)
@ninja_test_required("is_not_readonly")
def delete_case(request, case_id: int):
    """
    Summary:
    Delete a case by ID if authorized.
    """
    try:
        if request.user.is_superuser:
            case = Case.objects.filter(pk=case_id).first()
        else:
            case = Case.objects.filter(pk=case_id, user=request.user).first()
        if not case:
            return Status(404, {"errors": "Case not found"})
        case.delete()
        return Status(200, {"message": "Case deleted successfully"})
    except Exception as excp:
        return Status(400, {"errors": str(excp)})


###################################################
# Feature 2: Forensic Graph & Timeline
###################################################
@router.get(
    "/{int:case_id}/graph/",
    auth=dual_auth,
    response={200: CaseGraphOut, 404: ErrorsOut},
)
def get_case_graph(
    request,
    case_id: int,
    min_score: int = 0,
    include_benign: bool = True,
):
    """
    Summary:
    Retrieve the multi-host forensic entity graph (processes, network connections, memory injections).
    """
    case = _get_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})

    nodes = ForensicNode.objects.filter(case=case)
    if not include_benign:
        nodes = nodes.filter(is_malicious=True)

    edges = ForensicEdge.objects.filter(case=case, source__in=nodes, target__in=nodes)

    return Status(
        200,
        {
            "nodes": [
                CaseGraphNodeOut(
                    id=n.canonical_id,
                    label=n.label,
                    type=n.node_type,
                    attributes=n.attributes or {},
                    first_seen=n.first_seen,
                    is_malicious=n.is_malicious,
                )
                for n in nodes
            ],
            "edges": [
                CaseGraphEdgeOut(
                    source=e.source.canonical_id,
                    target=e.target.canonical_id,
                    type=e.edge_type,
                    timestamp=e.timestamp,
                    metadata=e.metadata or {},
                )
                for e in edges
            ],
        },
    )


@router.post(
    "/{int:case_id}/graph/build",
    auth=dual_auth,
    response={200: CaseGraphOut, 404: ErrorsOut, 400: ErrorsOut},
)
@ninja_test_required("is_not_readonly")
def build_case_graph(request, case_id: int):
    """
    Summary:
    Extract and build multi-host forensic graph nodes and edges from all dumps in this case.
    """
    case = _get_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})

    try:
        if hasattr(build_case_forensic_graph, "call"):
            build_case_forensic_graph.call(case_pk=case.pk)
        elif hasattr(build_case_forensic_graph, "func"):
            build_case_forensic_graph.func(case_pk=case.pk)
        else:
            build_case_forensic_graph(case_pk=case.pk)
        return get_case_graph(request, case_id=case.pk, include_benign=True)
    except Exception as excp:
        return Status(400, {"errors": f"Failed to build forensic graph: {excp}"})


@router.get(
    "/{int:case_id}/timeline/",
    auth=dual_auth,
    response={200: list[CaseTimelineItemOut], 404: ErrorsOut},
)
def get_case_timeline(request, case_id: int):
    """
    Summary:
    Retrieve unified temporal forensic timeline across all dumps, evidence, findings, and graph events.
    """
    case = _get_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})

    items = []

    # 1. TimelineEvent records (distinguish analyst activity vs manual forensic entries)
    from orochi.website.defaults import ACTIVITY_EVENT_TYPES as activity_types

    for te in TimelineEvent.objects.filter(case=case).select_related("source_evidence", "source_evidence__dump"):
        kind = "activity" if te.event_type in activity_types else "manual"
        items.append(
            CaseTimelineItemOut(
                id=te.pk,
                timestamp=te.timestamp,
                event_type=te.event_type,
                description=te.description,
                source_dump=te.source_evidence.dump.name if (te.source_evidence and te.source_evidence.dump) else None,
                source_plugin=te.source_evidence.plugin if te.source_evidence else None,
                source_evidence_id=te.source_evidence.pk if te.source_evidence else None,
                metadata={"timeline_kind": kind},
            )
        )

    # 2. Forensic Nodes with first_seen
    for node in ForensicNode.objects.filter(case=case, first_seen__isnull=False).select_related("dump"):
        attrs = dict(node.attributes or {})
        attrs["timeline_kind"] = "artefact"
        items.append(
            CaseTimelineItemOut(
                timestamp=node.first_seen,
                event_type=f"Artifact First Seen ({node.node_type})",
                description=f"{node.label} observed in dump {node.dump.name if node.dump else 'unknown'}",
                source_dump=node.dump.name if node.dump else None,
                metadata=attrs,
            )
        )

    # 3. Forensic Edges with timestamp
    for edge in ForensicEdge.objects.filter(case=case, timestamp__isnull=False).select_related("source", "target"):
        meta = dict(edge.metadata or {})
        meta["timeline_kind"] = "artefact"
        items.append(
            CaseTimelineItemOut(
                timestamp=edge.timestamp,
                event_type=f"Graph Relation ({edge.edge_type})",
                description=f"{edge.source.label} -> {edge.edge_type} -> {edge.target.label}",
                metadata=meta,
            )
        )

    items.sort(key=lambda x: x.timestamp)
    return Status(200, items)


@router.post(
    "/{int:case_id}/timeline/",
    auth=dual_auth,
    response={201: CaseTimelineItemOut, 400: ErrorsOut, 404: ErrorsOut},
)
@ninja_test_required("is_not_readonly")
def create_case_timeline_event(request, case_id: int, payload: CaseTimelineEventIn):
    """Create a manual forensic timeline event on a case (Issue #1538)."""
    case = _get_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    if not (payload.description or "").strip():
        return Status(400, {"errors": "Description is required"})

    te = TimelineEvent.objects.create(
        case=case,
        created_by=request.user,
        timestamp=payload.timestamp,
        event_type=(payload.event_type or "Manual Entry").strip(),
        description=payload.description.strip(),
    )
    return Status(
        201,
        CaseTimelineItemOut(
            id=te.pk,
            timestamp=te.timestamp,
            event_type=te.event_type,
            description=te.description,
            metadata={"timeline_kind": "manual"},
        ),
    )


@router.delete(
    "/{int:case_id}/timeline/{int:event_id}/",
    auth=dual_auth,
    response={200: SuccessResponse, 404: ErrorsOut},
)
@ninja_test_required("is_not_readonly")
def delete_case_timeline_event(request, case_id: int, event_id: int):
    """Delete a manual timeline event from a case (Issue #1538); activity events are custody records and stay."""
    from orochi.website.defaults import ACTIVITY_EVENT_TYPES

    case = _get_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    deleted, _ = (
        TimelineEvent.objects.filter(case=case, pk=event_id).exclude(event_type__in=ACTIVITY_EVENT_TYPES).delete()
    )
    if not deleted:
        return Status(404, {"errors": "Timeline event not found"})
    return Status(200, {"message": "Timeline event deleted"})


###################################################
# Feature 4: Collaborative Case Notes & Reporting
###################################################
@router.get(
    "/{int:case_id}/notes/",
    auth=dual_auth,
    response={200: list[CaseNoteOut], 404: ErrorsOut},
)
def list_case_notes(request, case_id: int):
    """
    Summary:
    Retrieve all collaborative notes for a specific case.
    """
    case = _get_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})

    notes = CaseNote.objects.filter(case=case).select_related("author", "case").order_by("-created_at")
    return Status(200, list(notes))


@router.post(
    "/{int:case_id}/notes/",
    auth=dual_auth,
    response={201: CaseNoteOut, 400: ErrorsOut, 404: ErrorsOut},
)
@ninja_test_required("is_not_readonly")
def create_case_note(request, case_id: int, payload: CaseNoteIn):
    """
    Summary:
    Create a new collaborative note under the case.
    """
    case = _get_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})

    title = payload.title.strip() if payload.title else ""
    if not title:
        return Status(400, {"errors": "Note title cannot be empty"})

    note = CaseNote.objects.create(
        case=case,
        author=request.user,
        title=title,
        content=payload.content or "",
    )
    return Status(201, note)


@router.patch(
    "/{int:case_id}/notes/{int:note_id}",
    auth=dual_auth,
    response={200: CaseNoteOut, 400: ErrorsOut, 404: ErrorsOut},
)
@ninja_test_required("is_not_readonly")
def update_case_note(request, case_id: int, note_id: int, payload: CaseNoteUpdateIn):
    """
    Summary:
    Update an existing collaborative note.
    """
    case = _get_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})

    note = CaseNote.objects.filter(case=case, pk=note_id).first()
    if not note:
        return Status(404, {"errors": "Note not found"})

    # Only author, case owner or superuser can edit
    if not (request.user.is_superuser or note.author == request.user or case.user == request.user):
        return Status(400, {"errors": "Not authorized to edit this note"})

    if payload.title is not None:
        title = payload.title.strip()
        if not title:
            return Status(400, {"errors": "Note title cannot be empty"})
        note.title = title

    if payload.content is not None:
        note.content = payload.content

    note.save()
    return Status(200, note)


@router.delete(
    "/{int:case_id}/notes/{int:note_id}",
    auth=dual_auth,
    response={200: SuccessResponse, 400: ErrorsOut, 404: ErrorsOut},
)
@ninja_test_required("is_not_readonly")
def delete_case_note(request, case_id: int, note_id: int):
    """
    Summary:
    Delete a collaborative case note.
    """
    case = _get_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})

    note = CaseNote.objects.filter(case=case, pk=note_id).first()
    if not note:
        return Status(404, {"errors": "Note not found"})

    if not (request.user.is_superuser or note.author == request.user or case.user == request.user):
        return Status(400, {"errors": "Not authorized to delete this note"})

    note.delete()
    return Status(200, {"message": "Case note deleted successfully"})


@router.get(
    "/{int:case_id}/bundle",
    auth=dual_auth,
    url_name="case_export_bundle",
    response={200: None, 404: ErrorsOut, 409: ErrorsOut},
)
def export_case_bundle_api(request, case_id: int):
    """Export a portable, SHA-256-verified .orochi.zip Case Bundle (Issue #1539)."""
    from orochi.website.case_bundle import export_case_bundle

    case = _get_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})
    from orochi.website.integrity import DumpIntegrityError

    try:
        bundle_bytes = export_case_bundle(case, user=request.user)
    except DumpIntegrityError as exc:
        return Status(409, {"errors": exc.public_message})
    resp = HttpResponse(bundle_bytes, content_type="application/zip")
    resp["Content-Disposition"] = f'attachment; filename="case_{case.pk}.orochi.zip"'
    return resp


@router.post(
    "/import-bundle",
    auth=dual_auth,
    url_name="case_import_bundle",
    response={201: CaseFullSchema, 400: ErrorsOut, 403: ErrorsOut},
)
def import_case_bundle_api(request, bundle: UploadedFile = File(...), name: str | None = None):
    """Verify SHA-256 manifest and import a .orochi.zip Case Bundle (Issue #1539)."""
    from orochi.website.case_bundle import BundleIntegrityError, import_case_bundle
    from orochi.website.views.common import is_not_readonly

    if not is_not_readonly(request.user):
        return Status(403, {"errors": "Read-only users cannot import case bundles."})
    try:
        new_case = import_case_bundle(bundle.read(), request.user, name_override=name)
        return Status(201, new_case)
    except BundleIntegrityError as excp:
        return Status(400, {"errors": str(excp)})
    except Exception as excp:
        return Status(400, {"errors": f"Failed to import case bundle: {excp}"})


@router.get(
    "/{int:case_id}/export",
    auth=dual_auth,
)
def export_case_report(request, case_id: int, format: str = "markdown"):
    """
    Summary:
    Export comprehensive Case incident report in Markdown, HTML, PDF (WeasyPrint), or STIX 2.1 JSON.
    """
    case = _get_case_for_user(case_id, request.user)
    if not case:
        return HttpResponse(b'{"errors": "Case not found"}', status=404, content_type="application/json")

    fmt = format.lower().strip()
    if fmt in ("md", "markdown"):
        from orochi.website.integrity import DumpIntegrityError

        try:
            content = export_case_to_markdown(case, user=request.user)
        except DumpIntegrityError as exc:
            return JsonResponse({"errors": exc.public_message}, status=409)
        resp = HttpResponse(content, content_type="text/markdown; charset=utf-8")
        resp["Content-Disposition"] = f'attachment; filename="case_{case.pk}_report.md"'
        return resp
    elif fmt == "html":
        from orochi.website.integrity import DumpIntegrityError

        try:
            content = export_case_to_html(case, user=request.user)
        except DumpIntegrityError as exc:
            return JsonResponse({"errors": exc.public_message}, status=409)
        resp = HttpResponse(content, content_type="text/html; charset=utf-8")
        resp["Content-Disposition"] = f'attachment; filename="case_{case.pk}_report.html"'
        return resp
    elif fmt == "pdf":
        from orochi.website.integrity import DumpIntegrityError

        try:
            pdf_bytes = export_case_to_pdf(case, user=request.user)
            resp = HttpResponse(pdf_bytes, content_type="application/pdf")
            resp["Content-Disposition"] = f'attachment; filename="case_{case.pk}_report.pdf"'
            return resp
        except DumpIntegrityError as exc:
            return JsonResponse({"errors": exc.public_message}, status=409)
        except Exception:
            logger.exception("PDF export failed for case %s", case.pk)
            return JsonResponse({"errors": "PDF compilation failed, check the server logs for details."}, status=400)
    elif fmt in ("stix", "stix2"):
        from orochi.website.integrity import DumpIntegrityError

        try:
            stix_json = export_case_to_stix(case, user=request.user)
            resp = HttpResponse(stix_json, content_type="application/json; charset=utf-8")
            resp["Content-Disposition"] = f'attachment; filename="case_{case.pk}_stix2.json"'
            return resp
        except DumpIntegrityError as exc:
            return JsonResponse({"errors": exc.public_message}, status=409)
        except Exception:
            logger.exception("STIX export failed for case %s", case.pk)
            return JsonResponse({"errors": "STIX export failed, check the server logs for details."}, status=400)
    else:
        return HttpResponse(
            f'{{"errors": "Unsupported export format \'{format}\'. Use markdown, html, pdf, or stix."}}'.encode(),
            status=400,
            content_type="application/json",
        )


###################################################
# Feature 5: External Integrations (SIEM & TheHive)
###################################################
@router.post(
    "/{int:case_id}/siem/forward",
    auth=dual_auth,
    response={200: dict, 400: ErrorsOut, 404: ErrorsOut, 409: ErrorsOut, 502: ErrorsOut},
    url_name="case_siem_forward",
)
@ninja_test_required("is_not_readonly")
def case_siem_forward(request, case_id: int, provider: str | None = None):
    """
    Summary:
    Forward Case findings, timeline summary, and extracted IOCs to SIEM (Splunk HEC / Elastic / Sentinel) (#1568).
    """
    case = _get_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})

    from orochi.website.integrations import forward_case_to_siem
    from orochi.website.integrity import DumpIntegrityError

    try:
        res = forward_case_to_siem(case, provider=provider, user=request.user)
    except DumpIntegrityError as exc:
        return Status(409, {"errors": exc.public_message})
    except Exception as exc:
        return Status(400, {"errors": str(exc)})
    if not res["success"]:
        return Status(502, {"errors": f"SIEM returned HTTP {res['status_code']}"})
    return Status(200, res)


@router.post(
    "/{int:case_id}/export/thehive",
    auth=dual_auth,
    response={200: dict, 400: ErrorsOut, 404: ErrorsOut, 409: ErrorsOut},
    url_name="case_export_thehive",
)
@ninja_test_required("is_not_readonly")
def case_export_thehive(request, case_id: int, push: bool = True):
    """
    Summary:
    Export Case, Findings (as Tasks), and IOCs (as Observables) to TheHive v4/v5 (#1550).
    """
    case = _get_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})

    from orochi.website.integrations import export_case_to_thehive
    from orochi.website.integrity import DumpIntegrityError

    try:
        res = export_case_to_thehive(case, push=push, user=request.user)
        return Status(200, res)
    except DumpIntegrityError as exc:
        return Status(409, {"errors": exc.public_message})
    except Exception as exc:
        return Status(400, {"errors": str(exc)})


@router.post(
    "/{int:case_id}/cortex/analyze",
    auth=dual_auth,
    url_name="case_cortex_analyze",
    response={200: dict, 400: ErrorsOut, 403: ErrorsOut, 404: ErrorsOut, 409: ErrorsOut},
)
@ninja_test_required("is_not_readonly")
def case_cortex_analyze(
    request,
    case_id: int,
    evidence_id: int,
    analyzer_id: str,
):
    """Run a Cortex analyzer on an extracted file attached to a Case Evidence (Issue #1550).

    The Cortex URL and API key come only from the administrator's Cortex service: a caller-supplied URL would
    receive the stored key.
    """
    from orochi.website.integrations import run_cortex_analyzer
    from orochi.website.integrity import DumpIntegrityError

    case = _get_case_for_user(case_id, request.user)
    if not case:
        return Status(404, {"errors": "Case not found"})

    ev = Evidence.objects.filter(case=case, pk=evidence_id).select_related("dump").first()
    if not ev or not ev.dump:
        return Status(404, {"errors": "Evidence with linked dump not found in this case."})

    filepath = ev.extracted_file or (ev.result_row.get("down_path") if isinstance(ev.result_row, dict) else None)
    if not filepath:
        return Status(400, {"errors": "Selected evidence does not reference an extracted file."})

    try:
        res = run_cortex_analyzer(ev.dump, filepath, analyzer_id, user=request.user)
        return Status(200, res)
    except DumpIntegrityError as exc:
        return Status(409, {"errors": exc.public_message})
    except Exception as exc:
        return Status(400, {"errors": f"Cortex analysis failed: {exc}"})

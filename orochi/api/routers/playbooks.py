from django.http import HttpRequest
from ninja import Router, Schema, Status

from orochi.api.models import (
    ErrorsOut,
    PlaybookCreateIn,
    PlaybookLaunchOut,
    PlaybookOut,
    PlaybookRunStatusOut,
    PlaybookUpdateIn,
    SuccessResponse,
)
from orochi.api.security import dual_auth
from orochi.website.models import Dump
from orochi.website.playbooks import (
    create_custom_playbook,
    delete_custom_playbook,
    get_available_playbooks,
    get_playbook,
    get_playbook_run_status,
    set_user_playbook_auto_run,
    update_custom_playbook,
)
from orochi.website.tasks import run_playbook_task
from orochi.website.views import is_not_readonly
from orochi.website.views.common import user_can_see_dump

router = Router()


@router.get(
    "/",
    auth=dual_auth,
    url_name="list_playbooks",
    response=list[PlaybookOut],
)
def list_playbooks(request: HttpRequest, os: str | None = None):
    """
    List available incident response auto-triage playbooks, optionally filtered by OS.
    """
    playbooks = get_available_playbooks(os_type=os, user=request.user)
    return [PlaybookOut(**p) for p in playbooks]


@router.post(
    "/",
    auth=dual_auth,
    url_name="create_playbook",
    response={200: PlaybookOut, 400: ErrorsOut, 403: ErrorsOut},
)
def create_playbook_endpoint(request: HttpRequest, payload: PlaybookCreateIn):
    """
    Create a new custom IR Playbook selecting the list of plugins to execute.
    """
    if not is_not_readonly(request.user):
        return Status(403, {"errors": "Read-only users cannot create playbooks."})

    try:
        pb = create_custom_playbook(
            name=payload.name,
            operating_system=payload.operating_system,
            plugin_names=payload.plugin_names,
            user=request.user,
            description=payload.description,
            icon=payload.icon,
            color=payload.color,
            tags=payload.tags,
            auto_run_on_upload=payload.auto_run_on_upload,
            workflow=payload.workflow,
            visibility=payload.visibility,
        )
        return Status(200, PlaybookOut(**pb))
    except Exception as excp:
        return Status(400, {"errors": str(excp)})


class AutomationPackImportIn(Schema):
    pack: dict
    dry_run: bool = False


@router.get("/pack/export", auth=dual_auth, url_name="export_automation_pack")
def export_automation_pack_endpoint(request: HttpRequest, ids: str | None = None, include_rules: bool = True):
    """Download an ``orochi-automation-pack/v1``: visible custom playbooks (or the comma-separated ``ids``),
    the caller's watchlists and, for administrators, hunting rules and global suppressions (P4)."""
    from django.http import JsonResponse

    from orochi.website.automation_pack import export_pack

    playbook_ids = [i.strip() for i in ids.split(",") if i.strip()] if ids else None
    pack = export_pack(request.user, playbook_ids=playbook_ids, include_rules=include_rules)
    response = JsonResponse(pack, json_dumps_params={"indent": 2})
    response["Content-Disposition"] = 'attachment; filename="orochi-automation-pack.json"'
    return response


@router.post(
    "/pack/import",
    auth=dual_auth,
    url_name="import_automation_pack",
    response={200: dict, 400: ErrorsOut, 403: ErrorsOut},
)
def import_automation_pack_endpoint(request: HttpRequest, payload: AutomationPackImportIn):
    """Validate and import an automation pack; ``dry_run`` reports what would happen without saving (P4)."""
    from orochi.website.automation_pack import AutomationPackError, import_pack

    if not is_not_readonly(request.user):
        return Status(403, {"errors": "Read-only users cannot import automation packs."})
    try:
        return Status(200, import_pack(payload.pack, request.user, dry_run=payload.dry_run))
    except AutomationPackError as exc:
        return Status(400, {"errors": str(exc)})


class WorkflowValidateIn(Schema):
    operating_system: str
    workflow: dict


@router.get(
    "/runs/{int:run_id}",
    auth=dual_auth,
    url_name="workflow_run_api",
    response={200: dict, 403: ErrorsOut, 404: ErrorsOut},
)
def get_workflow_run_endpoint(request: HttpRequest, run_id: int):
    """State of one workflow run (U4): status, steps, per-node ``state`` (pending, waiting, done, yes, no, error,
    aborted) and the execution log; the same payload the run viewer polls."""
    from orochi.website.models import PlaybookRun
    from orochi.website.workflows import run_snapshot

    run = PlaybookRun.objects.select_related("dump").filter(pk=run_id).first()
    if run is None:
        return Status(404, {"errors": "Workflow run not found."})
    if not user_can_see_dump(request.user, run.dump):
        return Status(403, {"errors": "Permission denied."})
    return Status(
        200,
        {
            **run_snapshot(run),
            "playbook_id": run.playbook_id,
            "playbook_name": run.playbook_name,
            "dump_index": str(run.dump.index),
            "created_at": run.created_at.isoformat(),
        },
    )


@router.get("/workflow/blocks", auth=dual_auth, url_name="workflow_blocks")
def workflow_blocks_endpoint(request: HttpRequest):
    """Blocks, ports, operators and metrics available in workflow playbooks (audit B3)."""
    from orochi.website.workflows import BLOCKS, FILTER_OPERATORS, IF_METRICS, IF_OPERATORS

    return {
        "blocks": BLOCKS,
        "filter_operators": list(FILTER_OPERATORS),
        "if_metrics": list(IF_METRICS),
        "if_operators": list(IF_OPERATORS),
    }


@router.post("/workflow/validate", auth=dual_auth, url_name="workflow_validate")
def workflow_validate_endpoint(request: HttpRequest, payload: WorkflowValidateIn):
    """Errors that would prevent a workflow from being saved; an empty list means it is valid."""
    from orochi.website.workflows import validate_workflow

    os_map = {"windows": "Windows", "linux": "Linux", "mac": "Mac"}
    return {
        "errors": validate_workflow(
            payload.workflow, os_map.get(payload.operating_system.lower(), payload.operating_system)
        )
    }


@router.delete(
    "/{str:playbook_id}",
    auth=dual_auth,
    url_name="delete_playbook",
    response={200: SuccessResponse, 400: ErrorsOut, 403: ErrorsOut, 404: ErrorsOut},
)
def delete_playbook_endpoint(request: HttpRequest, playbook_id: str):
    """
    Delete a user-created custom playbook.
    """
    if not is_not_readonly(request.user):
        return Status(403, {"errors": "Read-only users cannot delete playbooks."})

    try:
        delete_custom_playbook(playbook_id, user=request.user)
        return Status(200, {"message": f"Playbook '{playbook_id}' deleted successfully."})
    except ValueError as excp:
        return Status(400, {"errors": str(excp)})
    except Exception as excp:
        return Status(400, {"errors": str(excp)})


@router.put(
    "/{str:playbook_id}",
    auth=dual_auth,
    url_name="update_playbook",
    response={200: PlaybookOut, 400: ErrorsOut, 403: ErrorsOut, 404: ErrorsOut},
)
def update_playbook_endpoint(request: HttpRequest, playbook_id: str, payload: PlaybookUpdateIn):
    """
    Update an existing user-created custom playbook.
    """
    if not is_not_readonly(request.user):
        return Status(403, {"errors": "Read-only users cannot edit playbooks."})

    try:
        pb = update_custom_playbook(
            playbook_id=playbook_id,
            name=payload.name,
            operating_system=payload.operating_system,
            plugin_names=payload.plugin_names,
            description=payload.description,
            icon=payload.icon,
            color=payload.color,
            tags=payload.tags,
            auto_run_on_upload=payload.auto_run_on_upload,
            user=request.user,
            workflow=payload.workflow,
            visibility=payload.visibility,
        )
        return Status(200, PlaybookOut(**pb))
    except ValueError as excp:
        return Status(400, {"errors": str(excp)})
    except Exception as excp:
        return Status(400, {"errors": str(excp)})


@router.get(
    "/{str:playbook_id}",
    auth=dual_auth,
    url_name="get_playbook",
    response={200: PlaybookOut, 404: ErrorsOut},
)
def get_playbook_endpoint(request: HttpRequest, playbook_id: str):
    """
    Retrieve definition of an auto-triage playbook by ID.
    """
    pb = get_playbook(playbook_id, user=request.user)
    if not pb:
        return Status(404, {"errors": f"Playbook '{playbook_id}' not found."})
    return Status(200, PlaybookOut(**pb))


@router.post(
    "/{str:playbook_id}/auto_run",
    auth=dual_auth,
    url_name="set_playbook_auto_run",
    response={200: PlaybookOut, 400: ErrorsOut, 403: ErrorsOut, 404: ErrorsOut},
)
def set_playbook_auto_run_endpoint(request: HttpRequest, playbook_id: str, auto_run: bool = True):
    """Toggle per-user auto-run on upload for any playbook (built-in or custom), mirroring UserPlugin.automatic."""
    if not is_not_readonly(request.user):
        return Status(403, {"errors": "Read-only users cannot configure auto-run playbooks."})
    try:
        pb = set_user_playbook_auto_run(request.user, playbook_id, auto_run=auto_run)
        return Status(200, PlaybookOut(**pb))
    except ValueError as excp:
        return Status(404, {"errors": str(excp)})


@router.get(
    "/{str:playbook_id}/status/{str:dump_index}",
    auth=dual_auth,
    url_name="playbook_run_status",
    response={200: PlaybookRunStatusOut, 403: ErrorsOut, 404: ErrorsOut},
)
def get_playbook_status_endpoint(request: HttpRequest, playbook_id: str, dump_index: str):
    """Return aggregated per-plugin status and row counts for a playbook on a dump (#1544)."""
    dump = Dump.objects.filter(index=dump_index).first()
    if not dump:
        return Status(404, {"errors": f"Dump '{dump_index}' not found."})
    if not user_can_see_dump(request.user, dump):
        return Status(403, {"errors": "Permission denied."})

    status_data = get_playbook_run_status(dump, playbook_id, user=request.user)
    if not status_data:
        return Status(404, {"errors": f"Playbook '{playbook_id}' not found."})
    return Status(200, PlaybookRunStatusOut(**status_data))


@router.post(
    "/{str:playbook_id}/launch/{str:dump_index}",
    auth=dual_auth,
    url_name="launch_playbook",
    response={200: PlaybookLaunchOut, 400: ErrorsOut, 403: ErrorsOut, 404: ErrorsOut},
)
def launch_playbook_endpoint(request: HttpRequest, playbook_id: str, dump_index: str, force: bool = False):
    """
    Launch execution of an incident response auto-triage playbook on a dump (Issue #1544).
    """
    try:
        if not is_not_readonly(request.user):
            return Status(403, {"errors": "ReadOnly users cannot launch playbooks."})

        dump = Dump.objects.filter(index=dump_index).first()
        if not dump:
            return Status(404, {"errors": f"Dump with index '{dump_index}' not found."})

        if not user_can_see_dump(request.user, dump):
            return Status(403, {"errors": "You do not have permission to run playbooks on this dump."})

        pb = get_playbook(playbook_id, user=request.user)
        if not pb:
            return Status(404, {"errors": f"Playbook '{playbook_id}' not found."})

        if pb["operating_system"].lower() != dump.operating_system.lower():
            return Status(
                400,
                {
                    "errors": f"Playbook '{pb['name']}' is designed for {pb['operating_system']}, but dump is {dump.operating_system}."
                },
            )

        # force=true re-runs plugins that already completed (their rows are archived first)
        task_res = run_playbook_task.enqueue(
            dump_pk=dump.pk,
            playbook_id=playbook_id,
            user_pk=request.user.pk,
            force=force,
        )

        return Status(
            200,
            PlaybookLaunchOut(
                dump_index=dump.index,
                dump_name=dump.name,
                playbook_id=playbook_id,
                playbook_name=pb["name"],
                task_id=str(task_res.id),
                message=f"Playbook '{pb['name']}' queued successfully for dump '{dump.name}'.",
            ),
        )
    except Exception as excp:
        return Status(400, {"errors": str(excp)})

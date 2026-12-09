import logging

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseBadRequest, HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods

from orochi.website.models import (
    Dump,
    Plugin,
)
from orochi.website.views.common import (
    forbidden_response,
    is_not_readonly,
    user_can_see_dump,
)

logger = logging.getLogger(__name__)


@login_required
@require_http_methods(["GET", "POST"])
def list_playbooks(request):
    """
    Dedicated section to list, create, edit, and manage incident response playbooks.
    Similar to Plugins (/users/<username>/plugins) and Symbols (/list_symbols).
    """

    from orochi.website.playbooks import (
        create_custom_playbook,
        delete_custom_playbook,
        get_available_playbooks,
        set_user_playbook_auto_run,
        update_custom_playbook,
    )

    if request.method == "POST":
        if not is_not_readonly(request.user):
            return HttpResponseForbidden("Read-only users cannot manage playbooks.")

        action = request.POST.get("action")
        if action == "create":
            name = request.POST.get("name", "").strip()
            operating_system = request.POST.get("operating_system", "Windows")
            selected_plugins = request.POST.getlist("plugins")
            description = request.POST.get("description", "").strip()
            icon = request.POST.get("icon", "fa-bolt").strip()
            color = request.POST.get("color", "indigo").strip()
            raw_tags = request.POST.get("tags", "")
            tags = [t.strip() for t in raw_tags.split(",") if t.strip()]

            if not name:
                messages.error(request, "Playbook name is required.")
            elif not selected_plugins:
                messages.error(request, "At least one plugin must be selected.")
            else:
                try:
                    pb = create_custom_playbook(
                        name=name,
                        operating_system=operating_system,
                        plugin_names=selected_plugins,
                        user=request.user,
                        description=description,
                        icon=icon,
                        color=color,
                        tags=tags,
                        visibility=request.POST.get("visibility") or None,
                    )
                    messages.success(request, f"Playbook '{pb['name']}' created successfully.")
                except Exception as e:
                    messages.error(request, str(e))

            return redirect("website:list_playbooks")

        elif action == "edit":
            playbook_id = request.POST.get("playbook_id")
            name = request.POST.get("name", "").strip()
            operating_system = request.POST.get("operating_system")
            selected_plugins = request.POST.getlist("plugins")
            description = request.POST.get("description", "").strip()
            icon = request.POST.get("icon", "fa-bolt").strip()
            color = request.POST.get("color", "indigo").strip()
            raw_tags = request.POST.get("tags", "")
            tags = [t.strip() for t in raw_tags.split(",") if t.strip()]

            if not playbook_id:
                messages.error(request, "Playbook ID is required for editing.")
            elif not name:
                messages.error(request, "Playbook name cannot be empty.")
            elif not selected_plugins:
                messages.error(request, "At least one plugin must be selected.")
            else:
                try:
                    pb = update_custom_playbook(
                        playbook_id=playbook_id,
                        name=name,
                        operating_system=operating_system,
                        plugin_names=selected_plugins,
                        description=description,
                        icon=icon,
                        color=color,
                        tags=tags,
                        user=request.user,
                        visibility=request.POST.get("visibility") or None,
                    )
                    messages.success(request, f"Playbook '{pb['name']}' updated successfully.")
                except Exception as e:
                    messages.error(request, str(e))

            return redirect("website:list_playbooks")

        elif action == "toggle_auto_run":
            playbook_id = request.POST.get("playbook_id")
            enable = request.POST.get("auto_run") in ("1", "true", "True", "on")
            if not playbook_id:
                messages.error(request, "Playbook ID is required.")
            else:
                try:
                    pb = set_user_playbook_auto_run(request.user, playbook_id, auto_run=enable)
                    state_label = "enabled" if enable else "disabled"
                    messages.success(request, f"Auto-run on upload {state_label} for '{pb['name']}'.")
                except Exception as e:
                    messages.error(request, str(e))
            return redirect("website:list_playbooks")

        elif action == "delete":
            playbook_id = request.POST.get("playbook_id")
            if not playbook_id:
                messages.error(request, "Playbook ID is required for deletion.")
            else:
                try:
                    delete_custom_playbook(playbook_id, user=request.user)
                    messages.success(request, "Playbook deleted successfully.")
                except Exception as e:
                    messages.error(request, str(e))

            return redirect("website:list_playbooks")

    # GET request
    all_playbooks = get_available_playbooks(user=request.user)

    # Statistics
    total_count = len(all_playbooks)
    win_count = sum(1 for p in all_playbooks if p["operating_system"].lower() == "windows")
    linux_count = sum(1 for p in all_playbooks if p["operating_system"].lower() == "linux")
    mac_count = sum(1 for p in all_playbooks if p["operating_system"].lower() == "mac")
    custom_count = sum(1 for p in all_playbooks if p.get("is_custom", False))

    # Plugins by OS for creation/editing
    plugins_qs = Plugin.objects.filter(disabled=False).order_by("name")
    plugins_by_os = {
        "Windows": [
            {"name": p.name, "comment": p.comment or ""} for p in plugins_qs.filter(operating_system="Windows")
        ],
        "Linux": [{"name": p.name, "comment": p.comment or ""} for p in plugins_qs.filter(operating_system="Linux")],
        "Mac": [{"name": p.name, "comment": p.comment or ""} for p in plugins_qs.filter(operating_system="Mac")],
    }

    return render(
        request,
        "website/list_playbooks.html",
        {
            "playbooks": all_playbooks,
            "stats": {
                "total": total_count,
                "windows": win_count,
                "linux": linux_count,
                "mac": mac_count,
                "custom": custom_count,
            },
            "plugins_by_os": plugins_by_os,
            "readonly": not is_not_readonly(request.user),
        },
    )


@login_required
@require_http_methods(["GET", "POST"])
def dump_playbooks(request, index):
    """View and trigger incident response auto-triage playbooks for a memory dump (Issue #1544)."""
    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return forbidden_response(request, "Unauthorized to view this dump.")

    from orochi.website.playbooks import (
        get_available_playbooks,
        get_playbook,
        get_playbook_run_status,
        resolve_playbook_plugins,
    )
    from orochi.website.tasks import run_playbook_task

    launched_playbook = None
    launch_message = None

    if request.method == "POST":
        if not is_not_readonly(request.user):
            return HttpResponseForbidden("Read-only users cannot execute playbooks.")

        playbook_id = request.POST.get("playbook_id")
        pb = get_playbook(playbook_id, user=request.user)
        if not pb:
            return HttpResponseBadRequest("Unknown playbook ID.")
        if pb["operating_system"].lower() != dump.operating_system.lower():
            return HttpResponseBadRequest(f"Playbook incompatible with {dump.operating_system}.")

        task_res = run_playbook_task.enqueue(
            dump_pk=dump.pk,
            playbook_id=playbook_id,
            user_pk=request.user.pk,
            force=request.POST.get("force") in ("1", "on", "true"),
        )
        launched_playbook = pb
        launch_message = f"Playbook '{pb['name']}' successfully enqueued (Task: {task_res.id})."

    available_pbs = get_available_playbooks(dump.operating_system, user=request.user)
    playbook_cards = []
    for pb in available_pbs:
        resolved_plugins = resolve_playbook_plugins(dump, pb)
        playbook_cards.append(
            {
                "playbook": pb,
                "plugins": resolved_plugins,
                "plugin_names": [p.name for p in resolved_plugins],
                "is_ready": len(resolved_plugins) > 0 or bool(pb.get("workflow")),
                # State and stored rows of each chained plugin on this dump (#1544)
                "run_status": get_playbook_run_status(dump, pb["id"]),
            }
        )

    is_htmx = (
        getattr(request, "htmx", False)
        or request.headers.get("HX-Request") == "true"
        or request.GET.get("modal") == "1"
    )
    template = "website/partial_dump_playbook.html" if is_htmx else "website/dump_playbook.html"

    return render(
        request,
        template,
        {
            "dump": dump,
            "playbooks": playbook_cards,
            "launched_playbook": launched_playbook,
            "launch_message": launch_message,
            "readonly": not is_not_readonly(request.user),
            "is_standalone": not is_htmx,
        },
    )


@login_required
@require_http_methods(["GET"])
def workflow_editor(request, playbook_id: str | None = None):
    """Graphical editor of workflow playbooks (audit B3): new, or an existing playbook.

    Built-in playbooks and playbooks of other users open read-only and can be duplicated. A plain playbook opens as
    Start -> Run plugins, so it can be turned into a workflow. Saving goes through ``/api/playbooks/``.
    """
    from django.http import Http404
    from django.urls import reverse

    from orochi.website.playbooks import get_playbook
    from orochi.website.workflows import BLOCKS, FILTER_OPERATORS, IF_METRICS, IF_OPERATORS

    playbook = None
    if playbook_id:
        playbook = get_playbook(playbook_id, user=request.user)
        if playbook is None:
            raise Http404("404")
        if playbook["is_custom"] and not request.user.is_superuser:
            from orochi.website.models import Playbook

            owner_id = Playbook.objects.filter(playbook_id=playbook_id).values_list("user_id", flat=True).first()
            if owner_id not in (None, request.user.pk):
                raise Http404("404")

    can_edit = is_not_readonly(request.user) and bool(
        playbook is None or (playbook.get("is_custom") and playbook.get("can_delete"))
    )
    workflow = (playbook or {}).get("workflow")
    if playbook and not workflow:
        workflow = {
            "version": 1,
            "nodes": [
                {"id": "start", "type": "start", "position": {"x": 60, "y": 160}},
                {
                    "id": "plugins",
                    "type": "run_plugins",
                    "config": {"plugins": playbook.get("plugins", [])},
                    "position": {"x": 330, "y": 160},
                },
            ],
            "edges": [{"from": "start", "port": "out", "to": "plugins"}],
        }

    plugins_by_os: dict[str, list[str]] = {}
    for os_name, name in Plugin.objects.filter(disabled=False).order_by("name").values_list("operating_system", "name"):
        plugins_by_os.setdefault(os_name, []).append(name)

    return render(
        request,
        "website/workflow_editor.html",
        {
            "playbook": playbook,
            "can_edit": can_edit,
            "can_duplicate": is_not_readonly(request.user),
            "palette": [
                (t, BLOCKS[t]["label"], icon)
                for t, icon in (
                    ("run_plugins", "fa-puzzle-piece"),
                    ("has_result", "fa-list-check"),
                    ("filter", "fa-filter"),
                    ("if", "fa-code-branch"),
                    ("triage", "fa-shield-virus"),
                    ("enrich_iocs", "fa-globe"),
                    ("notify", "fa-bell"),
                )
            ],
            "editor_data": {
                "playbook_id": playbook["id"] if playbook and playbook.get("is_custom") else None,
                "name": (playbook or {}).get("name", ""),
                "description": (playbook or {}).get("description", ""),
                "operating_system": (playbook or {}).get("operating_system", "Windows"),
                "tags": (playbook or {}).get("tags", []),
                "workflow": workflow,
                "plugins_by_os": plugins_by_os,
                "blocks": BLOCKS,
                "filter_operators": list(FILTER_OPERATORS),
                "if_metrics": list(IF_METRICS),
                "if_operators": list(IF_OPERATORS),
                "can_edit": can_edit,
                "list_url": reverse("website:list_playbooks"),
            },
        },
    )


@login_required
@require_http_methods(["GET"])
def workflow_run(request, pk: int):
    """Live view of one workflow run (U4): the graph snapshot read-only, nodes coloured by outcome.

    ``?format=json`` returns the current state; the page polls it every few seconds while the run is running.
    """
    from django.http import JsonResponse

    from orochi.website.models import PlaybookRun
    from orochi.website.workflows import BLOCKS, run_snapshot

    run = get_object_or_404(PlaybookRun.objects.select_related("dump", "user"), pk=pk)
    if not user_can_see_dump(request.user, run.dump):
        return forbidden_response(request, "Unauthorized to view this dump.")
    snapshot = run_snapshot(run)
    if request.GET.get("format") == "json":
        return JsonResponse(snapshot)
    other_runs = PlaybookRun.objects.filter(dump=run.dump, playbook_id=run.playbook_id).exclude(pk=run.pk)[:10]
    return render(
        request,
        "website/workflow_run.html",
        {
            "run": run,
            "other_runs": other_runs,
            "run_data": {"workflow": run.workflow, "blocks": BLOCKS, "snapshot": snapshot},
        },
    )

import json
from urllib.parse import urlparse

import requests
from django.contrib.auth.decorators import login_required
from django.core.serializers.json import DjangoJSONEncoder
from django.db.models import F
from django.http import Http404, HttpResponse, HttpResponseForbidden
from django.shortcuts import get_object_or_404, render
from django.utils.text import slugify
from django.views.decorators.http import require_http_methods

from orochi.backends.dask_client import get_dask_client
from orochi.website.ai_narrative import generate_dump_narrative, get_local_ollama_config
from orochi.website.defaults import RESULT_STATUS_RUNNING, RESULT_STATUS_SUCCESS
from orochi.website.forensic_utils import compute_dump_triage_summary, format_narrative_markdown
from orochi.website.models import (
    Case,
    Dump,
    DumpNarrative,
    DumpSecret,
    Plugin,
    Result,
    Value,
)
from orochi.website.temporal import compute_temporal_diff
from orochi.website.views.common import forbidden_response, is_not_readonly, pk_param, user_can_see_dump

# Rows per side rendered by the plugin diff: jsondiffpatch runs in the browser and stalls on huge arrays.
DIFF_VIEW_PAGE_SIZE = 1000


def _json_for_script(data) -> str:
    """JSON safe to embed in an inline ``<script>`` (memory strings may contain ``</script>``)."""
    text = json.dumps(data, cls=DjangoJSONEncoder)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


@login_required
def diff_view(request, index_a, index_b, plugin):
    """Compare json views"""
    dump1 = get_object_or_404(Dump, index=index_a)
    dump2 = get_object_or_404(Dump, index=index_b)
    if not user_can_see_dump(request.user, dump1) or not user_can_see_dump(request.user, dump2):
        raise Http404("404")

    try:
        page = max(1, int(request.GET.get("page", "1")))
    except ValueError:
        page = 1
    offset = (page - 1) * DIFF_VIEW_PAGE_SIZE

    def _rows_qs(target_dump: Dump):
        return Value.objects.filter(
            result__plugin__name=plugin, result__dump=target_dump, result__result=RESULT_STATUS_SUCCESS
        )

    def _collect_rows(target_dump: Dump) -> list[dict]:
        """One page of successful rows of a plugin on one dump, annotated with plugin and dump metadata."""
        qs = (
            _rows_qs(target_dump)
            .annotate(
                orochi_plugin=F("result__plugin__name"),
                orochi_name=F("result__dump__name"),
                orochi_os=F("result__dump__operating_system"),
                orochi_color=F("result__dump__color"),
                orochi_createdAt=F("result__updated_at"),
            )
            .values(
                "orochi_plugin",
                "orochi_name",
                "orochi_os",
                "orochi_color",
                "orochi_createdAt",
                "value",
            )
            .order_by("pk")
        )
        rows = []
        for item in qs[offset : offset + DIFF_VIEW_PAGE_SIZE]:
            tmp = {k: item[k] for k in item.keys() - {"value"}}
            if isinstance(item["value"], dict):
                tmp.update(item["value"])
            rows.append(tmp)
        return rows

    info_a = _collect_rows(dump1)
    info_b = _collect_rows(dump2)
    total_a = _rows_qs(dump1).count()
    total_b = _rows_qs(dump2).count()
    total = max(total_a, total_b)
    last_page = max(1, -(-total // DIFF_VIEW_PAGE_SIZE))
    return render(
        request,
        "website/diff_view.html",
        {
            "info_a": _json_for_script(info_a),
            "info_b": _json_for_script(info_b),
            "index_a": index_a,
            "index_b": index_b,
            "dump_a": dump1,
            "dump_b": dump2,
            "plugin": plugin,
            "diff_page": {
                "page": page,
                "page_size": DIFF_VIEW_PAGE_SIZE,
                "first_row": offset + 1 if max(len(info_a), len(info_b)) else 0,
                "last_row": offset + max(len(info_a), len(info_b)),
                "total_a": total_a,
                "total_b": total_b,
                "shown_a": len(info_a),
                "shown_b": len(info_b),
                "capped": total > DIFF_VIEW_PAGE_SIZE,
                "prev_page": page - 1 if page > 1 else None,
                "next_page": page + 1 if page < last_page else None,
                "last_page": last_page,
            },
        },
    )


@login_required
def temporal_diff(request, index_a, index_b):
    """Temporal diff view for comparing two captures (same host T1 vs T2)."""
    dump1 = get_object_or_404(Dump, index=index_a)
    dump2 = get_object_or_404(Dump, index=index_b)
    if not user_can_see_dump(request.user, dump1) or not user_can_see_dump(request.user, dump2):
        raise Http404("404")

    reverse_order = request.GET.get("reverse") in ["1", "true", "True"]
    diff_data = compute_temporal_diff(dump1, dump2, reverse=reverse_order)
    user_cases = Case.objects.visible_to(request.user)

    return render(
        request,
        "website/temporal_diff.html",
        {
            "diff": diff_data,
            "index_a": index_a,
            "index_b": index_b,
            "reverse_order": reverse_order,
            "cases": user_cases,
        },
    )


@login_required
@require_http_methods(["GET", "POST"])
def dump_secrets(request, index):
    """View and scan secrets for a specific memory dump."""
    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return forbidden_response(request, "Unauthorized to view this dump.")

    task_enqueued = False
    if request.method == "POST":
        if not is_not_readonly(request.user):
            return HttpResponseForbidden("Read-only users cannot run secrets scanner.")
        from orochi.website.tasks import enqueue_hub_task, scan_dump_secrets_task

        task_enqueued, _ = enqueue_hub_task("secrets", scan_dump_secrets_task, dump, request.user.pk)

    from orochi.website.tasks import is_hub_task_running

    secrets = dump.secrets.all()
    is_htmx = getattr(request, "htmx", False)
    template = "website/partial_dump_secrets.html" if is_htmx else "website/dump_secrets.html"
    return render(
        request,
        template,
        {
            "dump": dump,
            "secrets": secrets,
            "categories": DumpSecret.CATEGORY_CHOICES,
            "readonly": not is_not_readonly(request.user),
            "is_standalone": not is_htmx,
            "task_enqueued": task_enqueued,
            "task_running": is_hub_task_running("secrets", dump.pk),
        },
    )


def _suppress_defaults(user, dump, readonly) -> dict:
    """Scope of the one-click "Suppress" button (G2): the dump's host, else its only linked case the user can
    work on, else global for administrators; ``suppress_scope`` is blank when no scope is allowed."""
    from orochi.website.case_sharing import dump_case_ids
    from orochi.website.detection.suppressions import can_use_scope
    from orochi.website.models import Case

    can_global = not readonly and can_use_scope(user, "global")
    scope, case_id = "", ""
    if not readonly:
        cases = list(Case.objects.visible_to(user).filter(pk__in=dump_case_ids(dump)).values_list("pk", flat=True)[:2])
        if dump.host_id:
            scope = "host"
        elif len(cases) == 1:
            scope, case_id = "case", str(cases[0])
        elif can_global:
            scope = "global"
    return {"can_suppress_global": can_global, "suppress_scope": scope, "suppress_case_id": case_id}


def _render_triage(request, dump, *, task_enqueued=False, task_running=False, message=None):
    from orochi.website.models import Case

    summary = compute_dump_triage_summary(dump)
    is_htmx = getattr(request, "htmx", False)
    template = "website/partial_dump_triage.html" if is_htmx else "website/dump_triage.html"
    readonly = not is_not_readonly(request.user)
    visible_case_ids = set(Case.objects.visible_to(request.user).values_list("pk", flat=True))
    response = render(
        request,
        template,
        {
            "dump": dump,
            "findings": summary["findings"].select_related("case_finding__case"),
            "risk_level": summary["risk_level"],
            "severity_kpis": summary["severity_kpis"],
            "mitre_techniques": summary["mitre_techniques"],
            "suppressed_count": summary["suppressed_count"],
            "readonly": readonly,
            "is_standalone": not is_htmx,
            "task_enqueued": task_enqueued,
            "task_running": task_running,
            "visible_case_ids": visible_case_ids,
            "bulk_cases": [] if readonly else Case.objects.visible_to(request.user).order_by("name"),
            **_suppress_defaults(request.user, dump, readonly),
        },
    )
    if message:
        response["HX-Trigger"] = json.dumps({"showMessage": {"title": "Triage", "content": message, "type": "success"}})
    return response


@login_required
@require_http_methods(["GET", "POST"])
def dump_triage(request, index):
    """View and evaluate behavioral triage rules and risk scoring for a memory dump."""
    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return forbidden_response(request, "Unauthorized to view this dump.")

    task_enqueued = False
    if request.method == "POST":
        if not is_not_readonly(request.user):
            return HttpResponseForbidden("Read-only users cannot run triage evaluation.")
        from orochi.website.tasks import enqueue_hub_task, evaluate_dump_triage_task

        task_enqueued, _ = enqueue_hub_task("triage", evaluate_dump_triage_task, dump, request.user.pk)
        dump.refresh_from_db()

    from orochi.website.tasks import is_hub_task_running

    return _render_triage(
        request, dump, task_enqueued=task_enqueued, task_running=is_hub_task_running("triage", dump.pk)
    )


@login_required
@require_http_methods(["POST"])
def triage_finding_disposition(request, index, finding_id):
    """Update a TriageFinding's disposition (open/false_positive/accepted/escalated) and optionally suppress it (B1)."""
    from orochi.website.detection.disposition import DispositionError, public_error_message, set_disposition
    from orochi.website.models import TriageFinding

    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return forbidden_response(request, "Unauthorized to view this dump.")
    if not is_not_readonly(request.user):
        return HttpResponseForbidden("Read-only users cannot update triage findings.")

    finding = get_object_or_404(TriageFinding, pk=finding_id, dump=dump)
    try:
        set_disposition(
            dump,
            [finding],
            status=(request.POST.get("status") or "").strip(),
            user=request.user,
            note=request.POST.get("disposition_note") or "",
            create_suppression=request.POST.get("create_suppression") in ("1", "true", "on"),
            suppression_scope=(request.POST.get("suppression_scope") or "global").strip(),
            suppression_case=_suppression_case(request),
        )
    except DispositionError as exc:
        return HttpResponse(public_error_message(exc), status=400, content_type="text/plain")
    dump.refresh_from_db()
    return _render_triage(request, dump)


def _suppression_case(request, field="suppression_case_id"):
    """The case a case-scoped suppression rule is for, among those the user can work on (``None`` if absent)."""
    from orochi.website.models import Case

    case_id = pk_param(request.POST.get(field))
    return Case.objects.visible_to(request.user).filter(pk=case_id).first() if case_id else None


@login_required
@require_http_methods(["POST"])
def triage_bulk(request, index):
    """Bulk actions on the selected triage findings (U2): one disposition or promotion to a case, one risk update."""
    from orochi.website.detection.disposition import (
        DispositionError,
        promote_triage_findings,
        public_error_message,
        set_disposition,
    )
    from orochi.website.models import Case, TriageFinding

    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return forbidden_response(request, "Unauthorized to view this dump.")
    if not is_not_readonly(request.user):
        return HttpResponseForbidden("Read-only users cannot update triage findings.")

    ids = [pk for i in request.POST.getlist("finding") if (pk := pk_param(i))]
    findings = list(TriageFinding.objects.filter(dump=dump, pk__in=ids))
    if not findings:
        return HttpResponse("Select at least one finding.", status=400)
    action = (request.POST.get("bulk_action") or "").strip()
    scope = (request.POST.get("suppression_scope") or "").strip()  # blank: no suppression rule
    if action == "promote":
        case = Case.objects.visible_to(request.user).filter(pk=pk_param(request.POST.get("case_id"))).first()
        if case is None:
            return HttpResponse("Choose a case you can work on.", status=400)
        report = promote_triage_findings(dump, findings, case, request.user)
        message = f"{report['promoted']} finding(s) added to case '{case.name}'" + (
            f", {report['skipped']} already in a case." if report["skipped"] else "."
        )
    else:
        try:
            report = set_disposition(
                dump,
                findings,
                status=action,
                user=request.user,
                note=request.POST.get("disposition_note") or "",
                create_suppression=bool(scope),
                suppression_scope=scope or "global",
                suppression_case=_suppression_case(request, "case_id"),
            )
        except DispositionError as exc:
            return HttpResponse(public_error_message(exc), status=400, content_type="text/plain")
        message = f"{report['updated']} finding(s) updated."
    dump.refresh_from_db()
    return _render_triage(request, dump, message=message)


@login_required
@require_http_methods(["GET"])
def dump_process_tree(request, index):
    """View interactive visual process tree for a memory dump."""
    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return forbidden_response(request, "Unauthorized to view this dump.")

    from orochi.website.process_tree import build_process_tree

    tree_data = build_process_tree(dump)
    focus_pid = request.GET.get("focus") or request.GET.get("pid") or ""

    is_htmx = (
        getattr(request, "htmx", False)
        or request.headers.get("HX-Request") == "true"
        or request.GET.get("modal") == "1"
    )
    template = "website/partial_dump_process_tree.html" if is_htmx else "website/dump_process_tree.html"

    return render(
        request,
        template,
        {
            "dump": dump,
            "tree_data": tree_data,
            "tree_json": json.dumps(tree_data),
            "focus_pid": focus_pid,
            "is_standalone": not is_htmx,
        },
    )


@login_required
@require_http_methods(["GET", "POST"])
def dump_narrative(request, index):
    """Generate and display natural-language first-pass triage narrative with local Ollama."""
    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return forbidden_response(request, "Unauthorized to view this dump.")

    error = None
    if request.method == "POST":
        if not is_not_readonly(request.user):
            return HttpResponseForbidden("Read-only users cannot generate AI narratives.")
        model_name = request.POST.get("model_name", "").strip() or None
        try:
            generate_dump_narrative(dump, author=request.user, model_name=model_name)
        except Exception as e:
            error = str(e)

    latest_narrative = dump.narratives.first()
    history = dump.narratives.all()[1:10]

    base_url, default_model, _ = get_local_ollama_config()
    available_models = [default_model]
    try:
        resp = requests.get(f"{base_url}/api/tags", timeout=3)
        if resp.status_code == 200:
            names = [m.get("name") for m in resp.json().get("models", []) if m.get("name")]
            if names:
                available_models = names
    except Exception:
        pass

    is_htmx = getattr(request, "htmx", False)
    template = "website/partial_dump_narrative.html" if is_htmx else "website/dump_narrative.html"

    return render(
        request,
        template,
        {
            "dump": dump,
            "narrative": latest_narrative,
            "history": history,
            "available_models": available_models,
            "current_model": (latest_narrative.model_name if latest_narrative else default_model),
            "ollama_host": urlparse(base_url).netloc or base_url,
            "error": error,
            "readonly": not is_not_readonly(request.user),
            "is_standalone": not is_htmx,
        },
    )


@login_required
@require_http_methods(["GET"])
def dump_narrative_export(request, index, narrative_id):
    """Export verified AI narrative as a standalone Markdown document."""
    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return HttpResponseForbidden("Unauthorized to access this dump.")

    from orochi.website.integrity import DumpIntegrityError, verify_dump_for_use

    try:
        verify_dump_for_use(dump, user=request.user)
    except DumpIntegrityError as exc:
        return HttpResponse(exc.public_message, status=409, content_type="text/plain")

    narrative = get_object_or_404(DumpNarrative, pk=narrative_id, dump=dump)
    content = format_narrative_markdown(dump, narrative)
    filename = f"{slugify(dump.name)}_triage_narrative.md"
    response = HttpResponse(content, content_type="text/markdown; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


@login_required
@require_http_methods(["GET"])
def dump_network(request, index):
    """View interactive network topology graph and geo-map for a memory dump."""
    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return forbidden_response(request, "Unauthorized to view this dump.")

    from orochi.website.network import extract_network_report

    network_data = extract_network_report(dump)
    is_htmx = (
        getattr(request, "htmx", False)
        or request.headers.get("HX-Request") == "true"
        or request.GET.get("modal") == "1"
    )
    template = "website/partial_dump_network.html" if is_htmx else "website/dump_network.html"

    return render(
        request,
        template,
        {
            "dump": dump,
            "network_data": network_data,
            "network_json": network_data,
            "is_standalone": not is_htmx,
        },
    )


@login_required
@require_http_methods(["GET"])
def partial_dump_network(request, index):
    """Render HTMX partial for network topology graph and geo-map."""
    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return forbidden_response(request, "Unauthorized to view this dump.")

    from orochi.website.network import extract_network_report

    network_data = extract_network_report(dump)
    return render(
        request,
        "website/partial_dump_network.html",
        {
            "dump": dump,
            "network_data": network_data,
            "network_json": network_data,
            "is_standalone": False,
        },
    )


@login_required
@require_http_methods(["GET", "POST"])
def dump_process_dossier(request, index, pid: int):
    """
    360-degree Cross-Plugin Process Dossier for a single PID in a memory dump.
    Supports progressive disclosure (plugin coverage bar) and POST to enqueue
    missing forensic plugins on Dask.
    """
    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return forbidden_response(request, "Unauthorized to view this dump.")

    from orochi.website.process_dossier import build_process_dossier
    from orochi.website.roles import allowed_priority

    enqueued_plugins: list[str] = []
    if request.method == "POST":
        if not is_not_readonly(request.user):
            return HttpResponseForbidden("Read-only users cannot execute plugins.")
        from orochi.api.routers.dumps import plugin_f_and_f

        requested = request.POST.getlist("plugins")
        single_plugin = request.POST.get("plugin", "").strip()
        if single_plugin:
            requested.append(single_plugin)
        if not requested and request.POST.get("run_all_missing") == "1":
            current_dossier = build_process_dossier(dump, int(pid))
            requested = current_dossier["coverage"]["missing_plugins"]

        shared_dask_client = None
        if len(requested) > 1:
            try:
                shared_dask_client = get_dask_client()
            except Exception:
                shared_dask_client = None

        for p_name in requested:
            plugin_obj = Plugin.objects.filter(name__iexact=p_name).first()
            if not plugin_obj:
                continue
            res_obj, _ = Result.objects.get_or_create(dump=dump, plugin=plugin_obj)
            if res_obj.result != RESULT_STATUS_RUNNING:
                res_obj.result = RESULT_STATUS_RUNNING
                res_obj.parameter = {}
                res_obj.save(update_fields=["result", "parameter", "updated_at"])
                try:
                    plugin_f_and_f(
                        dump,
                        plugin_obj,
                        {},
                        user_pk=request.user.pk,
                        priority=allowed_priority(request, 5),
                        dask_client=shared_dask_client,
                    )
                except Exception:
                    pass
                enqueued_plugins.append(plugin_obj.name)

    dossier = build_process_dossier(dump, int(pid))
    is_htmx = (
        getattr(request, "htmx", False)
        or request.headers.get("HX-Request") == "true"
        or request.GET.get("modal") == "1"
        or request.method == "POST"
    )
    template = "website/partial_process_dossier.html" if is_htmx else "website/dump_process_dossier.html"
    return render(
        request,
        template,
        {
            "dump": dump,
            "pid": int(pid),
            "dossier": dossier,
            "enqueued_plugins": enqueued_plugins,
            "readonly": not is_not_readonly(request.user),
            "is_standalone": not is_htmx,
        },
    )

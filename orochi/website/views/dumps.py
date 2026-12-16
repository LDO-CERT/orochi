import base64
import json
import logging
import mmap
import os
import re
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.db import connection, transaction
from django.db.models import F, Q
from django.http import Http404, HttpResponseBadRequest, HttpResponseForbidden, HttpResponseNotFound, JsonResponse
from django.http.response import FileResponse, HttpResponse, StreamingHttpResponse
from django.shortcuts import get_object_or_404, render
from django.template.loader import render_to_string
from django.template.response import TemplateResponse
from django.utils.html import escape
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods
from guardian.shortcuts import get_objects_for_user, get_users_with_perms
from pymisp import MISPEvent, MISPObject
from pymisp.tools import FileObject

from orochi.utils.timeliner import (
    build_timeline_feed,
    clean_bodywork,
    extract_timeline_entries,
)
from orochi.utils.volatility_dask_elk import get_parameters
from orochi.website.case_timeline import super_timeline_entries
from orochi.website.defaults import (
    RESULT_STATUS_DISABLED,
    RESULT_STATUS_EMPTY,
    RESULT_STATUS_ERROR,
    RESULT_STATUS_NOT_STARTED,
    RESULT_STATUS_RUNNING,
    RESULT_STATUS_SUCCESS,
    RESULT_STATUS_UNSATISFIED,
    SERVICE_CAPE,
    SERVICE_MISP,
)
from orochi.website.forensic_utils import HEX_COLUMN_NAMES
from orochi.website.forms import (
    DumpForm,
    EditDumpForm,
    ParametersForm,
)
from orochi.website.models import (
    Case,
    Dump,
    DumpSecret,
    Plugin,
    Result,
    Service,
    TriageFinding,
    UserPlugin,
    Value,
    ValueAnnotation,
)
from orochi.website.plugin_summaries import build_plugin_analysis_summaries
from orochi.website.result_query import apply_column_sort, apply_json_column_filters
from orochi.website.roles import (
    ROLE_ANALYST,
    can_execute_plugin,
    has_role,
)
from orochi.website.storage import ensure_local_dump_path, get_local_dump_size
from orochi.website.views.common import (
    COLOR_TEMPLATE,
    DUMP_ORDER_BY,
    INDEX_VALUES_LIST,
    PLUGIN_WITH_CHILDREN,
    SYSTEM_COLUMNS,
    change_keys,
    get_hex_rec,
    is_analyst_or_admin,
    is_not_readonly,
    resolve_dump_file,
    role_required,
    user_can_see_dump,
)
from orochi.website.views.hubs import (
    diff_view,
    dump_narrative,
    dump_narrative_export,
    dump_network,
    dump_process_dossier,
    dump_process_tree,
    dump_secrets,
    dump_triage,
    partial_dump_network,
    temporal_diff,
)

logger = logging.getLogger(__name__)

# Dump indexes accepted in the ``pks`` segment of ``api/dumps/<pks>/plugin/<name>/execute``
_INDEX_RE = re.compile(r"[A-Za-z0-9_.-]+")


def _views_pkg():
    """The ``orochi.website.views`` package, so tests can patch helpers exposed there."""
    return sys.modules["orochi.website.views"]


@login_required
@role_required(is_not_readonly)
@require_http_methods(["GET"])
def parameters(request):
    """Get parameters from volatility api, returns form"""
    plugin_name = request.GET.get("selected_plugin")
    plugin = Plugin.objects.filter(name=plugin_name).first()
    if plugin:
        if not can_execute_plugin(request.user, plugin):
            return HttpResponseForbidden(f"Permission Denied: Execution restricted for plugin '{escape(plugin.name)}'.")
    elif not has_role(request.user, ROLE_ANALYST):
        return HttpResponseForbidden("Permission Denied: Execution restricted for this plugin.")

    from orochi.website.models import ValueAnnotation

    indexes = [i for i in request.GET.getlist("selected_indexes[]") if i]
    if not plugin_name or "/" in plugin_name or not indexes or not all(_INDEX_RE.fullmatch(i) for i in indexes):
        # The form posts to /api/dumps/<pks>/plugin/<name>/execute: without both it cannot be built (was HTTP 500)
        return HttpResponseBadRequest("Select at least one dump and a plugin.")
    context = {
        "form": ParametersForm(dynamic_fields=get_parameters(plugin_name)),
        "plugin_name": plugin_name,
        "plugin_obj": plugin,
        "pks": ",".join(indexes),
        # U3: the re-run replaces the rows; annotations follow identical rows, the others become orphaned
        "annotation_count": ValueAnnotation.objects.filter(
            result__plugin__name=plugin_name, result__dump__index__in=indexes, value__isnull=False
        ).count(),
    }

    if getattr(request, "htmx", False):
        return render(request, "website/partial_params.html", context)

    data = {
        "html_form": render_to_string(
            "website/partial_params.html",
            context,
            request=request,
        ),
    }
    return JsonResponse(data)


@login_required
def generate(request):
    """Sliced data request for analysis ajax datatables request"""
    if request.META.get("HTTP_X_REQUESTED_WITH") != "XMLHttpRequest":
        return JsonResponse({"status_code": 405, "error": "Method Not Allowed"})

    # obtain list of columns
    ui_columns = request.GET.getlist("columns[]")

    # sorting
    sort_column = request.GET.get("order[0][column]") or 0
    sort_column = int(sort_column)
    sort_order = request.GET.get("order[0][dir]") or "asc"

    # manage filters on single columns
    filters = request.GET.getlist("filters[]")
    dict_filters = {}
    if filters:
        for filter in filters:
            name, value = filter.split("___")
            dict_filters[name] = value

    draw = request.GET.get("draw")

    if ui_columns == ["Loading"]:
        return JsonResponse(
            {
                "draw": draw,
                "recordsTotal": 1,
                "recordsFiltered": 1,
                "data": [["Please wait"]],
            }
        )
    elif ui_columns == ["Empty"]:
        return JsonResponse(
            {
                "draw": draw,
                "recordsTotal": 1,
                "recordsFiltered": 1,
                "data": [["Empty data"]],
            }
        )

    # GET DATA
    indexes = request.GET.getlist("indexes[]")
    plugin = request.GET.get("plugin")
    start = int(request.GET.get("start"))
    length = int(request.GET.get("length"))
    search = request.GET.get("search[value]")

    # GET PLUGIN INFO
    plugin = get_object_or_404(Plugin, name=plugin)

    # GET DICT OF COLOR AND CHECK PERMISSIONS
    dumps = Dump.objects.filter(index__in=indexes)
    for dump in dumps:
        if not user_can_see_dump(request.user, dump):
            return JsonResponse({"status_code": 403, "error": "Unauthorized"})

    # GET ALL RESULTS
    res = (
        Value.objects.select_related("result__plugin", "result__dump")
        .filter(result__plugin__name=plugin, result__dump__index__in=indexes)
        .filter(result__result=RESULT_STATUS_SUCCESS)
        .annotate(
            orochi_plugin=F("result__plugin__name"),
            orochi_index=F("result__dump__index"),
            orochi_name=F("result__dump__name"),
            orochi_os=F("result__dump__operating_system"),
            orochi_color=F("result__dump__color"),
            orochi_createdAt=F("result__updated_at"),
        )
        .values(
            "id",
            "orochi_plugin",
            "orochi_index",
            "orochi_name",
            "orochi_os",
            "orochi_color",
            "orochi_createdAt",
            "value",
        )
    )

    total = res.count()

    # first filtering main search (supports pipe-separated OR terms like "ESTABLISHED|CONNECTED")
    if search:
        terms = [t.strip() for t in search.replace("\\|", "|").split("|") if t.strip()]
        if terms:
            search_q = Q()
            for term in terms:
                search_q |= (
                    Q(value__icontains=term)
                    | Q(orochi_plugin__icontains=term)
                    | Q(orochi_name__icontains=term)
                    | Q(orochi_os__icontains=term)
                    | Q(orochi_createdAt__icontains=term)
                )
            res = res.filter(search_q)

    # second filtering on each column: dump/plugin annotations, then JSONB keys, all in SQL
    json_col_filters = {}
    for k, v in dict_filters.items():
        if k.startswith("orochi_"):
            res = res.filter(**{f"{k}__icontains": v})
        else:
            json_col_filters[k] = v
    if json_col_filters:
        res = apply_json_column_filters(res, json_col_filters)

    try:
        _ = Service.objects.get(name=SERVICE_MISP)
        misp_configured = True
    except Service.DoesNotExist:
        misp_configured = False
    sandbox_configured = Service.objects.filter(name=SERVICE_CAPE).exists() and is_not_readonly(request.user)

    has_actions = "actions" in ui_columns
    actions_idx = ui_columns.index("actions") if has_actions else -1

    def _build_list_row(item):
        """Build one DataTables row (cells in column order, with action buttons) from a plugin value."""
        val = item["value"]
        color = item["orochi_color"]
        list_row = []
        for column in ui_columns:
            if column == "actions":
                list_row.append(None)
            elif column == "orochi_color":
                list_row.append(COLOR_TEMPLATE.format(color) if color else "-")
            elif column in val:
                raw_v = val[column]
                if (
                    column.lower() in HEX_COLUMN_NAMES
                    and isinstance(raw_v, int)
                    and not isinstance(raw_v, bool)
                    and raw_v >= 0
                ):
                    list_row.append(hex(raw_v))
                else:
                    list_row.append(raw_v)
            elif column in item:
                list_row.append(item[column])
            else:
                list_row.append("-")
        return list_row

    # Sorting and pagination happen in SQL, so only the requested page is loaded
    sort_col_name = None
    if request.GET.get("order[0][column]") is not None and 0 <= sort_column < len(ui_columns):
        sort_col_name = ui_columns[sort_column]
        if sort_col_name == "actions":
            sort_col_name = None
    res = apply_column_sort(res, sort_col_name, descending=sort_order == "desc")
    filtered = res.count()
    paged_data = [(_build_list_row(item), item) for item in res[start : start + length]]

    annotations_by_val = defaultdict(list)
    if has_actions and paged_data:
        if paged_val_ids := [item.get("id") for _, item in paged_data if item.get("id")]:
            for anno in (
                ValueAnnotation.objects.filter(value_id__in=paged_val_ids)
                .select_related("user")
                .order_by("-created_at")
            ):
                annotations_by_val[anno.value_id].append(anno)

    data = []
    for list_row, item in paged_data:
        if has_actions:
            item_val = item["value"]
            down_path = item_val.get("down_path")
            regipy_exists = False
            vt_content = None
            if down_path:
                regipy_path = Path(f"{down_path}.regipy.json")
                if regipy_path.exists():
                    regipy_exists = True
                vt_path = Path(f"{down_path}.vt.json")
                if vt_path.exists():
                    try:
                        vt_content = vt_path.read_text()
                    except Exception:
                        vt_content = None

            encoded_row = base64.b64encode(json.dumps(item_val).encode("utf-8")).decode("utf-8")
            val_id = item.get("id")
            val_annos = annotations_by_val.get(val_id, [])
            # The row status pill comes from triage annotations, not from replies in their threads
            latest_anno = next((a for a in val_annos if a.parent_id is None), None)

            actions_html = render_to_string(
                "website/row_actions.html",
                {
                    "down_path": down_path,
                    "misp_configured": misp_configured,
                    "sandbox_configured": sandbox_configured,
                    "regipy": regipy_exists,
                    "vt": vt_content,
                    "dump": item.get("orochi_index"),
                    "plugin": item.get("orochi_plugin"),
                    "result_row": encoded_row,
                    "extracted_file": down_path,
                    "value_id": val_id,
                    "annotation_count": len(val_annos),
                    "latest_annotation": latest_anno,
                },
            )
            list_row[actions_idx] = actions_html

        data.append(list_row)

    return JsonResponse(
        {
            "draw": draw,
            "recordsTotal": total,
            "recordsFiltered": filtered,
            "data": data,
        }
    )


def _render_result_history(request, plugin, indexes, message=None):
    from orochi.website.models import ResultRun

    visible = get_objects_for_user(request.user, "website.can_see")
    results = (
        Result.objects.filter(dump__in=visible.filter(index__in=indexes), plugin=plugin)
        .select_related("dump")
        .order_by("dump__name")
    )
    entries = [
        (
            r,
            list(ResultRun.objects.filter(result=r).select_related("user", "snapshot_deleted_by")),
            # U3: annotations whose row did not come back after a re-run (or that wait for the run to finish)
            list(r.annotations.filter(value__isnull=True).select_related("user").order_by("-created_at")[:200]),
        )
        for r in results
    ]
    response = render(
        request,
        "website/partial_result_history.html",
        {"plugin": plugin, "entries": entries, "readonly": not is_not_readonly(request.user)},
    )
    if message:
        response["HX-Trigger"] = json.dumps(
            {"showMessage": {"title": "History", "content": message, "type": "success"}}
        )
    return response


@login_required
@require_http_methods(["GET"])
def result_history(request):
    """Modal with the runs of a plugin on the selected dumps and their archived rows (#1674)."""
    indexes = request.GET.getlist("indexes[]") or request.GET.getlist("indexes")
    plugin = get_object_or_404(Plugin, name=(request.GET.get("plugin") or "").strip())
    return _render_result_history(request, plugin, indexes)


def _visible_run(request, run_id):
    from orochi.website.models import ResultRun

    run = get_object_or_404(ResultRun.objects.select_related("result__dump", "result__plugin"), pk=run_id)
    if not user_can_see_dump(request.user, run.result.dump):
        raise Http404("Run not found")
    return run


@login_required
@require_http_methods(["GET"])
def result_run_snapshot(request, run_id):
    """Download the archived rows of a run (gzipped JSON lines, one row per line)."""
    from django.http import FileResponse

    run = _visible_run(request, run_id)
    if not run.has_snapshot or not Path(run.snapshot_path).is_file():
        raise Http404("No archived rows for this run")
    from orochi.website.integrity import DumpIntegrityError, verify_dump_for_use

    try:
        verify_dump_for_use(run.result.dump, user=request.user)
    except DumpIntegrityError as exc:
        return HttpResponse(exc.public_message, status=409, content_type="text/plain")
    name = f"{run.result.dump.name}_{run.result.plugin.name}_run{run.number}.jsonl.gz"
    response = FileResponse(open(run.snapshot_path, "rb"), as_attachment=True, filename=name)
    response["X-Rows-SHA256"] = run.rows_sha256
    response["X-Snapshot-SHA256"] = run.snapshot_sha256
    return response


@login_required
@role_required(is_not_readonly)
@require_http_methods(["POST"])
def result_run_snapshot_delete(request, run_id):
    """Delete the archived rows of a run; the run record stays for custody."""
    from orochi.website.result_history import delete_snapshot

    run = _visible_run(request, run_id)
    delete_snapshot(run, request.user)
    return _render_result_history(
        request, run.result.plugin, [run.result.dump.index], message=f"Archived rows of run {run.number} deleted."
    )


def _load_run_rows(run, max_rows: int = 2000) -> tuple[list[dict], bool]:
    """Read up to ``max_rows`` rows from a ResultRun gzipped JSONL snapshot (or live Value rows if current)."""
    import gzip

    rows: list[dict] = []
    truncated = False
    if run.has_snapshot and Path(run.snapshot_path).is_file():
        with gzip.open(run.snapshot_path, "rt", encoding="utf-8") as fh:
            for idx, line in enumerate(fh):
                if idx >= max_rows:
                    truncated = True
                    break
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
        return rows, truncated

    qs = Value.objects.filter(result=run.result).order_by("pk").values_list("value", flat=True)[: max_rows + 1]
    raw = list(qs)
    if len(raw) > max_rows:
        truncated = True
        raw = raw[:max_rows]
    return raw, truncated


@login_required
@require_http_methods(["GET"])
def result_run_diff(request, run_a_id: int, run_b_id: int):
    """Visual JSON diff between two ResultRun executions (A3), reusing jsondiffpatch."""
    run_a = _visible_run(request, run_a_id)
    run_b = _visible_run(request, run_b_id)
    rows_a, trunc_a = _load_run_rows(run_a)
    rows_b, trunc_b = _load_run_rows(run_b)
    return render(
        request,
        "website/result_run_diff.html",
        {
            "run_a": run_a,
            "run_b": run_b,
            "rows_a": rows_a,
            "rows_b": rows_b,
            "rows_a_json": json.dumps(rows_a),
            "rows_b_json": json.dumps(rows_b),
            "count_a": len(rows_a),
            "count_b": len(rows_b),
            "truncated": trunc_a or trunc_b,
        },
    )


@login_required
def export_plugin_result(request):
    """Server-side full-result export in CSV, JSON, XLSX, or XML (Issue #1559)."""
    from orochi.website.result_export import (
        build_export_filename,
        iter_rows_csv,
        iter_rows_json,
        iter_rows_xml,
        write_rows_xlsx,
    )

    indexes = request.GET.getlist("indexes[]") or request.GET.getlist("indexes")
    if not indexes and request.GET.get("index"):
        indexes = [request.GET["index"]]
    plugin_name = (request.GET.get("plugin") or "").strip()
    fmt = (request.GET.get("format") or "csv").strip().lower()
    search_val = (request.GET.get("search") or "").strip()

    if not indexes or not plugin_name:
        return HttpResponseBadRequest("Missing required parameters: indexes and plugin.")
    if fmt not in ("csv", "json", "xlsx", "xml"):
        return HttpResponseBadRequest(
            "Unsupported export format. Allowed formats: csv, json, xlsx, xml.",
            content_type="text/plain",
        )

    plugin = get_object_or_404(Plugin, name=plugin_name)
    allowed_dumps = get_objects_for_user(request.user, "website.can_see")
    dumps = list(Dump.objects.filter(index__in=indexes).order_by("name"))
    if not dumps:
        return HttpResponseNotFound("Dump not found.")
    if allowed_dumps.filter(pk__in=[d.pk for d in dumps]).count() != len(dumps):
        return HttpResponse("Unauthorized", status=403)

    from orochi.website.integrity import DumpIntegrityError, verify_dumps

    try:
        verify_dumps(dumps, user=request.user)
    except DumpIntegrityError as exc:
        return HttpResponse(exc.public_message, status=409, content_type="text/plain")

    qs = Value.objects.filter(
        result__dump__in=dumps,
        result__plugin=plugin,
        result__result=RESULT_STATUS_SUCCESS,
    ).order_by("pk")
    if search_val:
        qs = qs.filter(Q(value__icontains=search_val) | Q(result__dump__name__icontains=search_val))

    multi_dump = len(dumps) > 1
    columns: list[str] = ["dump"] if multi_dump else []
    # Header first (computed in SQL), then rows streamed in chunks: memory stays flat on huge results
    columns += [k for k in _export_value_keys(qs) if k not in SYSTEM_COLUMNS and k != "__children" and k not in columns]

    def _rows():
        for value, dump_name in qs.values_list("value", "result__dump__name").iterator(chunk_size=2000):
            row: dict = {"dump": dump_name} if multi_dump else {}
            if isinstance(value, dict):
                row.update(value)
            yield row

    filename = build_export_filename([d.name for d in dumps], plugin.name, fmt)
    if fmt == "xlsx":
        # A zip can't be streamed byte-for-byte cheaply here: build it in a spooled temp file, then serve it
        tmp = tempfile.SpooledTemporaryFile(max_size=16 * 1024 * 1024)
        write_rows_xlsx(columns, _rows(), tmp)
        tmp.seek(0)
        response = FileResponse(tmp, content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    else:
        streamers = {
            "csv": (iter_rows_csv, "text/csv; charset=utf-8"),
            "json": (iter_rows_json, "application/json; charset=utf-8"),
            "xml": (iter_rows_xml, "application/xml; charset=utf-8"),
        }
        streamer, content_type = streamers.get(fmt, streamers["xml"])
        response = StreamingHttpResponse(streamer(columns, _rows()), content_type=content_type)
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


def _export_value_keys(qs) -> list[str]:
    """JSONB object keys of the rows in ``qs``, in first-seen order (row ``pk``, then key position), via SQL."""
    sub_sql, params = qs.order_by().values("id", "value").query.sql_with_params()
    sql = (
        "SELECT k FROM ("
        "  SELECT DISTINCT ON (e.k) e.k, v.id, e.ord"
        f"  FROM ({sub_sql}) v"
        "  CROSS JOIN LATERAL jsonb_object_keys("
        "    CASE WHEN jsonb_typeof(v.value) = 'object' THEN v.value ELSE '{}'::jsonb END"
        "  ) WITH ORDINALITY AS e(k, ord)"
        "  ORDER BY e.k, v.id, e.ord"
        ") keys ORDER BY id, ord"
    )
    with connection.cursor() as cursor:
        cursor.execute(sql, params)
        return [row[0] for row in cursor.fetchall()]


@login_required
def analysis(request):
    """Get and transform results for selected plugin on selected indexes"""
    if request.META.get("HTTP_X_REQUESTED_WITH") == "XMLHttpRequest":
        # GET DATA
        indexes = request.GET.getlist("indexes[]")
        plugin = request.GET.get("plugin")

        # GET PLUGIN INFO
        plugin = get_object_or_404(Plugin, name=plugin)

        # GET DICT OF COLOR AND CHECK PERMISSIONS
        dumps = Dump.objects.filter(index__in=indexes)
        colors = {}
        for dump in dumps:
            if not user_can_see_dump(request.user, dump):
                return JsonResponse({"status_code": 403, "error": "Unauthorized"})
            colors[dump.index] = dump.color

        # GET ALL RESULTS
        results = (
            Result.objects.select_related("dump__host", "plugin")
            .filter(plugin__name=plugin, dump__index__in=indexes)
            .order_by("dump__name", "plugin__name")
        )

        # GENERATE NOTE TO SHOW ON TOP
        note = [
            {
                "dump_name": res.dump.name,
                "os": res.dump.operating_system,
                "disabled": res.plugin.disabled,
                "index": res.dump.index,
                "result": res.get_result_display(),
                "description": res.description,
                "color": COLOR_TEMPLATE.format(colors[res.dump.index]),
                "host_id": res.dump.host_id,
                "host_name": res.dump.host.name if res.dump.host else "",
            }
            for res in results
        ]

        # If table we will generate data dynamically
        if plugin.name.lower() not in PLUGIN_WITH_CHILDREN:
            columns = []
            for res in results:
                if res.result == RESULT_STATUS_NOT_STARTED and columns == []:
                    columns = ["Not started"]
                elif res.result == RESULT_STATUS_RUNNING and columns == []:
                    columns = ["Loading"]
                elif res.result == RESULT_STATUS_EMPTY and columns == []:
                    columns = ["Empty"]
                elif res.result == RESULT_STATUS_SUCCESS:
                    value_columns = (Value.objects.filter(result=res).values("value").first()) or {}
                    prefix_cols = ["orochi_color", "orochi_name"] if len(indexes) > 1 else []
                    columns = (
                        prefix_cols
                        + [
                            x
                            for x in value_columns.get("value", {}).keys()
                            if x not in SYSTEM_COLUMNS and x != "__children"
                        ]
                        + ["actions"]
                    )
                elif res.result != RESULT_STATUS_DISABLED and columns == []:
                    columns = ["Disabled"]

            maxmind = (
                os.path.exists("/maxmind/GeoLite2-ASN.mmdb")
                or os.path.exists("/maxmind/GeoLite2-City.mmdb")
                or os.path.exists("/maxmind/GeoLite2-Country.mmdb")
            )

            bodyfile = None
            bodyfile_chart = None
            bodyfile_charts = []
            timeliner_summary = None
            timeline_feed = None
            if plugin.name == "timeliner.Timeliner":
                timeline_entries = []
                for r in results.filter(result=RESULT_STATUS_SUCCESS):
                    dump_bodyfile_path = Path(r.dump.upload.path).parent / "timeliner.Timeliner/volatility.body"
                    chart_html = None
                    dump_color = colors.get(r.dump.index, "#3b82f6")
                    if dump_bodyfile_path.exists():
                        bodyfile = dump_bodyfile_path
                        extracted = extract_timeline_entries(
                            file_path=dump_bodyfile_path,
                            dump_name=r.dump.name,
                            dump_index=r.dump.index,
                            dump_color=dump_color,
                        )
                        timeline_entries.extend(extracted)
                        chart_html = clean_bodywork(
                            values=extracted,
                            title=f"Interactive Event Timeline - {r.dump.name}",
                        )
                    else:
                        db_vals = list(Value.objects.filter(result=r).values("id", "value"))
                        if db_vals:
                            chart_html = clean_bodywork(
                                values=db_vals,
                                title=f"Interactive Event Timeline - {r.dump.name}",
                            )
                            timeline_entries.extend(
                                extract_timeline_entries(
                                    values=db_vals,
                                    dump_name=r.dump.name,
                                    dump_index=r.dump.index,
                                    dump_color=dump_color,
                                )
                            )

                    if chart_html:
                        bodyfile_charts.append(
                            {
                                "dump_name": r.dump.name,
                                "dump_index": r.dump.index,
                                "color": dump_color,
                                "chart": chart_html,
                            }
                        )

                if bodyfile_charts:
                    bodyfile_chart = bodyfile_charts[0]["chart"]

                if timeline_entries:
                    summary_counts = Counter(e.get("Plugin", "Unknown") for e in timeline_entries)
                    timeliner_summary = {
                        "total": len(timeline_entries),
                        "categories": sorted(summary_counts.items(), key=lambda x: x[1], reverse=True),
                    }

                # Manual and artefact events of the cases of these dumps; the table and the charts stay Timeliner only
                timeline_entries += super_timeline_entries(request.user, dumps)
                if timeline_entries:
                    active_dumps = list({r.dump for r in results.filter(result=RESULT_STATUS_SUCCESS)})
                    triage_findings = list(TriageFinding.objects.filter(dump__in=active_dumps))
                    dump_secrets = list(DumpSecret.objects.filter(dump__in=active_dumps))
                    timeline_feed = build_timeline_feed(
                        timeline_entries,
                        limit=100,
                        threat_findings=triage_findings,
                        secrets=dump_secrets,
                    )

            plugin_lower = plugin.name.lower()
            summaries = build_plugin_analysis_summaries(plugin.name, results, colors)
            is_pstree = any(p in plugin_lower for p in ["pstree", "pslist"])
            primary_dump_index = dumps[0].index if len(dumps) == 1 else None
            pstree_dump_index = primary_dump_index if is_pstree else None

            return render(
                request,
                "website/partial_analysis.html",
                {
                    "note": note,
                    "columns": columns,
                    "plugin": plugin.name,
                    "maxmind": maxmind,
                    "bodyfile": bodyfile,
                    "bodyfile_chart": bodyfile_chart,
                    "bodyfile_charts": bodyfile_charts,
                    "timeliner_summary": timeliner_summary,
                    "timeline_feed": timeline_feed,
                    "primary_dump_index": primary_dump_index,
                    "is_pstree": is_pstree,
                    "pstree_dump_index": pstree_dump_index,
                    **summaries,
                },
            )

        columns = None
        # SEARCH FOR ITEMS AND KEEP INDEX
        for res in results:
            if res.result != RESULT_STATUS_SUCCESS:
                continue

            if value_columns := (Value.objects.filter(result=res).values("value").first()):
                columns = (
                    [PLUGIN_WITH_CHILDREN[plugin.name.lower()]]
                    + [
                        x
                        for x in value_columns["value"].keys()
                        if x not in SYSTEM_COLUMNS + [PLUGIN_WITH_CHILDREN[plugin.name.lower()], "__children"]
                    ]
                    + ["orochi_name", "orochi_color", "actions"]
                )

        # If tree we will render tree and get data dynamically
        is_pstree = any(p in plugin.name.lower() for p in ["pstree", "pslist"])
        primary_dump_index = dumps[0].index if len(dumps) == 1 else None
        pstree_dump_index = primary_dump_index if is_pstree else None
        context = {
            "columns": columns,
            "note": note,
            "empty": not bool(columns),
            "plugin": plugin.name,
            "is_pstree": is_pstree,
            "pstree_dump_index": pstree_dump_index,
        }
        return render(request, "website/partial_tree.html", context)

    raise Http404("404")


@login_required
def tree(request):
    # GET DATA
    """Plugin rows of the selected dumps as nested tree data for tree-shaped plugins (pstree, ...)."""
    plugin = request.GET.get("plugin")
    indexes = request.GET.getlist("indexes[]") or request.GET.getlist("indexes")
    if not indexes and request.GET.get("indexes"):
        indexes = [request.GET.get("indexes")]

    # GET PLUGIN INFO
    plugin = get_object_or_404(Plugin, name=plugin)
    title = PLUGIN_WITH_CHILDREN[plugin.name.lower()]

    # GET DICT OF COLOR AND CHECK PERMISSIONS
    dumps = Dump.objects.filter(index__in=indexes)
    for dump in dumps:
        if not user_can_see_dump(request.user, dump):
            return JsonResponse({"status_code": 403, "error": "Unauthorized"})

    # GET ALL RESULTS
    res = (
        Value.objects.select_related("result__plugin", "result__dump")
        .filter(result__plugin__name=plugin, result__dump__index__in=indexes)
        .filter(result__result=RESULT_STATUS_SUCCESS)
        .annotate(
            orochi_plugin=F("result__plugin__name"),
            orochi_name=F("result__dump__name"),
            orochi_index=F("result__dump__index"),
            orochi_os=F("result__dump__operating_system"),
            orochi_color=F("result__dump__color"),
            orochi_createdAt=F("result__updated_at"),
        )
        .values(
            "orochi_plugin",
            "orochi_name",
            "orochi_index",
            "orochi_os",
            "orochi_color",
            "orochi_createdAt",
            "value",
        )
    )

    if plugin.name.lower() == "linux.mountinfo.mountinfo":
        items = []
        for item in res:
            tmp = {k: item[k] for k in item.keys() - {"value"}}
            for k, v in item["value"].items():
                tmp[k] = v
            tmp["__children"] = []
            tmp["orochi_color"] = tmp["orochi_color"]
            items.append(tmp)

        nodes_by_id = {(node.get("orochi_name"), node.get("MOUNT ID")): node for node in items}
        roots = []
        for node in items:
            parent_id = node.get("PARENT_ID")
            mount_id = node.get("MOUNT ID")
            parent_key = (node.get("orochi_name"), parent_id)
            if parent_id != mount_id and parent_key in nodes_by_id:
                nodes_by_id[parent_key]["__children"].append(node)
            else:
                roots.append(node)

        data = [change_keys(r, title) for r in roots]
        return JsonResponse(data, safe=False)

    data = []
    for item in res:
        tmp = {k: item[k] for k in item.keys() - {"value"}}
        for k, v in item["value"].items():
            tmp[k] = v
        tmp = change_keys(tmp, title)
        tmp["orochi_color"] = tmp["orochi_color"]
        data.append(tmp)
    return JsonResponse(data, safe=False)


@login_required
def vt(request):
    """show vt report in dialog"""
    real_path, _dump = resolve_dump_file(request.GET.get("path"), request.user)
    if real_path and real_path.name.endswith(".vt.json"):
        with open(real_path) as f:
            data = json.loads(f.read())
        return render(
            request,
            "website/partial_json.html",
            {"data": data, "title": "VirusTotal Report"},
        )
    return render(
        request,
        "website/partial_json.html",
        {"error": "VT report not found", "title": "VirusTotal Report"},
    )


@login_required
def hex_view(request, index):
    """Render hex view for dump"""
    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        raise Http404("404")

    initial_offset = (request.GET.get("offset") or request.GET.get("goto") or "").strip()
    initial_search = (request.GET.get("search") or request.GET.get("findstr") or "").strip()
    back_to = request.GET.get("back", "").strip()

    is_htmx = (
        getattr(request, "htmx", False)
        or request.headers.get("HX-Request") == "true"
        or request.GET.get("modal") == "1"
    )

    file_size = get_local_dump_size(dump)

    context = {
        "index": index,
        "name": dump.name,
        "dump": dump,
        "file_size": file_size,
        "initial_offset": initial_offset,
        "initial_search": initial_search,
        "back_to": back_to,
        "is_standalone": not is_htmx,
    }
    template = "website/hex_view.html" if is_htmx else "website/dump_hex.html"
    return TemplateResponse(request, template, context)


@login_required
def get_hex(request, index):
    """Return Json data via json"""
    try:
        start = int(request.GET.get("start", 0)) * 16
        draw = int(request.GET.get("draw", 0))
        length = int(request.GET.get("length", 50)) * 16
    except ValueError:
        logger.warning("get_hex: invalid pagination parameters for %s", index, exc_info=True)
        return JsonResponse({"status_code": 404, "error": "Invalid pagination parameters."})

    if length <= 0:
        length = 50 * 16

    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return JsonResponse({"status_code": 403, "error": "Unauthorized"})

    try:
        local_dump_path = ensure_local_dump_path(dump)
        try:
            data, size = get_hex_rec(local_dump_path, length, start)
        except ValueError:
            data, size = get_hex_rec(local_dump_path, length, 0)
    except OSError:
        logger.warning("get_hex: dump file unavailable for %s", dump.index, exc_info=True)
        return JsonResponse(
            {
                "data": [],
                "recordsTotal": 0,
                "recordsFiltered": 0,
                "draw": draw,
                "error": "Dump file unavailable.",
            },
            status=404,
        )

    return JsonResponse(
        {
            "data": data,
            "recordsTotal": size,
            "recordsFiltered": size,
            "draw": draw,
        },
        status=200,
        safe=False,
    )


@login_required
def search_hex(request, index):
    """Search for string in memory, return occurence following actual position"""
    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return JsonResponse({"status_code": 403, "error": "Unauthorized"})

    findstr = request.GET.get("findstr", None)
    if not findstr:
        return JsonResponse({"found": -1, "pos": 0}, status=200)

    try:
        last_param = request.GET.get("last", "0")
        last = int(last_param) + 1 if last_param is not None and str(last_param).isdigit() else 0
    except (ValueError, TypeError) as e:
        return JsonResponse({"status_code": 404, "error": str(e)})

    pattern = re.compile(re.escape(findstr.encode("utf-8")), re.IGNORECASE)

    try:
        local_dump_path = ensure_local_dump_path(dump)
        if os.path.getsize(local_dump_path) == 0:
            return JsonResponse({"found": -1, "pos": 0}, status=200)
        with open(local_dump_path, "r+b") as f:
            map_file = mmap.mmap(f.fileno(), length=0, prot=mmap.PROT_READ)
            if m := pattern.search(map_file[last:]):
                new_offset, _ = m.span()
                return JsonResponse({"found": 1, "pos": new_offset + last}, status=200)
            if m := pattern.search(map_file[:]):
                new_offset, _ = m.span()
                return JsonResponse({"found": 1, "pos": new_offset}, status=200)
            return JsonResponse({"found": -1, "pos": 0}, status=200)
    except OSError:
        logger.warning("search_hex: dump file unavailable for %s", dump.index, exc_info=True)
        return JsonResponse(
            {"found": -1, "pos": 0, "error": "Dump file unavailable."},
            status=404,
        )


@login_required
def json_view(request, filepath):
    """Render json for hive dump"""
    real_path, _dump = resolve_dump_file(filepath, request.user)
    if not real_path or not real_path.name.endswith(".json"):
        raise Http404("404")
    with open(real_path) as f:
        values = json.load(f)
        context = {"data": json.dumps(values)}
    return TemplateResponse(request, "website/json_view.html", context)


@login_required
@role_required(is_not_readonly)
def restart(request):
    """Restart plugin on index"""
    if not getattr(request, "htmx", False) and request.META.get("HTTP_X_REQUESTED_WITH") != "XMLHttpRequest":
        return JsonResponse({"status_code": 405, "error": "Method Not Allowed"})

    index = request.GET.get("index") or request.POST.get("index")
    dump = get_object_or_404(get_objects_for_user(request.user, "website.can_see", klass=Dump), index=index)

    user_plugins_qs = UserPlugin.objects.filter(
        plugin__operating_system__in=[
            dump.operating_system,
            "Other",
        ],
        user=request.user,
        plugin__disabled=False,
        automatic=True,
    ).select_related("plugin")
    plugins = [up for up in user_plugins_qs if can_execute_plugin(request.user, up.plugin)]

    if request.method == "GET":
        context = {
            "plugins": plugins,
            "index": index,
            "dump": dump,
        }
        return render(request, "website/partial_restart_auto.html", context)

    if request.method == "POST":
        restart_failed = request.POST.get("restart_failed") == "on"
        scheduled_plugins: list[str] = []
        with transaction.atomic():
            plugins_id = []
            if plugins:
                plugins_id.extend([plugin.plugin.id for plugin in plugins])

            if restart_failed:
                # Cover both ERROR (5) and UNSATISFIED (4) results (#1665)
                failed_results = Result.objects.filter(
                    dump=dump,
                    result__in=[RESULT_STATUS_ERROR, RESULT_STATUS_UNSATISFIED],
                ).select_related("plugin")
                plugins_id.extend(
                    [res.plugin_id for res in failed_results if can_execute_plugin(request.user, res.plugin)]
                )

            if plugins_id := list(set(plugins_id)):
                results = list(Result.objects.filter(plugin__pk__in=plugins_id, dump=dump).select_related("plugin"))
                for result in results:
                    result.result = RESULT_STATUS_RUNNING
                Result.objects.bulk_update(results, ["result"])
                scheduled_plugins = sorted({r.plugin.name for r in results})
                transaction.on_commit(
                    lambda: _views_pkg().index_f_and_f(dump.pk, request.user.pk, password=None, restart=plugins_id)
                )
        if getattr(request, "htmx", False):
            if scheduled_plugins:
                msg = f"Scheduled {len(scheduled_plugins)} plugin(s): {', '.join(scheduled_plugins[:5])}"
                toast_type = "success"
            else:
                msg = "No failed or unsatisfied plugins matched to restart."
                toast_type = "info"
            return HttpResponse(
                "",
                headers={
                    "HX-Trigger": json.dumps(
                        {
                            "showMessage": {"title": "Restart Plugins", "content": msg, "type": toast_type},
                            "closeModal": True,
                        }
                    )
                },
            )
        return JsonResponse(
            {
                "ok": True,
                "scheduled_count": len(scheduled_plugins),
                "scheduled_plugins": scheduled_plugins,
            }
        )
    return JsonResponse({"ok": True, "scheduled_count": 0, "scheduled_plugins": []}, safe=False)


@login_required
@role_required(is_not_readonly)
@require_http_methods(["GET", "POST"])
def export(request):
    """Export extracted dump file to misp"""
    try:
        filepath = request.GET.get("path") or request.POST.get("path")
        if not filepath:
            return JsonResponse(
                {
                    "detail": "File path parameter 'path' is required.",
                    "message": "File path parameter 'path' is required.",
                },
                status=400,
            )

        # Allow passing index and plugin directly, or resolve from path / Value
        index = (
            request.GET.get("dump") or request.GET.get("index") or request.POST.get("dump") or request.POST.get("index")
        )
        plugin_name = request.GET.get("plugin") or request.POST.get("plugin")

        val_obj = None
        if index and plugin_name:
            dump = get_object_or_404(Dump, index=index)
            plugin = get_object_or_404(Plugin, name=plugin_name)
        else:
            val_obj = (
                Value.objects.filter(value__down_path=filepath).select_related("result__dump", "result__plugin").first()
            )
            if val_obj:
                dump = val_obj.result.dump
                plugin = val_obj.result.plugin
            else:
                parts = [p for p in Path(filepath).parts if p and p != "/"]
                dump = None
                for part in parts:
                    if Dump.objects.filter(index=part).exists():
                        dump = Dump.objects.get(index=part)
                        break
                if not dump:
                    return JsonResponse(
                        {
                            "detail": "Unable to determine memory dump from path.",
                            "message": "Dump not found.",
                        },
                        status=400,
                    )
                plugin = None
                for part in parts:
                    if Plugin.objects.filter(name=part).exists():
                        plugin = Plugin.objects.get(name=part)
                        break
                if not plugin:
                    return JsonResponse(
                        {
                            "detail": "Unable to determine Volatility plugin from path.",
                            "message": "Plugin not found.",
                        },
                        status=400,
                    )

        if not user_can_see_dump(request.user, dump):
            return HttpResponseForbidden("Unauthorized to access this dump.")

        from orochi.website.integrity import DumpIntegrityError, verify_dump_for_use

        try:
            verify_dump_for_use(dump, user=request.user)
        except DumpIntegrityError as exc:
            return JsonResponse({"detail": exc.public_message, "message": exc.public_message}, status=409)

        try:
            misp_info = Service.objects.get(name=SERVICE_MISP)
        except Service.DoesNotExist:
            return JsonResponse(
                {
                    "detail": "MISP service is not configured in Admin > Services.",
                    "message": "MISP service not configured.",
                },
                status=400,
            )

        # Validate file presence on disk, confined to this dump's folder
        p_file, file_dump = resolve_dump_file(filepath, request.user)
        if not p_file or file_dump.pk != dump.pk:
            return JsonResponse(
                {
                    "detail": "Extracted file not found on disk for this dump.",
                    "message": "File not found on disk.",
                },
                status=400,
            )
        filepath = str(p_file)

        proxy_dict = misp_info.proxy if (misp_info.proxy and isinstance(misp_info.proxy, dict)) else None
        misp = _views_pkg().PyMISP(misp_info.url, misp_info.decrypted_key, misp_info.verify_ssl, proxies=proxy_dict)
        event = MISPEvent()
        from orochi.website.tlp import misp_distribution

        event.info = f"From orochi: {plugin.name}@{dump.name}"
        event.distribution = misp_distribution(dump.tlp)
        event.threat_level_id = 1 if dump.risk_score >= 75 else 2 if dump.risk_score >= 50 else 3
        event.analysis = 2
        event.add_tag("orochi")
        event.add_tag("memory-forensics")

        # Create file object
        file_obj = FileObject(filepath)
        event.add_object(file_obj)

        if not val_obj:
            val_obj = Value.objects.filter(result__plugin=plugin, result__dump=dump, value__down_path=filepath).first()

        if val_obj and isinstance(val_obj.value, dict):
            s = val_obj.value

            # ADD CLAMAV SIGNATURE
            if s.get("clamav") and s["clamav"] != "-":
                clamav_obj = MISPObject("av-signature")
                clamav_obj.add_attribute("signature", value=s["clamav"])
                clamav_obj.add_attribute("software", value="clamav")
                file_obj.add_reference(clamav_obj.uuid, "attributed-to")
                event.add_object(clamav_obj)

            # ADD VT SIGNATURE
            vt_path = Path(f"{filepath}.vt.json")
            if vt_path.exists():
                try:
                    with open(vt_path) as f:
                        vt = json.load(f)
                    vt_obj = MISPObject("virustotal-report")
                    vt_obj.add_attribute("last-submission", value=vt.get("scan_date", ""))
                    vt_obj.add_attribute(
                        "detection-ratio",
                        value=f"{vt.get('positives', 0)}/{vt.get('total', 0)}",
                    )
                    vt_obj.add_attribute("permalink", value=vt.get("permalink", ""))
                    file_obj.add_reference(vt_obj.uuid, "attributed-to")
                    event.add_object(vt_obj)
                except Exception as ex:
                    logger.warning(f"Could not load VT json for MISP: {ex}")

        res = misp.add_event(event)
        event_id = res.get("Event", {}).get("id") if isinstance(res, dict) else getattr(event, "id", None)
        return JsonResponse(
            {
                "success": True,
                "message": f"MISP export successful (Event ID: {event_id})",
                "event_id": event_id,
            }
        )
    except Exception:
        logger.exception("MISP export failed")
        msg = "MISP export failed, check the server logs for details."
        return JsonResponse({"detail": msg, "message": msg, "errors": msg}, status=400, safe=False)


@login_required
def info(request):
    """Get index info"""
    dump = get_object_or_404(Dump, index=request.GET.get("index"))
    if not user_can_see_dump(request.user, dump):
        raise Http404("404")
    return TemplateResponse(request, "website/partial_index_info.html", {"dump": dump})


@login_required
def indices(request):
    """List of available indexes for sidebar refresh"""
    from django.db.models import Exists, OuterRef

    has_auto_plugins = UserPlugin.objects.filter(
        user=request.user,
        automatic=True,
        plugin__operating_system__in=[OuterRef("operating_system"), "Other"],
        plugin__disabled=False,
    )

    context = {
        "dumps": get_objects_for_user(request.user, "website.can_see")
        .annotate(has_auto=Exists(has_auto_plugins))
        .values_list(*INDEX_VALUES_LIST)
        .order_by(*DUMP_ORDER_BY),
        "cases": Case.objects.visible_to(request.user).prefetch_related("evidences", "collaborators"),
        "readonly": not is_not_readonly(request.user),
    }
    return TemplateResponse(request, "website/partial_indices.html", context)


@login_required
def index(request):
    """List of available indexes"""
    from django.db.models import Exists, OuterRef

    has_auto_plugins = UserPlugin.objects.filter(
        user=request.user,
        automatic=True,
        plugin__operating_system__in=[OuterRef("operating_system"), "Other"],
        plugin__disabled=False,
    )

    context = {
        "dumps": get_objects_for_user(request.user, "website.can_see")
        .annotate(has_auto=Exists(has_auto_plugins))
        .values_list(*INDEX_VALUES_LIST)
        .order_by(*DUMP_ORDER_BY),
        "main_page": True,
        "selected_indexes": [],
        "selected_plugin": None,
        "selected_query": None,
        "cases": Case.objects.visible_to(request.user).prefetch_related("evidences", "collaborators"),
        "readonly": not is_not_readonly(request.user),
    }
    return TemplateResponse(request, "website/index.html", context)


@login_required
def download(request):
    """Download dump data"""
    from orochi.website.audit import record_semantic_audit

    real_path, _dump = resolve_dump_file(request.GET.get("path"), request.user)
    if not real_path:
        raise Http404("404")

    if _dump:
        from orochi.website.integrity import DumpIntegrityError, verify_dump_for_use

        try:
            verify_dump_for_use(_dump, user=request.user)
        except DumpIntegrityError as exc:
            return HttpResponse(exc.public_message, status=409, content_type="text/plain")

    filename = real_path.name.replace('"', "")
    record_semantic_audit(
        request.user,
        "dump_download",
        filename,
        {"dump_index": str(_dump.index) if _dump else ""},
    )
    if request.headers.get("X-Accel-Support") == "yes" or getattr(settings, "USE_X_ACCEL_REDIRECT", False):
        rel_path = real_path.relative_to(os.path.realpath(settings.MEDIA_ROOT)).as_posix()
        response = HttpResponse()
        response["X-Accel-Redirect"] = f"/protected_media/{rel_path}"
        response["Content-Type"] = "application/force-download"
        response["Content-Disposition"] = f'attachment; filename="{filename}"'
        return response

    # Streamed from disk in blocks: dumps can be many GB
    response = FileResponse(open(real_path, "rb"), content_type="application/force-download")  # noqa: SIM115
    response["Content-Disposition"] = f'inline; filename="{filename}"'
    return response


@login_required
@role_required(is_analyst_or_admin)
def edit(request):
    """Edit index information"""
    dump = get_object_or_404(Dump, index=request.GET.get("index"))

    if not user_can_see_dump(request.user, dump):
        return JsonResponse({"status_code": 403, "error": "Unauthorized"})

    context = {
        "form": EditDumpForm(
            instance=dump,
            initial={
                "authorized_users": list(
                    get_users_with_perms(
                        dump,
                        only_with_perms_in=["can_see"],
                        attach_perms=False,
                        with_superusers=True,
                    )
                    .exclude(pk=request.user.pk)
                    .values_list("pk", flat=True)
                )
            },
            user=request.user,
        ),
        "index": dump.index,
    }

    if getattr(request, "htmx", False):
        return render(request, "website/partial_index_edit.html", context)

    data = {
        "html_form": render_to_string(
            "website/partial_index_edit.html",
            context,
            request=request,
        )
    }
    return JsonResponse(data)


@login_required
@role_required(is_analyst_or_admin)
@never_cache
def create(request):
    """Manage new index creation"""
    if getattr(request, "htmx", False):
        return render(
            request,
            "website/partial_index_create.html",
            {"form": DumpForm(current_user=request.user), "errors": None},
        )
    return JsonResponse(
        {
            "html_form": render_to_string(
                "website/partial_index_create.html",
                {"form": DumpForm(current_user=request.user), "errors": None},
                request=request,
            )
        }
    )


__all__ = [
    "analysis",
    "create",
    "diff_view",
    "download",
    "dump_narrative",
    "dump_narrative_export",
    "dump_network",
    "dump_process_dossier",
    "dump_process_tree",
    "dump_secrets",
    "dump_triage",
    "edit",
    "export",
    "generate",
    "get_hex",
    "hex_view",
    "index",
    "indices",
    "info",
    "json_view",
    "parameters",
    "partial_dump_network",
    "restart",
    "search_hex",
    "temporal_diff",
    "tree",
    "vt",
]

from django.urls import path, register_converter
from django.views.generic import RedirectView

from orochi.website import views


class MultiindexConverter:
    """URL converter for comma separated dump indexes."""

    regex = "[A-Za-z0-9_.,-]+"

    def to_python(self, value):
        """Split the path segment into a list of indexes."""
        return [x.strip() for x in value.split(",") if x.strip()]

    def to_url(self, value):
        """Join a list of indexes with commas."""
        if isinstance(value, (list, tuple)):
            return ",".join(str(x) for x in value)
        return value


class QueryConverter:
    """URL converter accepting any text (search queries)."""

    regex = ".*"

    def to_python(self, value):
        """Return the segment unchanged."""
        return value

    def to_url(self, value):
        """Return the value unchanged."""
        return value


register_converter(MultiindexConverter, "idxs")
register_converter(QueryConverter, "query")


app_name = "website"
urlpatterns = [
    path("", views.index, name="home"),
    path("index", views.index, name="index"),
    path("indices", views.indices, name="indices"),
    path(
        "indexes/<idxs:indexes>/plugin/<str:plugin>/query/<query:query>",
        views.bookmarks,
        name="bookmarks",
    ),
    path(
        "indexes/<idxs:indexes>/plugin/<str:plugin>",
        views.bookmarks,
        name="bookmarks",
    ),
    path("info", views.info, name="index_info"),
    path("create", views.create, name="index_create"),
    path("edit", views.edit, name="index_edit"),
    path("restart", views.restart, name="index_restart"),
    path("analysis", views.analysis, name="analysis"),
    path("generate", views.generate, name="generate"),
    path("tree", views.tree, name="tree"),
    path("parameters", views.parameters, name="parameters"),
    path("export", views.export, name="export"),
    path("export_result", views.export_plugin_result, name="export_plugin_result"),
    path("result_history", views.result_history, name="result_history"),
    path("result_run/<int:run_id>/snapshot", views.result_run_snapshot, name="result_run_snapshot"),
    path(
        "result_run/<int:run_id>/snapshot/delete", views.result_run_snapshot_delete, name="result_run_snapshot_delete"
    ),
    # FOLDERS
    path("folder_create", views.folder_create, name="folder_create"),
    path("recycle_bin", views.recycle_bin, name="recycle_bin"),
    # CASES / EVIDENCE
    path("case_create", views.case_create, name="case_create"),
    path("case_edit", views.case_edit, name="case_edit"),
    path(
        "case_change_status/<int:pk>",
        views.case_change_status,
        name="case_change_status",
    ),
    path("case_delete/<int:pk>", views.case_delete, name="case_delete"),
    path("case/<int:pk>", views.case_detail, name="case_detail"),
    path("sandbox_submit", views.sandbox_submit, name="sandbox_submit"),
    path("case_export/<int:pk>", views.case_export, name="case_export"),
    path("case_import", views.case_import, name="case_import"),
    path("case/<int:pk>/evidence/<int:evidence_id>/cortex", views.cortex_submit, name="cortex_submit"),
    path("case_report/<int:pk>", views.case_report, name="case_report"),
    path(
        "case_mitre_export/<int:pk>",
        views.case_mitre_export,
        name="case_mitre_export",
    ),
    path("evidence_create", views.evidence_create, name="evidence_create"),
    path("evidence_delete/<int:pk>", views.evidence_delete, name="evidence_delete"),
    path("finding_create/<int:evidence_pk>", views.finding_create, name="finding_create"),
    path("finding_edit/<int:pk>", views.finding_edit, name="finding_edit"),
    path("finding_delete/<int:pk>", views.finding_delete, name="finding_delete"),
    path(
        "value_annotations/<int:value_id>",
        views.value_annotations,
        name="value_annotations",
    ),
    path(
        "delete_value_annotation/<int:pk>",
        views.delete_value_annotation,
        name="delete_value_annotation",
    ),
    # SECRETS & TRIAGE & AI NARRATIVE & PROCESS TREE & IOC HUB
    path("dump/<str:index>/secrets", views.dump_secrets, name="dump_secrets"),
    path("dump/<str:index>/triage", views.dump_triage, name="dump_triage"),
    path("dump/<str:index>/triage/bulk", views.triage_bulk, name="triage_bulk"),
    path(
        "dump/<str:index>/triage/<int:finding_id>/disposition",
        views.triage_finding_disposition,
        name="triage_finding_disposition",
    ),
    path("playbooks", views.list_playbooks, name="list_playbooks"),
    path("playbooks/workflow", views.workflow_editor, name="workflow_editor_new"),
    path("playbooks/workflow/<str:playbook_id>", views.workflow_editor, name="workflow_editor"),
    path("playbooks/run/<int:pk>", views.workflow_run, name="workflow_run"),
    path("operations", views.operations_dashboard, name="operations"),
    path("audit", views.audit_log_view, name="audit_log"),
    path("hosts/", views.hosts_list, name="hosts_list"),
    path("triage/suppressions", views.triage_suppressions, name="triage_suppressions"),
    path("host/<int:pk>/", views.host_detail, name="host_detail"),
    path("host/by-name", views.host_by_name, name="host_by_name"),
    path("watchlists", views.watchlists, name="watchlists"),
    path("rules-hub/", views.rules_hub, name="rules_hub"),
    path("rules-hub", RedirectView.as_view(pattern_name="website:rules_hub", query_string=True)),
    path("result_run/diff/<int:run_a_id>/<int:run_b_id>", views.result_run_diff, name="result_run_diff"),
    path("dump/<str:index>/playbooks", views.dump_playbooks, name="dump_playbooks"),
    path("dump/<str:index>/narrative", views.dump_narrative, name="dump_narrative"),
    path("dump/<str:index>/process-tree", views.dump_process_tree, name="dump_process_tree"),
    path("dump/<str:index>/process/<int:pid>/dossier", views.dump_process_dossier, name="dump_process_dossier"),
    path("dump/<str:index>/iocs", views.dump_iocs, name="dump_iocs"),
    path("dump/<str:index>/network", views.dump_network, name="dump_network"),
    path("dump/<str:index>/network/partial", views.partial_dump_network, name="partial_dump_network"),
    path("dump/<str:index>/iocs/enrich/<int:ioc_id>", views.ioc_enrich, name="ioc_enrich"),
    path("dump/<str:index>/iocs/enrich-all", views.ioc_enrich_all, name="ioc_enrich_all"),
    path("dump/<str:index>/iocs/export-misp", views.ioc_export_misp, name="ioc_export_misp"),
    path("dump/<str:index>/iocs/export-file", views.ioc_export_file, name="ioc_export_file"),
    path("ioc/<str:ioc_type>/pivot", views.ioc_pivot_view, name="ioc_pivot"),
    path("hunt/", views.hunt_console, name="hunt"),
    path("hunt/<int:pk>/", views.hunt_detail, name="hunt_detail"),
    path("service/test-connection", views.test_service_connection, name="test_service_connection"),
    path(
        "dump/<str:index>/narrative/<int:narrative_id>/export",
        views.dump_narrative_export,
        name="dump_narrative_export",
    ),
    path("promote_to_finding", views.promote_to_finding, name="promote_to_finding"),
    # DOWNLOAD FILES
    path("download", views.download, name="download"),
    # EXTERNAL VIEW
    path("json_view/<path:filepath>", views.json_view, name="json_view"),
    path("hex_view/<str:index>", views.hex_view, name="hex_view"),
    path("get_hex/<str:index>", views.get_hex, name="get_hex"),
    path("search_hex/<str:index>", views.search_hex, name="search_hex"),
    path("global_search", views.global_search, name="global_search"),
    path(
        "add_to_case_from_search",
        views.add_to_case_from_search,
        name="add_to_case_from_search",
    ),
    path("vt", views.vt, name="vt"),
    path(
        "diff_view/<str:index_a>/<str:index_b>/<str:plugin>",
        views.diff_view,
        name="diff_view",
    ),
    path(
        "temporal_diff/<str:index_a>/<str:index_b>/",
        views.temporal_diff,
        name="temporal_diff",
    ),
    # USER PAGE
    path("edit_bookmark", views.edit_bookmark, name="edit_bookmark"),
    path("add_bookmark", views.add_bookmark, name="add_bookmark"),
    # SYMBOLS
    path("banner_symbols", views.banner_symbols, name="banner_symbols"),
    path("upload_symbols", views.upload_symbols, name="upload_symbols"),
    path("upload_packages", views.upload_packages, name="upload_packages"),
    path("download_isf", views.download_isf, name="download_isf"),
    path("list_symbols", views.list_symbols, name="list_symbols"),
    # CANONICAL TRAILING-SLASH & LEGACY ALIAS REDIRECTS (GET)
    path("operations/", RedirectView.as_view(pattern_name="website:operations", query_string=True)),
    path("audit/", RedirectView.as_view(pattern_name="website:audit_log", query_string=True)),
    path("watchlists/", RedirectView.as_view(pattern_name="website:watchlists", query_string=True)),
    path("playbooks/", RedirectView.as_view(pattern_name="website:list_playbooks", query_string=True)),
    path("playbooks/workflow/", RedirectView.as_view(pattern_name="website:workflow_editor_new", query_string=True)),
    path("triage/suppressions/", RedirectView.as_view(pattern_name="website:triage_suppressions", query_string=True)),
    path("symbols", RedirectView.as_view(pattern_name="website:list_symbols", query_string=True)),
    path("symbols/", RedirectView.as_view(pattern_name="website:list_symbols", query_string=True)),
    # INTERNAL
    path("auth-check", views.auth_check, name="auth_check"),
]

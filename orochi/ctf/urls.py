from django.urls import path
from django.views.generic import RedirectView

from orochi.ctf import views

app_name = "ctf"

urlpatterns = [
    path("case/<int:pk>/ctf", views.case_ctf, name="case_ctf"),
    path("case/<int:pk>/ctf/questions", views.case_ctf_question_create, name="case_ctf_question_create"),
    path(
        "case/<int:pk>/ctf/questions/<int:question_id>/delete",
        views.case_ctf_question_delete,
        name="case_ctf_question_delete",
    ),
    path(
        "case/<int:pk>/ctf/questions/<int:question_id>/edit",
        views.case_ctf_question_edit,
        name="case_ctf_question_edit",
    ),
    path("case/<int:pk>/ctf/reset", views.case_ctf_reset, name="case_ctf_reset"),
    path("case/<int:pk>/ctf/scoreboard", views.case_ctf_scoreboard, name="case_ctf_scoreboard"),
    path(
        "case/<int:pk>/ctf/objective_hints/<int:hint_id>/unlock",
        views.case_ctf_objective_unlock,
        name="case_ctf_objective_unlock",
    ),
    path("ctf/", RedirectView.as_view(pattern_name="ctf:ctf_challenges", query_string=True)),
    path("ctf/challenges", views.ctf_challenges, name="ctf_challenges"),
    path("ctf/challenges/<int:pk>/start", views.ctf_challenge_start, name="ctf_challenge_start"),
    path("case/<int:pk>/ctf/settings", views.case_ctf_settings, name="case_ctf_settings"),
    path("case/<int:pk>/ctf/objectives", views.case_ctf_objective_create, name="case_ctf_objective_create"),
    path(
        "case/<int:pk>/ctf/objectives/<int:objective_id>/delete",
        views.case_ctf_objective_delete,
        name="case_ctf_objective_delete",
    ),
    path(
        "case/<int:pk>/ctf/objectives/<int:objective_id>/category",
        views.case_ctf_objective_category,
        name="case_ctf_objective_category",
    ),
    path("case/<int:pk>/ctf/categories", views.case_ctf_category_create, name="case_ctf_category_create"),
    path(
        "case/<int:pk>/ctf/categories/<int:category_id>/rename",
        views.case_ctf_category_rename,
        name="case_ctf_category_rename",
    ),
    path(
        "case/<int:pk>/ctf/categories/<int:category_id>/delete",
        views.case_ctf_category_delete,
        name="case_ctf_category_delete",
    ),
    path(
        "case/<int:pk>/ctf/objectives/promote",
        views.case_ctf_promote_evidences,
        name="case_ctf_promote_evidences",
    ),
    path(
        "case/<int:pk>/ctf/discoveries/submit",
        views.case_ctf_discovery_submit,
        name="case_ctf_discovery_submit",
    ),
    path(
        "case/<int:pk>/ctf/scenario/export",
        views.case_ctf_scenario_export,
        name="case_ctf_scenario_export",
    ),
    path(
        "case/<int:pk>/ctf/scenario/import",
        views.case_ctf_scenario_import,
        name="case_ctf_scenario_import",
    ),
    path("ctf_discovery_submit", views.ctf_discovery_modal, name="ctf_discovery_modal"),
    path("case/<int:pk>/ctf/questions/<int:question_id>/submit", views.case_ctf_submit, name="case_ctf_submit"),
    path("case/<int:pk>/ctf/hints/<int:hint_id>/unlock", views.case_ctf_unlock, name="case_ctf_unlock"),
]

"""Exercise taxonomy (#1542): categories defined by the instructor and score by category."""

import json

import pytest
from django.urls import reverse

from orochi.ctf import services as ctf
from orochi.ctf.models import CTFCategory, CTFObjective
from orochi.website.models import Case

pytestmark = pytest.mark.django_db

PROCESS_ROW = {"PID": 4820, "ImageFileName": "svchost.exe"}
NETWORK_ROW = {"ForeignAddr": "198.51.100.23", "ForeignPort": 4444}
BENIGN_ROW = {"PID": 1200, "ImageFileName": "explorer.exe"}


def api(name, case, *args):
    """URL of a CTF endpoint of the case."""
    return reverse(f"api:{name}", args=[case.pk, *args])


def send(client, method, url, payload=None):
    """Send a JSON request with the test client."""
    return getattr(client, method)(url, data=json.dumps(payload or {}), content_type="application/json")


def make_exercise(instructor, *students, name="Taxonomy CTF"):
    """Exercise with penalties, First Blood and dynamic scoring, two objectives (one with a hint) and a question."""
    case = Case.objects.create(
        name=name,
        user=instructor,
        is_ctf=True,
        ctf_fp_penalty=20,
        ctf_first_blood_bonus=10,
        ctf_dynamic_scoring=True,
    )
    case.collaborators.add(*students)
    ctf.create_objective(
        case,
        title="Injected svchost",
        entity_type="process",
        criteria={"pid": 4820},
        points=100,
        required_mitre="T1055",
        order=1,
        hints=[("Look at the parent", 15)],
    )
    ctf.create_objective(
        case, title="C2", entity_type="network", criteria={"foreign_ip": "198.51.100.23"}, points=60, order=2
    )
    ctf.create_question(case, question_text="Port?", answer="4444", points=50)
    return case


@pytest.fixture
def exercise(user, analyst_user, readonly_user):
    """Exercise of ``user`` with two students."""
    return make_exercise(user, analyst_user, readonly_user)


def play(case, first, second):
    """Same submissions on any exercise: hint, bonuses, decay, false positive, duplicate and a question."""
    objective = case.ctf_objectives.get(order=1)
    ctf.unlock_objective_hint(objective.hints.get(), first)
    for student, row, mitre in (
        (first, PROCESS_ROW, "T1055"),
        (first, PROCESS_ROW, ""),
        (first, BENIGN_ROW, ""),
        (second, PROCESS_ROW, ""),
        (second, NETWORK_ROW, ""),
    ):
        plugin = "windows.netscan.NetScan" if row is NETWORK_ROW else "windows.pslist.PsList"
        ctf.submit_discovery(case, student, plugin=plugin, result_row=row, submitted_mitre=mitre)
    ctf.submit_answer(case.ctf_questions.get(), first, "4444")


def scores(entries):
    """``{category name: points}`` of a ``category_scores`` list."""
    return {entry["name"]: entry["points"] for entry in entries}


def test_api_score_by_category_in_result_and_leaderboard(client, exercise, user, analyst_user):
    """Two categories, one objective each: the points of the solved one are reported under its category."""
    client.force_login(user)
    execution = send(client, "post", api("ctf_create_category", exercise), {"name": "Execution"})
    network = send(client, "post", api("ctf_create_category", exercise), {"name": "Command and control"})
    assert execution.status_code == network.status_code == 201
    process_obj, network_obj = exercise.ctf_objectives.order_by("order")
    for objective, category in ((process_obj, execution), (network_obj, network)):
        response = send(
            client,
            "patch",
            api("ctf_set_objective_category", exercise, objective.pk),
            {"category_id": category.json()["id"]},
        )
        assert response.status_code == 200
        assert response.json()["category"]["name"] == category.json()["name"]
    listed = client.get(api("ctf_list_categories", exercise)).json()
    assert [(c["name"], c["objectives_count"]) for c in listed] == [("Execution", 1), ("Command and control", 1)]

    client.force_login(analyst_user)
    result = send(
        client,
        "post",
        api("ctf_submit_discovery", exercise),
        {"plugin": "windows.pslist.PsList", "result_row": PROCESS_ROW},
    ).json()
    assert result["is_tp"] and result["awarded_points"] == 110  # 100 and First Blood 10%

    metrics = client.get(api("ctf_metrics", exercise)).json()
    assert metrics["total_points"] == 110
    assert scores(metrics["category_scores"]) == {"Execution": 110, "Command and control": 0, "Other": 0}
    assert [c["solved_count"] for c in metrics["category_scores"][:2]] == [1, 0]
    (row,) = client.get(api("ctf_leaderboard", exercise)).json()
    assert row["total_points"] == 110
    assert row["category_scores"] == metrics["category_scores"]
    # The student sees the category the instructor assigned
    objectives = client.get(api("ctf_list_objectives", exercise)).json()
    assert [o["category"]["name"] for o in objectives] == ["Execution", "Command and control"]


def test_categories_do_not_change_totals(client, user, analyst_user, readonly_user):
    """The same submissions give the same totals with and without categories, bonuses and hint costs included."""
    plain = make_exercise(user, analyst_user, readonly_user, name="Plain")
    grouped = make_exercise(user, analyst_user, readonly_user, name="Grouped")
    category = ctf.create_category(grouped, "Execution")
    ctf.set_objective_category(grouped.ctf_objectives.get(order=1), category.pk)
    for case in (plain, grouped):
        play(case, analyst_user, readonly_user)

    client.force_login(user)
    boards = {case.name: client.get(api("ctf_leaderboard", case)).json() for case in (plain, grouped)}
    ignored = {"category_scores", "last_solve_at"}
    assert [{k: v for k, v in r.items() if k not in ignored} for r in boards["Plain"]] == [
        {k: v for k, v in r.items() if k not in ignored} for r in boards["Grouped"]
    ]
    by_user = {r["username"]: r for r in boards["Grouped"]}
    # 100 + 10 First Blood + 25 MITRE - 15 hint; the question gives 50 + 5 First Blood, the false positive -20
    first = by_user[analyst_user.username]
    assert first["total_points"] == 155
    assert scores(first["category_scores"]) == {"Execution": 120, "Other": 35}
    for row in boards["Grouped"]:
        assert sum(scores(row["category_scores"]).values()) == row["total_points"]


def test_exercise_without_categories_is_unchanged(client, exercise, user, analyst_user, readonly_user):
    """Without a taxonomy the scores are those of before and nothing about categories is shown."""
    play(exercise, analyst_user, readonly_user)
    client.force_login(analyst_user)
    board = {r["username"]: r for r in client.get(api("ctf_leaderboard", exercise)).json()}
    assert board[analyst_user.username]["total_points"] == 155
    assert all(row["category_scores"] == [] for row in board.values())
    assert client.get(api("ctf_metrics", exercise)).json()["category_scores"] == []
    assert "categor" not in ctf.export_scenario(exercise)
    html = client.get(reverse("ctf:case_ctf", args=[exercise.pk]), HTTP_HX_REQUEST="true").content.decode()
    assert "ctf-my-category-scores" not in html
    html = client.get(reverse("ctf:case_ctf_scoreboard", args=[exercise.pk])).content.decode()
    assert "ctf-scoreboard-table" in html and "ctf-category-table" not in html


def test_total_below_zero_is_explained_by_other(exercise, analyst_user):
    """False positive penalties are in the entry without id, also when the total stops at zero."""
    ctf.create_category(exercise, "Execution")
    ctf.submit_discovery(exercise, analyst_user, plugin="windows.pslist.PsList", result_row=BENIGN_ROW)
    metrics = ctf.user_discovery_metrics(exercise, analyst_user)
    assert metrics["total_points"] == 0
    assert scores(metrics["category_scores"]) == {"Execution": 0, "Other": -20}


def test_api_category_lifecycle_and_validation(client, exercise, user, analyst_user, readonly_user):
    """Rename and delete keep objectives and points; invalid names and foreign categories are refused."""
    client.force_login(user)
    created = send(client, "post", api("ctf_create_category", exercise), {"name": "  Execution "}).json()
    assert created["name"] == "Execution"
    for name in ("EXECUTION", "   "):
        assert send(client, "post", api("ctf_create_category", exercise), {"name": name}).status_code == 400
    objective = exercise.ctf_objectives.get(order=1)
    ctf.set_objective_category(objective, created["id"])
    play(exercise, analyst_user, readonly_user)

    url = api("ctf_rename_category", exercise, created["id"])
    # Changing only the case of its own name is allowed
    assert send(client, "patch", url, {"name": "execution"}).status_code == 200
    renamed = send(client, "patch", url, {"name": "Malware"}).json()
    assert renamed == {"id": created["id"], "name": "Malware", "objectives_count": 1}
    before = {r["username"]: r["total_points"] for r in ctf.leaderboard(exercise)}

    other_case = Case.objects.create(name="Other CTF", user=user, is_ctf=True)
    foreign = ctf.create_category(other_case, "Malware")  # same name, another exercise
    objective_url = api("ctf_set_objective_category", exercise, objective.pk)
    assert send(client, "patch", objective_url, {"category_id": foreign.pk}).status_code == 400
    assert send(client, "patch", objective_url, {}).status_code == 422
    payload = {"title": "X", "criteria": {"pid": 1}, "category_id": foreign.pk}
    assert send(client, "post", api("ctf_create_objective", exercise), payload).status_code == 400
    payload["category_id"] = created["id"]
    response = send(client, "post", api("ctf_create_objective", exercise), payload)
    assert response.status_code == 201 and response.json()["category"]["name"] == "Malware"
    assert send(client, "patch", api("ctf_rename_category", exercise, foreign.pk), {"name": "Y"}).status_code == 404

    assert client.delete(api("ctf_delete_category", exercise, created["id"])).status_code == 200
    assert client.delete(api("ctf_delete_category", exercise, created["id"])).status_code == 404
    objective.refresh_from_db()
    assert objective.category is None
    assert {r["username"]: r["total_points"] for r in ctf.leaderboard(exercise)} == before


def test_students_cannot_manage_the_taxonomy(client, exercise, analyst_user):
    """Only the instructor defines and assigns categories, through the API and the panel."""
    category = ctf.create_category(exercise, "Execution")
    objective = exercise.ctf_objectives.get(order=1)
    client.force_login(analyst_user)
    assert client.get(api("ctf_list_categories", exercise)).status_code == 200
    assert send(client, "post", api("ctf_create_category", exercise), {"name": "X"}).status_code == 403
    assert send(client, "patch", api("ctf_rename_category", exercise, category.pk), {"name": "X"}).status_code == 403
    assert client.delete(api("ctf_delete_category", exercise, category.pk)).status_code == 403
    url = api("ctf_set_objective_category", exercise, objective.pk)
    assert send(client, "patch", url, {"category_id": category.pk}).status_code == 403
    for name, args in (
        ("case_ctf_category_create", [exercise.pk]),
        ("case_ctf_category_rename", [exercise.pk, category.pk]),
        ("case_ctf_category_delete", [exercise.pk, category.pk]),
        ("case_ctf_objective_category", [exercise.pk, objective.pk]),
    ):
        assert client.post(reverse(f"ctf:{name}", args=args), {"name": "X"}).status_code == 403
    assert list(exercise.ctf_categories.values_list("name", flat=True)) == ["Execution"]


def test_competition_mode_hides_category_scores(client, exercise, user, analyst_user, readonly_user):
    """Category scores would reveal verdicts: they stay hidden like the rest in Competition mode."""
    category = ctf.create_category(exercise, "Execution")
    ctf.set_objective_category(exercise.ctf_objectives.get(order=1), category.pk)
    play(exercise, analyst_user, readonly_user)
    ctf.update_settings(exercise, ctf_mode="competition")
    client.force_login(analyst_user)
    assert client.get(api("ctf_metrics", exercise)).json() == {"blind": True}
    assert client.get(api("ctf_leaderboard", exercise)).json() == []
    html = client.get(reverse("ctf:case_ctf", args=[exercise.pk]), HTTP_HX_REQUEST="true").content.decode()
    assert "ctf-my-category-scores" not in html
    html = client.get(reverse("ctf:case_ctf_scoreboard", args=[exercise.pk])).content.decode()
    assert "ctf-category-table" not in html


def test_panel_manages_categories_and_shows_scores(client, exercise, user, analyst_user, readonly_user):
    """The instructor creates, renames, assigns and deletes in the panel; students see the score by category."""
    headers = {"HTTP_HX_REQUEST": "true"}

    def post(view, *args, **data):
        """Post to a panel URL and return the HTML."""
        response = client.post(reverse(f"ctf:{view}", args=[exercise.pk, *args]), data, **headers)
        assert response.status_code == 200
        return response.content.decode()

    client.force_login(user)
    assert "Category &#x27;Persistence&#x27; added" in post("case_ctf_category_create", name="Persistence")
    assert "already exists" in post("case_ctf_category_create", name="persistence")
    category = exercise.ctf_categories.get()
    post("case_ctf_category_rename", category.pk, name="Execution")
    objective = exercise.ctf_objectives.get(order=1)
    html = post("case_ctf_objective_category", objective.pk, category=category.pk)
    assert f'<option value="{category.pk}" selected>Execution</option>' in html
    post(
        "case_ctf_objective_create",
        title="Run key",
        entity_type="registry",
        criteria='{"key_path": "*run"}',
        points=10,
        order=3,
        category=category.pk,
    )
    assert CTFObjective.objects.get(title="Run key").category == category
    assert "does not belong to this exercise" in post("case_ctf_objective_category", objective.pk, category="abc")

    play(exercise, analyst_user, readonly_user)
    client.force_login(analyst_user)
    html = client.get(reverse("ctf:case_ctf", args=[exercise.pk]), **headers).content.decode()
    assert "ctf-my-category-scores" in html and "ctf-taxonomy" not in html
    assert "ctf-category-table" in client.get(reverse("ctf:case_ctf_scoreboard", args=[exercise.pk])).content.decode()

    client.force_login(user)
    post("case_ctf_objective_category", objective.pk, category="")
    objective.refresh_from_db()
    assert objective.category is None
    post("case_ctf_category_delete", category.pk)
    assert not exercise.ctf_categories.exists() and exercise.ctf_objectives.count() == 3


@pytest.mark.parametrize("fmt", ["yaml", "json"])
def test_scenario_roundtrip_keeps_the_taxonomy(exercise, user, fmt):
    """Export and import keep the categories, the empty ones too, and their objectives."""
    execution = ctf.create_category(exercise, "Execution")
    ctf.create_category(exercise, "Empty")
    ctf.set_objective_category(exercise.ctf_objectives.get(order=1), execution.pk)
    content = ctf.export_scenario(exercise, fmt=fmt)

    target = Case.objects.create(name="Imported", user=user)
    ctf.create_category(target, "EXECUTION")  # reused, not duplicated
    ctf.import_scenario(target, content)
    assert list(target.ctf_categories.values_list("name", flat=True)) == ["EXECUTION", "Empty"]
    assert [o.category and o.category.name for o in target.ctf_objectives.order_by("order")] == ["EXECUTION", None]
    ctf.import_scenario(target, content, replace_existing=True)
    assert list(target.ctf_categories.values_list("name", flat=True)) == ["Execution", "Empty"]


@pytest.mark.parametrize(
    "scenario",
    [
        "categories: Execution",
        "categories: [{name: Execution}]",
        "objectives: [{title: A, criteria: {pid: 1}, category: [x]}]",
        f"categories: ['{'x' * 101}']",
    ],
)
def test_scenario_with_invalid_categories_is_refused(exercise, scenario):
    """The import is all or nothing."""
    with pytest.raises(ctf.ScenarioImportError):
        ctf.import_scenario(exercise, scenario, replace_existing=True)
    assert not CTFCategory.objects.exists()
    assert exercise.ctf_objectives.count() == 2


def test_admin_objective_form_is_complete_and_checks_the_category(client, admin, exercise, user):
    """The admin page edits the whole objective and refuses a category of another exercise, like the API."""
    foreign = ctf.create_category(Case.objects.create(name="Other CTF", user=user, is_ctf=True), "X")
    own = ctf.create_category(exercise, "Execution")
    client.force_login(admin)
    url = reverse("admin:ctf_ctfobjective_add")
    data = {
        "case": exercise.pk,
        "title": "From the admin",
        "entity_type": "process",
        "criteria": '{"pid": 1}',
        "points": 1,
        "mitre_bonus": 1,
        "order": 1,
        "hints-TOTAL_FORMS": 0,
        "hints-INITIAL_FORMS": 0,
    }
    response = client.post(url, {**data, "category": foreign.pk})
    assert "belongs to another exercise" in response.content.decode()
    assert client.post(url, {**data, "category": own.pk}).status_code == 302
    assert exercise.ctf_objectives.get(title="From the admin").category == own

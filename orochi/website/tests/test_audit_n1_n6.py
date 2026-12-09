"""Audit N1-N6: case-granted dump access, Value indexes, stuck workflow runs, retention, watchlist cost, hosts."""

from datetime import timedelta
from unittest.mock import patch
from uuid import uuid4

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.utils import timezone
from guardian.shortcuts import assign_perm

from orochi.website.case_sharing import share_case_dumps_with_collaborators
from orochi.website.defaults import RESULT_STATUS_SUCCESS
from orochi.website.models import (
    Case,
    CaseDumpShare,
    DetectionRule,
    Dump,
    Evidence,
    Folder,
    Host,
    HostDiff,
    PlaybookRun,
    Plugin,
    Result,
    Value,
    WatchlistHit,
)
from orochi.website.views.common import user_can_see_dump

pytestmark = pytest.mark.django_db


def _dump(owner, *, folder=None, host=None, os="Windows"):
    dump = Dump.objects.create(
        operating_system=os,
        name=f"n_{uuid4().hex[:6]}",
        index=str(uuid4()),
        author=owner,
        folder=folder,
        host=host,
        upload=SimpleUploadedFile("t.raw", b"x"),
    )
    assign_perm("can_see", owner, dump)
    return dump


@pytest.fixture
def owner(django_user_model):
    return django_user_model.objects.create_user("n_owner", password="pw")


@pytest.fixture
def collab(django_user_model):
    return django_user_model.objects.create_user("n_collab", password="pw")


@pytest.fixture
def shared(owner, collab):
    """A case with one evidence dump and one folder dump, shared with ``collab``."""
    folder = Folder.objects.create(name=f"f_{uuid4().hex[:4]}", user=owner)
    d_ev = _dump(owner)
    d_folder = _dump(owner, folder=folder)
    case = Case.objects.create(name="N1", user=owner, folder=folder)
    Evidence.objects.create(case=case, dump=d_ev, plugin="windows.pslist.PsList")
    case.collaborators.add(collab)
    assert share_case_dumps_with_collaborators(case, owner) == 2
    return {"case": case, "ev": d_ev, "folder_dump": d_folder, "folder": folder}


# ----------------------------------------------------------------------------- N1


def test_removing_a_collaborator_revokes_case_granted_access(shared, collab):
    assert user_can_see_dump(collab, shared["ev"]) and user_can_see_dump(collab, shared["folder_dump"])
    shared["case"].collaborators.remove(collab)
    assert not user_can_see_dump(collab, shared["ev"])
    assert not user_can_see_dump(collab, shared["folder_dump"])
    assert not CaseDumpShare.objects.exists()


def test_set_and_reverse_removal_also_revoke(shared, collab):
    collab.collaborating_cases.remove(shared["case"])
    assert not user_can_see_dump(collab, shared["ev"])


def test_deleting_the_evidence_or_moving_the_dump_revokes_only_that_dump(shared, collab, owner):
    Evidence.objects.filter(case=shared["case"], dump=shared["ev"]).delete()
    assert not user_can_see_dump(collab, shared["ev"])
    assert user_can_see_dump(collab, shared["folder_dump"])

    other = Folder.objects.create(name=f"o_{uuid4().hex[:4]}", user=owner)
    dump = shared["folder_dump"]
    dump.folder = other
    dump.save()
    assert not user_can_see_dump(collab, dump)


def test_deleting_the_case_revokes_everything(shared, collab):
    shared["case"].delete()
    assert not user_can_see_dump(collab, shared["ev"])
    assert not user_can_see_dump(collab, shared["folder_dump"])


def test_access_held_before_or_through_another_case_is_kept(owner, collab, shared):
    # a dump the collaborator could already see is not recorded, so never revoked
    direct = _dump(owner)
    assign_perm("can_see", collab, direct)
    Evidence.objects.create(case=shared["case"], dump=direct, plugin="windows.pslist.PsList")
    share_case_dumps_with_collaborators(shared["case"], owner)
    assert not CaseDumpShare.objects.filter(dump=direct).exists()

    # the same dump shared by a second case stays visible while that case still grants it
    case2 = Case.objects.create(name="N1b", user=owner)
    Evidence.objects.create(case=case2, dump=shared["ev"], plugin="windows.pslist.PsList")
    case2.collaborators.add(collab)
    CaseDumpShare.objects.create(case=case2, user=collab, dump=shared["ev"])

    shared["case"].collaborators.remove(collab)
    assert user_can_see_dump(collab, direct)
    assert user_can_see_dump(collab, shared["ev"])
    assert not user_can_see_dump(collab, shared["folder_dump"])


def test_direct_share_by_the_owner_becomes_permanent(client, owner, collab, shared):
    from orochi.website.case_sharing import make_direct

    make_direct(collab, shared["ev"])
    shared["case"].collaborators.remove(collab)
    assert user_can_see_dump(collab, shared["ev"])


def test_changing_case_folder_revokes_old_folder_shares(owner, collab, shared):
    other_folder = Folder.objects.create(name=f"c_{uuid4().hex[:4]}", user=owner)
    shared["case"].folder = other_folder
    shared["case"].save()
    assert not user_can_see_dump(collab, shared["folder_dump"])
    assert user_can_see_dump(collab, shared["ev"])


def test_api_edit_dump_folder_preserves_authorized_users_and_enforces_role(
    client, owner, collab, readonly_user, reviewer_user, django_user_model
):
    import json

    from orochi.website.models import CaseDumpShare

    direct_user = django_user_model.objects.create_user("n_direct", password="pw")
    dump = _dump(owner)
    assign_perm("can_see", direct_user, dump)
    assign_perm("can_see", collab, dump)
    assign_perm("can_see", readonly_user, dump)
    assign_perm("can_see", reviewer_user, dump)
    case = Case.objects.create(name=f"C_{uuid4().hex[:4]}", user=owner)
    case.collaborators.add(collab)
    Evidence.objects.create(case=case, dump=dump, plugin="windows.pslist.PsList")
    CaseDumpShare.objects.create(case=case, user=collab, dump=dump)

    # ReadOnly and Reviewer cannot PATCH dump metadata
    for denied in (readonly_user, reviewer_user):
        client.force_login(denied)
        resp = client.patch(
            f"/api/dumps/{dump.index}",
            data=json.dumps({"name": "tampered"}),
            content_type="application/json",
        )
        assert resp.status_code == 403

    # Patching folder without authorized_users must keep existing authorized_users
    client.force_login(owner)
    resp = client.patch(
        f"/api/dumps/{dump.index}",
        data=json.dumps({"folder": "kept-shares-folder"}),
        content_type="application/json",
    )
    assert resp.status_code == 200, resp.content
    assert user_can_see_dump(direct_user, dump)
    assert user_can_see_dump(collab, dump)

    # Explicitly keeping a case-shared user in authorized_users turns the share into a direct one
    resp = client.patch(
        f"/api/dumps/{dump.index}",
        data=json.dumps({"authorized_users": [direct_user.pk, collab.pk]}),
        content_type="application/json",
    )
    assert resp.status_code == 200, resp.content
    assert not CaseDumpShare.objects.filter(user=collab, dump=dump).exists()


# ----------------------------------------------------------------------------- N2


def test_value_result_has_a_single_btree_index():
    with connection.cursor() as cursor:
        cursor.execute(
            "select indexdef from pg_indexes where tablename = 'website_value' and indexdef ilike '%%(result_id)%%'"
        )
        defs = [row[0] for row in cursor.fetchall()]
    assert len(defs) == 1, defs


# ----------------------------------------------------------------------------- N3 / N4


def _run(dump, status=PlaybookRun.STATUS_RUNNING, hours_ago=0):
    run = PlaybookRun.objects.create(
        dump=dump, playbook_id="p", workflow={}, status=status, waiting={"scan": ["windows.malfind.Malfind"]}
    )
    PlaybookRun.objects.filter(pk=run.pk).update(
        updated_at=timezone.now() - timedelta(hours=hours_ago), created_at=timezone.now() - timedelta(hours=hours_ago)
    )
    return run


def test_stuck_workflow_runs_are_aborted(owner):
    from orochi.website.operations import abort_stuck_workflow_runs, run_periodic_job

    dump = _dump(owner)
    old = _run(dump, hours_ago=13)
    fresh = _run(dump, hours_ago=1)
    assert abort_stuck_workflow_runs() == 1
    old.refresh_from_db()
    fresh.refresh_from_db()
    assert old.status == PlaybookRun.STATUS_ABORTED and old.waiting == {}
    assert "windows.malfind.Malfind" in old.node_log[-1]["detail"]
    assert fresh.status == PlaybookRun.STATUS_RUNNING
    assert run_periodic_job("workflow_runs", force=True)["status"] == "ok"


def test_retention_deletes_old_rows_only(owner):
    from orochi.website.operations import apply_retention

    dump = _dump(owner)
    plugin = Plugin.objects.create(name=f"windows.n4.{uuid4().hex[:4]}", operating_system="Windows")
    result = Result.objects.create(dump=dump, plugin=plugin, result=RESULT_STATUS_SUCCESS)
    value = Value.objects.create(result=result, value={"a": 1})
    value2 = Value.objects.create(result=result, value={"a": 2})
    wl = DetectionRule.objects.create(
        owner=owner, mode=DetectionRule.MODE_WATCH, engine=DetectionRule.ENGINE_TEXT, name="w", definition="a"
    )
    old_hit = WatchlistHit.objects.create(watchlist=wl, dump=dump, result=result, value=value)
    WatchlistHit.objects.filter(pk=old_hit.pk).update(created_at=timezone.now() - timedelta(days=200))
    WatchlistHit.objects.create(watchlist=wl, dump=dump, result=result, value=value2)
    _run(dump, status=PlaybookRun.STATUS_COMPLETED, hours_ago=24 * 100)
    _run(dump, status=PlaybookRun.STATUS_RUNNING, hours_ago=24 * 100)  # running runs are never deleted here
    other = _dump(owner)
    diff = HostDiff.objects.create(
        host=Host.objects.create(name=f"h{uuid4().hex[:4]}"), dump_before=dump, dump_after=other
    )
    HostDiff.objects.filter(pk=diff.pk).update(created_at=timezone.now() - timedelta(days=999))

    deleted = apply_retention()

    assert deleted == {"watchlist_hits": 1, "playbook_runs": 1, "host_diffs": 0, "expired_suppression_rules": 0}
    assert WatchlistHit.objects.count() == 1 and PlaybookRun.objects.count() == 1 and HostDiff.objects.count() == 1


def test_new_jobs_are_listed_on_the_operations_page(client, admin):
    client.force_login(admin)
    html = client.get("/operations").content.decode()
    assert "Close Stuck Workflow Runs" in html and "Apply Retention" in html


# ----------------------------------------------------------------------------- N5


def test_candidate_watchlists_filtered_in_the_database(owner, collab):
    from orochi.website.watchlists import candidate_watchlists

    dump = _dump(owner)
    plugin = Plugin.objects.create(name=f"windows.n5.{uuid4().hex[:4]}", operating_system="Windows")
    other_plugin = Plugin.objects.create(name=f"windows.n5o.{uuid4().hex[:4]}", operating_system="Windows")
    result = Result.objects.create(dump=dump, plugin=plugin, result=RESULT_STATUS_SUCCESS)
    yes = DetectionRule.objects.create(
        owner=owner, mode=DetectionRule.MODE_WATCH, engine=DetectionRule.ENGINE_TEXT, name="any", definition="x"
    )
    yes_plugin = DetectionRule.objects.create(
        owner=owner,
        mode=DetectionRule.MODE_WATCH,
        engine=DetectionRule.ENGINE_TEXT,
        name="this plugin",
        definition="x",
    )
    yes_plugin.plugins.add(plugin)
    no_plugin = DetectionRule.objects.create(
        owner=owner,
        mode=DetectionRule.MODE_WATCH,
        engine=DetectionRule.ENGINE_TEXT,
        name="other plugin",
        definition="x",
    )
    no_plugin.plugins.add(other_plugin)
    DetectionRule.objects.create(
        owner=owner,
        mode=DetectionRule.MODE_WATCH,
        engine=DetectionRule.ENGINE_TEXT,
        name="linux",
        definition="x",
        operating_system="Linux",
    )
    DetectionRule.objects.create(
        owner=owner,
        mode=DetectionRule.MODE_WATCH,
        engine=DetectionRule.ENGINE_TEXT,
        name="off",
        definition="x",
        enabled=False,
    )
    DetectionRule.objects.create(
        owner=collab, mode=DetectionRule.MODE_WATCH, engine=DetectionRule.ENGINE_TEXT, name="cannot see", definition="x"
    )

    assert {w.name for w in candidate_watchlists(result)} == {yes.name, yes_plugin.name}


def test_yara_rules_compiled_once_per_watchlist_version(owner):
    from orochi.website import watchlists

    watchlists._RULES_CACHE.clear()
    wl = DetectionRule.objects.create(
        owner=owner,
        mode=DetectionRule.MODE_WATCH,
        engine=DetectionRule.ENGINE_YARA,
        name="y",
        definition='rule A { strings: $a = "x" condition: $a }',
    )
    with patch(
        "orochi.ya.forensics._compile_scanner", wraps=__import__("orochi.ya.forensics", fromlist=["x"])._compile_scanner
    ) as compile_:
        watchlists.build_scanner(wl)
        watchlists.build_scanner(wl)
        assert compile_.call_count == 1
        wl.yara_source = 'rule B { strings: $b = "y" condition: $b }'
        wl.save()
        watchlists.build_scanner(wl)
        assert compile_.call_count == 2


# ----------------------------------------------------------------------------- N6


def test_host_names_are_unique_and_get_or_create_is_shared():
    from django.db import IntegrityError, transaction

    a, created = Host.objects.get_or_create(name="ws-unique")
    b, created_again = Host.objects.get_or_create(name="ws-unique")
    assert created and not created_again and a.pk == b.pk
    with pytest.raises(IntegrityError), transaction.atomic():
        Host.objects.create(name="ws-unique")


@pytest.mark.django_db(transaction=True)
def test_migration_merges_duplicate_hosts(django_user_model):
    from django.db.migrations.executor import MigrationExecutor

    executor = MigrationExecutor(connection)
    before = [("website", "0097_watchlists_workflows_host_diffs")]
    after = [("website", "0099_case_shares_unique_hosts")]
    executor.migrate(before)
    apps = executor.loader.project_state(before).apps
    OldHost = apps.get_model("website", "Host")
    OldDump = apps.get_model("website", "Dump")
    User = apps.get_model("users", "User")
    user = User.objects.create(username="mig_user")
    h1 = OldHost.objects.create(name="dup", tags=["a"])
    h2 = OldHost.objects.create(name="dup", tags=["b"], description="from duplicate")
    OldDump.objects.create(name="d", index=str(uuid4()), author_id=user.pk, host_id=h2.pk, upload="uploads/x")

    executor = MigrationExecutor(connection)
    executor.loader.build_graph()
    executor.migrate(after)
    try:
        host = OldHost.objects.get(name="dup")
        assert host.pk == h1.pk and host.tags == ["a", "b"] and host.description == "from duplicate"
        assert OldDump.objects.filter(host_id=host.pk).count() == 1
    finally:
        # Leave the schema at the latest migrations for the tests that follow
        executor = MigrationExecutor(connection)
        executor.loader.build_graph()
        executor.migrate(executor.loader.graph.leaf_nodes())

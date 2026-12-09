"""R1: triage evaluations upsert findings by fingerprint, under a per-dump lock, coalescing automatic requests."""

from unittest import mock

import pytest
from django.core.cache import cache

from orochi.website.defaults import RESULT_STATUS_SUCCESS
from orochi.website.detection import engine
from orochi.website.detection.engine import evaluate_dump_triage, request_triage
from orochi.website.detection.fingerprint import finding_fingerprint
from orochi.website.models import DetectionRule, Plugin, Result, TriageFinding, Value

pytestmark = pytest.mark.django_db

ROGUE = [
    {"PID": 100, "PPID": 4, "ImageFileName": "services.exe"},
    {"PID": 201, "PPID": 200, "ImageFileName": "svchost.exe"},
    {"PID": 200, "PPID": 500, "ImageFileName": "cmd.exe"},
]


def _rows(dump, plugin_name, rows):
    plugin, _ = Plugin.objects.get_or_create(name=plugin_name, defaults={"operating_system": "Windows"})
    result = Result.objects.create(dump=dump, plugin=plugin, result=RESULT_STATUS_SUCCESS)
    Value.objects.bulk_create([Value(result=result, value=r) for r in rows])
    return result


def test_reevaluation_keeps_finding_pk_and_disposition(dump):
    _rows(dump, "windows.pslist.PsList", ROGUE)
    evaluate_dump_triage(dump)
    finding = TriageFinding.objects.get(dump=dump, rule_id="PROC_INCOHERENT_PARENT_SVCHOST")
    assert finding.fingerprint == finding_fingerprint(finding.rule_id, finding.entity, finding.raw_data)
    finding.status = TriageFinding.STATUS_ACCEPTED
    finding.disposition_note = "known admin tool"
    finding.save()

    evaluate_dump_triage(dump)
    again = TriageFinding.objects.get(dump=dump, rule_id="PROC_INCOHERENT_PARENT_SVCHOST")
    assert again.pk == finding.pk
    assert again.status == TriageFinding.STATUS_ACCEPTED
    assert again.disposition_note == "known admin tool"


def test_findings_that_disappear_are_removed_and_duplicates_collapse(dump):
    result = _rows(dump, "windows.pslist.PsList", ROGUE + ROGUE)
    evaluate_dump_triage(dump)
    assert TriageFinding.objects.filter(dump=dump, rule_id="PROC_INCOHERENT_PARENT_SVCHOST").count() == 1

    Value.objects.filter(result=result).delete()
    evaluate_dump_triage(dump)
    assert not TriageFinding.objects.filter(dump=dump).exists()
    dump.refresh_from_db()
    assert dump.risk_score == 0


def test_evaluation_takes_the_per_dump_advisory_lock(dump):
    with mock.patch.object(engine, "_lock_dump_triage", wraps=engine._lock_dump_triage) as lock:
        evaluate_dump_triage(dump)
    lock.assert_called_once_with(dump)


def test_request_triage_coalesces_while_an_evaluation_runs(dump):
    cache.clear()
    calls = []

    def fake_eval(target):
        calls.append(target.pk)
        if len(calls) == 1:
            # Another plugin finishes during the first evaluation: it only marks the dump as pending
            assert request_triage(dump) is False

    with mock.patch.object(engine, "evaluate_dump_triage", side_effect=fake_eval):
        assert request_triage(dump) is True
    assert calls == [dump.pk, dump.pk]
    assert cache.get(engine.TRIAGE_RUNNING_KEY.format(dump.pk)) is None
    assert cache.get(engine.TRIAGE_PENDING_KEY.format(dump.pk)) is None


def test_hunting_rules_stream_rows_once_per_result(dump):
    _rows(dump, "windows.cmdline.CmdLine", [{"PID": 7, "Process": "evil.exe", "Args": "evil.exe -enc AAA"}])
    for slug, needle in (("enc", "-enc"), ("evil", "evil.exe")):
        DetectionRule.objects.create(
            name=slug,
            slug=slug,
            mode=DetectionRule.MODE_TRIAGE,
            engine=DetectionRule.ENGINE_SIGMA,
            visibility=DetectionRule.VISIBILITY_GLOBAL,
            enabled=True,
            plugin_filter="cmdline.CmdLine",
            definition=(
                f"title: {slug}\nlevel: high\ndetection:\n  sel:\n    Args|contains: '{needle}'\n  condition: sel\n"
            ),
        )
    evaluate_dump_triage(dump)
    assert set(TriageFinding.objects.filter(dump=dump).values_list("rule_id", flat=True)) >= {"HUNT_ENC", "HUNT_EVIL"}


def test_host_and_workflow_counters_ignore_false_positives(dump):
    from orochi.website.workflows import _metric

    TriageFinding.objects.create(
        dump=dump, rule_id="R", rule_name="R", category="c", severity="High", description="d", entity="a"
    )
    TriageFinding.objects.create(
        dump=dump,
        rule_id="R",
        rule_name="R",
        category="c",
        severity="Critical",
        description="d",
        entity="b",
        status=TriageFinding.STATUS_FALSE_POSITIVE,
    )
    assert _metric(dump, "triage_high_critical") == 1

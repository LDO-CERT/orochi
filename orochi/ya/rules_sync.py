import logging
import os
from pathlib import Path

import yara_x
from django.conf import settings
from django.contrib.auth import get_user_model
from extra_settings.models import Setting

from orochi.website.models import CustomRule
from orochi.ya.models import Rule

logger = logging.getLogger(__name__)


def compile_yara_rules_queryset(rules, *, ignore_errors: bool = True):
    """Compile a queryset of enabled YARA Rule objects into isolated namespaces.

    Each rule gets its own YARA-X namespace so duplicate rule identifiers across
    different community feeds/files do not crash compilation.
    """
    compiler = yara_x.Compiler()
    compiled_count = 0
    skipped: list[tuple[str, str]] = []
    for rule in rules.select_related("ruleset"):
        rule_path = Path(rule.path)
        if not rule_path.exists():
            continue
        try:
            source = rule_path.read_text(errors="ignore")
            compiler.new_namespace(f"{rule.ruleset_id}_{rule.pk}")
            compiler.add_source(source)
            compiled_count += 1
        except (yara_x.CompileError, OSError) as exc:
            if not ignore_errors:
                raise
            skipped.append((rule.path, str(exc)))
            logger.warning("Skipping invalid YARA rule %s: %s", rule.path, exc)
    return compiler.build(), compiled_count, skipped


def compile_default_yara_rule():
    """
    Compile all active, enabled YARA rules into the default serialized rule file
    located at Setting.get('DEFAULT_YARA_RULE_PATH').
    """
    default_path = Setting.get("DEFAULT_YARA_RULE_PATH")
    if not default_path:
        default_path = "/yara/default.yara"

    rules = Rule.objects.exclude(ruleset__enabled=False).exclude(ruleset__user__isnull=False).exclude(enabled=False)
    built_rules, compiled_count, skipped = compile_yara_rules_queryset(rules, ignore_errors=True)

    os.makedirs(os.path.dirname(default_path), exist_ok=True)
    if os.path.exists(default_path):
        os.remove(default_path)

    with open(default_path, "wb") as fo:
        built_rules.serialize_into(fo)

    for user in get_user_model().objects.all():
        try:
            default = CustomRule.objects.get(default=True, user=user)
            set_default = default.path == default_path
        except CustomRule.DoesNotExist:
            set_default = True

        try:
            _ = CustomRule.objects.get(user=user, path=default_path)
        except CustomRule.DoesNotExist:
            CustomRule.objects.create(
                user=user,
                public=False,
                path=default_path,
                default=set_default,
                name="DEFAULT",
            )

    return {
        "success": True,
        "path": default_path,
        "rules_count": compiled_count,
        "skipped_count": len(skipped),
        "skipped": skipped,
        "size_bytes": os.path.getsize(default_path) if os.path.exists(default_path) else 0,
    }


_FULL_DESERIALIZE_MAX_BYTES = 1024 * 1024  # 1 MiB
_YARA_X_MAGIC = b"YARA-X"


def _verify_worker_rules(rule_path):
    """Execution on Dask worker: verify rule file existence, header magic and small-file deserializability."""
    import os

    import yara_x

    if not os.path.exists(rule_path):
        return {"status": "missing", "path": rule_path}
    try:
        size_bytes = os.path.getsize(rule_path)
        if size_bytes == 0:
            return {"status": "error", "path": rule_path, "error": "Empty YARA-X rules file"}
        with open(rule_path, "rb") as fp:
            if fp.read(len(_YARA_X_MAGIC)) != _YARA_X_MAGIC:
                return {"status": "error", "path": rule_path, "error": "Invalid YARA-X rules file header"}
            # Full deserialization of tens-of-MB rulesets freezes every worker event loop (~85s on 86 MB).
            if size_bytes <= _FULL_DESERIALIZE_MAX_BYTES:
                fp.seek(0)
                _ = yara_x.Rules.deserialize_from(fp)
        return {
            "status": "ok",
            "path": rule_path,
            "size_bytes": size_bytes,
        }
    except Exception as exc:
        return {"status": "error", "path": rule_path, "error": str(exc)}


def sync_rules_to_workers():
    """
    Verify and synchronize compiled YARA rules across all connected Dask workers.
    Issue #272 / #1552.
    """
    default_path = Setting.get("DEFAULT_YARA_RULE_PATH") or "/yara/default.yara"
    scheduler_url = getattr(settings, "DASK_SCHEDULER_URL", None) or Setting.get("DASK_SCHEDULER")
    if not scheduler_url:
        return {
            "worker_count": 0,
            "status": "error",
            "error": "DASK_SCHEDULER_URL is not configured.",
        }

    client = None
    try:
        from dask.distributed import Client

        client = Client(scheduler_url, timeout="5s")
        workers = client.scheduler_info().get("workers", {})
        if not workers:
            return {
                "worker_count": 0,
                "status": "no_workers",
                "message": "No Dask workers connected.",
            }

        # Run out-of-band so invoking from inside a single-thread Dask worker cannot deadlock on submit/gather.
        worker_report = client.run(_verify_worker_rules, default_path)
        return {
            "worker_count": len(worker_report),
            "status": "synchronized",
            "workers": worker_report,
        }
    except Exception as exc:
        logger.warning(f"Could not contact Dask scheduler {scheduler_url}: {exc}")
        return {
            "worker_count": 0,
            "status": "error",
            "error": str(exc),
        }
    finally:
        if client is not None:
            client.close()

import logging
import os
import threading

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import OperationalError, ProgrammingError, close_old_connections, transaction
from django.db.models.signals import m2m_changed, post_delete, post_save, pre_delete, pre_save
from django.dispatch import receiver
from django.utils.html import escape
from guardian.shortcuts import assign_perm, get_users_with_perms

from orochi.website.defaults import (
    DEFAULT_YARA_PATH,
    RESULT_STATUS_DISABLED,
    RESULT_STATUS_EMPTY,
    RESULT_STATUS_ERROR,
    RESULT_STATUS_NOT_STARTED,
    RESULT_STATUS_SUCCESS,
    RESULT_STATUS_UNSATISFIED,
    SERVICE_SIEM,
    TOAST_DUMP_COLORS,
    TOAST_RESULT_COLORS,
)
from orochi.website.models import (
    Case,
    CustomRule,
    Dump,
    Evidence,
    Finding,
    Plugin,
    Result,
    Service,
    TaskLog,
    UserPlugin,
)
from orochi.website.notifications import send_external_notifications
from orochi.website.notifier import bold, notify_user
from orochi.ya.models import Ruleset

logger = logging.getLogger(__name__)


def _safe_async_external_notifications(user, title, message, event_type="dump", event=None):
    """Run external notifications asynchronously with strict DB connection cleanup.

    With ``event`` (already sent to the SIEM by the caller) only the user's personal channels are involved.
    """
    has_siem = event is None and Service.objects.filter(name=SERVICE_SIEM).exists()
    event_enabled = (
        (event_type == "dump" and user.notify_on_dump_completion)
        or (event_type == "task" and user.notify_on_task_completion)
        or event_type == "finding"
    )
    has_user_channel = user.notify_via_email or user.notify_via_webhook or user.notify_via_slack
    if not (has_siem or (user.enable_notifications and event_enabled and has_user_channel)):
        return

    def _runner():
        """Send email / webhook / Slack / SIEM notifications in a thread with fresh DB connections."""
        try:
            close_old_connections()
            send_external_notifications(user, title, message, event_type, event=event)
        except Exception as e:
            logger.error("Error sending external notifications: %s", e)
        finally:
            try:
                close_old_connections()
            except RuntimeError:
                pass

    threading.Thread(target=_runner, daemon=True).start()


@receiver(post_save, sender=Dump)
def set_permission(sender, instance, created, **kwargs):
    """Add object specific permission to the author"""
    if created and instance.author and not getattr(instance.author, "is_anonymous", False):
        assign_perm(
            "website.can_see",
            instance.author,
            instance,
        )


@receiver(post_save, sender=get_user_model())
def get_plugins(sender, instance, created, **kwargs):
    """Give every new user a UserPlugin row for each installed plugin (fixture loads and the anonymous user are skipped)."""
    if not created or kwargs.get("raw"):
        return
    if instance.username == getattr(settings, "ANONYMOUS_USER_NAME", "AnonymousUser"):
        return
    try:
        with transaction.atomic():
            UserPlugin.objects.bulk_create(
                [UserPlugin(user=instance, plugin=plugin) for plugin in Plugin.objects.all()],
                ignore_conflicts=True,
            )
            Ruleset.objects.get_or_create(
                name=f"{instance.username}-Ruleset",
                defaults={"user": instance, "description": "Your crafted ruleset"},
            )
            if os.path.exists(DEFAULT_YARA_PATH):
                CustomRule.objects.get_or_create(
                    user=instance,
                    path=DEFAULT_YARA_PATH,
                    defaults={
                        "default": not CustomRule.objects.filter(user=instance, default=True).exists(),
                        "name": "DEFAULT",
                    },
                )
    except (OperationalError, ProgrammingError) as exc:
        logger.debug("Skipping user bootstrap signals before migrations complete: %s", exc)


@receiver(post_save, sender=Plugin)
def new_plugin(sender, instance, created, **kwargs):
    """Sync new Plugin to UserPlugin entries without colliding with bulk Result creation."""
    if not created or kwargs.get("raw"):
        return
    try:
        with transaction.atomic():
            existing_user_ids = set(UserPlugin.objects.filter(plugin=instance).values_list("user_id", flat=True))
            new_user_plugins = [
                UserPlugin(user=user, plugin=instance)
                for user in get_user_model().objects.all()
                if user.pk not in existing_user_ids
            ]
            if new_user_plugins:
                UserPlugin.objects.bulk_create(new_user_plugins, ignore_conflicts=True)
    except (OperationalError, ProgrammingError) as exc:
        logger.debug("Skipping UserPlugin sync before migrations complete: %s", exc)


@receiver(pre_save, sender=Dump)
def cache_previous_status(sender, instance, *args, **kwargs):
    """Remember the stored dump status so ``dump_saved`` notifies only on real changes."""
    original_status = None
    original_folder = None
    if instance.id:
        row = Dump.objects.filter(pk=instance.id).values_list("status", "folder_id").first()
        if row:
            original_status, original_folder = row
    instance.__original_status = original_status
    instance.__original_folder = original_folder


@receiver(post_save, sender=Dump)
def dump_folder_changed(sender, instance, created, **kwargs):
    """A dump that left a case folder loses the access the case gave through that folder (audit N1)."""
    if created or kwargs.get("raw") or getattr(instance, "__original_folder", None) == instance.folder_id:
        return
    try:
        from orochi.website.case_sharing import revoke_dump_folder_shares

        revoke_dump_folder_shares(instance)
    except Exception as exc:
        logger.warning("Case shares of dump %s not updated after a folder change: %s", instance.pk, exc)


def _revoke_stale(case):
    try:
        from orochi.website.case_sharing import revoke_stale_case_shares

        revoke_stale_case_shares(case)
    except Exception as exc:
        logger.warning("Case shares of case %s not updated: %s", getattr(case, "pk", case), exc)


@receiver(m2m_changed, sender=Case.collaborators.through)
def case_collaborators_changed(sender, instance, action, reverse, pk_set, **kwargs):
    """A collaborator removed from a case loses the dump access the case gave them (audit N1)."""
    if action not in ("post_remove", "post_clear"):
        return
    if not reverse:
        _revoke_stale(instance)
        return
    # user.collaborating_cases.remove(...): instance is the user
    cases = Case.objects.filter(pk__in=pk_set) if pk_set else Case.objects.filter(dump_shares__user=instance).distinct()
    for case in cases:
        _revoke_stale(case)


@receiver(post_delete, sender=Evidence)
def evidence_removed(sender, instance, **kwargs):
    """A dump no longer linked to a case loses the access the case gave to its collaborators (audit N1)."""
    if instance.dump_id and instance.case_id:
        case = Case.objects.filter(pk=instance.case_id).first()
        if case is not None:
            _revoke_stale(case)


@receiver(pre_save, sender=Case)
def cache_previous_case_folder(sender, instance, *args, **kwargs):
    """Remember the stored case folder so ``case_folder_changed`` revokes stale folder shares (audit N1)."""
    original_folder = None
    if instance.id:
        original_folder = Case.objects.filter(pk=instance.id).values_list("folder_id", flat=True).first()
    instance.__original_folder = original_folder


@receiver(post_save, sender=Case)
def case_folder_changed(sender, instance, created, **kwargs):
    """Changing or clearing a case folder takes back grants from dumps of the old folder (audit N1)."""
    if created or kwargs.get("raw") or getattr(instance, "__original_folder", None) == instance.folder_id:
        return
    _revoke_stale(instance)


@receiver(pre_delete, sender=Case)
def case_deleted(sender, instance, **kwargs):
    """Deleting a case takes back every dump access it granted (audit N1)."""
    try:
        from orochi.website.case_sharing import revoke_case_shares

        revoke_case_shares(instance)
    except Exception as exc:
        logger.warning("Case shares of case %s not revoked on delete: %s", instance.pk, exc)


@receiver(post_save, sender=Dump)
def dump_saved(sender, instance, created, **kwargs):
    """Notify users who can see the dump when it is created or its status changes (WebSocket toast + external channels)."""
    users = get_users_with_perms(instance, only_with_perms_in=["can_see"])
    if created or getattr(instance, "__original_status", None) != instance.status:
        message = f"Dump {bold(instance.name)} has been updated"
    else:
        return

    message = f"{message}<br>Status: <b style='color:{TOAST_DUMP_COLORS[instance.status]}'>{instance.get_status_display()}</b>"

    for user in users:
        notify_user(user, message, html=True, kind="dump")

        # Trigger external notifications asynchronously
        _safe_async_external_notifications(user, "Dump Updated", message, "dump")


@receiver(pre_save, sender=Result)
def cache_previous_result(sender, instance, *args, **kwargs):
    """Remember the stored plugin result status so ``result_saved`` notifies only on real changes."""
    original_result = None
    if instance.id:
        original_result = Result.objects.filter(pk=instance.id).values_list("result", flat=True).first()
    instance.__original_result = original_result


@receiver(post_save, sender=Result)
def result_saved(sender, instance, created, **kwargs):
    """Notify users who can see the dump when a plugin result changes (not for disabled / not started results)."""
    dump = instance.dump
    users = get_users_with_perms(dump, only_with_perms_in=["can_see"])
    if instance.result in [RESULT_STATUS_DISABLED, RESULT_STATUS_NOT_STARTED]:
        return
    if created or getattr(instance, "__original_result", None) != instance.result:
        message = f"Plugin {bold(instance.plugin.name)} on {bold(instance.dump.name)} has been updated"
    else:
        return

    message = f"{message}<br>Status: <b style='color:{TOAST_RESULT_COLORS[instance.result]}'>{instance.get_result_display()}</b>"

    for user in users:
        notify_user(user, message, html=True, kind="plugin")

        # Trigger external notifications asynchronously
        _safe_async_external_notifications(user, "Plugin Updated", message, "dump")


RESULT_TERMINAL_STATUSES = (RESULT_STATUS_SUCCESS, RESULT_STATUS_EMPTY, RESULT_STATUS_ERROR, RESULT_STATUS_UNSATISFIED)


@receiver(post_save, sender=Result)
def result_finished(sender, instance, created, **kwargs):
    """Queue workflow playbooks and watchlists when a plugin result reaches a final status (audit B3).

    Runs after the commit, so the task sees the rows saved with the result; never raises.
    """
    if kwargs.get("raw") or instance.result not in RESULT_TERMINAL_STATUSES:
        return
    if not created and getattr(instance, "__original_result", None) == instance.result:
        return

    def _queue(result_pk=instance.pk):
        try:
            from orochi.website.tasks import on_result_finished_task

            on_result_finished_task.enqueue(result_pk)
        except Exception as exc:
            logger.warning("Result %s follow-ups (workflows, watchlists) not queued: %s", result_pk, exc)

    transaction.on_commit(_queue)


@receiver(pre_save, sender=TaskLog)
def cache_previous_tasklog_status(sender, instance, *args, **kwargs):
    """Remember the stored TaskLog status so ``tasklog_saved`` notifies only on real changes."""
    original_status = None
    if instance.id:
        original_status = TaskLog.objects.filter(pk=instance.id).values_list("status", flat=True).first()
    instance.__original_status = original_status


@receiver(post_save, sender=TaskLog)
def tasklog_saved(sender, instance, created, **kwargs):
    """Notify the task owner when a background task ends (Completed or Failed)."""
    if instance.status not in ["Completed", "Failed"]:
        return
    if created or getattr(instance, "__original_status", None) != instance.status:
        color = "#10b981" if instance.status == "Completed" else "#ef4444"
        message = f"Task {bold(instance.name)} ended<br>Status: <b style='color:{color}'>{escape(instance.status)}</b>"
        if instance.result:
            message += f"<br>Result: {escape(instance.result)}"
        if instance.error:
            message += f"<br>Error: {escape(instance.error)}"

        users = get_user_model().objects.filter(is_superuser=True)
        for user in users:
            notify_user(user, message, html=True, kind="task")

            # Trigger external notifications asynchronously
            _safe_async_external_notifications(user, "Task Ended", message, "task")


@receiver(post_save, sender=Finding)
def finding_saved(sender, instance, created, **kwargs):
    """Notify relevant users when a High or Critical severity finding is created (Issue #1566)."""
    if not created or kwargs.get("raw"):
        return
    severity = str(getattr(instance, "severity", "") or "").strip()
    if severity.lower() not in {"critical", "high"}:
        return

    case = getattr(instance, "case", None)
    case_name = case.name if case else "Unknown case"
    mitre = f" ({instance.mitre_attack_technique})" if getattr(instance, "mitre_attack_technique", None) else ""
    note_preview = (instance.note or "").strip()[:200]
    message = f"New {bold(severity)} finding in case {bold(case_name)}{escape(mitre)}" + (
        f"<br>{escape(note_preview)}" if note_preview else ""
    )

    recipients = {}
    if getattr(instance, "author", None):
        recipients[instance.author.pk] = instance.author
    if case and getattr(case, "user", None):
        recipients[case.user.pk] = case.user
    if case:
        for ev in case.evidences.select_related("dump").all():
            if ev.dump:
                for u in get_users_with_perms(ev.dump, only_with_perms_in=["can_see"]):
                    recipients[u.pk] = u

    for user in recipients.values():
        notify_user(user, message, html=True, kind="finding")
        _safe_async_external_notifications(user, f"{severity} Finding Created", message, "finding")

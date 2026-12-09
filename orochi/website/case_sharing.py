"""Dump access granted through a case, and its revocation (audit N1).

Sharing the dumps of a case gives its collaborators ``website.can_see`` on them. Each grant made this way is
recorded as a :class:`CaseDumpShare`, only when the collaborator could not already see the dump, so that it can be
taken back when the collaborator leaves the case, the dump is no longer linked to it or the case is deleted.
A permission is removed only when no other case still grants it; a direct share of the dump by its owner turns
the grant into a permanent one (the record is dropped).
"""

from __future__ import annotations

import logging

from guardian.shortcuts import assign_perm, get_objects_for_user, get_users_with_perms, remove_perm

from orochi.website.models import Case, CaseDumpShare, Dump

logger = logging.getLogger(__name__)


def case_dump_ids(case: Case) -> set[int]:
    """Dumps linked to a case: those of its evidence and, when the case has a folder, the dumps in that folder.

    This is the single definition of "the dumps of a case" used by sharing, TLP/PAP, SIEM/ticketing export and
    retro-hunts; the case report also adds the dumps referenced by the forensic graph.
    """
    dump_ids = set(case.evidences.exclude(dump__isnull=True).values_list("dump_id", flat=True))
    if case.folder_id:
        dump_ids.update(Dump.objects.filter(folder_id=case.folder_id).values_list("pk", flat=True))
    return dump_ids


def dump_case_ids(dump: Dump) -> set[int]:
    """Cases a dump is linked to (inverse of :func:`case_dump_ids`): through evidence or the case folder."""
    case_ids = set(Case.objects.filter(evidences__dump=dump).values_list("pk", flat=True))
    if dump.folder_id:
        case_ids.update(Case.objects.filter(folder_id=dump.folder_id).values_list("pk", flat=True))
    return case_ids


def case_dumps(case: Case):
    """Queryset of the dumps linked to a case (see :func:`case_dump_ids`)."""
    return Dump.objects.filter(pk__in=case_dump_ids(case))


def share_case_dumps_with_collaborators(case: Case, actor) -> int:
    """Grant ``website.can_see`` on the actor-visible dumps of ``case`` to its collaborators; returns new grants."""
    collaborators = list(case.collaborators.exclude(pk=case.user_id))
    dump_ids = case_dump_ids(case)
    if not collaborators or not dump_ids:
        return 0

    visible_dumps = (
        Dump.objects.filter(pk__in=dump_ids)
        if getattr(actor, "is_superuser", False)
        else get_objects_for_user(actor, "website.can_see", klass=Dump).filter(pk__in=dump_ids)
    )
    granted = 0
    for dump in visible_dumps:
        can_see = set(get_users_with_perms(dump, only_with_perms_in=["can_see"], with_superusers=False))
        for collaborator in collaborators:
            if collaborator in can_see or collaborator.pk == dump.author_id:
                continue
            assign_perm("website.can_see", collaborator, dump)
            CaseDumpShare.objects.get_or_create(case=case, user=collaborator, dump=dump)
            granted += 1
    return granted


def _revoke(shares) -> int:
    """Delete the share records and remove each permission no other case still grants; returns removed perms."""
    removed = 0
    for share in list(shares.select_related("user", "dump")):
        user, dump = share.user, share.dump
        share.delete()
        if CaseDumpShare.objects.filter(user=user, dump=dump).exists() or user.pk == dump.author_id:
            continue
        remove_perm("website.can_see", user, dump)
        removed += 1
    return removed


def revoke_stale_case_shares(case: Case) -> int:
    """Take back the grants of ``case`` whose collaborator left it or whose dump is no longer linked to it."""
    collaborator_ids = set(case.collaborators.values_list("pk", flat=True))
    dump_ids = case_dump_ids(case)
    stale_ids = [
        s.pk
        for s in CaseDumpShare.objects.filter(case=case)
        if s.user_id not in collaborator_ids or s.dump_id not in dump_ids
    ]
    stale = CaseDumpShare.objects.filter(pk__in=stale_ids)
    removed = _revoke(stale)
    if removed:
        logger.info("Case %s: %s dump permission(s) granted by the case revoked", case.pk, removed)
    return removed


def revoke_case_shares(case: Case) -> int:
    """Take back every grant made by ``case`` (the case is being deleted)."""
    return _revoke(CaseDumpShare.objects.filter(case=case))


def revoke_dump_folder_shares(dump: Dump) -> int:
    """After a dump changed folder, take back the grants of the cases it is no longer linked to."""
    removed = 0
    for case in Case.objects.filter(dump_shares__dump=dump).distinct():
        removed += revoke_stale_case_shares(case)
    return removed


def make_direct(user, dump: Dump) -> None:
    """The dump owner shared the dump directly: its access no longer depends on a case."""
    CaseDumpShare.objects.filter(user=user, dump=dump).delete()

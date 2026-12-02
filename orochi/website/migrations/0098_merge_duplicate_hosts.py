"""Merge hosts that share a name before Host.name becomes unique (audit N6).

Its own migration: the merge updates and deletes rows, and Postgres refuses to alter the table in the same
transaction while their constraint triggers are pending.
"""

from django.db import migrations


def merge_duplicate_hosts(apps, schema_editor):
    """Before Host.name becomes unique, merge hosts sharing a name into the oldest one (audit N6).

    Dumps and host diffs move to the kept host; tags are merged and an empty description is filled in.
    """
    from django.db.models import Count

    Host = apps.get_model("website", "Host")
    Dump = apps.get_model("website", "Dump")
    HostDiff = apps.get_model("website", "HostDiff")

    names = Host.objects.values("name").annotate(n=Count("pk")).filter(n__gt=1).values_list("name", flat=True)
    for name in list(names):
        hosts = list(Host.objects.filter(name=name).order_by("pk"))
        keeper, duplicates = hosts[0], hosts[1:]
        tags = list(keeper.tags or [])
        for dup in duplicates:
            Dump.objects.filter(host_id=dup.pk).update(host_id=keeper.pk)
            HostDiff.objects.filter(host_id=dup.pk).update(host_id=keeper.pk)
            tags.extend(t for t in (dup.tags or []) if t not in tags)
            if not keeper.description and dup.description:
                keeper.description = dup.description
            dup.delete()
        keeper.tags = tags
        keeper.save(update_fields=["tags", "description"])


class Migration(migrations.Migration):
    dependencies = [
        ("website", "0097_watchlists_workflows_host_diffs"),
    ]

    operations = [
        migrations.RunPython(merge_duplicate_hosts, migrations.RunPython.noop),
    ]

from django.contrib.auth.hashers import make_password
from django.db import migrations


def generate_superuser(apps, schema_editor):
    # Historical model: the live User model may have fields added by later users migrations (2.8.3)
    User = apps.get_model("users", "User")
    EmailAddress = apps.get_model("account", "EmailAddress")
    alias = schema_editor.connection.alias
    users = User.objects.using(alias)
    if users.filter(is_superuser=True).exists():
        return
    superuser = users.create(
        username="admin",
        email="admin@orochi.local",
        password=make_password("admin"),
        is_superuser=True,
        is_staff=True,
        is_active=True,
    )
    email, _ = EmailAddress.objects.using(alias).get_or_create(
        user_id=superuser.pk, email=superuser.email
    )
    email.verified = True
    email.save(using=alias, update_fields=["verified"])


class Migration(migrations.Migration):
    dependencies = [
        # Do not depend on users.0005: website.0052 was already applied in
        # releases before notification settings existed. Both original branches
        # transitively depend on the first User migration. The long-standing
        # account initial migration supplies the historical EmailAddress model.
        ("account", "0001_initial"),
        ("website", "0051_remove_missing_symbols"),
        ("ya", "0005_auto_20210618_0947"),
    ]

    operations = [
        migrations.RunPython(generate_superuser),
    ]

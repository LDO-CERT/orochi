from allauth.account.models import EmailAddress
from django.contrib.auth.hashers import make_password
from django.db import migrations


def generate_superuser(apps, schema_editor):
    # Historical model: the live User model may have fields added by later users migrations (2.8.3)
    User = apps.get_model("users", "User")
    if User.objects.filter(is_superuser=True).exists():
        return
    superuser = User.objects.create(
        username="admin",
        email="admin@orochi.local",
        password=make_password("admin"),
        is_superuser=True,
        is_staff=True,
        is_active=True,
    )
    email, _ = EmailAddress.objects.get_or_create(user_id=superuser.pk, email=superuser.email)
    email.verified = True
    email.save()


class Migration(migrations.Migration):
    dependencies = [
        ("users", "0005_user_notification_settings"),
        ("website", "0051_remove_missing_symbols"),
        ("ya", "0005_auto_20210618_0947"),
    ]

    operations = [
        migrations.RunPython(generate_superuser),
    ]

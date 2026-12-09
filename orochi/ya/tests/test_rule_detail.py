"""``/ya/detail?pk=``: only public rules or rules of the user's own rulesets, and no 500 on a bad id (E2E 2A)."""

import pytest
from django.urls import reverse

from orochi.users.models import User
from orochi.website.roles import ROLE_ANALYST, set_user_role
from orochi.ya.models import Rule, Ruleset

pytestmark = pytest.mark.django_db


@pytest.fixture
def analyst():
    user = User.objects.create_user(username="ya_analyst", password="pw")
    set_user_role(user, ROLE_ANALYST)
    return user


def _rule(tmp_path, owner, name):
    path = tmp_path / f"{name}.yar"
    path.write_text(f'rule {name} {{ strings: $a = "{name}_secret" condition: $a }}')
    ruleset = Ruleset.objects.create(name=f"{name}-ruleset", user=owner)
    return Rule.objects.create(ruleset=ruleset, path=str(path), rule=path.read_text())


def test_detail_hides_rules_of_other_users(client, analyst, tmp_path):
    other = User.objects.create_user(username="ya_other", password="pw")
    foreign = _rule(tmp_path, other, "foreign")
    own = _rule(tmp_path, analyst, "own")
    public = _rule(tmp_path, None, "public")
    client.force_login(analyst)
    url = reverse("ya:detail")

    resp = client.get(url, {"pk": foreign.pk})
    assert resp.status_code == 404
    assert b"foreign_secret" not in resp.content
    assert "own_secret" in client.get(url, {"pk": own.pk}).json()["html_form"]
    assert "public_secret" in client.get(url, {"pk": public.pk}).json()["html_form"]


@pytest.mark.parametrize("raw", ["abc", "²", ""])
def test_detail_with_non_numeric_pk_is_404(client, analyst, raw):
    client.force_login(analyst)
    assert client.get(reverse("ya:detail"), {"pk": raw}).status_code == 404

"""History Log entries from ``UpdatesMiddleware`` and the task-status polling of ``base.html``.

The middleware runs on every template response, so its cost must not grow with the dumps and plugin
results a user can see; task state changes reach the page over the notification WebSocket.
"""

from pathlib import Path
from uuid import uuid4

import pytest
from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.template.response import TemplateResponse
from django.test import RequestFactory
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from guardian.shortcuts import assign_perm

from orochi.website.defaults import RESULT_STATUS_RUNNING, RESULT_STATUS_SUCCESS
from orochi.website.middleware import NEWS_LIMIT, UpdatesMiddleware
from orochi.website.models import Dump, Plugin, Result

pytestmark = pytest.mark.django_db


def _make_dumps(user, count):
    dumps = []
    for i in range(count):
        dump = Dump.objects.create(
            operating_system="Linux",
            name=f"mw_dump_{i}_{uuid4().hex[:6]}",
            index=str(uuid4()),
            author=user,
            upload=SimpleUploadedFile("test.raw", b"x"),
        )
        assign_perm("can_see", user, dump)
        dumps.append(dump)
    return dumps


def _make_results(dumps, plugins, status=RESULT_STATUS_SUCCESS):
    for dump in dumps:
        for plugin in plugins:
            Result.objects.update_or_create(dump=dump, plugin=plugin, defaults={"result": status})


def _news(user):
    request = RequestFactory().get("/")
    request.user = user
    response = TemplateResponse(request, "base.html", {})
    return UpdatesMiddleware(lambda r: response).process_template_response(request, response).context_data["news"]


def _queries(user):
    with CaptureQueriesContext(connection) as ctx:
        _news(user)
    return len(ctx.captured_queries)


@pytest.fixture
def plugins(db):
    return [Plugin.objects.create(name=f"linux.mw_{i}_{uuid4().hex[:6]}", operating_system="Linux") for i in range(4)]


def test_news_is_capped_and_newest_first(analyst_user, plugins):
    dumps = _make_dumps(analyst_user, 10)
    _make_results(dumps, plugins)

    news = _news(analyst_user)

    assert len(news) == NEWS_LIMIT
    dates = [entry["date"] for entry in news]
    assert dates == sorted(dates, reverse=True)
    assert all(entry["kind"] == "plugin" for entry in news)


def test_news_skips_running_results_and_dumps_not_visible(analyst_user, user, plugins):
    visible = _make_dumps(analyst_user, 1)
    hidden = _make_dumps(user, 1)
    _make_results(visible, plugins[:1])
    _make_results(visible, plugins[1:2], status=RESULT_STATUS_RUNNING)
    _make_results(hidden, plugins)

    texts = [entry["text"] for entry in _news(analyst_user)]

    assert len(texts) == 1
    assert plugins[0].name in texts[0] and visible[0].name in texts[0]


def test_news_query_count_does_not_grow_with_dumps(analyst_user, plugins):
    dumps = _make_dumps(analyst_user, 2)
    _make_results(dumps, plugins)
    _queries(analyst_user)  # warm the settings cache read on the first call
    few = _queries(analyst_user)

    more = _make_dumps(analyst_user, 8)
    _make_results(more, plugins)

    assert _queries(analyst_user) == few


def test_base_page_pushes_task_updates_and_polls_slowly(client, admin):
    client.force_login(admin)
    html = client.get(reverse("website:index")).content.decode()

    # one notification socket per page, opened by orochi_base.js (loaded once by base.html) for the user on <body>
    assert html.count("js/orochi_base.js") == 1
    assert f'data-authenticated="1" data-user-pk="{admin.pk}"' in html
    js = (Path(settings.APPS_DIR) / "static" / "js" / "orochi_base.js").read_text()
    assert js.count("/ws/notify/") == 1
    assert "connectNotifySocket" in js and "TASK_EVENT_KINDS" in js
    # the fixed 5 s interval is gone: the poll is adaptive and pauses on hidden tabs
    assert "}, 5000);" not in js
    assert "POLL_WITH_SOCKET_MS = 30000" in js and "document.hidden" in js


def test_notification_socket_is_on_pages_other_than_the_workbench(client, admin):
    client.force_login(admin)
    html = client.get(reverse("website:list_playbooks")).content.decode()
    assert "js/orochi_base.js" in html and f'data-user-pk="{admin.pk}"' in html

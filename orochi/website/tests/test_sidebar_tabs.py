"""Sidebar split into Workbench (dumps + plugins) and Cases tabs, with a Cases entry in the top bar."""

from pathlib import Path

import pytest
from django.conf import settings
from django.urls import reverse

pytestmark = pytest.mark.django_db


def test_index_has_workbench_and_cases_tabs_and_top_bar_entry(client, admin):
    client.force_login(admin)
    html = client.get(reverse("website:index")).content.decode()
    for marker in (
        'data-sidebar-tab="workbench"',
        'data-sidebar-tab="cases"',
        'data-sidebar-panel="workbench"',
        'data-sidebar-panel="cases"',
        'id="list_plugin"',
        'id="cases_list"',
    ):
        assert marker in html, marker
    assert "?tab=cases" in html and "orochi_workbench.js" in html
    workbench_js = (Path(settings.BASE_DIR) / "orochi" / "static" / "js" / "orochi_workbench.js").read_text(
        encoding="utf-8"
    )
    assert 'showSidebarTab("cases", true)' in workbench_js
    # dumps and plugins stay in the same panel (plugins depend on the selected dumps)
    wb = html[html.index('data-sidebar-panel="workbench"') :]
    assert "Dumps" in wb[: wb.index('id="list_plugin"')]


def test_active_page_colours_its_top_bar_icon(client, admin):
    client.force_login(admin)
    html = client.get(reverse("website:list_playbooks")).content.decode()
    assert "fa-wand-magic-sparkles text-sm transition-colors text-indigo-500" in html
    assert "group-hover:text-emerald-500" in html  # other entries take their colour on hover


def test_only_sidebar_tabs_get_the_active_state(client, admin):
    """Navbar "Cases" links share data-sidebar-tab but must not get the tab styling or aria-selected."""
    import re

    client.force_login(admin)
    html = client.get(reverse("website:index")).content.decode()
    tags = re.findall(r"<[a-z]+\b[^>]*data-sidebar-tab=[^>]*>", html)
    sidebar = [t for t in tags if 'role="tab"' in t]
    navbar = [t for t in tags if 'role="tab"' not in t]
    assert len(sidebar) == 2 and navbar  # workbench + cases tabs; desktop and collapsed navbar links
    assert all("<a " in t for t in navbar)
    workbench_js = (Path(settings.BASE_DIR) / "orochi" / "static" / "js" / "orochi_workbench.js").read_text(
        encoding="utf-8"
    )
    assert "querySelectorAll('[role=\"tab\"][data-sidebar-tab]')" in workbench_js
    assert 'querySelectorAll("[data-sidebar-tab]")' not in workbench_js

"""HTTP client for the Orochi REST API (Issue #1574)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import requests


class OrochiAPIError(RuntimeError):
    """Raised when the Orochi API returns an unexpected HTTP status."""

    def __init__(self, status_code: int, message: str):
        super().__init__(f"HTTP {status_code}: {message}")
        self.status_code = status_code


class OrochiClient:
    """Automation client for uploading dumps, running playbooks, polling progress, and exporting reports."""

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        *,
        verify_ssl: bool = True,
        timeout: int = 60,
        session: requests.Session | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.session = session or requests.Session()
        if token:
            self.session.headers["Authorization"] = f"Bearer {token}"

    def _request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        url = f"{self.base_url}{path}"
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("verify", self.verify_ssl)
        resp = self.session.request(method, url, **kwargs)
        if resp.status_code >= 400:
            raise OrochiAPIError(resp.status_code, resp.text[:500])
        return resp

    def upload_dump(
        self,
        file_path: str | Path,
        *,
        name: str,
        operating_system: str = "Windows",
        comment: str = "",
    ) -> dict[str, Any]:
        """Upload a memory image to POST /api/dumps/."""
        path = Path(file_path)
        payload = json.dumps(
            {
                "name": name,
                "operating_system": operating_system,
                "comment": comment,
            }
        )
        with path.open("rb") as fh:
            resp = self._request(
                "POST",
                "/api/dumps/",
                data={"payload": payload},
                files={"upload": (path.name, fh, "application/octet-stream")},
            )
        return resp.json()

    def get_dump(self, dump_index: str) -> dict[str, Any]:
        """Fetch dump details including processing status and symbol_status."""
        return self._request("GET", f"/api/dumps/{dump_index}").json()

    def update_dump(self, dump_index: str, **fields: Any) -> dict[str, Any]:
        """PATCH /api/dumps/{dump_index} metadata (name, comment, color, status, operating_system, tlp, pap)."""
        return self._request("PATCH", f"/api/dumps/{dump_index}", json=fields).json()

    def list_dump_plugins(self, dump_index: str) -> list[dict[str, Any]]:
        """List plugins with per-plugin result state and stored row counts."""
        return self._request("GET", f"/api/dumps/{dump_index}/plugins").json()

    def get_plugin_status(self, dump_index: str, plugin_name: str) -> list[dict[str, Any]]:
        """Poll the execution state and row count of one plugin on a dump."""
        return self._request("GET", f"/api/dumps/{dump_index}/plugin/{plugin_name}").json()

    def wait_for_plugin(
        self,
        dump_index: str,
        plugin_name: str,
        *,
        poll_interval: float = 2.0,
        timeout: float = 600.0,
    ) -> dict[str, Any]:
        """Poll until a plugin reaches a terminal state (Success/Empty/Error/Unsatisfied)."""
        terminal_codes = {2, 3, 4, 5, 6}
        deadline = time.monotonic() + timeout
        while True:
            items = self.get_plugin_status(dump_index, plugin_name)
            if items and items[0].get("result") in terminal_codes:
                return items[0]
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Timed out waiting for {plugin_name} on dump {dump_index}")
            time.sleep(poll_interval)

    def list_playbooks(self, operating_system: str | None = None) -> list[dict[str, Any]]:
        """List available auto-triage playbooks."""
        params = {"os": operating_system} if operating_system else None
        return self._request("GET", "/api/playbooks/", params=params).json()

    def launch_playbook(self, playbook_id: str, dump_index: str) -> dict[str, Any]:
        """Launch a playbook on a dump."""
        return self._request("POST", f"/api/playbooks/{playbook_id}/launch/{dump_index}").json()

    def get_playbook_status(self, playbook_id: str, dump_index: str) -> dict[str, Any]:
        """Get aggregated per-plugin status of a playbook on a dump (``workflow_run`` for workflow playbooks)."""
        return self._request("GET", f"/api/playbooks/{playbook_id}/status/{dump_index}").json()

    def get_workflow_run(self, run_id: int) -> dict[str, Any]:
        """State of a workflow run: status, steps, per-node ``state`` and the execution log."""
        return self._request("GET", f"/api/playbooks/runs/{run_id}").json()

    def export_automation_pack(
        self, playbook_ids: list[str] | None = None, *, include_rules: bool = True
    ) -> dict[str, Any]:
        """Download an ``orochi-automation-pack/v1`` (custom playbooks, watchlists; rules for admins)."""
        params: dict[str, Any] = {"include_rules": str(include_rules).lower()}
        if playbook_ids:
            params["ids"] = ",".join(playbook_ids)
        return self._request("GET", "/api/playbooks/pack/export", params=params).json()

    def import_automation_pack(self, pack: dict[str, Any], *, dry_run: bool = False) -> dict[str, Any]:
        """Import an automation pack; returns ``created``, ``skipped`` and ``errors`` (nothing saved on dry run)."""
        return self._request("POST", "/api/playbooks/pack/import", json={"pack": pack, "dry_run": dry_run}).json()

    # ------------------------------------------------------------------ triage

    def get_triage(self, dump_index: str) -> dict[str, Any]:
        """Triage report of a dump: risk score, severity counts and findings (with ``fingerprint``)."""
        return self._request("GET", f"/api/dumps/{dump_index}/triage").json()

    def evaluate_triage(self, dump_index: str) -> dict[str, Any]:
        """Re-evaluate the triage rules on a dump."""
        return self._request("POST", f"/api/dumps/{dump_index}/triage/evaluate").json()

    def set_triage_disposition(
        self,
        dump_index: str,
        finding_id: int,
        status: str,
        *,
        note: str = "",
        create_suppression: bool = False,
        suppression_scope: str = "global",
        suppression_case_id: int | None = None,
    ) -> dict[str, Any]:
        """Set one finding to open, false_positive, accepted or escalated (optionally creating a suppression).

        ``suppression_scope`` is ``global``, ``host`` or ``case`` (with ``suppression_case_id``).
        """
        params = {
            "status": status,
            "disposition_note": note,
            "create_suppression": str(create_suppression).lower(),
            "suppression_scope": suppression_scope,
        }
        if suppression_case_id is not None:
            params["suppression_case_id"] = suppression_case_id
        return self._request("PATCH", f"/api/dumps/{dump_index}/triage/{finding_id}/disposition", params=params).json()

    def triage_bulk(
        self,
        dump_index: str,
        action: str,
        *,
        finding_ids: list[int] | None = None,
        fingerprints: list[str] | None = None,
        note: str = "",
        case_id: int | None = None,
        create_suppression: bool = False,
        suppression_scope: str = "global",
    ) -> dict[str, Any]:
        """Apply a status, or ``promote`` to ``case_id``, to many findings (by id or fingerprint) at once.

        ``case_id`` is also the case of a ``suppression_scope="case"`` rule.
        """
        body = {
            "action": action,
            "finding_ids": finding_ids or [],
            "fingerprints": fingerprints or [],
            "disposition_note": note,
            "case_id": case_id,
            "create_suppression": create_suppression,
            "suppression_scope": suppression_scope,
        }
        return self._request("POST", f"/api/dumps/{dump_index}/triage/bulk", json=body).json()

    def list_suppressions(self, *, state: str = "active", scope: str = "") -> list[dict[str, Any]]:
        """Triage suppression rules you can see (``state``: active, expired, revoked or all)."""
        params = {"state": state}
        if scope:
            params["scope"] = scope
        return self._request("GET", "/api/triage/suppressions/", params=params).json()

    def update_suppression(self, rule_id: int, action: str, *, expires_at: str | None = None) -> dict[str, Any]:
        """``revoke``, ``reactivate`` or ``set_expiry`` (ISO ``expires_at``, ``None`` = never) on a rule."""
        body = {"action": action, "expires_at": expires_at}
        return self._request("POST", f"/api/triage/suppressions/{rule_id}", json=body).json()

    # ------------------------------------------------------------------ retro-hunt

    def start_hunt(
        self,
        kind: str,
        query: str,
        *,
        name: str = "",
        host_id: int | None = None,
        case_id: int | None = None,
        plugin_filter: str = "",
    ) -> dict[str, Any]:
        """Start a text, yara or sigma retro-hunt over the dumps you can see; it runs in the background."""
        body = {
            "kind": kind,
            "query": query,
            "name": name,
            "host_id": host_id,
            "case_id": case_id,
            "plugin_filter": plugin_filter,
        }
        return self._request("POST", "/api/hunts/", json=body).json()

    def list_hunts(self) -> list[dict[str, Any]]:
        """Your hunts with status and progress."""
        return self._request("GET", "/api/hunts/").json()

    def get_hunt(self, hunt_id: int) -> dict[str, Any]:
        """Status and progress of one hunt (``truncated`` when the hit cap was reached)."""
        return self._request("GET", f"/api/hunts/{hunt_id}").json()

    def get_hunt_hits(self, hunt_id: int, *, limit: int = 500, offset: int = 0) -> list[dict[str, Any]]:
        """Hits of a hunt, paginated (``limit`` max 1000)."""
        return self._request("GET", f"/api/hunts/{hunt_id}/hits", params={"limit": limit, "offset": offset}).json()

    def cancel_hunt(self, hunt_id: int) -> dict[str, Any]:
        """Stop a queued or running hunt after the dump it is scanning."""
        return self._request("POST", f"/api/hunts/{hunt_id}/cancel").json()

    def wait_for_hunt(self, hunt_id: int, *, poll_interval: float = 2.0, timeout: float = 3600.0) -> dict[str, Any]:
        """Poll until the hunt is done, failed or cancelled."""
        deadline = time.monotonic() + timeout
        while True:
            hunt = self.get_hunt(hunt_id)
            if hunt.get("status") in {"done", "error", "cancelled"}:
                return hunt
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Timed out waiting for hunt {hunt_id}")
            time.sleep(poll_interval)

    # ------------------------------------------------------------------ watchlists, hosts, cases, admin

    def list_watchlists(self) -> list[dict[str, Any]]:
        """Your watchlists."""
        return self._request("GET", "/api/watchlists/").json()

    def create_watchlist(self, name: str, *, kind: str = "text", query: str = "", **fields: Any) -> dict[str, Any]:
        """Create a text or yara watchlist (``yara_source``, ``operating_system``, ``plugins``, ``notify``...)."""
        return self._request(
            "POST", "/api/watchlists/", json={"name": name, "kind": kind, "query": query, **fields}
        ).json()

    def get_watchlist_hits(self, watchlist_id: int) -> list[dict[str, Any]]:
        """Hits of a watchlist on the dumps you can still see."""
        return self._request("GET", f"/api/watchlists/{watchlist_id}/hits").json()

    def list_hosts(self) -> list[dict[str, Any]]:
        """Hosts with at least one dump you can see."""
        return self._request("GET", "/api/hosts/").json()

    def get_host_timeline(self, host_id: int) -> dict[str, Any]:
        """Visible dumps of a host with risk, and the diffs between consecutive dumps."""
        return self._request("GET", f"/api/hosts/{host_id}/timeline").json()

    def update_case(self, case_id: int, **fields: Any) -> dict[str, Any]:
        """PATCH /api/cases/{case_id} (name, description, status, tlp, pap...)."""
        return self._request("PATCH", f"/api/cases/{case_id}", json=fields).json()

    def create_service_account(
        self,
        username: str,
        *,
        cases: list[int] | None = None,
        scopes: list[str] | None = None,
        expires_at: str | None = None,
    ) -> dict[str, Any]:
        """Superusers only: create a service account limited to ``cases``; the response holds its token once."""
        body = {"username": username, "cases": cases or [], "scopes": scopes or ["read"], "expires_at": expires_at}
        return self._request("POST", "/api/admin/service-accounts", json=body).json()

    def export_case_report(self, case_id: int, fmt: str = "markdown") -> bytes:
        """Download a case report (markdown, html, pdf, stix)."""
        resp = self._request("GET", f"/api/cases/{case_id}/export", params={"format": fmt})
        return resp.content

    def export_case_bundle(self, case_id: int) -> bytes:
        """Download a portable .orochi.zip Case Bundle."""
        return self._request("GET", f"/api/cases/{case_id}/bundle").content

    def import_case_bundle(self, bundle_path: str | Path, *, name: str | None = None) -> dict[str, Any]:
        """Import a .orochi.zip Case Bundle."""
        path = Path(bundle_path)
        params = {"name": name} if name else None
        with path.open("rb") as fh:
            resp = self._request(
                "POST",
                "/api/cases/import-bundle",
                params=params,
                files={"bundle": (path.name, fh, "application/zip")},
            )
        return resp.json()

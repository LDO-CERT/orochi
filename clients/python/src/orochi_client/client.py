"""HTTP client for the Orochi REST API (Issue #1574)."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import quote

import requests
from urllib3.filepost import encode_multipart_formdata


class OrochiAPIError(RuntimeError):
    """Raised when the Orochi API returns an unexpected HTTP status."""

    def __init__(self, status_code: int, message: str):
        super().__init__(f"HTTP {status_code}: {message}")
        self.status_code = status_code


class _MultipartUpload:
    """Multipart body read from disk while it is sent: ``requests`` would load the whole file in memory."""

    def __init__(self, fields: dict[str, str], name: str, filename: str, handle: BinaryIO):
        empty = (filename, b"", "application/octet-stream")
        envelope, self.content_type = encode_multipart_formdata([*fields.items(), (name, empty)])
        boundary = self.content_type.partition("boundary=")[2]
        self._tail = f"\r\n--{boundary}--\r\n".encode()
        self._head = envelope.removesuffix(self._tail)
        self._handle = handle
        self._size = os.fstat(handle.fileno()).st_size
        self._position = 0

    def __len__(self) -> int:
        return len(self._head) + self._size + len(self._tail)

    def __iter__(self) -> Iterator[bytes]:
        while block := self.read(1024 * 1024):
            yield block

    def tell(self) -> int:
        """Position in the body."""
        return self._position

    def seek(self, position: int) -> int:
        """Move in the body: ``requests`` sends it again from the start after a redirect."""
        self._position = position
        return position

    def read(self, size: int = -1) -> bytes:
        """Next ``size`` bytes of head, file and tail; a block may be shorter at their borders."""
        if size is None or size < 0:
            return b"".join(self)
        offset = self._position
        if offset < len(self._head):
            block = self._head[offset : offset + size]
        elif (offset := offset - len(self._head)) < self._size:
            self._handle.seek(offset)
            block = self._handle.read(min(size, self._size - offset))
            if size and not block:
                raise OSError("The file became shorter during the upload")
        else:
            offset -= self._size
            block = self._tail[offset : offset + size]
        self._position += len(block)
        return block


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

    # ------------------------------------------------------------------ auth & users

    def login(self, username: str, password: str) -> dict[str, Any]:
        """Authenticate with username and password to open a session cookie."""
        return self._request("POST", "/api/auth/", json={"username": username, "password": password}).json()

    def logout(self) -> None:
        """Close the current authenticated session."""
        self._request("DELETE", "/api/auth/")

    def change_password(
        self,
        old_password: str,
        new_password1: str,
        new_password2: str | None = None,
    ) -> None:
        """Change the password of the currently authenticated user."""
        body = {
            "old_password": old_password,
            "new_password1": new_password1,
            "new_password2": new_password1 if new_password2 is None else new_password2,
        }
        self._request("POST", "/api/auth/change_password", json=body)

    def request_password_reset(self, email: str) -> None:
        """Trigger a password reset email when the address matches an active user."""
        self._request("POST", "/api/auth/request_password_reset", json={"email": email})

    def reset_password(
        self,
        username: str,
        token: str,
        new_password1: str,
        new_password2: str | None = None,
    ) -> dict[str, Any]:
        """Complete a password reset using a reset token and log the user in."""
        body = {
            "username": username,
            "token": token,
            "new_password1": new_password1,
            "new_password2": new_password1 if new_password2 is None else new_password2,
        }
        return self._request("POST", "/api/auth/reset_password", json=body).json()

    def list_tokens(self) -> list[dict[str, Any]]:
        """List active personal API Bearer tokens for the current user."""
        return self._request("GET", "/api/auth/tokens/").json()

    def create_token(
        self,
        name: str,
        *,
        scopes: list[str] | None = None,
        expires_at: str | None = None,
    ) -> dict[str, Any]:
        """Create a personal API Bearer token (the raw secret is returned once)."""
        body = {"name": name, "scopes": scopes or [], "expires_at": expires_at}
        return self._request("POST", "/api/auth/tokens/", json=body).json()

    def revoke_token(self, token_id: int) -> dict[str, Any]:
        """Revoke and delete one personal API token by ID."""
        return self._request("DELETE", f"/api/auth/tokens/{token_id}/").json()

    def me(self) -> dict[str, Any]:
        """Return profile details of the currently authenticated user."""
        return self._request("GET", "/api/users/me").json()

    def list_users(self, *, limit: int | None = None, offset: int = 0) -> dict[str, Any]:
        """Admins: list registered users (paginated ``{"items": [...], "count": N}``)."""
        params: dict[str, Any] = {}
        if limit is not None:
            params.update(limit=limit, offset=offset)
        elif offset:
            params["offset"] = offset
        return self._request("GET", "/api/users/", params=params or None).json()

    def create_user(
        self,
        username: str,
        password: str,
        *,
        email: str = "",
        first_name: str = "",
        last_name: str = "",
        role: str | None = None,
        is_readonly: bool = False,
    ) -> dict[str, Any]:
        """Superusers only: create a user with an optional role or read-only access."""
        body = {
            "username": username,
            "password": password,
            "email": email,
            "first_name": first_name,
            "last_name": last_name,
            "role": role,
        }
        params: dict[str, Any] = {"is_readonly": str(is_readonly).lower()}
        if role:
            params["role"] = role
        return self._request("POST", "/api/users/", json=body, params=params).json()

    def delete_user(self, username: str) -> dict[str, Any]:
        """Superusers only: delete a user (fails with 409 if the user owns dumps)."""
        return self._request("DELETE", f"/api/users/{quote(username, safe='')}").json()

    def update_user_role(self, username: str, role: str) -> dict[str, Any]:
        """Superusers only: update the user's assigned role (Admin, Analyst, Reviewer, ReadOnly)."""
        return self._request("POST", f"/api/users/{quote(username, safe='')}/role", params={"role": role}).json()

    def upload_dump(
        self,
        file_path: str | Path,
        *,
        name: str,
        operating_system: str = "Windows",
        comment: str = "",
        folder: str | None = None,
        host: str | None = None,
        password: str | None = None,
    ) -> dict[str, Any]:
        """Upload a memory image to POST /api/dumps/.

        ``folder`` and ``host`` are names, created when missing; ``password`` opens an encrypted archive.
        """
        path = Path(file_path)
        fields = {
            "name": name,
            "operating_system": operating_system,
            "comment": comment,
            "folder": folder,
            "host": host,
            "password": password,
        }
        payload = json.dumps({key: value for key, value in fields.items() if value is not None})
        with path.open("rb") as fh:
            body = _MultipartUpload({"payload": payload}, "upload", path.name, fh)
            resp = self._request("POST", "/api/dumps/", data=body, headers={"Content-Type": body.content_type})
        return resp.json()

    def list_dumps(
        self, *, operating_system: str | None = None, limit: int | None = None, offset: int = 0
    ) -> list[dict[str, Any]]:
        """Dumps you can see: all of them, or a page of ``limit`` (max 500) from ``offset``."""
        params: dict[str, Any] = {}
        if operating_system:
            params["operating_system"] = operating_system
        if limit is not None:
            params.update(limit=limit, offset=offset)
        return self._request("GET", "/api/dumps/", params=params).json()

    def get_dump(self, dump_index: str) -> dict[str, Any]:
        """Fetch dump details including processing status and symbol_status."""
        return self._request("GET", f"/api/dumps/{dump_index}").json()

    def update_dump(self, dump_index: str, **fields: Any) -> dict[str, Any]:
        """PATCH /api/dumps/{dump_index} metadata (name, comment, color, status, operating_system, tlp, pap)."""
        return self._request("PATCH", f"/api/dumps/{dump_index}", json=fields).json()

    def wait_for_dump(self, dump_index: str, *, poll_interval: float = 5.0, timeout: float = 3600.0) -> dict[str, Any]:
        """Poll until a dump is no longer processing; check ``status_display`` (Completed, Error, Missing Symbols)."""
        processing_codes = {1, 2}
        deadline = time.monotonic() + timeout
        while True:
            dump = self.get_dump(dump_index)
            if dump.get("status") not in processing_codes:
                return dump
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Timed out waiting for dump {dump_index}")
            time.sleep(poll_interval)

    def list_dump_plugins(self, dump_index: str) -> list[dict[str, Any]]:
        """List plugins with per-plugin result state and stored row counts."""
        return self._request("GET", f"/api/dumps/{dump_index}/plugins").json()

    def get_plugin_status(self, dump_index: str, plugin_name: str) -> list[dict[str, Any]]:
        """Poll the execution state and row count of one plugin on a dump."""
        return self._request("GET", f"/api/dumps/{dump_index}/plugin/{plugin_name}").json()

    def get_plugin_rows(
        self,
        dump_index: str,
        plugin_name: str,
        *,
        limit: int = 100,
        offset: int = 0,
        search: str | None = None,
    ) -> dict[str, Any]:
        """Paginated stored rows of a plugin result on a dump (optionally filtered by ``search``)."""
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        if search:
            params["search"] = search
        return self._request("GET", f"/api/dumps/{dump_index}/plugin/{plugin_name}/rows", params=params).json()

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

    def list_plugins(self, operating_system: str | None = None) -> list[dict[str, Any]]:
        """Plugins installed on the server."""
        params = {"operating_system": operating_system} if operating_system else None
        return self._request("GET", "/api/plugins/", params=params).json()

    def get_plugin_parameters(self, plugin_name: str) -> list[dict[str, Any]]:
        """Parameters a plugin accepts (name, type, mode, default...)."""
        return self._request("GET", f"/api/plugins/{plugin_name}/parameters").json()

    def run_plugin(
        self,
        dump_index: str,
        plugin_name: str,
        *,
        parameters: dict[str, Any] | None = None,
        files: dict[str, str | Path] | None = None,
        priority: int = 0,
    ) -> dict[str, Any]:
        """Run one plugin on a dump; its previous rows are replaced. Follow it with ``wait_for_plugin``.

        ``files`` maps the parameters that take a file to local paths. The server caps ``priority`` for users who
        are not administrators.
        """
        path = f"/api/dumps/{dump_index}/plugin/{plugin_name}/execute"
        payload = dict(parameters or {})
        if priority:
            payload["priority"] = priority
        if not files:
            return self._request("POST", path, json=payload).json()
        uploads = {name: (Path(file).name, Path(file).read_bytes()) for name, file in files.items()}
        return self._request("POST", path, data={"payload": json.dumps(payload)}, files=uploads).json()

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

    # ------------------------------------------------------------------ task queue

    def list_tasks(
        self,
        *,
        status: str | None = None,
        task_type: str | None = None,
        dump_id: int | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Page of the task queue: ``total``, ``filtered`` and ``tasks``.

        ``status`` is Running, Queued, Completed or Failed; ``task_type`` is dump, plugin, system_task or dask_task;
        ``dump_id`` is the numeric ``id`` of a dump, not its index.
        """
        filters = {"status": status, "task_type": task_type, "dump_id": dump_id, "search": search}
        params = {key: value for key, value in filters.items() if value is not None}
        return self._request("GET", "/api/tasks/", params={**params, "limit": limit, "offset": offset}).json()

    def get_tasks_summary(self) -> dict[str, Any]:
        """Task counts per state and the workers with their load."""
        return self._request("GET", "/api/tasks/summary").json()

    def get_task(self, task_id: str) -> dict[str, Any]:
        """Details of one task (``task_id`` as in ``list_tasks``: ``result_<id>``, ``dump_<id>``...)."""
        return self._request("GET", self._task_path(task_id)).json()

    def prioritize_task(self, task_id: str, priority: int = 10) -> dict[str, Any]:
        """Move a queued task ahead (1 to 100, capped by the server for users who are not administrators)."""
        return self._request("POST", self._task_path(task_id, "/prioritize"), params={"priority": priority}).json()

    def retry_task(self, task_id: str, *, priority: int = 0) -> dict[str, Any]:
        """Submit a finished or failed task again."""
        return self._request("POST", self._task_path(task_id, "/retry"), params={"priority": priority}).json()

    def cancel_task(self, task_id: str) -> dict[str, Any]:
        """Cancel a queued or running task."""
        return self._request("POST", self._task_path(task_id, "/kill")).json()

    def bulk_kill_tasks(
        self,
        *,
        task_ids: list[str] | None = None,
        all_running: bool = False,
        all_queued: bool = False,
        dump_id: int | None = None,
    ) -> dict[str, Any]:
        """Cancel multiple running or queued tasks matching criteria."""
        body = {
            "task_ids": task_ids,
            "all_running": all_running,
            "all_queued": all_queued,
            "dump_id": dump_id,
        }
        return self._request("POST", "/api/tasks/bulk/kill", json=body).json()

    def prune_tasks(
        self,
        *,
        days: int = 7,
        status: str | None = None,
        prune_all: bool = False,
    ) -> dict[str, Any]:
        """Delete finished historical TaskLog records."""
        params: dict[str, Any] = {"days": days, "all": str(prune_all).lower()}
        if status:
            params["status"] = status
        return self._request("DELETE", "/api/tasks/prune", params=params).json()

    def restart_workers(self) -> dict[str, Any]:
        """Admins: restart Dask worker processes."""
        return self._request("POST", "/api/tasks/workers/restart").json()

    @staticmethod
    def _task_path(task_id: str, action: str = "") -> str:
        """Path of a task; ids of raw scheduler tasks may hold characters to escape."""
        return f"/api/tasks/{quote(task_id, safe='')}{action}"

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

    # ------------------------------------------------------------------ investigation results

    def get_dump_iocs(
        self,
        dump_index: str,
        *,
        ioc_type: str | None = None,
        is_malicious: bool | None = None,
        search: str | None = None,
    ) -> dict[str, Any]:
        """Extracted IOCs of a dump with counts, optionally filtered by type, verdict or text."""
        params: dict[str, Any] = {}
        if ioc_type:
            params["ioc_type"] = ioc_type
        if is_malicious is not None:
            params["is_malicious"] = str(is_malicious).lower()
        if search:
            params["search"] = search
        return self._request("GET", f"/api/dumps/{dump_index}/iocs", params=params or None).json()

    def scan_dump_iocs(self, dump_index: str) -> dict[str, Any]:
        """Extract IOCs (IPs, domains, URLs, hashes, YARA matches) from a dump's results."""
        return self._request("POST", f"/api/dumps/{dump_index}/iocs/scan").json()

    def enrich_dump_ioc(self, dump_index: str, ioc_id: int) -> dict[str, Any]:
        """Enrich one IOC of a dump using the configured threat intelligence services."""
        return self._request("POST", f"/api/dumps/{dump_index}/iocs/{ioc_id}/enrich").json()

    def enrich_dump_iocs(self, dump_index: str) -> dict[str, Any]:
        """Batch enrich all extracted IOCs of a dump."""
        return self._request("POST", f"/api/dumps/{dump_index}/iocs/enrich-all").json()

    def get_dump_network(self, dump_index: str) -> dict[str, Any]:
        """Network topology graph, sockets, GeoIP points and DNS records of a dump."""
        return self._request("GET", f"/api/dumps/{dump_index}/network").json()

    def get_dump_process_tree(self, dump_index: str) -> dict[str, Any]:
        """Hierarchical process tree of a dump enriched with command lines, findings and secrets."""
        return self._request("GET", f"/api/dumps/{dump_index}/process-tree").json()

    def get_dump_timeline(self, dump_index: str, *, limit: int = 5000) -> dict[str, Any]:
        """Super-timeline feed, categories and activity histogram of a dump."""
        return self._request("GET", f"/api/dumps/{dump_index}/timeline", params={"limit": limit}).json()

    def search(self, query: str, *, scope: str = "all", limit: int = 50) -> dict[str, Any]:
        """Global full-text search across cases, dumps and plugin results."""
        return self._request("GET", "/api/search/", params={"q": query, "scope": scope, "limit": limit}).json()

    def diff_dumps(self, index_a: str, index_b: str, *, reverse: bool = False) -> dict[str, Any]:
        """Compare processes, injected regions, network connections and common plugins of two dumps."""
        params = {"reverse": "true"} if reverse else None
        return self._request("GET", f"/api/dumps/temporal_diff/{index_a}/{index_b}", params=params).json()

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

    # ------------------------------------------------------------------ watchlists, hosts, folders, bookmarks, cases

    def list_watchlists(self) -> list[dict[str, Any]]:
        """Your watchlists."""
        return self._request("GET", "/api/watchlists/").json()

    def create_watchlist(self, name: str, *, kind: str = "text", query: str = "", **fields: Any) -> dict[str, Any]:
        """Create a text or yara watchlist (``yara_source``, ``operating_system``, ``plugins``, ``notify``...)."""
        return self._request(
            "POST", "/api/watchlists/", json={"name": name, "kind": kind, "query": query, **fields}
        ).json()

    def get_watchlist(self, watchlist_id: int) -> dict[str, Any]:
        """Fetch one watchlist by ID."""
        return self._request("GET", f"/api/watchlists/{watchlist_id}").json()

    def update_watchlist(
        self, watchlist_id: int, name: str, *, kind: str = "text", query: str = "", **fields: Any
    ) -> dict[str, Any]:
        """Replace a watchlist's configuration."""
        return self._request(
            "PUT", f"/api/watchlists/{watchlist_id}", json={"name": name, "kind": kind, "query": query, **fields}
        ).json()

    def delete_watchlist(self, watchlist_id: int) -> dict[str, Any]:
        """Delete a watchlist and its hits."""
        return self._request("DELETE", f"/api/watchlists/{watchlist_id}").json()

    def retro_run_watchlist(self, watchlist_id: int) -> dict[str, Any]:
        """Run a watchlist retroactively against existing results on visible dumps."""
        return self._request("POST", f"/api/watchlists/{watchlist_id}/retro-run").json()

    def get_watchlist_hits(self, watchlist_id: int) -> list[dict[str, Any]]:
        """Hits of a watchlist on the dumps you can still see."""
        return self._request("GET", f"/api/watchlists/{watchlist_id}/hits").json()

    def list_hosts(self) -> list[dict[str, Any]]:
        """Hosts with at least one dump you can see."""
        return self._request("GET", "/api/hosts/").json()

    def create_host(self, name: str) -> dict[str, Any]:
        """Create a host or return the existing host with that name."""
        return self._request("POST", "/api/hosts/", json={"name": name}).json()

    def delete_host(self, name: str) -> dict[str, Any]:
        """Delete a host when authorized (admin or sole author of its dumps)."""
        return self._request("DELETE", f"/api/hosts/{quote(name, safe='')}").json()

    def get_host_timeline(self, host_id: int) -> dict[str, Any]:
        """Visible dumps of a host with risk, and the diffs between consecutive dumps."""
        return self._request("GET", f"/api/hosts/{host_id}/timeline").json()

    def list_folders(self) -> list[dict[str, Any]]:
        """Your dump folders."""
        return self._request("GET", "/api/folders/").json()

    def create_folder(self, name: str) -> dict[str, Any]:
        """Create a folder for the current user or return an existing one."""
        return self._request("POST", "/api/folders/", json={"name": name}).json()

    def delete_folder(self, name: str) -> dict[str, Any]:
        """Delete a folder owned by the current user."""
        return self._request("DELETE", f"/api/folders/{quote(name, safe='')}").json()

    def list_bookmarks(self) -> list[dict[str, Any]]:
        """List saved bookmarks for the current user."""
        return self._request("GET", "/api/bookmarks/").json()

    def get_bookmark(self, bookmark_id: int) -> dict[str, Any]:
        """Retrieve a single bookmark by ID."""
        return self._request("GET", f"/api/bookmarks/{bookmark_id}").json()

    def create_bookmark(
        self,
        name: str,
        selected_indexes: list[str] | str,
        selected_plugin: str,
        *,
        query: str | None = None,
        star: bool = False,
        icon: str | None = None,
    ) -> dict[str, Any]:
        """Create a bookmark for one or more dump indexes and a plugin view."""
        indexes = ",".join(selected_indexes) if isinstance(selected_indexes, list) else selected_indexes
        body: dict[str, Any] = {
            "name": name,
            "selected_indexes": indexes,
            "selected_plugin": selected_plugin,
            "star": star,
            "query": query,
        }
        if icon is not None:
            body["icon"] = icon
        return self._request("POST", "/api/bookmarks/", json=body).json()

    def update_bookmark(self, bookmark_id: int, **fields: Any) -> dict[str, Any]:
        """Edit bookmark fields (``name``, ``icon``, ``query``)."""
        body = {key: value for key, value in fields.items() if value is not None}
        return self._request("PATCH", f"/api/bookmarks/{bookmark_id}", json=body).json()

    def delete_bookmark(self, bookmark_id: int) -> dict[str, Any]:
        """Delete a bookmark owned by the current user."""
        return self._request("DELETE", f"/api/bookmarks/{bookmark_id}").json()

    def star_bookmark(self, bookmark_id: int, star: bool = True) -> dict[str, Any]:
        """Star or unstar a bookmark."""
        return self._request("POST", f"/api/bookmarks/{bookmark_id}/star/{str(star).lower()}").json()

    def list_cases(self, *, limit: int | None = None, offset: int = 0) -> list[dict[str, Any]]:
        """Cases you can open: all of them, or a page of ``limit`` (max 500) from ``offset``."""
        params = {"limit": limit, "offset": offset} if limit is not None else None
        return self._request("GET", "/api/cases/", params=params).json()

    def create_case(self, name: str, *, description: str = "") -> dict[str, Any]:
        """Create a case, or return yours with the same name."""
        return self._request("POST", "/api/cases/", json={"name": name, "description": description}).json()

    def update_case(self, case_id: int, **fields: Any) -> dict[str, Any]:
        """PATCH /api/cases/{case_id} (name, description, status, tlp, pap...)."""
        return self._request("PATCH", f"/api/cases/{case_id}", json=fields).json()

    def delete_case(self, case_id: int) -> dict[str, Any]:
        """Delete a case owned by the current user (or any case for superusers)."""
        return self._request("DELETE", f"/api/cases/{case_id}").json()

    def analyze_case_cortex(self, case_id: int, evidence_id: int, analyzer_id: str) -> dict[str, Any]:
        """Run a configured Cortex analyzer on an extracted file linked to a Case Evidence."""
        params = {"evidence_id": evidence_id, "analyzer_id": analyzer_id}
        return self._request("POST", f"/api/cases/{case_id}/cortex/analyze", params=params).json()

    # ------------------------------------------------------------------ case work

    def list_case_notes(self, case_id: int) -> list[dict[str, Any]]:
        """Collaborative notes of a case."""
        return self._request("GET", f"/api/cases/{case_id}/notes/").json()

    def create_case_note(self, case_id: int, title: str, content: str = "") -> dict[str, Any]:
        """Create a collaborative note on a case."""
        return self._request("POST", f"/api/cases/{case_id}/notes/", json={"title": title, "content": content}).json()

    def update_case_note(
        self,
        case_id: int,
        note_id: int,
        *,
        title: str | None = None,
        content: str | None = None,
    ) -> dict[str, Any]:
        """Update the title and/or content of a case note."""
        body = {key: value for key, value in (("title", title), ("content", content)) if value is not None}
        return self._request("PATCH", f"/api/cases/{case_id}/notes/{note_id}", json=body).json()

    def delete_case_note(self, case_id: int, note_id: int) -> dict[str, Any]:
        """Delete a collaborative note from a case."""
        return self._request("DELETE", f"/api/cases/{case_id}/notes/{note_id}").json()

    def get_case_timeline(self, case_id: int) -> list[dict[str, Any]]:
        """Unified temporal forensic timeline of a case (manual, activity and artefact events)."""
        return self._request("GET", f"/api/cases/{case_id}/timeline/").json()

    def create_case_timeline_event(
        self,
        case_id: int,
        timestamp: str,
        description: str,
        *,
        event_type: str = "Manual Entry",
    ) -> dict[str, Any]:
        """Add a manual forensic timeline event (ISO 8601 ``timestamp``) to a case."""
        body = {"timestamp": timestamp, "description": description, "event_type": event_type}
        return self._request("POST", f"/api/cases/{case_id}/timeline/", json=body).json()

    def delete_case_timeline_event(self, case_id: int, event_id: int) -> dict[str, Any]:
        """Delete a manual timeline event from a case (activity custody records stay)."""
        return self._request("DELETE", f"/api/cases/{case_id}/timeline/{event_id}/").json()

    def promote_finding(
        self,
        item_type: str,
        item_id: int,
        *,
        case_id: int | None = None,
        new_case_name: str | None = None,
        severity: str = "Medium",
        mitre_technique: str | None = None,
        note: str | None = None,
        tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Promote a ``secret`` or ``triage`` item to an existing ``case_id`` or a ``new_case_name``."""
        body = {
            "case_id": case_id,
            "new_case_name": new_case_name,
            "item_type": item_type,
            "item_id": item_id,
            "severity": severity,
            "mitre_technique": mitre_technique,
            "note": note,
            "tags": tags or [],
        }
        return self._request("POST", "/api/dumps/promote_finding", json=body).json()

    def get_case_graph(self, case_id: int, *, include_benign: bool = True, min_score: int = 0) -> dict[str, Any]:
        """Multi-host forensic entity graph of a case."""
        params = {"include_benign": str(include_benign).lower(), "min_score": min_score}
        return self._request("GET", f"/api/cases/{case_id}/graph/", params=params).json()

    def build_case_graph(self, case_id: int) -> dict[str, Any]:
        """Extract and build forensic graph nodes and edges from all dumps in a case."""
        return self._request("POST", f"/api/cases/{case_id}/graph/build").json()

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

    def get_admin_settings(self) -> dict[str, Any]:
        """Superusers only: return consolidated runtime settings and configured external services."""
        return self._request("GET", "/api/admin/settings").json()

    def get_dask_status(self) -> dict[str, Any]:
        """Return live Dask worker status, running tasks, and recent task log entries."""
        return self._request("GET", "/api/utils/dask_status").json()

    def get_changelog(self) -> dict[str, Any]:
        """Return the Orochi server CHANGELOG content."""
        return self._request("GET", "/api/utils/changelog").json()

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

    # ------------------------------------------------------------------ evidence, symbols and recycle bin

    def list_integrity_checks(self, dump_index: str) -> list[dict[str, Any]]:
        """SHA-256 integrity checks recorded for a dump (as received, extracted image, verifications)."""
        return self._request("GET", f"/api/dumps/{dump_index}/integrity").json()

    def verify_dump_integrity(self, dump_index: str) -> dict[str, Any]:
        """Start a background SHA-256 integrity verification of a dump's image and original archive."""
        return self._request("POST", f"/api/dumps/{dump_index}/verify").json()

    def list_plugin_runs(self, dump_index: str, plugin_name: str) -> list[dict[str, Any]]:
        """Execution history and archived snapshot metadata of a plugin on a dump."""
        return self._request("GET", f"/api/dumps/{dump_index}/plugin/{plugin_name}/runs").json()

    def download_plugin_run_snapshot(self, dump_index: str, plugin_name: str, run_number: int) -> bytes:
        """Download the gzipped JSONL snapshot of a previous plugin run."""
        return self._request("GET", f"/api/dumps/{dump_index}/plugin/{plugin_name}/runs/{run_number}/snapshot").content

    def delete_plugin_run_snapshot(self, dump_index: str, plugin_name: str, run_number: int) -> dict[str, Any]:
        """Delete the archived snapshot of a plugin run (custody record remains)."""
        return self._request(
            "DELETE", f"/api/dumps/{dump_index}/plugin/{plugin_name}/runs/{run_number}/snapshot"
        ).json()

    def diagnose_dump_symbols(self, dump_index: str) -> dict[str, Any]:
        """Run Smart Symbol Assistant diagnosis on a dump."""
        return self._request("GET", f"/api/dumps/{dump_index}/symbols/diagnosis").json()

    def auto_resolve_dump_symbols(self, dump_index: str, *, paths: list[str] | None = None) -> dict[str, Any]:
        """Attempt automatic symbol resolution for a dump, optionally supplying symbol ``paths``."""
        kwargs = {"json": {"path": paths}} if paths is not None else {}
        return self._request("POST", f"/api/dumps/{dump_index}/symbols/auto-resolve", **kwargs).json()

    def retry_dump_symbols(self, dump_index: str) -> dict[str, Any]:
        """Re-run plugins on a dump that stopped as Unsatisfied or Disabled due to missing symbols."""
        return self._request("POST", f"/api/dumps/{dump_index}/symbols/retry").json()

    def reload_dump_symbols(self, dump_index: str) -> dict[str, Any]:
        """Invalidate symbol cache and reload symbol availability for a dump."""
        return self._request("GET", f"/api/dumps/{dump_index}/reload_symbols").json()

    # ------------------------------------------------------------------ annotations, secrets, narrative, sandbox

    def list_value_annotations(self, value_id: int) -> list[dict[str, Any]]:
        """List annotations (with threaded replies) attached to a Value row."""
        return self._request("GET", f"/api/dumps/values/{value_id}/annotations").json()

    def create_value_annotation(
        self,
        value_id: int,
        comment: str,
        *,
        status: str = "comment",
        parent_id: int | None = None,
    ) -> dict[str, Any]:
        """Create an annotation or threaded reply on a Value row."""
        body = {"status": status, "comment": comment, "parent_id": parent_id}
        return self._request("POST", f"/api/dumps/values/{value_id}/annotations", json=body).json()

    def delete_value_annotation(self, annotation_id: int) -> dict[str, Any]:
        """Delete a row annotation by ID."""
        return self._request("DELETE", f"/api/dumps/annotations/{annotation_id}").json()

    def get_dump_secrets(self, dump_index: str) -> dict[str, Any]:
        """List secrets and credentials detected in a dump."""
        return self._request("GET", f"/api/dumps/{dump_index}/secrets").json()

    def scan_dump_secrets(self, dump_index: str) -> dict[str, Any]:
        """Trigger a secrets/credential scan across a dump's extracted data."""
        return self._request("POST", f"/api/dumps/{dump_index}/secrets/scan").json()

    def get_dump_narrative(self, dump_index: str) -> dict[str, Any]:
        """Retrieve the generated AI forensic triage narrative for a dump."""
        return self._request("GET", f"/api/dumps/{dump_index}/narrative").json()

    def generate_dump_narrative(self, dump_index: str, *, model_name: str | None = None) -> dict[str, Any]:
        """Generate an AI forensic triage narrative for a dump."""
        params = {"model_name": model_name} if model_name else None
        return self._request("POST", f"/api/dumps/{dump_index}/narrative/generate", params=params).json()

    def submit_dump_sandbox(
        self,
        dump_index: str,
        filepath: str,
        *,
        machine: str | None = None,
        tags: str | None = None,
    ) -> dict[str, Any]:
        """Submit an extracted file from a dump to the configured CAPE / Cuckoo sandbox."""
        params: dict[str, Any] = {"filepath": filepath}
        if machine:
            params["machine"] = machine
        if tags:
            params["tags"] = tags
        return self._request("POST", f"/api/dumps/{dump_index}/sandbox/submit", params=params).json()

    def list_recycle_bin(self) -> list[dict[str, Any]]:
        """Visible dumps currently in the recycle bin."""
        return self._request("GET", "/api/dumps/recycle_bin").json()

    def delete_dump(self, dump_index: str, *, permanent: bool = False) -> dict[str, Any]:
        """Move a dump to the recycle bin, or permanently delete it when ``permanent=True``."""
        params = {"permanent": "true"} if permanent else None
        return self._request("DELETE", f"/api/dumps/{dump_index}", params=params).json()

    def restore_dump(self, dump_index: str) -> dict[str, Any]:
        """Restore a dump from the recycle bin."""
        return self._request("POST", f"/api/dumps/{dump_index}/restore").json()

    def purge_dump(self, dump_index: str, *, confirm: bool = False) -> dict[str, Any]:
        """Permanently delete a dump from the recycle bin (requires explicit ``confirm=True``)."""
        if not confirm:
            raise ValueError("Pass confirm=True to permanently delete a dump and its files.")
        return self._request("DELETE", f"/api/dumps/{dump_index}/purge").json()

    # ------------------------------------------------------------------ detection rules, plugins and exports

    def list_detection_rules(
        self,
        *,
        mode: str | None = None,
        engine: str | None = None,
        enabled: bool | None = None,
        query: str | None = None,
    ) -> list[dict[str, Any]]:
        """Visible detection rules, optionally filtered by mode, engine, enabled state or text."""
        params: dict[str, Any] = {}
        if mode:
            params["mode"] = mode
        if engine:
            params["engine"] = engine
        if enabled is not None:
            params["enabled"] = str(enabled).lower()
        if query:
            params["q"] = query
        return self._request("GET", "/api/detection-rules/", params=params or None).json()

    def validate_detection_rule(
        self,
        engine: str,
        definition: str = "",
        *,
        mode: str = "watch",
        visibility: str = "private",
        scope: str = "global",
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Validate a detection rule definition without saving it."""
        body = {
            "engine": engine,
            "mode": mode,
            "definition": definition,
            "visibility": visibility,
            "scope": scope,
            "config": config or {},
        }
        return self._request("POST", "/api/detection-rules/validate", json=body).json()

    def create_detection_rule(
        self,
        name: str,
        *,
        engine: str = "text",
        mode: str = "watch",
        definition: str = "",
        **fields: Any,
    ) -> dict[str, Any]:
        """Create a detection rule (``visibility``, ``operating_system``, ``plugin_filter``, ``config``...)."""
        body = {"name": name, "engine": engine, "mode": mode, "definition": definition, **fields}
        return self._request("POST", "/api/detection-rules/", json=body).json()

    def update_detection_rule(self, rule_id: int, **fields: Any) -> dict[str, Any]:
        """Update fields of a detection rule you own or manage."""
        return self._request("PATCH", f"/api/detection-rules/{rule_id}", json=fields).json()

    def delete_detection_rule(self, rule_id: int) -> dict[str, Any]:
        """Delete a detection rule you own or manage."""
        return self._request("DELETE", f"/api/detection-rules/{rule_id}").json()

    def hunt_detection_rule(self, rule_id: int) -> dict[str, Any]:
        """Launch a background retro-hunt from an existing text, YARA or Sigma detection rule."""
        return self._request("POST", f"/api/detection-rules/{rule_id}/hunt").json()

    def install_plugin(
        self,
        plugin_url: str,
        *,
        operating_system: str = "Other",
        async_mode: bool = True,
        sha256: str | None = None,
    ) -> dict[str, Any]:
        """Superusers/admins: download and install a custom plugin archive from a public HTTPS URL."""
        body = {
            "plugin_url": plugin_url,
            "operating_system": operating_system,
            "async_mode": async_mode,
            "sha256": sha256,
        }
        return self._request("POST", "/api/plugins/install", json=body).json()

    def upload_plugin(
        self,
        zip_path: str | Path,
        *,
        operating_system: str = "Other",
        comment: str | None = None,
        disabled: bool = False,
        local_dump: bool = False,
        vt_check: bool = False,
        clamav_check: bool = False,
        regipy_check: bool = False,
        maxmind_check: bool = False,
        async_mode: bool = False,
    ) -> dict[str, Any]:
        """Admins: upload and install a custom Volatility plugin ``.zip`` archive."""
        path = Path(zip_path)
        data = {
            "operating_system": operating_system,
            "disabled": str(disabled).lower(),
            "local_dump": str(local_dump).lower(),
            "vt_check": str(vt_check).lower(),
            "clamav_check": str(clamav_check).lower(),
            "regipy_check": str(regipy_check).lower(),
            "maxmind_check": str(maxmind_check).lower(),
            "async_mode": str(async_mode).lower(),
        }
        if comment is not None:
            data["comment"] = comment
        with path.open("rb") as fh:
            resp = self._request(
                "POST",
                "/api/plugins/upload",
                data=data,
                files={"plugin_file": (path.name, fh, "application/zip")},
            )
        return resp.json()

    def set_plugin_enabled(self, plugin_name: str, enabled: bool) -> dict[str, Any]:
        """Enable or disable automatic execution of a plugin for the current user."""
        flag = "true" if enabled else "false"
        return self._request("POST", f"/api/plugins/{plugin_name}/enable/{flag}").json()

    def sync_plugins(self) -> dict[str, Any]:
        """Admins: trigger background synchronization of Volatility plugins."""
        return self._request("POST", "/api/plugins/sync").json()

    def export_dump_misp(
        self,
        dump_index: str,
        *,
        filepath: str | None = None,
        ioc_ids: list[int] | None = None,
        export_all_iocs: bool = False,
    ) -> dict[str, Any]:
        """Export an extracted file or extracted IOCs of a dump to MISP."""
        body = {"filepath": filepath, "ioc_ids": ioc_ids, "export_all_iocs": export_all_iocs}
        return self._request("POST", f"/api/dumps/{dump_index}/export-misp", json=body).json()

    def export_case_thehive(self, case_id: int, *, push: bool = True) -> dict[str, Any]:
        """Export a case, its findings and IOCs to TheHive (or preview when ``push=False``)."""
        return self._request("POST", f"/api/cases/{case_id}/export/thehive", params={"push": str(push).lower()}).json()

    def forward_case_siem(self, case_id: int, *, provider: str | None = None) -> dict[str, Any]:
        """Forward case findings, timeline summary and IOCs to the configured SIEM."""
        params = {"provider": provider} if provider else None
        return self._request("POST", f"/api/cases/{case_id}/siem/forward", params=params).json()

    # ------------------------------------------------------------------ ctf

    def list_ctf_objectives(self, case_id: int) -> list[dict[str, Any]]:
        """Discovery objectives of a CTF case (criteria hidden from non-managers)."""
        return self._request("GET", f"/api/cases/{case_id}/ctf/objectives").json()

    def create_ctf_objective(
        self,
        case_id: int,
        title: str,
        criteria: dict[str, Any],
        *,
        entity_type: str = "generic",
        points: int = 100,
        description: str = "",
        required_mitre: str = "",
        mitre_bonus: int = 25,
        order: int = 1,
        hints: list[dict[str, Any]] | None = None,
        category_id: int | None = None,
    ) -> dict[str, Any]:
        """Create a ground-truth discovery objective on a CTF case."""
        body = {
            "title": title,
            "description": description,
            "entity_type": entity_type,
            "criteria": criteria,
            "points": points,
            "required_mitre": required_mitre,
            "mitre_bonus": mitre_bonus,
            "order": order,
            "hints": hints or [],
            "category_id": category_id,
        }
        return self._request("POST", f"/api/cases/{case_id}/ctf/objectives", json=body).json()

    def set_ctf_objective_category(self, case_id: int, objective_id: int, category_id: int | None) -> dict[str, Any]:
        """Assign a CTF objective to ``category_id``, or unassign it with ``None``."""
        return self._request(
            "PATCH", f"/api/cases/{case_id}/ctf/objectives/{objective_id}", json={"category_id": category_id}
        ).json()

    def delete_ctf_objective(self, case_id: int, objective_id: int) -> dict[str, Any]:
        """Delete a discovery objective from a CTF case."""
        return self._request("DELETE", f"/api/cases/{case_id}/ctf/objectives/{objective_id}").json()

    def list_ctf_categories(self, case_id: int) -> list[dict[str, Any]]:
        """Categories defined for a CTF exercise."""
        return self._request("GET", f"/api/cases/{case_id}/ctf/categories").json()

    def create_ctf_category(self, case_id: int, name: str) -> dict[str, Any]:
        """Create a taxonomy category on a CTF exercise."""
        return self._request("POST", f"/api/cases/{case_id}/ctf/categories", json={"name": name}).json()

    def rename_ctf_category(self, case_id: int, category_id: int, name: str) -> dict[str, Any]:
        """Rename a taxonomy category on a CTF exercise."""
        return self._request("PATCH", f"/api/cases/{case_id}/ctf/categories/{category_id}", json={"name": name}).json()

    def delete_ctf_category(self, case_id: int, category_id: int) -> dict[str, Any]:
        """Delete a taxonomy category on a CTF exercise (objectives remain uncategorized)."""
        return self._request("DELETE", f"/api/cases/{case_id}/ctf/categories/{category_id}").json()

    def export_ctf_scenario(self, case_id: int, *, fmt: str = "yaml") -> dict[str, Any]:
        """Export CTF scenario (settings, objectives, questions) as ``yaml`` or ``json``."""
        return self._request("GET", f"/api/cases/{case_id}/ctf/scenario/export", params={"format": fmt}).json()

    def import_ctf_scenario(self, case_id: int, payload: str, *, replace_existing: bool = False) -> dict[str, Any]:
        """Import a YAML or JSON CTF scenario into a case."""
        body = {"payload": payload, "replace_existing": replace_existing}
        return self._request("POST", f"/api/cases/{case_id}/ctf/scenario/import", json=body).json()

    def get_ctf_leaderboard(self, case_id: int) -> list[dict[str, Any]]:
        """CTF leaderboard of a case ordered by score and earliest solve."""
        return self._request("GET", f"/api/cases/{case_id}/ctf/leaderboard").json()

# Orochi API Guide

_Comprehensive REST API and Developer Integration Reference_

---

## Table of Contents

- [Orochi API Guide](#orochi-api-guide)
  - [Table of Contents](#table-of-contents)
  - [Overview](#overview)
  - [Authentication](#authentication)
    - [Session Authentication](#session-authentication)
    - [Personal API Tokens (Bearer)](#personal-api-tokens-bearer)
      - [Token Scopes \& Expiration (`APIToken`)](#token-scopes--expiration-apitoken)
    - [Error Status Codes \& Rate Limiting](#error-status-codes--rate-limiting)
  - [Interactive API Documentation (Swagger \& ReDoc)](#interactive-api-documentation-swagger--redoc)
  - [API Endpoints Reference](#api-endpoints-reference)
    - [0. Authentication \& Tokens API (`/api/auth/`)](#0-authentication--tokens-api-apiauth)
      - [Create Personal API Token](#create-personal-api-token)
    - [1. Folders API (`/api/folders/`)](#1-folders-api-apifolders)
    - [2. Hosts API (`/api/hosts/`)](#2-hosts-api-apihosts)
    - [3. Dumps API (`/api/dumps/`)](#3-dumps-api-apidumps)
      - [Flexible Folder \& Host Association](#flexible-folder--host-association)
      - [Secrets \& Credentials Extraction](#secrets--credentials-extraction)
      - [Forensic Behavioral Triage \& Risk Evaluation](#forensic-behavioral-triage--risk-evaluation)
      - [Suppression rules (`/api/triage/suppressions/`)](#suppression-rules-apitriagesuppressions)
      - [Interactive Process Tree Visualization](#interactive-process-tree-visualization)
      - [Threat Intelligence \& IOC Extraction Hub](#threat-intelligence--ioc-extraction-hub)
      - [Forensic Timeline Stream API](#forensic-timeline-stream-api)
      - [Finding Promotion](#finding-promotion)
      - [Plugin Row Annotations](#plugin-row-annotations)
      - [AI First-Pass Forensic Triage Narrative](#ai-first-pass-forensic-triage-narrative)
      - [Sandbox Submission (CAPE / Cuckoo)](#sandbox-submission-cape--cuckoo)
    - [3b. TLP \& PAP fields](#3b-tlp--pap-fields)
    - [4. Cases API (`/api/cases/`)](#4-cases-api-apicases)
      - [Cross-Dump Multi-Host Forensic Graph](#cross-dump-multi-host-forensic-graph)
      - [Unified Case Timeline Stream](#unified-case-timeline-stream)
      - [Collaborative Case Notes](#collaborative-case-notes)
      - [Multi-Format Case Report Export](#multi-format-case-report-export)
      - [Real-Time Case Presence WebSocket](#real-time-case-presence-websocket)
      - [External Integrations: SIEM \& TheHive](#external-integrations-siem--thehive)
      - [Graded Exercise / CTF Mode](#graded-exercise--ctf-mode)
    - [5. Plugins API (`/api/plugins/`)](#5-plugins-api-apiplugins)
      - [Plugin File Parity Operations](#plugin-file-parity-operations)
    - [6. Task Queue Management \& Dask Operations (`/api/tasks/` \& `/api/utils/`)](#6-task-queue-management--dask-operations-apitasks--apiutils)
      - [Unified Task Management Endpoints (`/api/tasks/`)](#unified-task-management-endpoints-apitasks)
      - [Legacy Task \& Utility Endpoints (`/api/utils/`)](#legacy-task--utility-endpoints-apiutils)
      - [Task Filters \& Query Parameters (`GET /api/tasks/`)](#task-filters--query-parameters-get-apitasks)
      - [Task Cancellation \& Retry Behavior](#task-cancellation--retry-behavior)
    - [7. Bookmarks API (`/api/bookmarks/`)](#7-bookmarks-api-apibookmarks)
    - [8. YARA Rules API (`/api/rules/` \& `/api/customrules/`)](#8-yara-rules-api-apirules--apicustomrules)
    - [9. Symbols API (`/api/symbols/`)](#9-symbols-api-apisymbols)
    - [10. Auto-Triage Playbooks API (`/api/playbooks/`)](#10-auto-triage-playbooks-api-apiplaybooks)
    - [11. Users \& Roles API (`/api/users/`)](#11-users--roles-api-apiusers)
    - [12. Global Search API (`/api/search/`)](#12-global-search-api-apisearch)
    - [12b. Watchlists API (`/api/watchlists/`)](#12b-watchlists-api-apiwatchlists)
    - [12c. Retro-Hunt API (`/api/hunts/`)](#12c-retro-hunt-api-apihunts)
    - [13. Admin API (`/api/admin/`)](#13-admin-api-apiadmin)
  - [Official Python Client \& CLI (`orochi-client`)](#official-python-client--cli-orochi-client)
  - [Python Integration Example](#python-integration-example)
    - [Option A: Personal API Token (Recommended for Automation)](#option-a-personal-api-token-recommended-for-automation)
    - [Option B: Django Session + CSRF Authentication](#option-b-django-session--csrf-authentication)
  - [Jupyter Demo Notebooks](#jupyter-demo-notebooks)

---

## Overview

Orochi provides a high-performance REST API powered by **[Django-Ninja](https://django-ninja.dev/)** and **Pydantic v2**, offering automatic request validation, type-safe serialization, and OpenAPI 3.0 schemas.

All API routes are accessible under the `/api/` prefix.

---

## Authentication

Orochi features a **Dual-Authentication API Gateway** supporting both web browser sessions and personal programmatic API bearer tokens.

### Session Authentication

Used primarily by web frontend and HTMX interactions:
1. Log in via the Orochi web interface at `https://localhost` (or authenticate via `POST /accounts/login/`).
2. Pass the standard session cookie (`sessionid`) and CSRF token (`csrftoken` with header `X-CSRFToken`) in automated HTTP requests.

### Personal API Tokens (Bearer)

For automated scripts, CLI tools, SOAR playbooks, and external integrations:
1. Generate an API token via the UI or `POST /api/auth/tokens/`.
2. Include the token in the standard `Authorization` header:
   ```http
   Authorization: Bearer oro_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
   ```
Tokens start with the `oro_` prefix. In the database, only an 8-character lookup prefix and a cryptographic SHA-256 hash are retained, guaranteeing zero-trust key storage.

#### Token Scopes & Expiration (`APIToken`)
- **`scopes`**: optional JSON list of allowed scopes (`"read"`, `"write"`, `"admin"`). An empty list (`[]`) grants full access for backward compatibility. Tokens restricted to `"read"` only permit `GET`/`HEAD`/`OPTIONS` requests and return `403 Forbidden` on mutating requests. Only superusers can request the `"admin"` scope. Superuser-only endpoints (`/api/admin/*`, `POST /api/users/`, `DELETE /api/users/{username}`, `POST /api/users/{username}/role`, `POST /api/utils/tasks/rerun/{task_id}`) accept a Bearer token only when it belongs to a superuser and carries the `"admin"` scope (or no scope); a `read`/`write` token gets `403`.
- **`expires_at`**: optional UTC expiration timestamp (must be in the future). Expired tokens are automatically rejected with `401 Unauthorized`.
- Scopes and expiration can be configured in the self-service UI (**Account Settings › API Tokens** at `/users/tokens/`), via `POST /api/auth/tokens/`, in **Admin › API Tokens**, or programmatically via `APIToken.generate_token(user, name, scopes=[...], expires_at=...)`.

---

### Error Status Codes & Rate Limiting

| Status | Meaning                                                                                                                                                                                                         |
| ------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `401`  | No valid session or Bearer token (or the token is expired/inactive).                                                                                                                                            |
| `403`  | Authenticated, but the role, token `scopes`, or object permission does not allow the action (e.g. a ReadOnly upload, a Reviewer deleting a dump, a non-superuser on `/api/admin/*`, reading a dump not shared with you). |
| `404`  | The object does not exist, or is not in the state the action needs (e.g. restoring a dump that is not in the recycle bin); delete, restore and purge also answer 404 for a dump you cannot see.                 |
| `400`  | The request is valid but the operation failed (validation, upstream service error, or NUL bytes `%00` in query/form parameters rejected by `NullCharacterMiddleware`); `errors` holds the reason.               |
| `429`  | Rate limit exceeded. All `/api/*` endpoints are protected by a fixed-window Redis rate limiter (`API_RATE_LIMIT_PER_MINUTE`, default `300` req/min; `0` disables) that sets `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset` response headers (also returned by CTF answer brute-force throttling). |

## Interactive API Documentation (Swagger & ReDoc)

Orochi automatically generates interactive OpenAPI documentation:

- **Swagger UI**: [https://localhost/api/docs](https://localhost/api/docs)
- **OpenAPI Schema (JSON)**: [https://localhost/api/openapi.json](https://localhost/api/openapi.json)

> 🔒 **Note:** Both `/api/docs` and `/api/openapi.json` require authentication (an active browser session or `Authorization: Bearer <token>`) by default (`API_PUBLIC_SCHEMA=False`). Set `API_PUBLIC_SCHEMA=True` in `.envs/.local/.django` if you need unauthenticated OpenAPI schema access for external code generators.

![api-swagger](images/043_api_swagger.png)

---

## API Endpoints Reference

### 0. Authentication & Tokens API (`/api/auth/`)

Authenticate sessions, manage passwords, and issue personal programmatic Bearer API tokens for headless CLI, scripts, and automation pipelines.

| Method   | Endpoint                           | Description                                     | Permissions  |
| -------- | ---------------------------------- | ----------------------------------------------- | ------------ |
| `POST`   | `/api/auth/`                       | Authenticate with username/password (session)   | Public       |
| `DELETE` | `/api/auth/`                       | Log out current session (`204 No Content`)      | Session Auth |
| `GET`    | `/api/auth/tokens/`                | List all active API tokens for current user     | Authenticated (Session / Bearer) |
| `POST`   | `/api/auth/tokens/`                | Create a new personal API token (`201 Created`) | Authenticated (Session / Bearer) |
| `DELETE` | `/api/auth/tokens/{token_id}/`     | Revoke and permanently delete an API token      | Token Owner (Session / Bearer)   |
| `POST`   | `/api/auth/request_password_reset` | Trigger password reset email (`204 No Content`) | Public                           |
| `POST`   | `/api/auth/reset_password`         | Complete password reset using email token       | Public                           |
| `POST`   | `/api/auth/change_password`        | Change current user's password                  | Authenticated (Session / Bearer) |

> 🔒 **Note:** Token management endpoints (`/api/auth/tokens/`) accept dual authentication (Django session with CSRF or an active `Authorization: Bearer oro_...` token with `write` or full scope). A token created with a Bearer token cannot have broader scopes than that token (`read` < `write` < `admin`/unrestricted) and cannot expire after it; when no `expires_at` is given it inherits the caller's expiry. For best security hygiene, manage tokens from **Account Settings › API Tokens** (`/users/tokens/`) or with a short-lived session.

#### Create Personal API Token
```http
POST /api/auth/tokens/ HTTP/1.1
Content-Type: application/json

{
  "name": "SOAR Ingestion Pipeline",
  "scopes": ["read", "write"],
  "expires_at": "2027-02-28T08:00:00Z"
}
```
> Both `scopes` (default `[]` = full access) and `expires_at` (default `null` = never expires) are optional. Requesting `"admin"` scope as a non-superuser or providing a past `expires_at` returns `400 Bad Request`. When the request is authenticated with a Bearer token, asking for broader scopes than that token (an empty list counts as full access, so a scoped token must list scopes explicitly) or a later `expires_at` also returns `400`; without `expires_at` the new token expires with the calling token.

**Response (201 Created):**
```json
{
  "id": 1,
  "name": "SOAR Ingestion Pipeline",
  "token_prefix": "oro_9a8b",
  "scopes": ["read", "write"],
  "expires_at": "2027-02-28T08:00:00Z",
  "created_at": "2026-10-28T08:00:00Z",
  "last_used_at": null,
  "is_active": true,
  "token": "oro_9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b"
}
```
> ⚠️ **Security Notice:** The plaintext `token` string is returned **only once** upon creation. Save it securely. Subsequent requests will only display `token_prefix`.

---

### 1. Folders API (`/api/folders/`)

Organize memory dumps into logical folder hierarchies.

| Method   | Endpoint              | Description                         | Permissions                 |
| -------- | --------------------- | ----------------------------------- | --------------------------- |
| `GET`    | `/api/folders/`       | List all folders accessible to user | Authenticated               |
| `POST`   | `/api/folders/`       | Create a new folder                 | Non-ReadOnly                |
| `DELETE` | `/api/folders/{name}` | Delete an existing folder by name   | Folder Owner (Non-ReadOnly) |

**Example: Create a Folder**
```http
POST /api/folders/ HTTP/1.1
Content-Type: application/json

{
  "name": "incident-alpha-2026"
}
```

---

### 2. Hosts API (`/api/hosts/`)

Manage host machines linked to memory dumps for temporal forensics and comparison.

| Method   | Endpoint            | Description                               | Permissions   |
| -------- | ------------------- | ----------------------------------------- | ------------- |
| `GET`    | `/api/hosts/`       | Hosts with at least one dump you can see, plus hosts with no dumps yet (Admins see all) | Authenticated |
| `POST`   | `/api/hosts/`       | Create a new host or return existing host | Non-ReadOnly  |
| `DELETE` | `/api/hosts/{name}` | Delete a host by name; `403` unless you are Admin or the author of all its dumps, `404` if you cannot see it | Admin / Exclusive Author |
| `GET`    | `/api/hosts/{id}/timeline` | Dumps of the host you can see (risk, High/Critical triage, malicious IOCs) and the diffs between them; 404 when you see none | Dump Viewer |

Hosts also return `criticality` (`low`, `medium`, `high`) and `tags`. A diff in the timeline has `dump_before`, `dump_after`, `has_changes` and a `summary` with the counts of new/terminated processes, new injected regions and new/closed connections, plus up to 10 names of what is new.

**Example: Create a Host**
```http
POST /api/hosts/ HTTP/1.1
Content-Type: application/json

{
  "name": "workstation-corp-01"
}
```

---

### 3. Dumps API (`/api/dumps/`)

Upload, inspect, update, and delete memory captures, as well as triage findings and row annotations.

| Method         | Endpoint                                                    | Description                                                                                                         | Permissions                    |
| -------------- | ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- | ------------------------------ |
| `GET`          | `/api/dumps/`                                               | List all memory dumps with filter parameters and optional `?limit=<N>&offset=<M>` pagination                        | Authenticated                  |
| `POST`         | `/api/dumps/`                                               | Register / upload a new memory dump                                                                                 | Non-ReadOnly                   |
| `GET`          | `/api/dumps/{index}`                                        | Get dump metadata, hashes, `status`/`status_display` (processing state) and `symbol_status`                         | Dump Viewer                    |
| `PATCH`        | `/api/dumps/{index}`                                        | Update dump metadata (name, comment, color, status, operating_system)                                               | Dump Owner                     |
| `DELETE`       | `/api/dumps/{index}`                                        | Move the dump to the recycle bin (`?permanent=true`, or `DUMP_RETENTION_DAYS=0`, deletes it at once with its files) | Analyst / Admin who can see it |
| `GET`          | `/api/dumps/recycle_bin`                                    | Dumps in the recycle bin: who deleted them, when, and `purge_at`                                                    | Authenticated                  |
| `POST`         | `/api/dumps/{index}/restore`                                | Take a dump out of the recycle bin with its previous status                                                         | Analyst / Admin who can see it |
| `DELETE`       | `/api/dumps/{index}/purge`                                  | Delete a recycled dump for good with its files and results                                                          | Analyst / Admin who can see it |
| `GET`          | `/api/dumps/{pks}/plugins`                                  | List plugins, permissions, result state (`result`, `result_display`) and stored `row_count`                         | Dump Viewer                    |
| `GET`          | `/api/dumps/{index}/plugin/{plugin_name}/runs`              | Runs of the plugin on the dump: user, times, versions, symbols, parameters, row hash, archived rows                 | Dump Viewer                    |
| `GET`          | `/api/dumps/{index}/plugin/{plugin_name}/rows`              | Paginated stored output rows of a plugin result (`limit`, `offset`, `search`)                                       | Dump Viewer                    |
| `GET`/`DELETE` | `/api/dumps/{index}/plugin/{plugin_name}/runs/{n}/snapshot` | Download / delete the archived rows of a run                                                                        | Dump Viewer / Non-ReadOnly     |
| `GET`          | `/api/dumps/{index}/integrity`                              | Integrity checks of the dump (as received, image, verifications)                                                    | Dump Viewer                    |
| `POST`         | `/api/dumps/{index}/verify`                                 | Re-hash the dump in the background and record the check                                                             | Non-ReadOnly                   |
| `GET`          | `/api/dumps/{pks}/plugin/{plugin_name}`                     | Result state, description, `row_count` and `updated_at` per dump (rows are readable once the state is Success)      | Dump Viewer                    |
| `POST`         | `/api/dumps/{pks}/plugin/{plugin_name}/execute`             | Execute/resubmit plugin with parameters & files                                                                     | Non-ReadOnly                   |
| `GET`          | `/api/dumps/{pk}/reload_symbols`                            | Reload symbols for a dump                                                                                           | Dump Viewer                    |
| `GET`          | `/api/dumps/{pk}/symbols/diagnosis`                         | Diagnose missing/matched symbols for dump                                                                           | Dump Viewer                    |
| `POST`         | `/api/dumps/{pk}/symbols/auto-resolve`                      | Auto-resolve missing ISF symbols for dump                                                                           | Dump Viewer                    |
| `POST`         | `/api/dumps/{pk}/symbols/retry`                             | Re-run the plugins that ended Unsatisfied/Disabled for missing symbols                                              | Non-ReadOnly                   |
| `GET`          | `/api/dumps/temporal_diff/{index_a}/{index_b}`              | Compute temporal delta (T1 vs T2 forensics)                                                                         | Dump Viewer                    |
| `GET`          | `/api/dumps/{index}/process-tree`                           | Get hierarchical process tree with telemetry                                                                        | Dump Viewer                    |
| `GET`          | `/api/dumps/{index}/network`                                | Get network socket graph & GeoIP report                                                                             | Dump Viewer                    |
| `GET`          | `/api/dumps/{index}/iocs`                                   | List extracted IOCs with filters                                                                                    | Dump Viewer                    |
| `POST`         | `/api/dumps/{index}/iocs/scan`                              | Scan dump plugin results for IOCs                                                                                   | Non-ReadOnly                   |
| `POST`         | `/api/dumps/{index}/iocs/{ioc_id}/enrich`                   | Enrich single IOC via Threat Intel services                                                                         | Non-ReadOnly                   |
| `POST`         | `/api/dumps/{index}/iocs/enrich-all`                        | Batch enrich all IOCs for dump                                                                                      | Non-ReadOnly                   |
| `POST`         | `/api/dumps/{index}/export-misp`                            | Export selected/all IOCs to MISP                                                                                    | Non-ReadOnly                   |
| `GET`          | `/api/dumps/{index}/timeline`                               | Retrieve structured timeline stream & stats                                                                         | Dump Viewer                    |
| `POST`         | `/api/dumps/{index}/sandbox/submit`                         | Submit extracted file to CAPE/Cuckoo sandbox                                                                        | Non-ReadOnly                   |
| `GET`          | `/api/dumps/{index}/secrets`                                | Retrieve detected memory secrets and tokens                                                                         | Dump Viewer                    |
| `POST`         | `/api/dumps/{index}/secrets/scan`                           | Run YARA-X memory secrets scanning on demand                                                                        | Non-ReadOnly                   |
| `GET`          | `/api/dumps/{index}/triage`                                 | Get forensic behavioral triage report & risk                                                                        | Dump Viewer                    |
| `POST`         | `/api/dumps/{index}/triage/evaluate`                        | Re-evaluate behavioral detection rules                                                                              | Non-ReadOnly                   |
| `PATCH`        | `/api/dumps/{index}/triage/{finding_id}/disposition`        | Update finding disposition (`open`/`false_positive`/`accepted`/`escalated`) & optional suppression rule             | Non-ReadOnly                   |
| `POST`         | `/api/dumps/promote_finding`                                | Promote secret or triage finding to Case                                                                            | Non-ReadOnly                   |
| `GET`          | `/api/dumps/{index}/narrative`                              | Get latest AI triage narrative & guardrails                                                                         | Dump Viewer                    |
| `POST`         | `/api/dumps/{index}/narrative/generate`                     | Generate on-demand local Ollama AI narrative                                                                        | Non-ReadOnly                   |
| `GET`          | `/api/dumps/values/{id}/annotations`                        | List triage notes & annotations for a row                                                                           | Dump Viewer                    |
| `POST`         | `/api/dumps/values/{id}/annotations`                        | Add triage annotation and status to row; pass `parent_id` to reply (the list nests `replies`)                       | Non-ReadOnly                   |
| `DELETE`       | `/api/dumps/annotations/{id}`                               | Delete an existing row annotation                                                                                   | Author / Admin                 |

#### Flexible Folder & Host Association
When creating or editing dumps via `POST /api/dumps/` or `PATCH /api/dumps/{index}`, the `folder` and `host` parameters are normalized automatically and accept any of the following formats:
- **String name**: `"incident-alpha-2026"` / `"workstation-01"` (automatically creates the folder/host if it does not yet exist)
- **Dictionary object**: `{"name": "incident-alpha-2026"}` or `{"id": 4}`
- **Integer ID**: `4`
- **Null / Empty**: `null` or `""` (removes assignment)

#### Secrets & Credentials Extraction
Extract sensitive hardcoded credentials, JWT tokens, and private keys found in memory.

**Trigger Secrets Scan:**
```http
POST /api/dumps/win10_compromised_host/secrets/scan HTTP/1.1
Content-Type: application/json
```

**Response:**
```json
[
  {
    "id": 12,
    "category": "aws",
    "category_display": "AWS Credentials",
    "rule_name": "Secret_AWS_Access_Key",
    "masked_data": "AKIA****************2E",
    "offset": "0xfa800120",
    "pid": 4096,
    "process_name": "cmd.exe",
    "created_at": "2026-09-08T14:15:00Z"
  }
]
```

#### Forensic Behavioral Triage & Risk Evaluation
Evaluate behavioral heuristic rules across structured plugin results (`pslist`, `pstree`, `psscan`, `malfind`, etc.) and compute cumulative dump health risk scores.

**Query Triage Report:**
```http
GET /api/dumps/win10_compromised_host/triage HTTP/1.1
```

**Update Finding Disposition & Create Suppression Rule:**
```http
PATCH /api/dumps/win10_compromised_host/triage/4/disposition?status=false_positive&create_suppression=true&suppression_scope=host HTTP/1.1
```

`suppression_scope` is `global` (Admin role only), `host` (refused when the dump has no host) or `case`; a `case` rule needs `suppression_case_id`, a case you can work on that is linked to the dump (by evidence or by its folder), and then suppresses the finding on every dump of that case.

**Response:**
```json
{
  "dump_index": "win10_compromised_host",
  "dump_name": "win10_compromised_host.raw",
  "risk_score": 85,
  "risk_level": "Critical",
  "total_findings": 3,
  "severity_counts": {
    "Critical": 2,
    "High": 1,
    "Medium": 0,
    "Low": 0,
    "Info": 0
  },
  "mitre_techniques": ["T1014", "T1036.005", "T1059.001"],
  "findings": [
    {
      "id": 4,
      "rule_id": "PROC_INCOHERENT_PARENT_SVCHOST",
      "rule_name": "Abnormal Parent Process for svchost.exe",
      "category": "Process Tree",
      "severity": "Critical",
      "score": 40,
      "mitre_technique": "T1036.005",
      "description": "svchost.exe was spawned by cmd.exe (PID 200) instead of services.exe.",
      "evidence_snippet": "Process: svchost.exe (PID 201) | Parent: cmd.exe (PPID 200)",
      "entity": "svchost.exe (PID 201)",
      "created_at": "2026-09-08T14:20:00Z"
    }
  ]
}
```

Each finding of the report also has `fingerprint`, `status` (`open`, `false_positive`, `accepted`, `escalated`), `disposition_note` and, once promoted, `case_id` and `case_finding_id`. The disposition response returns `finding_id`, `fingerprint`, `status`, `risk_score` and `suppression_rule_id`. A finding's `id` and `fingerprint` (SHA-256 of rule, entity and canonical row) stay the same across triage re-evaluations.

**Bulk disposition or promotion to a case** (one risk recalculation):
```http
POST /api/dumps/win10_compromised_host/triage/bulk HTTP/1.1
Content-Type: application/json

{"finding_ids": [4, 7], "fingerprints": [], "action": "false_positive", "disposition_note": "lab tool"}
```

`action` is a status (`open`, `false_positive`, `accepted`, `escalated`) → `{"updated", "suppression_rule_ids", "risk_score"}`, or `promote` with `case_id` → `{"promoted", "skipped", "risk_score"}`. Promoted findings are linked to the new case finding and escalated; findings already in a case are skipped. `create_suppression` and `suppression_scope` work as in the single endpoint; for `suppression_scope: "case"` the case is `case_id`.

#### Suppression rules (`/api/triage/suppressions/`)

```http
GET /api/triage/suppressions/?state=active&scope=host HTTP/1.1
POST /api/triage/suppressions/12 HTTP/1.1
Content-Type: application/json

{"action": "set_expiry", "expires_at": "2027-03-31T23:59:59Z"}
```

`GET` lists the rules you can see (`state`: `active`, `expired`, `revoked` or `all`; optional `scope`), each with `state`, `findings` (how many it suppresses) and `can_manage`. `POST /{id}` takes `action` `revoke`, `reactivate` or `set_expiry` (`expires_at` null = never) on a rule you manage (administrators: all; others: the host and case rules they created; global rules also need an admin-scoped token) and returns the updated rule. The dumps the rule covers are re-evaluated in the background. New rules expire after `TRIAGE_SUPPRESSION_DEFAULT_DAYS` (default 90).

#### Interactive Process Tree Visualization
Retrieve the complete hierarchical process tree derived from `windows.pstree.PsTree` / `linux.pstree.PsTree` and `pslist`, enriched with command-line strings, behavioral triage detections, memory secrets, and suspicious lineage indicators.

**Query Process Tree:**
```http
GET /api/dumps/win10_compromised_host/process-tree HTTP/1.1
```

**Response:**
```json
{
  "dump_index": "win10_compromised_host",
  "dump_name": "win10_compromised_host.raw",
  "operating_system": "windows",
  "total_processes": 86,
  "suspicious_count": 3,
  "root_nodes": [
    {
      "pid": 4,
      "ppid": 0,
      "name": "System",
      "cmdline": "",
      "path": "C:\\Windows\\System32\\ntoskrnl.exe",
      "create_time": "2026-03-01 08:00:00 UTC",
      "exit_time": null,
      "threads": 142,
      "handles": 3210,
      "session_id": 0,
      "wow64": false,
      "is_suspicious": false,
      "risk_score": 0,
      "triage_findings": [],
      "secrets": [],
      "children": [
        {
          "pid": 328,
          "ppid": 4,
          "name": "smss.exe",
          "cmdline": "\\SystemRoot\\System32\\smss.exe",
          "children": []
        }
      ]
    }
  ]
}
```

#### Threat Intelligence & IOC Extraction Hub
Automated indicator extraction and multi-source threat intelligence enrichment (VirusTotal, AbuseIPDB, AlienVault OTX, GreyNoise, NetAPI) with 1-click MISP export and case promotion.

**1. Scan / Extract Indicators:**
```http
POST /api/dumps/{index}/iocs/scan HTTP/1.1
```

**Response:**
```json
{
  "dump_index": "win10_compromised_host",
  "dump_name": "win10_compromised_host.raw",
  "total_count": 12,
  "malicious_count": 4,
  "type_counts": {
    "ip": 3,
    "hash_sha256": 2,
    "hash_md5": 2,
    "domain": 2,
    "url": 1,
    "yara": 2
  },
  "iocs": [
    {
      "id": 101,
      "ioc_type": "ip",
      "ioc_type_display": "IP Address",
      "value": "93.184.216.34",
      "source_plugin": "windows.netscan.NetScan",
      "context": {
        "pid": 1234,
        "process": "powershell.exe"
      },
      "enrichment": {
        "abuseipdb": {
          "abuse_score": 95,
          "isp": "Evil Hosting Ltd"
        }
      },
      "is_malicious": true,
      "threat_score": 95,
      "created_at": "2026-09-11T09:00:00Z"
    }
  ]
}
```

**2. Query Extracted Indicators:**
```http
GET /api/dumps/{index}/iocs?ioc_type=ip&is_malicious=true HTTP/1.1
```

**3. Enrich Indicator via Threat Intel:**
```http
POST /api/dumps/{index}/iocs/{ioc_id}/enrich HTTP/1.1
```

**4. Batch Enrich All Indicators:**
```http
POST /api/dumps/{index}/iocs/enrich-all HTTP/1.1
```

**5. Export Indicators to MISP:**
```http
POST /api/dumps/{index}/export-misp HTTP/1.1
Content-Type: application/json

{
  "ioc_ids": [101, 102],
  "export_all_iocs": false
}
```

**Response:**
```json
{
  "success": true,
  "message": "Successfully exported 2 IOCs to MISP",
  "event_id": 789,
  "event_uuid": "3c983d95-8b82-4f33-9118-2e00e84b80b7",
  "exported_count": 2
}
```

#### Forensic Timeline Stream API
Retrieve structured chronological events, activity velocity histogram buckets, and category aggregates for Timesketch-like incident timeline navigation.

Next to the Timeliner events, the feed has the manual and artefact events of the cases the dump belongs to. `source` is `timeliner`, `manual` or `artefact`; case events also have `case_id` and `case_name`. A case's events are returned only to users who can open it, and an artefact only to users who can see its dump. `limit` keeps the case events ahead of the Timeliner ones.

**Query Timeline Feed:**
```http
GET /api/dumps/win10_compromised_host/timeline?limit=5000 HTTP/1.1
```

**Response:**
```json
{
  "dump_index": "win10_compromised_host",
  "dump_name": "win10_compromised_host.raw",
  "stats": {
    "total_events": 1420,
    "earliest_date": "2026-03-01 08:14:02 UTC",
    "latest_date": "2026-03-01 11:32:15 UTC",
    "timespan_display": "3 hours, 18 mins",
    "categories_count": 6,
    "max_density": 84
  },
  "categories": [
    {
      "key": "process",
      "name": "Process Activity",
      "count": 612,
      "icon": "fa-solid fa-gears",
      "color": "#a855f7",
      "badge_bg": "bg-purple-100 dark:bg-purple-950/60",
      "badge_text": "text-purple-700 dark:text-purple-300",
      "border": "border-purple-300 dark:border-purple-800"
    },
    {
      "key": "network",
      "name": "Network Sockets",
      "count": 310,
      "icon": "fa-solid fa-network-wired",
      "color": "#3b82f6",
      "badge_bg": "bg-blue-100 dark:bg-blue-950/60",
      "badge_text": "text-blue-700 dark:text-blue-300",
      "border": "border-blue-300 dark:border-blue-800"
    }
  ],
  "histogram": [
    {
      "index": 0,
      "start": "08:14:02",
      "start_iso": "2026-03-01T08:14:02",
      "end_iso": "2026-03-01T08:20:38",
      "count": 24,
      "height_pct": 28,
      "category_counts": { "process": 18, "network": 6 }
    }
  ],
  "events": [
    {
      "id": 101,
      "value_id": 4022,
      "dump_name": "win10_compromised_host.raw",
      "dump_index": "win10_compromised_host",
      "dump_color": "#3b82f6",
      "timestamp_iso": "2026-03-01T08:14:02",
      "timestamp_display": "2026-03-01 08:14:02 UTC",
      "relative_delta": "+0s",
      "delta_seconds": 0.0,
      "plugin": "windows.pslist.PsList",
      "category": "process",
      "category_name": "Process Activity",
      "category_icon": "fa-solid fa-gears",
      "category_color": "#a855f7",
      "description": "svchost.exe PID 1024 PPID 620 ThreadCount 14"
    }
  ]
}
```

#### Finding Promotion
Escalate any detected memory secret or behavioral triage finding directly into an active investigation case as a formal **Finding**.

**Request:**
```http
POST /api/dumps/promote_finding HTTP/1.1
Content-Type: application/json

{
  "case_id": 14,
  "item_type": "triage",
  "item_id": 4,
  "severity": "Critical",
  "mitre_technique": "T1036.005",
  "note": "Confirmed malicious svchost masquerading spawned by cmd.exe. Escalated for incident reporting.",
  "tags": ["process-tree", "masquerading", "triage"]
}
```

#### Plugin Row Annotations
Collaboratively review and triage individual rows within Volatility plugin tables.

**Add Annotation to Row:**
```http
POST /api/dumps/values/10542/annotations HTTP/1.1
Content-Type: application/json

{
  "status": "suspicious",
  "comment": "Parent PID anomalous. Injected memory region identified at 0xfa8003c0."
}
```

**Status Choices**: `comment`, `false_positive`, `suspicious`, `verified_threat`, `resolved`.

Annotations follow their row across plugin re-runs (matched by the row's canonical SHA-256). An annotation whose row disappeared in a re-run is *orphaned*: it is no longer listed under any row, so `value_id` can be `null` where annotations are returned.

#### AI First-Pass Forensic Triage Narrative
Retrieve or generate an executive forensic narrative summarizing structured plugin evidence via local Ollama inference, complete with anti-hallucination verification telemetry and cited plugin rows.

**Get Latest Dump Narrative:**
```http
GET /api/dumps/win10_compromised_host/narrative HTTP/1.1
```

**Response:**
```json
{
  "id": 1,
  "dump_index": "win10_compromised_host",
  "model_name": "llama3.2:1b",
  "evidence_hash": "e8f47b2c9a1d3e8f85f1c...",
  "raw_narrative": "## Executive Triage Summary\n\n- Hidden process diamorphine_rootkit...",
  "formatted_narrative": "<h2>Executive Triage Summary</h2>...",
  "citations": [
    {
      "type": "triage",
      "id": 2,
      "rule_name": "Hidden Process (DKOM)",
      "severity": "Critical",
      "label": "[Critical] Hidden Process (DKOM)"
    }
  ],
  "hallucination_check": {
    "is_clean": true,
    "verified_pids": [1042],
    "unverified_pids": [],
    "verified_offsets": ["0x7ffd9b8"],
    "unverified_offsets": [],
    "total_citations": 5
  },
  "created_at": "2026-09-09T07:53:55Z"
}
```

**Generate On-Demand Narrative:**
```http
POST /api/dumps/win10_compromised_host/narrative/generate?model_name=llama3.2:1b HTTP/1.1
```

#### Sandbox Submission (CAPE / Cuckoo)
Submit a file extracted from a dump (e.g. by `windows.dumpfiles` or `windows.pslist --dump`) to the CAPE / Cuckoo sandbox configured in **Admin > Services**:

```http
POST /api/dumps/{index}/sandbox/submit?filepath={index}/windows.pslist/pid.4242.exe&machine=win10&tags=orochi HTTP/1.1
```

- `filepath` is relative to the media root (or absolute) and **must be inside the dump folder** (`<MEDIA_ROOT>/<index>/`): any other path is rejected with `400`.
- Requires visibility on the dump and a non read-only role.
- The response contains the sandbox `task_id` and the raw sandbox answer.

---

### 3b. TLP & PAP fields

Cases and dumps expose `tlp` (`clear`, `green`, `amber`, `amber+strict`, `red`) and `pap` (`clear`, `green`, `amber`, `red`) and accept them on update; any other value returns `400`. Exports to MISP, TheHive, Cortex, sandboxes, SIEM and remote LLMs of a case or dump whose effective level is in `OROCHI_TLP_BLOCK_EXTERNAL` return an error (and are audited).

### 4. Cases API (`/api/cases/`)

Manage investigation workspaces, cross-dump evidence grouping, collaborator notes, multi-host forensic graphs, unified timelines, and multi-format reporting.

| Method   | Endpoint                                    | Description                                                                                                  | Permissions   |
| -------- | ------------------------------------------- | ------------------------------------------------------------------------------------------------------------ | ------------- |
| `GET`    | `/api/cases/`                               | List all cases accessible to user (owned/collaborated); supports optional `?limit=<N>&offset=<M>` pagination | Authenticated |
| `POST`   | `/api/cases/`                               | Create a new case or return existing case by name                                                            | Non-ReadOnly  |
| `PATCH`  | `/api/cases/{case_id}`                      | Update status (`Open`/`In Progress`/`Closed`), tags, desc, collaborators, and optional `share_dumps: true`   | Non-ReadOnly  |
| `DELETE` | `/api/cases/{case_id}`                      | Delete case and associated findings                                                                          | Non-ReadOnly  |
| `GET`    | `/api/cases/{case_id}/graph/`               | Retrieve cross-dump forensic nodes and edges                                                                 | Authenticated |
| `POST`   | `/api/cases/{case_id}/graph/build`          | Trigger background task to reconstruct forensic graph                                                        | Non-ReadOnly  |
| `GET`    | `/api/cases/{case_id}/timeline/`            | Retrieve unified temporal timeline across all dumps (`metadata.timeline_kind`: artefact / manual / activity) | Authenticated |
| `POST`   | `/api/cases/{case_id}/timeline/`            | Add a manual timeline event (`timestamp`, `event_type`, `description`)                                       | Non-ReadOnly  |
| `DELETE` | `/api/cases/{case_id}/timeline/{event_id}/` | Delete a manual timeline event (activity events are kept)                                                    | Non-ReadOnly  |
| `GET`    | `/api/cases/{case_id}/bundle`               | Download the `.orochi.zip` Case Bundle (SHA-256 manifest)                                                    | Authenticated |
| `POST`   | `/api/cases/import-bundle`                  | Verify and import a Case Bundle (multipart `bundle`, optional `name`)                                        | Non-ReadOnly  |
| `POST`   | `/api/cases/{case_id}/cortex/analyze`       | Run a Cortex analyzer on an evidence's extracted file (`evidence_id`, `analyzer_id`)                         | Non-ReadOnly  |
| `GET`    | `/api/cases/{case_id}/notes/`               | List collaborative case notes                                                                                | Authenticated |
| `POST`   | `/api/cases/{case_id}/notes/`               | Add a new collaborative markdown note                                                                        | Non-ReadOnly  |
| `PATCH`  | `/api/cases/{case_id}/notes/{id}`           | Update existing note content                                                                                 | Note Author   |
| `DELETE` | `/api/cases/{case_id}/notes/{id}`           | Remove note                                                                                                  | Note Author   |
| `GET`    | `/api/cases/{case_id}/export`               | Export case dossier (Markdown, HTML, PDF, STIX 2.1)                                                          | Authenticated |

#### Cross-Dump Multi-Host Forensic Graph
Extracts and links processes, listening sockets, injected memory regions, and parent-child execution lineages across multiple dumps within the case:

**Trigger Graph Rebuild:**
```http
POST /api/cases/1/graph/build HTTP/1.1
```
**Response:**
```json
{
  "status": "queued",
  "message": "Case forensic graph rebuild task scheduled."
}
```

**Retrieve Graph Data:**
```http
GET /api/cases/1/graph/ HTTP/1.1
```
**Response:**
```json
{
  "nodes": [
    {
      "id": "node_proc_1024",
      "label": "svchost.exe (PID 1024)",
      "entity_type": "process",
      "dump_name": "host-a.raw",
      "properties": {"pid": 1024, "ppid": 620, "path": "C:\\Windows\\System32\\svchost.exe"}
    },
    {
      "id": "node_sock_445",
      "label": "0.0.0.0:445 (LISTENING)",
      "entity_type": "socket",
      "dump_name": "host-a.raw",
      "properties": {"proto": "TCP", "port": 445}
    }
  ],
  "edges": [
    {
      "source": "node_proc_1024",
      "target": "node_sock_445",
      "relation": "bound_to",
      "weight": 1.0
    }
  ]
}
```

#### Unified Case Timeline Stream
Stream all chronological events (process creations, network connections, file accesses) across every dump associated with the case:

```http
GET /api/cases/1/timeline/?limit=50&offset=0&category=process HTTP/1.1
```

#### Collaborative Case Notes
Add, update, or remove live collaborative markdown notes shared among all analysts working on the case:

```http
POST /api/cases/1/notes/ HTTP/1.1
Content-Type: application/json

{
  "content": "Observed lateral movement from Host A (10.0.0.5) to Host B (10.0.0.12) via SMB named pipe."
}
```

#### Multi-Format Case Report Export
Export the full case dossier with executive summary, metadata, evidence dumps, findings, and timeline:

```http
GET /api/cases/1/export?format=pdf HTTP/1.1
GET /api/cases/1/export?format=markdown HTTP/1.1
GET /api/cases/1/export?format=html HTTP/1.1
GET /api/cases/1/export?format=stix HTTP/1.1
```
- `pdf`: Publication-ready formatted PDF report generated via WeasyPrint.
- `markdown`: Full technical Markdown report.
- `html`: Self-contained standalone HTML report with embedded CSS.
- `stix`: OASIS STIX 2.1 JSON bundle containing custom `report`, `observed-data`, and `file` cyber observable objects.

#### Real-Time Case Presence WebSocket
Track real-time analyst presence in an active case workspace:

```
wss://localhost/ws/case/{case_id}/presence/
```
Broadcasts `analyst_joined` and `analyst_left` events to ensure analysts avoid colliding on the same forensic artifacts.

#### External Integrations: SIEM & TheHive
Both require the corresponding service in **Admin > Services** (see the [Services Guide](Services-and-MaxMind-Guide.md#siem-thehive-and-cape-sandbox)) and a non read-only role.

| Method | Endpoint                                   | Description                                                                                                                                                                                                      |
| ------ | ------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `POST` | `/api/cases/{id}/siem/forward?provider=`   | Send case findings (with severity and MITRE technique) and up to 200 IOCs to the SIEM. `provider` (`splunk`, `elastic`, `sentinel`) overrides the configured one. Returns `502` when the SIEM rejects the event. |
| `POST` | `/api/cases/{id}/export/thehive?push=true` | Create a TheHive 5 case: findings become tasks, IOCs become observables. With `push=false` only the TheHive payload is returned, nothing is sent.                                                                |

The same actions are available from the case page (**TheHive** / **SIEM** buttons, shown only when the service is configured).

Besides these on-demand exports, Orochi pushes every notification to the SIEM and to webhooks as an `orochi.event/v1` document (type, severity, dump, case, findings with `fingerprint`, `url`). The schema, the event types and the per-service **Event types** filter are described in the [Services Guide](Services-and-MaxMind-Guide.md#4-webhook-notifications).

#### Graded Exercise / CTF Mode
Turn a case into a training exercise: the owner defines questions with an expected answer, collaborators submit answers and get points, hints cost points.

| Method   | Endpoint                                               | Who                                                                                                                      |
| -------- | ------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------ |
| `GET`    | `/api/cases/{id}/ctf/questions`                        | Case members. Hint text is `null` until unlocked (always visible to the owner).                                          |
| `POST`   | `/api/cases/{id}/ctf/questions`                        | Case owner or superuser. Also sets the case `is_ctf` flag.                                                               |
| `DELETE` | `/api/cases/{id}/ctf/questions/{question_id}`          | Case owner or superuser.                                                                                                 |
| `POST`   | `/api/cases/{id}/ctf/questions/{question_id}/submit`   | Case members.                                                                                                            |
| `POST`   | `/api/cases/{id}/ctf/hints/{hint_id}/unlock`           | Case members.                                                                                                            |
| `GET`    | `/api/cases/{id}/ctf/objectives`                       | Case members (`criteria` hidden from non-managers).                                                                      |
| `POST`   | `/api/cases/{id}/ctf/objectives`                       | Case owner or superuser. Create a ground-truth forensic discovery objective. `400` for an unknown `entity_type` or an unsafe `regex`/`pattern` (see below). |
| `DELETE` | `/api/cases/{id}/ctf/objectives/{objective_id}`        | Case owner or superuser.                                                                                                 |
| `PATCH`  | `/api/cases/{id}/ctf/objectives/{objective_id}`        | Case owner or superuser. Assign the objective to a category: `{"category_id": 3}`, or `null` to remove it. `400` for a category of another exercise. |
| `GET`    | `/api/cases/{id}/ctf/categories`                       | Case members. Categories of the exercise with `objectives_count`. |
| `POST`   | `/api/cases/{id}/ctf/categories`                       | Case owner or superuser. Add a category (`{"name": "Persistence"}`). `400` when the name already exists in the exercise. |
| `PATCH`  | `/api/cases/{id}/ctf/categories/{category_id}`         | Case owner or superuser. Rename the category. |
| `DELETE` | `/api/cases/{id}/ctf/categories/{category_id}`         | Case owner or superuser. Objectives and points are kept, without a category. |
| `POST`   | `/api/cases/{id}/ctf/objectives/from-evidences`        | Case owner or superuser. Promote Golden Case Evidences into objectives.                                                  |
| `POST`   | `/api/cases/{id}/ctf/discoveries/submit`               | Case members. Evaluate a Volatility row or `evidence_id` against ground truth.                                           |
| `GET`    | `/api/cases/{id}/ctf/metrics`                          | Case members. Returns `tp`, `fp`, `fn`, `precision`, `recall`, `f1_score`.                                               |
| `PATCH`  | `/api/cases/{id}/ctf/settings`                         | Case owner or superuser (`ctf_mode`, `ctf_fp_penalty`, `ctf_first_blood_bonus`, `ctf_dynamic_scoring`, `ctf_published`). |
| `GET`    | `/api/cases/{id}/ctf/scenario/export`                  | Case owner or superuser (`?format=yaml\|json`).                                                                          |
| `POST`   | `/api/cases/{id}/ctf/scenario/import`                  | Case owner or superuser. Import YAML/JSON scenario payload. All or nothing: `400` with the reason when an item is invalid. |
| `GET`    | `/api/cases/{id}/ctf/leaderboard`                      | Case members (empty in Competition blind mode for non-managers).                                                         |
| `POST`   | `/api/cases/{id}/ctf/objective-hints/{hint_id}/unlock` | Case members and participants. The cost is deducted when the objective is discovered.                                    |
| `GET`    | `/api/cases/{id}/ctf/attack-progress`                  | Case members and participants (`{"blind": true}` in Competition mode for non-managers).                                  |
| `GET`    | `/api/cases/ctf/challenges`                            | Authenticated users. Published challenges with `private_case_id` when already started.                                   |
| `POST`   | `/api/cases/ctf/challenges/{id}/start`                 | Authenticated users. Creates (or returns) the private participant case and shares the challenge dumps.                   |

```http
POST /api/cases/7/ctf/questions HTTP/1.1
Content-Type: application/json

{
  "question_text": "Which IP is the C2 server?",
  "answer": "203.0.113.7",
  "points": 100,
  "order": 1,
  "hints": [{"hint_text": "Look at netscan foreign addresses", "cost": 25}]
}
```

```http
POST /api/cases/7/ctf/questions/3/submit HTTP/1.1
Content-Type: application/json

{"answer": "203.0.113.7"}
```
```json
{"submission_id": 12, "is_correct": true, "already_solved": false, "awarded_points": 75}
```

```http
POST /api/cases/7/ctf/objectives HTTP/1.1
Content-Type: application/json

{
  "title": "C2 connection",
  "entity_type": "network",
  "criteria": {"foreign_port": 4444, "regex": "198\\.51\\.(\\d{1,3}\\.)\\d{1,3}"},
  "points": 100,
  "required_mitre": "T1071",
  "mitre_bonus": 20
}
```

A `regex` or `pattern` in `criteria` is checked before the objective is saved. It must compile, be at most 256 characters long and must not nest an unbounded quantifier inside another one (`(a+)+`, `(\w+\s)+`) or nest bounded ones whose maximum counts multiply to more than 1000. Otherwise the call returns `400` and nothing is created:

```json
{"errors": "The regex nests quantifiers (e.g. (a+)+) and could hang the matcher; use small bounded repeats such as {1,3}."}
```

The same check runs on `POST /api/cases/{id}/ctf/scenario/import` (`"errors": "Objective #2: ..."`). See [Limits on regex criteria](Cases-and-CTF-Guide.md#limits-on-regex-criteria).

```http
POST /api/cases/7/ctf/discoveries/submit HTTP/1.1
Content-Type: application/json

{
  "plugin": "windows.pstree.PsTree",
  "result_row": {"PID": 4820, "ImageFileName": "svchost.exe"},
  "submitted_mitre": "T1055.001"
}
```
```json
{
  "is_tp": true,
  "is_fp": false,
  "is_duplicate": false,
  "is_first_blood": true,
  "mitre_matched": true,
  "awarded_points": 135,
  "objective_id": 4,
  "objective_title": "Hollowed svchost.exe (PID 4820)",
  "submission_id": 19
}
```

- Answers are compared case-insensitively, ignoring surrounding spaces. Only the SHA-256 of the normalized answer is stored.
- A question is scored once per user (enforced by the database); later submissions return `already_solved: true`.
- Discovery submissions use 3-tier canonical entity matching across plugins (`pslist` ↔ `pstree`, `netscan` ↔ `netstat`, hex-normalized `malfind`, wildcard `registry`, `yara`, `file`, and regex). Duplicates score `0` without penalty; unmatched artifacts incur `-ctf_fp_penalty`.
- With [categories](Cases-and-CTF-Guide.md#categories-exercise-taxonomy), `/ctf/metrics` and each `/ctf/leaderboard` row have `category_scores`: `id`, `name`, `objectives_count`, `solved_count` and `points` of each category, plus a last entry with `id: null` (questions, objectives without a category, penalties). It is an empty list without categories. `POST /ctf/objectives` accepts an optional `category_id`.
- Live leaderboard updates are broadcast over WebSockets at `wss://<host>/ws/case/{id}/ctf/` (authenticated case members only).
- More than 10 wrong answers per minute on the same question return `429`.
- The same rules apply to the **CTF Challenge** panel of the case page. Questions, objectives, and read-only submissions can also be audited in Django Admin.

---

### 5. Plugins API (`/api/plugins/`)

Inspect, manage, upload, and configure Volatility 3 analysis plugins with role-based authorization and full custom plugin file parity. (To execute a plugin on one or more dumps, use `POST /api/dumps/{pks}/plugin/{plugin_name}/execute`.)

| Method   | Endpoint                              | Description                                                            | Permissions    |
| -------- | ------------------------------------- | ---------------------------------------------------------------------- | -------------- |
| `GET`    | `/api/plugins/`                       | List available Volatility plugins                                      | Authenticated  |
| `GET`    | `/api/plugins/{name}`                 | Get single plugin details                                              | Authenticated  |
| `GET`    | `/api/plugins/{name}/parameters`      | List configurable parameters for a plugin                              | Authenticated  |
| `POST`   | `/api/plugins/{name}/enable/{enable}` | Toggle auto-run preference for current user                            | Authenticated  |
| `POST`   | `/api/plugins/install`                | Install new Volatility plugin from git repo                            | **Admin Only** |
| `POST`   | `/api/plugins/upload`                 | Upload custom Volatility plugin ZIP archive                            | **Admin Only** |
| `POST`   | `/api/plugins/sync`                   | Force plugin synchronization across workers                            | **Admin Only** |
| `PUT`    | `/api/plugins/{name}`                 | Update plugin settings / `min_role`                                    | **Admin Only** |
| `GET`    | `/api/plugins/{name}/source`          | Inspect plugin Python source code                                      | Authenticated  |
| `GET`    | `/api/plugins/{name}/export`          | Export custom plugin package as ZIP archive                            | Authenticated  |
| `GET`    | `/api/plugins/catalog`                | Community plugins catalog (`orochi_plugins`) with local install status | Authenticated  |
| `DELETE` | `/api/plugins/{name}`                 | Uninstall plugin & delete files from workers                           | **Admin Only** |

> 🔒 **Plugin Permissions**: When querying `/api/dumps/{pks}/plugins`, each returned plugin schema includes `can_execute` (boolean indicating if the current user is authorized to run it) and `min_role` (`Admin`, `Analyst`, or `Reviewer`). Attempting to execute a restricted plugin returns `403 Forbidden`. Core Volatility plugins are protected and cannot be uninstalled via `DELETE /api/plugins/{name}`.

#### Plugin File Parity Operations

- **Direct Upload (`POST /api/plugins/upload`)**:
  Upload a `.zip` archive containing custom Volatility 3 plugins (must contain at least one `.py` file) using `multipart/form-data`:
  - `file`: The `.zip` archive file.
  - `os`: Target OS (`Linux`, `Windows`, `Mac`, or `Other`).
  - `name` (optional): Display name override.
  - `author` (optional): Plugin author string.
  - `version` (optional): Plugin version string.
  - `description` (optional): Description of plugin functionality.
  - `min_role` (optional): Role requirement (`Admin`, `Analyst`, or `Reviewer`).

- **Source Inspection (`GET /api/plugins/{name}/source`)**:
  Returns the filename, source code content, and local status of any installed custom or core plugin for auditing.

- **Export Package (`GET /api/plugins/{name}/export`)**:
  Downloads an in-memory ZIP package of the custom plugin directory for offline backup, inspection, or distribution.

- **Uninstall & Purge (`DELETE /api/plugins/{name}`)**:
  Uninstalls the custom plugin, removes plugin files from local storage and all connected Dask workers, and cleans up database records.

---

### 6. Task Queue Management & Dask Operations (`/api/tasks/` & `/api/utils/`)

Monitor, inspect, filter, retry, and cancel operations across the distributed Dask cluster and manage tasks in real time.

#### Unified Task Management Endpoints (`/api/tasks/`)

| Method   | Endpoint                          | Description                                                    | Permissions    |
| -------- | --------------------------------- | -------------------------------------------------------------- | -------------- |
| `GET`    | `/api/tasks/`                     | Unified task queue query with filters, pagination, and search  | Authenticated  |
| `GET`    | `/api/tasks/summary`              | Aggregate cluster metrics, status breakdown, and worker status | Authenticated  |
| `GET`    | `/api/tasks/{task_id}`            | Detailed forensic task inspection and execution metadata       | Authenticated  |
| `POST`   | `/api/tasks/{task_id}/kill`       | Cancel / terminate a running or queued background task         | Owner or Admin |
| `POST`   | `/api/tasks/{task_id}/retry`      | Universal task retry for failed TaskLog, Result, or Dump jobs  | Non-ReadOnly   |
| `POST`   | `/api/tasks/{task_id}/prioritize` | Raise a queued plugin or raw Dask task's priority (`1`–`100`)  | Owner or Admin |
| `POST`   | `/api/tasks/bulk/kill`            | Bulk cancellation by task IDs, dump ID, or all active tasks    | **Admin Only** |
| `DELETE` | `/api/tasks/prune`                | Prune finished TaskLog records older than N days or all        | **Admin Only** |
| `POST`   | `/api/tasks/workers/restart`      | Gracefully restart Dask worker processes to recycle resources  | **Admin Only** |

#### Legacy Task & Utility Endpoints (`/api/utils/`)

Maintained for backward compatibility and utility lookups:

| Method | Endpoint                           | Description                                                     | Permissions        |
| ------ | ---------------------------------- | --------------------------------------------------------------- | ------------------ |
| `GET`  | `/api/utils/changelog`             | Return parsed CHANGELOG entries                                 | Authenticated      |
| `GET`  | `/api/utils/dask_status`           | Returns worker nodes status and live feed of running tasks      | Authenticated      |
| `GET`  | `/api/utils/tasks/info/{task_id}`  | Detailed forensic metrics (duration, worker, parameters, error) | Authenticated      |
| `POST` | `/api/utils/tasks/kill/{task_id}`  | Cancel / terminate a running background task                    | Owner or Admin     |
| `POST` | `/api/utils/tasks/rerun/{task_id}` | Rerun a task directly                                           | **Superuser Only** |
| `GET`  | `/api/utils/maxmind?ip={ip}`       | Query MaxMind GeoLite2 ASN/City/Country data for an IP          | Authenticated      |
| `GET`  | `/api/utils/vt?path={path}`        | Retrieve cached VirusTotal report for an extracted dump file    | Authenticated      |

#### Task Filters & Query Parameters (`GET /api/tasks/`)

- `status`: Filter by state (`running`, `queued`, `completed`, `failed`, `cancelled`).
- `task_type`: Filter by category (`run_plugin`, `manage_upload`, `unzip`, `task_log`).
- `dump_id`: Restrict to tasks associated with a specific memory dump.
- `search`: Full-text search across task name, dump name, and error messages.
- `limit` / `offset`: Pagination controls (default: 50 items).

#### Task Cancellation & Retry Behavior

- **Cancellation (`POST /api/tasks/{task_id}/kill` or `POST /api/tasks/bulk/kill`)**:
  1. Identifies active Dask task keys across workers and issues `client.cancel(keys, force=True)`.
  2. Transitions dump or result status to Error with comment `Cancelled by user`.
  3. Updates associated `TaskLog` entries to `Cancelled`.
  4. Immediately frees worker concurrency slots.
- **Universal Retry (`POST /api/tasks/{task_id}/retry`)**:
  Accepts a terminal `TaskLog` ID, `Result` ID (`result_<id>`), or `Dump` ID (`dump_<id>`). Already queued or running tasks are rejected to prevent duplicate execution.
- **Priority (`POST /api/tasks/{task_id}/prioritize?priority=100`)**:
  Reprioritizes only queued work. The task is moved ahead in place on the scheduler: nothing is cancelled or submitted again, and a running plugin is not affected. Priorities must be between `1` and `100`; for users who are not administrators they are lowered to `PLUGIN_MAX_USER_PRIORITY`, and refused (`403`) when it is `0`.
- **Worker Recycling (`POST /api/tasks/workers/restart`)**:
  Gracefully restarts worker child processes to clear memory fragmentation after large memory dump extractions.

---

### 7. Bookmarks API (`/api/bookmarks/`)

Manage saved queries and starred investigations.

| Method   | Endpoint                          | Description                               |
| -------- | --------------------------------- | ----------------------------------------- |
| `GET`    | `/api/bookmarks/`                 | List bookmarks with star status and query |
| `POST`   | `/api/bookmarks/`                 | Create a new bookmark                     |
| `GET`    | `/api/bookmarks/{id}`             | Get single bookmark details               |
| `PATCH`  | `/api/bookmarks/{id}`             | Update bookmark name, icon, or query      |
| `DELETE` | `/api/bookmarks/{id}`             | Delete a bookmark                         |
| `POST`   | `/api/bookmarks/{id}/star/{star}` | Toggle star status (`true` / `false`)     |

---

### 8. YARA Rules API (`/api/rules/` & `/api/customrules/`)

Manage and compile YARA rulesets for memory artifact scanning. Automated Feed Updater & Worker Synchronization (Issue #1552 / #272).

| Method   | Endpoint                                   | Description                                                                                                   | Permissions                  |
| -------- | ------------------------------------------ | ------------------------------------------------------------------------------------------------------------- | ---------------------------- |
| `GET`    | `/api/rules/`                              | List system & user YARA rules (DataTables paginated)                                                          | Authenticated                |
| `POST`   | `/api/rules/`                              | Upload `.yar`/`.yara` rule files (`multipart/form-data`)                                                      | Non-ReadOnly                 |
| `PATCH`  | `/api/rules/{id}`                          | Update rule metadata / enabled state                                                                          | Owner / Admin (Non-ReadOnly) |
| `GET`    | `/api/rules/{id}/download`                 | Download raw YARA rule file                                                                                   | Authenticated                |
| `DELETE` | `/api/rules/`                              | Delete selected YARA rules                                                                                    | Owner / Admin (Non-ReadOnly) |
| `POST`   | `/api/rules/build`                         | Compile selected rules into a user custom ruleset                                                             | Non-ReadOnly                 |
| `GET`    | `/api/rules/feeds/`                        | List public YARA rule feeds with sync status, count, auto_update                                              | Authenticated                |
| `POST`   | `/api/rules/feeds/sync`                    | Enqueue background update of feeds and compile default rule                                                   | **Admin Only**               |
| `POST`   | `/api/rules/feeds/{id}/toggle_auto_update` | Enable or disable periodic auto-updating for a specific feed                                                  | **Admin Only**               |
| `POST`   | `/api/rules/compile_default`               | Recompile all enabled rules into default and distribute to workers                                            | **Admin Only**               |
| `POST`   | `/api/rules/sync_workers`                  | Verify and synchronize compiled YARA rules on all Dask workers                                                | **Admin Only**               |
| `POST`   | `/api/rules/test`                          | Live YARA-X tester: run a rule against text or a dump's extracted files (`target_mode`: `text` \| `dump_files`; use `POST /api/hunts/` for DB retro-hunts) | Authenticated                |
| `GET`    | `/api/detection-rules/`                    | List unified `DetectionRule`s (filter by `mode`, `engine`, `enabled`, `q`)                                    | Authenticated                |
| `POST`   | `/api/detection-rules/`                    | Create a `DetectionRule` (`text`, `yara`, `sigma`, `ioc`, `suppression`; global rules Admin-only)            | Non-ReadOnly                 |
| `POST`   | `/api/detection-rules/validate`            | Dry-run validation of a rule definition against `rules_engine/`                                              | Authenticated                |
| `PATCH`  | `/api/detection-rules/{rule_id}`           | Update or toggle a managed `DetectionRule`                                                                    | Rule Owner / Admin           |
| `DELETE` | `/api/detection-rules/{rule_id}`           | Delete a managed `DetectionRule`                                                                              | Rule Owner / Admin           |
| `POST`   | `/api/detection-rules/{rule_id}/hunt`      | Launch a 1-click Retro-Hunt directly from a Text/YARA/Sigma `DetectionRule`                                  | Non-ReadOnly                 |
| `POST`   | `/api/rules/scan_file`                     | Scan an uploaded `sample` with `rule_source`, `custom_rule_id` or the default ruleset (`multipart/form-data`) | Authenticated                |
| `POST`   | `/api/rules/generate`                      | Generate a YARA rule from a `malfind` hexdump or artifact strings, optionally saved to your ruleset           | Non-ReadOnly                 |
| `GET`    | `/api/customrules/`                        | List user-created compiled custom rulesets                                                                    | Authenticated                |
| `POST`   | `/api/customrules/{id}/default`            | Set compiled custom ruleset as default for Volatility YARA scans                                              | Owner / Admin (Non-ReadOnly) |
| `POST`   | `/api/customrules/publish`                 | Toggle public/private visibility on custom rulesets                                                           | Owner / Admin (Non-ReadOnly) |
| `GET`    | `/api/customrules/{id}/download`           | Download compiled custom ruleset                                                                              | Authenticated                |
| `DELETE` | `/api/customrules/`                        | Delete selected custom rulesets                                                                               | Owner / Admin (Non-ReadOnly) |

---

### 9. Symbols API (`/api/symbols/`)

Inspect and trigger Volatility symbol table updates. Modifying symbols requires the **Admin** role. Linux/ARM ISF helper (Issue #1554 / #272).

| Method   | Endpoint                       | Description                                                        | Permissions    |
| -------- | ------------------------------ | ------------------------------------------------------------------ | -------------- |
| `GET`    | `/api/symbols/`                | List installed symbol sets (OS, banner)                            | Authenticated  |
| `POST`   | `/api/symbols/banner`          | Fetch/register symbols by kernel banner string                     | **Admin Only** |
| `POST`   | `/api/symbols/upload`          | Upload custom ISF `.json`/`.json.xz` symbol files                  | **Admin Only** |
| `POST`   | `/api/symbols/upload_packages` | Upload symbol archive packages (`.zip`)                            | **Admin Only** |
| `DELETE` | `/api/symbols/delete`          | Delete a symbol file by `path` query parameter                     | **Admin Only** |
| `POST`   | `/api/symbols/isf_download`    | Download ISF symbol tables from a remote URL                       | **Admin Only** |
| `POST`   | `/api/symbols/dwarf_generate`  | Generate Volatility 3 Linux ISF symbol from ELF & System.map       | **Admin Only** |
| `POST`   | `/api/symbols/btf_generate`    | Generate Volatility 3 Linux ISF symbol from BTF (`btf2json`)       | **Admin Only** |
| `GET`    | `/api/symbols/diagnostics`     | Check health and banner resolution of Volatility symbols           | Authenticated  |
| `POST`   | `/api/symbols/sync_workers`    | Synchronize and refresh symbols cache across all Dask worker nodes | **Admin Only** |

> 💡 To trigger a full Volatility Foundation symbol sync, use `GET /api/admin/symbols/update` (Superuser only) or `python manage.py symbols_sync`.

---

### 10. Auto-Triage Playbooks API (`/api/playbooks/`)

Chained execution recipes for rapid incident response triage based on target OS and threat profile (Issue #1544). Supports both built-in and user-defined custom playbooks.

| Method   | Endpoint                                              | Description                                                          | Permissions   |
| -------- | ----------------------------------------------------- | -------------------------------------------------------------------- | ------------- |
| `GET`    | `/api/playbooks/`                                     | List available playbooks (optionally filter by `?os=Windows`)        | Authenticated |
| `POST`   | `/api/playbooks/`                                     | Create a new custom playbook                                         | Non-ReadOnly  |
| `GET`    | `/api/playbooks/{playbook_id}`                        | Retrieve playbook details, description, and chained plugins          | Authenticated |
| `PUT`    | `/api/playbooks/{playbook_id}`                        | Update an existing custom playbook                                   | Owner / Admin |
| `DELETE` | `/api/playbooks/{playbook_id}`                        | Delete a custom playbook                                             | Owner / Admin |
| `POST`   | `/api/playbooks/{playbook_id}/launch/{index}`         | Queue chained plugin execution and trigger triage on a dump          | Non-ReadOnly  |
| `POST`   | `/api/playbooks/{playbook_id}/auto_run?auto_run=true` | Run this playbook automatically on your uploads of its OS (per user) | Non-ReadOnly  |
| `GET`    | `/api/playbooks/{playbook_id}/status/{index}`         | Per-plugin state and row count of the playbook's plugins on a dump   | Dump Viewer   |
| `GET`    | `/api/playbooks/workflow/blocks`                      | Workflow blocks with their outputs, filter operators and `If` metrics | Authenticated |
| `POST`   | `/api/playbooks/workflow/validate`                    | Errors of a workflow for an OS (`{"operating_system", "workflow"}`)  | Authenticated |
| `GET`    | `/api/playbooks/pack/export`                          | Download an `orochi-automation-pack/v1` JSON (visible custom playbooks, your watchlists; admins also hunting and global suppression rules); `?ids=a,b` narrows it, `include_rules=false` leaves rules out | Authenticated |
| `GET`    | `/api/playbooks/runs/{run_id}`                        | State of a workflow run: status, steps, per-node state and log | Dump Viewer |
| `POST`   | `/api/playbooks/pack/import`                          | Import a pack (`{"pack": {...}, "dry_run": false}`) → `created`, `skipped`, `errors`; rules need a superuser | Non-ReadOnly |

Custom playbooks accept `visibility`: `private` (default), `team` (every user can see and launch it) or `global` (superusers only). Workflow runs: the run id is `workflow_run.id` in `GET /api/playbooks/{playbook_id}/status/{index}`; `GET /api/playbooks/runs/{run_id}` returns its `status`, `steps`, per-node `state` (`pending`, `waiting`, `done`, `yes`, `no`, `error`, `aborted`), the execution `log`, `playbook_id` and `dump_index` (`403` if you cannot see the dump). In the browser the same run is drawn at `/playbooks/run/{run_id}`.

Custom playbooks carry a `version` that increases at every edit.

**Workflow playbooks.** `POST`/`PUT /api/playbooks/` accept a `workflow`; on create, `plugin_names` may be omitted and defaults to the plugins its blocks use. `PUT` with `"workflow": {}` turns it back into a plain plugin list. The status endpoint adds `workflow_run` (status, `node_log` with what each block decided, blocks still waiting).

```json
{"version": 1,
 "nodes": [{"id": "start", "type": "start"},
           {"id": "scan", "type": "run_plugins", "config": {"plugins": ["windows.malfind.Malfind"]}},
           {"id": "found", "type": "has_result", "config": {"plugin": "windows.malfind.Malfind", "min_rows": 1}},
           {"id": "pids", "type": "filter", "config": {"plugin": "windows.malfind.Malfind", "field": "PID", "operator": "gt", "value": "0"}},
           {"id": "files", "type": "run_plugins", "config": {"plugins": ["windows.dumpfiles.DumpFiles"], "param_from": "pid"}}],
 "edges": [{"from": "start", "port": "out", "to": "scan"},
           {"from": "scan", "port": "out", "to": "found"},
           {"from": "found", "port": "yes", "to": "pids"},
           {"from": "pids", "port": "yes", "to": "files"}]}
```
Condition blocks (`has_result`, `filter`, `if`) have the ports `yes` and `no`, the others `out`; other block types are `triage`, `enrich_iocs` and `notify` (`{"message": "..."}`). A workflow has one `start`, at most 40 blocks and no loops.

Available Playbooks:
- `win_injection_followup`: Windows Injected Code Follow-up (workflow: `PsList`, `Malfind`, then `DumpFiles` on the injected PIDs)
- `win_malware_quick`: Windows Quick Malware Triage (`PsList`, `NetScan`, `Malfind`)
- `win_ransomware_hunt`: Windows Ransomware Hunt (`PsList`, `Handles`, `FileScan`, `MutantScan`)
- `win_stealth_rootkit`: Windows Stealth Rootkit Hunt (`PsScan`, `LdrModules`, `SSDT`, `DriverScan`)
- `linux_quick_triage`: Linux Quick Triage (`PsList`, `Sockstat`, `Lsmod`)
- `linux_rootkit_hunt`: Linux Rootkit & Persistence Hunt (`Check_syscall`, `Check_modules`, `Malfind`, `Bash`)
- `mac_quick_triage`: macOS Quick Triage (`PsList`, `Netstat`, `Malfind`)

---

### 11. Users & Roles API (`/api/users/`)

Manage user accounts, query operational roles, and assign permissions.

| Method   | Endpoint                     | Description                                   | Permissions        |
| -------- | ---------------------------- | --------------------------------------------- | ------------------ |
| `GET`    | `/api/users/`                | List users with assigned `role` (paginated)   | **Admin Only**     |
| `GET`    | `/api/users/me`              | Retrieve currently authenticated user profile | Authenticated      |
| `POST`   | `/api/users/`                | Create user with specified role or read-only  | **Superuser Only** |
| `DELETE` | `/api/users/{username}`      | Delete a user account                         | **Superuser Only** |
| `POST`   | `/api/users/{username}/role` | Update a user's operational role              | **Superuser Only** |

**Example: Create User with Reviewer Role**
```http
POST /api/users/ HTTP/1.1
Content-Type: application/json

{
  "username": "auditor_dave",
  "email": "dave@corp.local",
  "first_name": "Dave",
  "last_name": "Auditor",
  "password": "SecurePassword123!",
  "role": "Reviewer"
}
```

**Example: Change User Role via Query Parameter**
```http
POST /api/users/auditor_dave/role?role=Analyst HTTP/1.1
```

Available roles: `Admin`, `Analyst`, `Reviewer`, `ReadOnly`.

---

### 12. Global Search API (`/api/search/`)

Execute PostgreSQL full-text and vector search across Cases, Dumps, and Plugin Results.

| Method | Endpoint       | Description                                                           | Permissions   |
| ------ | -------------- | --------------------------------------------------------------------- | ------------- |
| `GET`  | `/api/search/` | Query across cases, dumps, and results with `q`, `scope`, and `limit` | Authenticated |

---

### 12b. Watchlists API (`/api/watchlists/`)

Saved text queries and YARA rules run on every plugin result that completes on a dump the owner can see. Every endpoint works on the caller's own watchlists. `hit_count` and `/hits` only include matches on dumps the caller can still see (a hit on a dump that is no longer shared is hidden, not deleted).

| Method   | Endpoint                               | Description                                                     | Permissions   |
| -------- | -------------------------------------- | --------------------------------------------------------------- | ------------- |
| `GET`    | `/api/watchlists/`                     | Your watchlists (paginated: `limit`, `offset`)                  | Authenticated |
| `POST`   | `/api/watchlists/`                     | Create: `name`, `kind` (`text` or `yara`), `query` or `yara_source` / `custom_rule_id`, optional `operating_system` and `plugins` (names), `enabled`, `notify` | Non-ReadOnly |
| `GET`    | `/api/watchlists/{id}`                 | One watchlist, with `hit_count`                                 | Owner         |
| `PUT`    | `/api/watchlists/{id}`                 | Replace its settings                                            | Owner, Non-ReadOnly |
| `DELETE` | `/api/watchlists/{id}`                 | Delete it and its hits                                          | Owner, Non-ReadOnly |
| `POST`   | `/api/watchlists/{id}/retro-run`       | Run it on the existing results of your dumps, in the background | Owner, Non-ReadOnly |
| `GET`    | `/api/watchlists/{id}/hits`            | Matched rows, newest first (paginated): dump, plugin, `value_id`, `preview`, `matches` | Owner |

A YARA watchlist whose rules do not compile, or a text watchlist without a query, is refused with `400`.

---

### 12c. Retro-Hunt API (`/api/hunts/`)

| Method | Endpoint | Description |
| ------ | -------- | ----------- |
| `POST` | `/api/hunts/` | Start a hunt: `kind` (`text`, `yara`, `sigma`), `query`, optional `name`, `host_id`, `case_id`, `plugin_filter`. Invalid YARA or Sigma returns `400`; ReadOnly users get `403` |
| `GET`  | `/api/hunts/` | Your hunts (all hunts for superusers) with status, progress, `hits_count` and `truncated` |
| `GET`  | `/api/hunts/{id}` | One hunt |
| `GET`  | `/api/hunts/{id}/hits` | Its hits (dump, plugin, row, matches), paginated with `limit`/`offset` |
| `POST` | `/api/hunts/{id}/cancel` | Stop a queued or running hunt after the dump it is scanning |

### 13. Admin API (`/api/admin/`)

Trigger administrative synchronization and default YARA rule compilation jobs.

| Method | Endpoint                    | Description                                                                                              | Permissions        |
| ------ | --------------------------- | -------------------------------------------------------------------------------------------------------- | ------------------ |
| `GET`  | `/api/admin/rules/update`   | Trigger YARA rules synchronization (`rules_sync`)                                                        | **Superuser Only** |
| `GET`  | `/api/admin/rules/generate` | Generate default YARA rule (`generate_default_rule`)                                                     | **Superuser Only** |
| `GET`  | `/api/admin/plugins/update` | Trigger Volatility plugins sync (`plugins_sync`)                                                         | **Superuser Only** |
| `GET`  | `/api/admin/symbols/update` | Trigger Volatility symbols sync (`symbols_sync`)                                                         | **Superuser Only** |
| `GET`  | `/api/admin/settings`       | Runtime settings and configured services. Service keys are masked (`abcd...yz`), never returned in clear | **Superuser Only** |
| `POST` | `/api/admin/service-accounts` | Create a service account (`username`, `cases`, `scopes` = `read`/`write`, optional `expires_at`); returns its token once | **Superuser Only** |

---

## Official Python Client & CLI (`orochi-client`)

`clients/python/` contains the official client and the `orochi-cli` command. Install it from the repository:

```bash
uv pip install ./clients/python
```

```python
from orochi_client import OrochiClient

c = OrochiClient("https://localhost", token="oro_...", verify_ssl=False)
dump = c.upload_dump("memory.raw", name="host-01", operating_system="Windows")
c.launch_playbook("win_malware_quick", dump["index"])
c.wait_for_plugin(dump["index"], "windows.pslist.PsList")       # polls the result state
print(c.get_playbook_status("win_malware_quick", dump["index"]))
open("case.md", "wb").write(c.export_case_report(1, "markdown"))
```

Since client 0.2.0 (Orochi 2.8.3) it also covers triage (`get_triage`, `evaluate_triage`, `set_triage_disposition`, `triage_bulk`), Retro-Hunt (`start_hunt`, `wait_for_hunt`, `get_hunt_hits`, `cancel_hunt`), workflow runs (`get_workflow_run`), automation packs (`export_automation_pack`, `import_automation_pack`), watchlists, hosts, `update_case` (TLP/PAP) and `create_service_account`:

```python
hunt = c.wait_for_hunt(c.start_hunt("text", "powershell -enc")["id"])
c.triage_bulk(dump["index"], "promote", finding_ids=[12], case_id=1)
```

Since client 0.3.0 it also lists dumps and cases (`list_dumps`, `list_cases`, `create_case`), uploads with folder, host and archive password, runs single plugins (`get_plugin_parameters`, `run_plugin`) and manages the task queue (`list_tasks`, `prioritize_task`, `retry_task`, `cancel_task`):

```python
c.run_plugin(dump["index"], "windows.pslist.PsList", parameters={"pid": [4, 8]}, priority=20)
c.wait_for_plugin(dump["index"], "windows.pslist.PsList")
```

Since client 0.4.0 it also covers investigation results, case work, evidence custody, symbols, administration, exports, paginated plugin rows and CTF: plugin rows (`get_plugin_rows`), IOCs (`get_dump_iocs`, `scan_dump_iocs`, `enrich_dump_ioc`, `enrich_dump_iocs`), network report (`get_dump_network`), process tree (`get_dump_process_tree`), super-timeline (`get_dump_timeline`), global search (`search`), temporal diff (`diff_dumps`), case notes (`list_case_notes`, `create_case_note`, `update_case_note`, `delete_case_note`), case timeline (`get_case_timeline`, `create_case_timeline_event`, `delete_case_timeline_event`), finding promotion (`promote_finding`), forensic graph (`get_case_graph`, `build_case_graph`), integrity checks (`list_integrity_checks`, `verify_dump_integrity`), plugin run history/snapshots (`list_plugin_runs`, `download_plugin_run_snapshot`, `delete_plugin_run_snapshot`), symbol resolution (`diagnose_dump_symbols`, `auto_resolve_dump_symbols`, `retry_dump_symbols`), recycle bin (`list_recycle_bin`, `delete_dump`, `restore_dump`, `purge_dump`), detection rules (`list_detection_rules`, `validate_detection_rule`, `create_detection_rule`, `update_detection_rule`, `delete_detection_rule`, `hunt_detection_rule`), plugin administration (`install_plugin`, `upload_plugin`, `set_plugin_enabled`, `sync_plugins`), exports (`export_dump_misp`, `export_case_thehive`, `forward_case_siem`) and CTF (`list_ctf_objectives`, `create_ctf_objective`, `set_ctf_objective_category`, `delete_ctf_objective`, `list_ctf_categories`, `create_ctf_category`, `rename_ctf_category`, `delete_ctf_category`, `export_ctf_scenario`, `import_ctf_scenario`, `get_ctf_leaderboard`):

```python
rows = c.get_plugin_rows(dump["index"], "windows.pslist.PsList", limit=50, offset=0)
iocs = c.get_dump_iocs(dump["index"], is_malicious=True)
tree = c.get_dump_process_tree(dump["index"])
hits = c.search("mimikatz", scope="results", limit=20)
diff = c.diff_dumps(dump_t1["index"], dump_t2["index"])
c.promote_finding("triage", finding_id, case_id=1, severity="High")
graph = c.build_case_graph(1)
checks = c.list_integrity_checks(dump["index"])
diag = c.diagnose_dump_symbols(dump["index"])
rule = c.create_detection_rule("PS Watch", engine="text", definition="powershell -enc")
c.export_dump_misp(dump["index"], export_all_iocs=True)
```

The client also covers authentication & tokens (`login`, `logout`, `change_password`, `request_password_reset`, `reset_password`, `list_tokens`, `create_token`, `revoke_token`), user administration (`me`, `list_users`, `create_user`, `update_user_role`, `delete_user`), bookmarks (`list_bookmarks`, `get_bookmark`, `create_bookmark`, `update_bookmark`, `delete_bookmark`, `star_bookmark`), folders/hosts/watchlists CRUD (`create_folder`, `delete_folder`, `create_host`, `delete_host`, `get_watchlist`, `update_watchlist`, `delete_watchlist`, `retro_run_watchlist`), dump annotations/secrets/narrative/sandbox/symbols reload (`list_value_annotations`, `create_value_annotation`, `delete_value_annotation`, `get_dump_secrets`, `scan_dump_secrets`, `get_dump_narrative`, `generate_dump_narrative`, `submit_dump_sandbox`, `reload_dump_symbols`), case deletion & Cortex analysis (`delete_case`, `analyze_case_cortex`), task cluster ops (`bulk_kill_tasks`, `prune_tasks`, `restart_workers`), and admin/utils inspection (`get_admin_settings`, `get_dask_status`, `get_changelog`).

The CLI exposes the same operations (`orochi-cli --help`: `upload`, `dumps`, `cases list|create|delete|notes|note-add|note-update|note-delete|timeline|timeline-add|timeline-delete|graph|graph-build|promote|cortex-analyze`, `plugin list|params|run|runs|rows|snapshot-download|snapshot-delete|install|upload|enable|disable|sync`, `task list|summary|show|prioritize|retry|cancel|bulk-kill|prune|restart-workers`, `status`, `playbook list|run|run-status`, `triage show|bulk`, `hunt start|list|status|hits|cancel`, `pack export|import`, `iocs list|scan|enrich|enrich-all`, `network`, `process-tree`, `timeline`, `search`, `diff`, `integrity checks|verify`, `symbols diagnosis|auto-resolve|retry|reload`, `secrets list|scan`, `narrative get|generate`, `annotations list|add|delete`, `recycle-bin list|delete|restore|purge`, `rules list|validate|create|update|delete|hunt`, `watchlists list|get|create|delete|hits|retro-run`, `bookmarks list|get|create|update|delete|star`, `folders list|create|delete`, `hosts list|create|delete|timeline`, `auth tokens|token-create|token-revoke|change-password|request-password-reset|reset-password`, `users me|list|create|delete|set-role`, `admin settings|dask-status|changelog`, `export misp|thehive|siem`, `ctf objectives|objective-create|objective-category|objective-delete|categories|category-create|category-rename|category-delete|scenario-export|scenario-import|leaderboard`, `export-report`); see [clients/python/README.md](../clients/python/README.md) and the example notebook [examples/orochi_client.ipynb](../examples/orochi_client.ipynb).

## Python Integration Example

### Option A: Personal API Token (Recommended for Automation)

```python
import requests

BASE_URL = "https://localhost"
HEADERS = {"Authorization": "Bearer oro_your_personal_token_here"}

# 1. List cases
cases = requests.get(f"{BASE_URL}/api/cases/", headers=HEADERS, verify=False).json()
print("Cases:", len(cases))

# 2. Launch an Auto-Triage Playbook on a dump
res = requests.post(
    f"{BASE_URL}/api/playbooks/win_malware_quick/launch/<dump_uuid>",
    headers=HEADERS,
    verify=False,
)
print("Playbook launch:", res.json())
```

### Option B: Django Session + CSRF Authentication

```python
import requests

BASE_URL = "https://localhost"
session = requests.Session()
session.verify = False  # If using self-signed development certificates

# 1. Log in
login_data = {"login": "admin", "password": "your_password"}
session.post(f"{BASE_URL}/accounts/login/", data=login_data)
csrf_token = session.cookies.get("csrftoken")
headers = {"X-CSRFToken": csrf_token}

# 2. Create a folder (or let dump creation do it automatically)
folder_res = session.post(
    f"{BASE_URL}/api/folders/",
    json={"name": "case-2026-001"},
    headers=headers,
)
print("Folder created:", folder_res.json())

# 3. Query cluster and live tasks status
status_res = session.get(f"{BASE_URL}/api/utils/dask_status")
status_data = status_res.json()
print(f"Workers online: {status_data.get('workers_count')}")
for task in status_data.get("tasks", []):
    print(f"Active task: {task['name']} ({task['task_type']}) on {task['worker']}")

# 4. Cancel a stuck or long-running task
if status_data.get("tasks"):
    task_id = status_data["tasks"][0]["task_id"]
    kill_res = session.post(f"{BASE_URL}/api/utils/tasks/kill/{task_id}", headers=headers)
    print("Task cancellation:", kill_res.json())
```

---

## Jupyter Demo Notebooks

For interactive step-by-step tutorials using Jupyter, see the official notebooks in `examples/`:
- 🔗 [dump.ipynb](../examples/dump.ipynb) — Memory dump upload and analysis workflow
- 🔗 [rule.ipynb](../examples/rule.ipynb) — YARA rule management
- 🔗 [custom_rule.ipynb](../examples/custom_rule.ipynb) — Custom compiled YARA rulesets

---

© 2026 LDO-CERT — Collaborative Memory Forensics Platform
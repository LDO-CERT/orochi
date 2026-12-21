## Changelog
<details open>
  <summary><b>OROCHI 2.8.6</b></summary>

  ### Python Client & CLI (#1710)
  * **`orochi-client` `0.4.0` & `orochi-cli` full API coverage**: added auth/token/password management (`login`/`logout`, `change_password`, password reset, personal API tokens), user administration (`me`, `list`/`create`/`delete`/`set-role`), bookmarks, folders, hosts, watchlists (`get`/`update`/`delete`/`retro-run`), row annotations, secrets & AI narratives, sandbox submission, task cluster maintenance (`bulk-kill`/`prune`/`restart-workers`), admin settings/Dask status, investigation commands (`iocs`, `network`, `process-tree`, `timeline`, global search, temporal dump `diff`), case collaboration (`notes`, `timeline`, `graph`, `promote_finding`, `delete`, Cortex analysis), evidence integrity & recovery (`verify`, `snapshots`, `symbols`, `recycle bin` with explicit confirmation), unified detection rules (`CRUD`/`validate`/`hunt`), plugin administration (`install`/`upload`/`enable`/`disable`/`sync`), MISP/TheHive/SIEM exports, and CTF management (categories, objectives, scenario import/export, leaderboard).
  * **Paginated plugin rows endpoint**: added `GET /api/dumps/{pk}/plugin/{plugin_name}/rows` (and client/CLI integration) to stream large Volatility result tables without loading all rows at once.
  * **Notebooks & CI**: added `examples/orochi_client.ipynb`, updated existing notebooks (`examples/dump.ipynb`, `examples/rule.ipynb`, `examples/custom_rule.ipynb`), and added `Check orochi-client packaging` plus client checks in CI.

  ### Interface & Localization (#1711)
  * **Complete bilingual EN / IT web interface & JavaScript localization**: added Django `LocaleMiddleware` language configuration (`en`, `it`), `JavaScriptCatalog` (`/jsi18n/`), dynamic `<html lang>`, CSP-safe `EN`/`IT` switcher in both the authenticated user menu and login top bar, Docker/CI `compilemessages` integration, and full Italian translation (`django` + `djangojs` catalogs) across global navigation chrome, Hosts pages, Workbench shell/sidebar/core modals, global Command Palette (`Ctrl+K`), analysis triage banners, row actions, run history/diff, value annotations, promote-to-finding, viewers (`Hex Viewer`, `JSON Viewer`, `Plugin Delta`, `Sandbox`/`Cortex`), Cases/Evidence/Findings (Case Bundle Import, MITRE ATT&CK Coverage Matrix, Case Timeline, HTML Incident Report), Dump Investigation views (`Triage`, `Suppression Rules`, `Secrets & Credentials`, `AI Narrative`, `Auto-Triage`, `Process 360°`, `Process Tree`, `Network Graph`, `IOC Hub`, `IOC Pivot`, `Timeline`, `Temporal Diff`), Search & Automation hubs (`Vector Global Search`, `Retro-Hunt`, `Watchlists`, `Detection Rules Hub`, `Playbooks`, and `Workflow Editor`/`Run`), Operations, Audit Trail, Symbols management, User pages (`Plugins`, `Bookmarks`, `YARA Rules & Hunt Sandbox`, `API Tokens`, `Notifications`), CTF workspaces/scoreboard, error pages (`400`/`403`/`404`/`500`), Account Management, and Admin action confirmations.

  ### Reliability & Bug Fixes (#1672, #1712, #1713)
  * **Release automation (`#1672`)**: `create-github-release` in `.github/workflows/release.yml` now waits for any concurrent required status checks on the target commit (for example `tests / test` from `push-dev.yml`) before creating the release tag, avoiding the HTTP 422 race seen on `v.2.8.5`. Documented the issue-closure traceability policy in `docs/Release-Guide.md`.
  * **Concurrent plugin catalogue sync (`#1712`)**: `sync_volatility_plugins` now uses a non-blocking PostgreSQL advisory lock (plus an in-process thread lock) and idempotent `get_or_create` / `ignore_conflicts=True` writes, returning an explicit message when joining an in-progress sync instead of failing with duplicate-key errors. `manage.py plugins_sync` now exits nonzero (`CommandError`) if scheduling fails, the task fails, or `--wait` times out.
  * **Network socket CSV export filter (`#1713`)**: the CSV export button in the Network Connection Graph & Geo-Map visualizer now exports only the currently filtered (visible) sockets, includes protocol and state in table search matching, shows an explicit empty-filter state row, and disables CSV export when zero sockets match.

  ### Dependencies (#1715)
  * **Security & low-risk Python/frontend updates**: bumped `django-allauth[mfa]` (`65.23.2`), `regipy[full]` (`6.6.0`), `django-widget-tweaks` (`1.7.0`), `pycryptodome` (`4.8.0`), `redis` (`8.2.1`), `django-tailwind-cli` (`>=4.11.0`), `django-import-export` (`4.4.8`), `regex` (`>=2026.12.19`), `mypy` (`2.5.0`), `ruff` (`0.17.8`), plus transitive `cryptography` (`51.0.1`), `pyopenssl` (`26.5.1`), `fido2` (`2.3.0`), `asgiref` (`3.14.0`), `nbconvert` (`7.18.0` / `turbohtml` `1.17.5`), and vendored `marked` (`18.4.2`) and `sweetalert2` (`11.26.28`).
  * **Major frontend upgrades & DataTables Select migration**: upgraded vendored `jquery` (`4.1.0`, renamed to `js/jquery.min.js`), `datatables.net` (`3.1.8`), `datatables.net-buttons` (`4.1.4`, removing the empty `buttons.html5.min.js` stub), `datatables.net-select` (`4.1.1`), and `plotly.js-dist-min` (`4.3.1`). Replaced the incompatible `jquery-datatables-checkboxes` plugin with native `DataTable.render.select()` and `select: { style: 'multi', selector: 'td:first-child' }` in `orochi_rules.js` and `user_plugins.html`.

</details>

<details>
  <summary><b>OROCHI 2.8.5</b></summary>

  ### Workers (#1687)
  * **Memory released after each plugin**: Volatility's caches kept every finished analysis in memory until Dask paused the worker. They are now emptied when a plugin ends.
  * **Symbols indexed once, outside the workers**: after a symbol sync every worker rebuilt the index at once, stopped answering the scheduler and was restarted, losing the running analyses. One separate process now builds it and saves its progress.
  * **Idle workers paused by their memory use are restarted**.

  ### Task queue (#1564)
  * **Users take turns**: between plugins of equal priority, a free worker takes the one of the user with the fewest plugins running, then of the user served least recently.
  * **Per-user limits**, as Extra Settings: `PLUGIN_MAX_RUNNING_PER_USER` (plugins running at once, default `0` = no limit) and `PLUGIN_MAX_USER_PRIORITY` (highest priority for users who are not administrators, default `100`).
  * Giving priority to a plugin no longer shuffles the other queued ones.

  ### Symbols (#1674)
  * **Symbol packs verified before they are installed**: the periodic sync checks each pack against its published MD5. If a pack fails, the installed symbols are kept, the sync is reported as failed and the next one tries again.

  ### Timeline (#1691)
  * **Registry artefacts on the case timeline and in the report**: dated registry keys and programs recorded by UserAssist, without building the forensic graph first.
  * **Case events in the super-timeline**: the Timeliner view of a dump and its API also list the events of the cases it belongs to, marked by source, only for users who can open the case.
  * Plugin dates ending in `UTC` are no longer dropped.

  ### Network (#1557)
  * **Resolved names next to the connections** in the graph, the socket table, the CSV and the API. They come from the community `dnscache` plugin, to be installed from the Orochi interface; without its results the page says what is missing.

  ### CTF (#1542)
  * **Exercise categories**: the instructor groups the objectives by category, and the student's result and the leaderboard also show the score of each one. Totals do not change.
  * The admin page of the objectives lists every field again: since 2.8.3 an objective could not be created there.

  ### Case report
  * Word reports keep `<` and `&`: text of findings and descriptions next to them could disappear.

  ### Security
  * Word report templates are rendered in Jinja's sandbox: a template file can no longer run code on the server or change data.
  * Text of the timeline event cards is escaped for JavaScript in their inline handlers.

  ### Release & Dependencies (#1672)
  * **Release gates** analyse a real memory image as an Analyst, and test the upgrade from **v.2.5.0**, the oldest supported release, including the move from PostgreSQL 16. See the [Release Guide](docs/Release-Guide.md).
  * `upgrade_postgres.sh` no longer restores into the temporary server of the first start, which made the upgrade fail and roll back.
  * The release workflow creates the GitHub Release by itself again.
  * Python 3.15.3 in the web and worker images, and updated Python libraries and GitHub actions.

  ### Upgrade Notes
  * **Migration** `ctf 0002`. Rebuild the web and worker images and restart the Dask scheduler: the plugin queue is loaded by its preload file.

</details>

<details>
  <summary><b>OROCHI 2.8.4</b></summary>

  ### Forensic integrity
  * **Evidence verified before use (#1674)**: the memory image and the kept original are verified before every analysis, export, download and external transfer. A mismatch, an unreadable file or a missing reference hash blocks the operation (HTTP `409`) and is recorded and notified. A successful verification is reused for `INTEGRITY_REUSE_MINUTES` (default 60) while the files are unchanged.
  * **Deleting a user never deletes evidence (#1692)**: the deletion is refused while the account owns dumps, recycled ones included, in the API (`409` with their names) and in the Django admin.
  * **One run, one set of rows (#1685)**: launching a plugin that is already running answers `409`. When two runs overlap, only the latest stores its rows; a run lost with its worker no longer blocks the next one.
  * **Valid exports (#1686, #1559)**: the case STIX bundle has indicators only for real observables, and the XML export is well-formed for any value.

  ### Task queue (#1564, #1687)
  * **Priority for every queued plugin**, whether launched by hand, by a playbook or at upload. The task is moved ahead in place.
  * **Waiting plugins stay in the scheduler queue** and are handed only to a free worker that is not paused.
  * **Cancelling works for queued and upload plugins, one by one or per dump**, without losing the rest of the batch; the rows of a cancelled run are discarded.
  * **Operations** shows running and paused workers.

  ### Detection
  * **`T1014` no longer attributed from a memory offset alone (#1662)**: unlinked processes are reported as `T1564`.
  * **Orphan system processes (#1543)**: new rule `PROC_ORPHAN_SYSTEM_PROCESS`; a reused parent PID is recognized. The genuine `iexplore.exe` is no longer a typosquat.
  * **Navigator layers for mixed cases (#1667)**: a case with Enterprise and ICS techniques offers one layer per domain.

  ### Release (#1672)
  * Tags and images are published by the **release** workflow only after tests, release gates and image scans pass. See the [Release Guide](docs/Release-Guide.md).

  ### Upgrade Notes
  * **Migration** `website 0115`. Rebuild the worker image and restart the Dask scheduler: the plugin queue is loaded by its preload file.
  * Dumps without a recorded SHA-256 can no longer be analysed or exported.

</details>

<details>
  <summary><b>OROCHI 2.8.3</b></summary>

  ### Highlights
  * **Unified Detection Rules Hub & Engine (`/rules-hub/`, `/api/detection-rules/`)**: new canonical `DetectionRule` model and `rules_engine/` unifying Triage (Sigma), Reactive Watchlists, Standing Hunts, and Suppression Rules with centralized validation (`safe_regex`, YARA-X, Sigma YAML, RBAC visibility `private`/`team`/`global`), resilient `WatchlistHit` snapshots (`row_sha256` + `row` JSON surviving plugin re-runs), 1-click **Hunt** from any rule, and `orochi-automation-pack/v2` support. Legacy tables (`Watchlist`, `HuntingRule`, `TriageSuppressionRule`) are migrated and physically dropped (`0111`–`0112`) while preserving all existing REST/UI endpoints (`/watchlists`, `/triage/suppressions`, `/api/watchlists/`, `/api/triage/suppressions/`, `orochi-automation-pack/v1`).
  * **Triage Workbench & Governance**: transactional triage with stable SHA-256 `fingerprint` findings, bulk actions & case promotion (`POST /api/dumps/{index}/triage/bulk`), and a dedicated **Suppression Rules** page (`/triage/suppressions`, API `/api/triage/suppressions/`) with host/case/global scopes and default expiry (`TRIAGE_SUPPRESSION_DEFAULT_DAYS`, default 90; global rules reserved to Admins).
  * **Retro-Hunt, Standing Hunts & Cross-Dump IOC Pivot**: background text/YARA/Sigma hunting across all visible dumps (`/hunt/`, `/api/hunts/`, 10,000-hit SQL cap, sharded per dump on Dask workers with per-user concurrency cap `MAX_CONCURRENT_HUNTS_PER_USER`) with optional recurring schedule (`1h`/`6h`/`24h`, incremental scans via `standing_hunts` periodic job) and promotion to case evidence, watchlists, or hunting rules; cross-dump IOC correlation at `/ioc/<type>/pivot`.
  * **Automatic IOC Extraction, Threat Intel IOC Feeds (`PR-1`) & Structured Events (`orochi.event/v1`)**: indicators are extracted in bulk automatically when a plugin finishes and matched via SQL join against enabled IOC Watchlists (`DetectionRule(engine="ioc")`) fed by **MISP JSON, STIX 2.1, or CSV** feeds (`feed_pull` periodic job, `Indicator.source`/`valid_until`/`tlp`) with aging and automatic **TLP propagation** onto matched dumps (audited); SIEM and webhook receivers get one deduplicated `orochi.event/v1` document per occurrence via the transactional `EventDelivery` outbox with exponential backoff, per-service `Service.event_types` filters, and an **Operations** control plane (`/operations`: service filters, payload inspector, single/bulk retry, and dead-letter alerts to superusers).
  * **Fleet Hosts, Golden Baseline, Team Playbooks & Workflow Viewer**: Fleet Host Directory (`/hosts/`) with `[PRIORITY]` alerts on high-criticality hosts and **Host Baseline** ("Set as Baseline" / "Diff vs Baseline" on `/host/<id>/`, emitting `host.baseline_drift` events on drift); private/team/global playbooks with `orochi-automation-pack/v1` export/import; live **Workflow Run Viewer** (`/playbooks/run/<id>`, `GET /api/playbooks/runs/{id}`).
  * **Operations Scheduler & Dask Fair Scheduling**: `cron` service enabled by default in Compose/Swarm with heartbeat monitoring and new jobs (`stalled_results`, `integrity_sweep`, `log_retention`, `standing_hunts`, `feed_pull`); Dask tasks support explicit priority classes (`100` interactive, `50` normal, `10` background) and optional `DASK_TASK_RESOURCES`.
  * **TLP 2.0 / PAP & Service Accounts**: TLP/PAP markings propagated from dumps to cases and all exports, blocking external forwarding for `OROCHI_TLP_BLOCK_EXTERNAL` (default `red`, `amber+strict`) with full auditing; case-scoped non-interactive service accounts (`manage.py create_service_account` / `POST /api/admin/service-accounts`), token `last_used_ip`, and `admin` token scope restricted to superusers.
  * **Annotations, Row Chips & Default Reports**: row annotations survive plugin re-runs via row hashes (orphans shown in **Run History**); Watchlist and Retro-Hunt hits render via unified `{% row_chips %}` with expandable JSON; default DOCX/HTML `ReportTemplate` rows are auto-seeded on `post_migrate`.
  * **`orochi-client` 0.2.0**: adds triage, Retro-Hunt, workflow runs, automation packs, watchlists, hosts, TLP/PAP case updates, and service accounts.

  ### Security
  * **IOC feed SSRF guard**: `feed_url` on IOC rules must be a public `https://` URL (no loopback, private, link-local or metadata addresses), re-checked at every `feed_pull`; redirects are not followed and feed bodies are capped at 20 MiB.
  * **Bounded regex engine (`OROCHI_REGEX_TIMEOUT_MS`, default 50 ms)**: Sigma `|re`, CTF criteria, and workflow `Filter rows` reject unsafe nested quantifiers on save and enforce per-search timeouts with a per-worker circuit breaker.
  * **Private OpenAPI, atomic rate limiter & per-route CSP**: `/api/docs` and `/api/openapi.json` require authentication by default (`API_PUBLIC_SCHEMA=False`); `APIRateLimitMiddleware` uses atomic Redis counters (`API_RATE_LIMIT_TRUSTED_PROXY` for `X-Forwarded-For`); `ContentSecurityPolicyMiddleware` enforces CSP on clean routes (`CSP_ENFORCE_PATHS`).
  * **XSS, IDOR, redirect & URL redaction hardening**: shared `OrochiSafe` sanitizer and same-site URL guard; fixed IDOR on `/ya/detail?pk=`; watchlist POST open-redirect fix; URL tokens redacted from SIEM/webhook/Slack errors; Slack honours `Service.verify_ssl` and skips empty URLs; `NullCharacterMiddleware` returns `400` on `%00`; non-numeric PK params return `400`/`404` instead of `500`.

  ### Fixes, Performance & CI
  * **PostgreSQL `pg_trgm` value index & bulk IOC upserts**: migration `0107_value_trgm_index` indexes scalar JSONB values (`orochi_jsonb_values_text`) for fast substring search without matching JSON keys; IOC extraction and indicator sync now run in bulk O(1) queries.
  * **URL normalization & UI polish**: trailing-slash/alias redirects (`/operations/`, `/audit/`, `/watchlists/`, `/playbooks/`, `/playbooks/workflow/`, `/triage/suppressions/`, `/symbols`, `/ctf/`, `/users/<username>/`), configurable `DASK_DASHBOARD_URL`, styled `403.html` on unauthorized dump views, fixed `/iocs` footer counters, Suppress `<dialog>` with required `reason`, masked private case badge (`In a case`), safe clickable internal links in toasts, full arrow-key navigation in `Ctrl+K`, contextual `[TLP:...]` page titles, and updated `volatility3` to `2.29.0`.
  * **Fixes, Cleanups & CI**: removed deprecated `db_artifacts` YARA mode (returns `400` pointing to `POST /api/hunts/`); refactored `DumpAdmin.get_auth_users` to a single `get_users_with_perms` query; improved `/process-tree` initial auto-fit zoom (`>= 0.55`); added standalone `base.html` wrappers for direct non-HTMX navigation to `/recycle_bin` and `/case/<pk>/ctf`; fixed Operations Dask status, Activity Center job statuses, and unified case dump resolution; pinned `aquasecurity/trivy-action` to v0.36.0 (`CRITICAL` SARIF) and enabled Nginx Debian security updates at build time.

  ### Upgrade Notes
  * **Migrations**: `website 0100`–`0113` (including `EventDelivery`, concurrent `pg_trgm` index, `Host.baseline_dump`, standing `HuntRun`, `DetectionRule`, FK repointing, removal of legacy `Watchlist`/`HuntingRule`/`TriageSuppressionRule` tables, and `Indicator` feed `source`/`valid_until`/`tlp`) and `users 0008`. Rebuild images for the new `regex` dependency.
  * **Breaking / Behaviour changes**:
    * `/api/docs` and `/api/openapi.json` require auth unless `API_PUBLIC_SCHEMA=True`.
    * Webhook/SIEM receivers now receive one `orochi.event/v1` event per occurrence (not one per user); set `OROCHI_BASE_URL` for absolute links.
    * Global suppression rules are Admin-only; `ValueAnnotation.value_id` may be `null` for orphaned annotations.
    * Remove any host crontab for `run_scheduled_jobs` when using the new `cron` service.
    * Pre-existing Sigma/workflow/CTF regexes violating the new ReDoS limits are skipped until updated.

</details>

<details>
  <summary><b>OROCHI 2.8.2</b></summary>

  ### New Features

  #### Cases & Investigation
  * **Case Bundle export & import** [[#1539](https://github.com/LDO-CERT/orochi/issues/1539)]: move a whole case to another Orochi instance as a `.orochi.zip` (evidence, findings, notes, timeline, plugin results, and extracted files, verified with a SHA-256 manifest).
  * **Case dump sharing**: optionally share all dumps linked to a case with its collaborators in one click; the access is taken back when a collaborator leaves the case, the dump leaves it or the case is deleted.
  * **Investigation timeline** [[#1538](https://github.com/LDO-CERT/orochi/issues/1538)]: add manual events to a case; forensic artefact times and manual events are shown separately from analyst activity.
  * **Complete case reports** [[#1540](https://github.com/LDO-CERT/orochi/issues/1540)]: Markdown, HTML, and PDF reports now include scope (dump hashes, OS), IOCs, forensic timeline, and a technical appendix.
  * **Threaded row annotations** [[#1669](https://github.com/LDO-CERT/orochi/issues/1669)]: reply to notes on plugin rows.
  * **MITRE ATT&CK for ICS** [[#1667](https://github.com/LDO-CERT/orochi/issues/1667)]: ICS techniques (`T08xx`) and an `ics-attack` Navigator layer.
  * **Recycle bin**: deleted dumps stay restorable for `DUMP_RETENTION_DAYS` days (default 7) with **Restore** and **Delete permanently**.

  #### Analysis & Triage
  * **Forensic integrity & run diff** [[#1674](https://github.com/LDO-CERT/orochi/issues/1674)]: every plugin run records who ran it, when, versions, symbols, and parameters; previous runs are kept in **History** with a side-by-side visual **Diff** view; uploads are hashed on arrival and verifiable on demand.
  * **Triage dispositions & suppression rules**: mark findings as *False Positive*, *Accepted*, or *Escalated*, or create scoped suppression rules (Global, Host, or Case, with optional expiry); risk scores recalculate automatically.
  * **Global IOC archive & cross-dump correlation**: indicators are enriched with a shared TTL cache and display cross-dump / cross-case sighting badges in the IOC Hub.
  * **Background hub scans**: Triage, Secrets, and IOC enrichment run asynchronously in the background without blocking the UI.
  * **Full-result export** [[#1559](https://github.com/LDO-CERT/orochi/issues/1559)]: CSV, JSON, Excel, and XML export all rows of a plugin, not only the current page; CSV, JSON and XML (and dump downloads) are streamed, so large results start downloading at once.
  * **Playbooks** [[#1544](https://github.com/LDO-CERT/orochi/issues/1544)]: versioned custom playbooks, personal **Auto-run** on new uploads, and per-plugin status on each dump.
  * **Hunting rules** [[#1545](https://github.com/LDO-CERT/orochi/issues/1545)]: Sigma-style YAML rules (*Admin › Hunting rules*) evaluated during triage.
  * **Automatic Linux symbols** [[#167](https://github.com/LDO-CERT/orochi/issues/167)]: automatic debug symbol resolution, improved **Symbol Assistant** (ISF build from uploaded `vmlinux`), and **Retry Unsatisfied Plugins** [[#1553](https://github.com/LDO-CERT/orochi/issues/1553), [#1554](https://github.com/LDO-CERT/orochi/issues/1554)].
  * **Cortex analyzers** [[#1550](https://github.com/LDO-CERT/orochi/issues/1550)]: run Cortex analyzers directly on extracted case evidence files.
  * **Workflow playbooks**: build a playbook as a graph of blocks in a drag-and-drop editor (**New Workflow** on *Playbooks*): run plugins, branch on *Has result*, *Filter rows* or *If* (risk score, triage findings, malicious IOCs), pass filtered values (e.g. PIDs) to the next plugins, run triage, enrich IOCs, notify. Blocks run as the plugins finish; the dump's Playbooks page shows what each block decided. New built-in *Windows Injected Code Follow-up*.
  * **Watchlists** (`/watchlists`): text queries and YARA rules checked on the rows of every plugin that completes, with notifications of new matches and a retro-run on existing dumps; **Save as watchlist** in the global search. A one-word text query also matches substrings (`powershell` finds `powershell.exe`), and hits on dumps you can no longer see are hidden.
  * **Host page & automatic diffs**: each host has a page with its dumps, risk over time and the changes between consecutive dumps; when a dump of a host completes it is compared with the previous one and the users who see both are notified of new processes, injected regions or connections. Hosts are listed only to users who see one of their dumps; criticality and tags can be changed by users who see all of them, and a host can be deleted by an Admin or the author of all its dumps.
  * **Command Palette & keyboard shortcuts**: press `Ctrl+K` (or `/`) and type `>` for quick navigation commands; use `j`/`k`/`d`/`a`/`p` in plugin tables to navigate rows and open Dossier, Annotations, or Add to Case.

  #### CTF Mode [[#1542](https://github.com/LDO-CERT/orochi/issues/1542)]
  * Publish challenges where each participant automatically receives a private case and challenge dumps (**CTF** in the top bar).
  * Hints with point costs, live full-page scoreboard with solve timeline, and ATT&CK progress tracking.

  #### Automation & API
  * **Self-Service API Tokens (`/users/tokens/`)**: generate, inspect, and revoke personal Bearer tokens from *Account Settings › API Tokens* (or `POST /api/auth/tokens/`) with optional scopes (`read`, `write`, `admin`) and expiration dates; a token created with another token cannot have broader scopes or a later expiry.
  * **Python client & CLI (`orochi-client`)** [[#1574](https://github.com/LDO-CERT/orochi/issues/1574)]: upload dumps, launch playbooks, monitor progress, and export reports or bundles from scripts.
  * **Unified notifications & reliable webhooks** [[#167](https://github.com/LDO-CERT/orochi/issues/167), [#1671](https://github.com/LDO-CERT/orochi/issues/1671)]: in-app toasts plus email, Slack, and HMAC-signed webhooks (with automatic retries) for High/Critical triage and case findings.
  * **Watchlists & host timeline API**: `/api/watchlists/` (CRUD, hits, retro-run), `/api/hosts/{id}/timeline`, and `workflow` on `/api/playbooks/` with `/api/playbooks/workflow/validate`.
  * **API pagination & rate limiting**: optional `limit`/`offset` pagination on `/api/dumps/` and `/api/cases/`, plus per-minute rate limiting with standard `X-RateLimit-*` headers.

  ### Improvements & Fixes
  * **Lighter plugin-row storage and watchlists**: the duplicate index on plugin result rows is dropped; YARA watchlists reuse their compiled rules and only the watchlists that apply to a result are checked.
  * **More accurate triage** [[#1662](https://github.com/LDO-CERT/orochi/issues/1662), [#1543](https://github.com/LDO-CERT/orochi/issues/1543)]: fewer false positives and new detections for suspicious kernel drivers, unbacked executables, DLLs in user-writable folders, and YARA/ClamAV hits.
  * **Timeliner** [[#1556](https://github.com/LDO-CERT/orochi/issues/1556), [#1666](https://github.com/LDO-CERT/orochi/issues/1666)]: stored timelines now match the Volatility CLI row for row.
  * **Threat-intel & STIX 2.1** [[#1548](https://github.com/LDO-CERT/orochi/issues/1548), [#1549](https://github.com/LDO-CERT/orochi/issues/1549)]: unknown indicators are clearly marked as *not found*, and STIX 2.1 bundles are strictly valid (IPv6, escaped patterns, YARA notes).
  * **Tasks & responsiveness** [[#1564](https://github.com/LDO-CERT/orochi/issues/1564), [#1663](https://github.com/LDO-CERT/orochi/issues/1663)]: reliable retry/restart, dumps no longer get stuck in *Processing*/*Unzipping*, cancelled YARA syncs stop promptly, and the UI stays responsive when Dask is unreachable.
  * **Workbench & UI**: compact top bar (links shown from 1440 px wide, in the ☰ menu below that); the plugin comparison of two dumps shows 1,000 rows per dump per page; desktop sidebar pushes content cleanly without overlapping tables; faster Global Search and dump listing; Network view shows DNS records and missing GeoIP notices [[#1557](https://github.com/LDO-CERT/orochi/issues/1557)]; Hex Viewer shows an inline error when a dump file is unavailable.
  * **AI narrative** [[#1668](https://github.com/LDO-CERT/orochi/issues/1668)]: restricts to local LLM endpoints by default and grounds all PIDs, offsets, and hashes in citations.
  * **Roles & security** [[#1567](https://github.com/LDO-CERT/orochi/issues/1567)]: stricter ReadOnly/Reviewer enforcement across UI and API (YARA rules, playbooks, folder deletion, MISP export), CSV formula neutralization, safer file access, and XSS hardening.
  * **API & email fixes** [[#1661](https://github.com/LDO-CERT/orochi/issues/1661)]: consistent HTTP error codes across endpoints, plugin parameters preserved on cached dumps, working API password reset, and user email preferred for email notifications.
  * **Dependencies**: updated `Django` to `6.1.4` (security releases), `volatility3` (fixing Windows 7 x64 kernel base detection), `dask`, `django-allauth`, `gunicorn`, `pymisp`, and `yara-x`.

  ### For Administrators
  * **Operations dashboard (`/operations`)**: monitor disk usage, Dask workers, Recycle Bin, database table sizes, and run or schedule periodic maintenance jobs (`manage.py run_scheduled_jobs`).
  * **New maintenance jobs**: `workflow_runs` closes workflow playbook runs stuck waiting for plugins (`WORKFLOW_RUN_TIMEOUT_HOURS`, default 12) and `retention` deletes old watchlist hits, finished workflow runs and host diffs (`WATCHLIST_HIT_RETENTION_DAYS` 180, `PLAYBOOK_RUN_RETENTION_DAYS` 90, `HOST_DIFF_RETENTION_DAYS` 0 = forever).
  * **Unique host names**: hosts sharing a name are merged into the oldest one during the upgrade (their dumps and diffs move to it), and two uploads naming the same host can no longer create duplicates.
  * **Host diffs for existing dumps**: `manage.py backfill_host_diffs [--host NAME]` computes the diffs between consecutive dumps uploaded before this release (also **Compute missing diffs** on a host page).
  * **Audit Trail Explorer (`/audit`)**: inspect CRUD, login, download, and case-export activity with filters and CSV export.
  * **Optional feature & security toggles**: disable CTF mode (`ENABLE_CTF_APP=False`), configure API rate limits (`API_RATE_LIMIT_PER_MINUTE`), and set the Content-Security-Policy with `CSP_POLICY` and `CSP_MODE` (`report-only` by default, `enforce` or `off`; `CSP_REPORT_ONLY_POLICY` is still read as a fallback). Most page scripts now load from static files, ready for an enforcing `script-src 'self'`.
  * **Deployment & storage**: offline container start [[#1670](https://github.com/LDO-CERT/orochi/issues/1670)], safer PostgreSQL upgrades [[#1575](https://github.com/LDO-CERT/orochi/issues/1575), [#1673](https://github.com/LDO-CERT/orochi/issues/1673)], optional sandboxed workers [[#1570](https://github.com/LDO-CERT/orochi/issues/1570)], Azure Blob storage [[#1562](https://github.com/LDO-CERT/orochi/issues/1562)], runtime settings in *Admin › Extra settings* [[#256](https://github.com/LDO-CERT/orochi/issues/256), [#1576](https://github.com/LDO-CERT/orochi/issues/1576)], and signed release images with SBOM [[#1672](https://github.com/LDO-CERT/orochi/issues/1672)].

  ### Docs
  * Updated User, Admin, API, and Cases/CTF guides with refreshed screenshots.
</details>

<details>
  <summary><b>OROCHI 2.8.1</b></summary>

  * **Security**: extracted-file views (`vt`, `json_view`, `download`, MISP export) now only serve files inside a dump folder under `MEDIA_ROOT` that the user can see; fixes reading arbitrary files and an inverted permission check in `json_view`.
  * **Security**: escaped user and memory-dump values in error responses, the Network Hub drawer and the entity picker (XSS); export errors no longer return raw exception text.
  * **Dependencies**: tornado 6.6.1 (Dependabot alerts), Django 6.1.3, django-allauth 65.22.1, django-ninja 1.8.0, yara-x 1.24.0 and other patch/minor updates; marked 18.3.0 and sweetalert2 11.26.26.
</details>

<details>
  <summary><b>OROCHI 2.8.0</b></summary>

  * **Security**: `DJANGO_SECRET_KEY` is now mandatory (no default key), with `DJANGO_SECRET_KEY_FALLBACKS` and the `reencrypt_service_keys` command for rotation; internal services (Postgres, Redis, Dask scheduler, Ollama, Mailpit) are no longer published on all interfaces; self-registration is closed unless `DJANGO_ACCOUNT_ALLOW_REGISTRATION=True` (the setting was previously ignored); per-service TLS verification (`Service.verify_ssl`); fixed access control on plugin restart and evidence creation; zip-slip protection for custom plugins.
  * **CTF mode** [[#1542](https://github.com/LDO-CERT/orochi/issues/1542)]: CTF Challenge panel in the case page (students answer and unlock hints, instructors manage questions, live leaderboard), hashed answers, hints with point cost, brute force throttling, REST API and admin pages.
  * **Integrations**: SIEM forwarding (Splunk HEC / Elastic / Sentinel) [[#1568](https://github.com/LDO-CERT/orochi/issues/1568)], TheHive 5 case export [[#1550](https://github.com/LDO-CERT/orochi/issues/1550)] with case page buttons, CAPE / Cuckoo submission of extracted files from plugin rows and case evidences [[#1551](https://github.com/LDO-CERT/orochi/issues/1551)].
  * Sign-up link hidden from the login page when registration is closed.
  * **Experimental S3 / MinIO dump storage** with local LRU cache [[#1562](https://github.com/LDO-CERT/orochi/issues/1562)].
  * **Linux AArch64** support patch re-based on current volatility3 (`77ff0b1932d7`, restoring the VMCOREINFO stacker and Linux-specific Intel layers lost in 2.7.0 images), with 52-bit VA translation fixes (`_ttb_bitsize >= 52`, `ID_AA64MMFR1_EL1` pre-init) and recursive enablement of all 59 Linux plugins (`constants/architectures.py` + `plugins/linux/**`); build fails if volatility3 changes under the patch.
  * **Process 360° Dossier (`/dump/<index>/process/<pid>/dossier`)**: cross-plugin process investigation modal & standalone page accessible by clicking any `PID`/`PPID` pill in DataTables or the **Dossier** button in the Interactive Process Tree Inspector; aggregates process ancestry, child processes, command lines, triage alerts, extracted secrets, `malfind` injections, console buffers, network sockets, environment variables, modules/memory maps, privileges/SIDs/capabilities, and open handles, with a **Forensic Plugin Coverage Bar** and 1-click **Run Missing Plugins** Dask launcher.
  * **Single-Plugin Forensic Triage Ribbons & DataTable Upgrades**: interactive summary ribbons for `windows.svcscan.SvcScan` (running/stopped/drivers/suspicious binary paths), `windows.ldrmodules.LdrModules` (unlinked PEB modules audit + `"Unlinked Only"` filter pill), `windows.vadinfo.VadInfo` / `linux.proc.Maps` / `mac.proc_maps.Maps` (`RWX` and anonymous/memfd executable regions), `windows.sessions.Sessions` (per-user logon filter pills), extended Console/Terminal replay (`windows.consoles.Consoles`, `windows.cmdscan.CmdScan`, `psaux`), automatic `0x...` hex formatting for memory offsets/addresses, single-dump `orochi_*` column decluttering, and `django-easyaudit` bulk-delete optimization.
  * **YARA Forensic Toolkit**: added **YARA Live Tester & Retro-Hunt Sandbox** in `/users/rules/` (`POST /api/rules/test` & `POST /api/rules/scan_file`) supporting instant `yara-x` hunting across indexed DB forensic artifacts, extracted dump files (`dumped_files` with `.yara.json` sidecars), ad-hoc text buffers, and uploaded samples; **YARA Forensic Match Intelligence & MITRE ATT&CK Correlation Ribbon** for `YaraScan`/`VadYaraScan`/`VmaYaraScan`; and 1-click **Generate YARA** rule builder on `malfind` injected memory cards (`POST /api/rules/generate`).
  * Plugin re-run with file parameters through API and UI [[#1573](https://github.com/LDO-CERT/orochi/issues/1573)], plus revamped **Community Plugins Catalog (`orochi_plugins`) & Custom Plugin Installer** (`GET /api/plugins/catalog` with separate searchable **Description** and **Last Update** columns parsed from upstream `data.json`, direct `.zip` upload in `/users/plugins/`, multi-plugin `.zip` discovery, Python 3.15 `uv pip` dependency installer, and Dask worker payload distribution).
  * **CI & Docker**: tests, lint and migration checks on every pull request; images are published only when they pass; Buildx scoped GHA cache and workflow concurrency; Docker Swarm healthchecks on `postgres` and `redis`; fast Django startup flags (`TAILWIND_REBUILD`, `TAILWIND_WATCH`, `COLLECTSTATIC_ON_START`). `uv run pytest` works without env files.
  * **Linux BTF ISF Builder (`btf2json`)**: integrated Valentin Obst's [`btf2json`](https://github.com/vobst/btf2json) compiled from source via multi-stage Rust builds in Django and Dask Docker images, with automatic Volatility 3 ISF schema patching (`btf`/`symdb`) in `compose/local/vol_fix/apply.sh`, `Downloader.process_btf_kernel`, `generate_btf_isf_task` Dask worker task, `POST /api/symbols/btf_generate` API endpoint, `manage.py run_btf` command, **Build BTF ISF (btf2json)** modal in `/list_symbols`, and banner pre-filled BTF builder inside the Linux Smart Symbol Assistant.
  * **Hardening & Refactoring**: `role_required` HTTP 403 enforcement (avoiding login redirect loops for authenticated users), dual-auth (`django_auth` + Bearer token) consistency across API routers, modularized `orochi/website/views/` package, UI accessibility & theme-toggle fixes, and comprehensive documentation updates including a dedicated [Cases & CTF Mode Guide](docs/Cases-and-CTF-Guide.md).
</details>

<details>
  <summary><b>OROCHI 2.7.0</b></summary>

  * **Case Collaboration & Live Presence**: Added real-time analyst presence indicators and shared collaborative notes within investigation cases.
  * **Multi-Host Forensic Graph & Timeline**: Correlate processes, network sockets, and memory injections across multiple dumps in a unified relational graph and chronological timeline.
  * **Multi-Format Case Reports**: Export investigation cases directly to publication-ready PDF, technical Markdown, standalone HTML, and OASIS STIX 2.1 threat intelligence bundles.
  * **Personal API Tokens**: Added Bearer token authentication (`Authorization: Bearer oro_...`) and token management endpoints for headless automation and scripts.
  * **Credential & Download Security**: Encrypted external service API keys at rest with AES-256 and secured dump/artifact downloads against path traversal via internal streaming.
  * **Faster Database Ingestion**: Optimized bulk processing for large memory dumps to significantly speed up indexing and avoid timeouts.
  * **Improved Task Stability**: Centralized background compute connections to eliminate freezes and deadlocks during concurrent dump analysis.
  * **Tailwind CSS 4 Modernization**: Migrated frontend styling to native Tailwind CSS 4 engine with CSS-first configuration and upgraded `django-tailwind-cli`.
  * **Expanded Test Suite**: Added 30 automated tests covering security, concurrency, collaboration, and API endpoints.
</details>

<details>
  <summary><b>OROCHI 2.6.0</b></summary>

  * Fix MISP export regression [[#1547](https://github.com/LDO-CERT/orochi/issues/1547)]
  * Add automated per-dump IOC Extraction Hub extracting public foreign IPs, dumped-file hashes (SHA256, MD5), YARA hits, and web indicators (URLs, domains) [[#1548](https://github.com/LDO-CERT/orochi/issues/1548)]
  * Add multi-source Threat Intelligence enrichment supporting VirusTotal, AbuseIPDB, AlienVault OTX, and GreyNoise with composite threat scoring (0-100)
  * Add 1-click Export to MISP (bulk or selected indicators with IDS flags) and 1-click Promote finding to Case
  * Add multi-format indicator download supporting STIX 2.1 JSON bundle, CSV spreadsheet, and JSON report
  * Add external service connection test utility for administrators in `/service/test-connection`
  * Add Interactive Process-Tree Visualizer with infection chain tracing, zoom/pan canvas, search, and process inspector drawer [[#1555](https://github.com/LDO-CERT/orochi/issues/1555)]
  * Add dedicated REST API endpoint `GET /api/dumps/{index}/process-tree` returning hierarchical process node structures enriched with triage findings, cmdlines, and memory secrets
  * Integrate Process Tree and IOC Hub into Dump Analysis tabs, Dump Card action menus, and Behavioral Triage views
  * Add Smart Symbol Assistant with automated Linux banner extraction, ISF lookup, and kernel banner matching [[#1553](https://github.com/LDO-CERT/orochi/issues/1553)]
  * Add automated PE Symbol Lookup and symbol generation for Windows kernel binaries (`ntoskrnl.exe`, `ntkrnlmp.exe`) [[#1310](https://github.com/LDO-CERT/orochi/issues/1310)]
  * Add PostgreSQL database version upgrade management guide and automated upgrade tooling [H5]
  * Add API Plugin File Parity with direct zip package upload, source inspection, export, worker deletion, and sync [[#1573](https://github.com/LDO-CERT/orochi/issues/1573)]
  * Add Task Queue Management with dedicated `/api/tasks/` router, status filters, bulk cancellation, universal retry, log pruning, and worker process recycling [[#1564](https://github.com/LDO-CERT/orochi/issues/1564)]
  * Enhance Activity Drawer UI with status filter chips (All, Running, Queued, Completed, Failed), Cancel All, Prune Logs, Restart Workers, and per-task retry buttons
  * Add Network Connection Graph & Geo-Map Visualizer with force-directed topology graph, dark-tile world map with MaxMind GeoIP resolution, socket table, inspector drawer, CSV export, and REST API `GET /api/dumps/{index}/network` [[#1557](https://github.com/LDO-CERT/orochi/issues/1557)]
  * Add Linux/ARM ISF dwarf2json Helper & Worker Dwarf Task with raw kernel ELF/System.map parsing, `run_dwarf` management command, `generate_dwarf_isf_task` Dask worker task, and `POST /api/symbols/dwarf_generate` [[#1554](https://github.com/LDO-CERT/orochi/issues/1554) / [#272](https://github.com/LDO-CERT/orochi/issues/272)]
  * Add Automated YARA Rule Feed Updater & Worker Synchronization with feed tracking fields (`last_sync`, `last_sync_status`, `auto_update`), default rule recompilation helper, Dask worker verification, and `/api/rules/feeds/` endpoints [[#1552](https://github.com/LDO-CERT/orochi/issues/1552) / [#272](https://github.com/LDO-CERT/orochi/issues/272)]
  * Add Incident Response Auto-Triage Playbooks engine with 6 predefined threat recipes (Quick Malware, Ransomware Hunt, Stealth Rootkit, Linux Triage, Linux Rootkit, Mac Triage), chained plugin worker execution, automated triage scoring trigger, HTMX modal, and `/api/playbooks/` router [[#1544](https://github.com/LDO-CERT/orochi/issues/1544)]
</details>

<details>
  <summary><b>OROCHI 2.5.0</b></summary>

  * Add Investigation Workspace with Cases, Evidence, Findings, Timeline, CTF mode, and report generation [[#1534](https://github.com/LDO-CERT/orochi/issues/1534)]
  * Add MITRE ATT&CK technique tagging, interactive Coverage Matrix heatmap, and Navigator layer export [[#1541](https://github.com/LDO-CERT/orochi/issues/1541)]
  * Add Temporal Diff analysis and Host entity for chronological T1 vs T2 delta forensics
  * Add Cross-Dump Global Search powered by PostgreSQL full-text search with "Add to Case" triage
  * Add real-time Tasks & Activity slide-over drawer with Dask monitoring and one-click task re-run
  * Add Web Symbols Management Hub (`/list_symbols`) for ISF symbol inspection and package upload
  * Add interactive forensic JSON viewer (`vanilla-jsoneditor`) with dark/light mode and tree navigation
  * Add real-time WebSocket notifications for admins [[#1566](https://github.com/LDO-CERT/orochi/issues/1566)] and user alerts (Email, Webhook, Slack)
  * Improve YARA synchronization with incremental block compilation and PostgreSQL sanitization
  * Integrate `django-easy-audit` for database and authentication audit logging [[#1563](https://github.com/LDO-CERT/orochi/issues/1563)]
  * Add DataTables export functionalities (CSV, Excel, JSON, XML) and host/folder autocomplete
  * Update frontend libraries and add offline asset vendor manager (`update_vendor_js`)
</details>

<details>
  <summary><b>OROCHI 2.4.2</b></summary>

  * Run management task on workers [[#272](https://github.com/LDO-CERT/orochi/issues/272)]
  * Add update cache task at startup
  * Complete migration from Bootstrap to Tailwind CSS, featuring fully responsive UI components.
  * Native Dark/Light mode theme toggling.
  * Replaced heavy jQuery/Bootstrap DOM updates with HTMX for dynamic partial page rendering.
  * Replaced Bootbox/Bootstrap modules with modern Tailwind-compatible alternatives (SweetAlert2, Flowbite).
</details>

<details>
  <summary><b>OROCHI 2.4.1</b></summary>

  * Misp configuration is not working [[#1359](https://github.com/LDO-CERT/orochi/issues/1359)]

</details>

<details>
  <summary><b>OROCHI 2.4.0</b></summary>

  * Update js libs (coloris, bootstrap toast)
  * Replace drf with django-ninja [[#1073](https://github.com/LDO-CERT/orochi/issues/1073)]
  * Management task on workers [[#272](https://github.com/LDO-CERT/orochi/issues/272)]
  * dask Dashboard Diagnostics authenticated [[#1308](https://github.com/LDO-CERT/orochi/issues/1308)]

</details>

<details>
  <summary><b>OROCHI 2.3.0</b></summary>

  * Removed elasticsearch
  * Add clamav volume to keep antivirus updated
  * Recompile rules via admin command
  * Add experimental support for ARM64
  * Manage BodyFile file in timeliner plugin
  * export/import [[#1102](https://github.com/LDO-CERT/orochi/issues/1102)]
  * signal for dump/result changes are very verbose [[#1074](https://github.com/LDO-CERT/orochi/issues/1074)]
  * replace drf & co. with django-ninja [[#1073](https://github.com/LDO-CERT/orochi/issues/1073)]
  * Add Two-Factor Authentication [[#1099](https://github.com/LDO-CERT/orochi/issues/1099)]
  * Admin: Assign multiple dumps to user [[#1082](https://github.com/LDO-CERT/orochi/issues/1082)]
  * Multi-arch build and images [[#1098](https://github.com/LDO-CERT/orochi/issues/1098)]
  * Custom logo in the login page [[#1083](https://github.com/LDO-CERT/orochi/issues/1083)]
</details>

<details>
  <summary><b>OROCHI 2.2.0 [2024/03/26]</b></summary>

  * Upload ntoskrnl.exe and generate symbol [[#1020](https://github.com/LDO-CERT/orochi/issues/1020)]
  * evaluate possibility to switch from daphne to uvicorn for asgi [[#982](https://github.com/LDO-CERT/orochi/issues/982)]
  * Improve path flexibility for local import [[#451](https://github.com/LDO-CERT/orochi/issues/451)]
  * uv for installing requirements [[#1030](https://github.com/LDO-CERT/orochi/issues/1030)]
  * Read only users for educational. [[#947](https://github.com/LDO-CERT/orochi/issues/947)]
  * Add use case example with API. [[#248](https://github.com/LDO-CERT/orochi/issues/248)]
  * put custom plugins under volatility3 /plugins/ [[#1068](https://github.com/LDO-CERT/orochi/issues/1068)]
  * Improve tree rendered plugins
  * Execute Regipy plugins on windows images
</details>

<details>
  <summary><b>OROCHI 2.1.1 [2024/02/13]</b></summary>

  * ADD more info on foreign addr in netstat [[#494](https://github.com/LDO-CERT/orochi/issues/494)]
  * Expand/Collapse folders [[#1006](https://github.com/LDO-CERT/orochi/issues/1006)]
</details>

<details>
  <summary><b>OROCHI 2.1.0 [2024/02/12]</b></summary>

  * add possibility to download all symbols from a given ISF URL [[#1007](https://github.com/LDO-CERT/orochi/issues/1007)]
  * organize memory dumps in folders [[#1006](https://github.com/LDO-CERT/orochi/issues/1006)]
  * show plugins description with mouse over text [[#1000](https://github.com/LDO-CERT/orochi/issues/1000)]
  * Add comment to dump [[#988](https://github.com/LDO-CERT/orochi/issues/988)]
  * Add download button for uploaded dumps [[#983](https://github.com/LDO-CERT/orochi/issues/984)]
  * Store exctracted dump info in elastic [[#983](https://github.com/LDO-CERT/orochi/issues/983)]
  * sort & filter on uploaded dumps [[#968](https://github.com/LDO-CERT/orochi/issues/968)]
  * Run plugin on multiple images [[#951](https://github.com/LDO-CERT/orochi/issues/951)]
  * Ldap support [[#948](https://github.com/LDO-CERT/orochi/issues/948)]
  * Symbols management [[#918](https://github.com/LDO-CERT/orochi/issues/918)]
  * Custom Symbol Table Files [[#695](https://github.com/LDO-CERT/orochi/issues/695)]
  * BUG: if docker fails while plugin is running it'll remain running forever [[#81](https://github.com/LDO-CERT/orochi/issues/81)]
</details>

<details>
  <summary><b>OROCHI 2.0.1 [2024/01/18]</b></summary>

  * Add tree visualization for other plugin
  * Add support for linux dump
  * Paginate analysis results in table  [[#975](https://github.com/LDO-CERT/orochi/issues/975)]
  * error passing CSRF_TRUSTED_ORIGINS  [[#976](https://github.com/LDO-CERT/orochi/issues/976)]
</details>

<details>
  <summary><b>OROCHI 2.0.0 [2024/01/09]</b></summary>

  * Update libs and UI
  * Re-Run default enabled plugins [[#950](https://github.com/LDO-CERT/orochi/issues/950)]
  * Pending task count [[#255](https://github.com/LDO-CERT/orochi/issues/255)]
  * Update vt python libs
</details>

<details>
  <summary><b>OROCHI 1.3.1 [2022/01/17]</b></summary>

  * Unzip password protected file [#484](https://github.com/LDO-CERT/orochi/issues/484)
  * Md5 support for dumped files [#489](https://github.com/LDO-CERT/orochi/issues/489)
  * Improve elasticsearch details [#462](https://github.com/LDO-CERT/orochi/issues/462)
  * Add info for uploaded dumps [#488](https://github.com/LDO-CERT/orochi/issues/488)
  * HEX viewer [#495](https://github.com/LDO-CERT/orochi/issues/495)
</details>

<details>
  <summary><b>OROCHI 1.3.0 [2021/10/02]</b></summary>

  * Manage custom plugins [#245](https://github.com/LDO-CERT/orochi/issues/245)
  * YARA rules management [#28](https://github.com/LDO-CERT/orochi/issues/28)
  * Manage results with more than 10k rows [#3](https://github.com/LDO-CERT/orochi/issues/3)
  * Added docker-compose for swarm [#252](https://github.com/LDO-CERT/orochi/issues/252) with documentation [#257](https://github.com/LDO-CERT/orochi/issues/257)
  * Improved search [#271](https://github.com/LDO-CERT/orochi/issues/271)
  * Use multi-stage builds [#242](https://github.com/LDO-CERT/orochi/issues/242)
  * Pre built images available on [ghcr](https://github.com/orgs/LDO-CERT/packages?repo_name=orochi) for a faster deployment
</details>

<details>
  <summary><b>OROCHI 1.2.0  [2021/03/22]</b></summary>

  * Yara management
  * Symbols support check for linux/mac
  * Symbols download helper for missing ones
  * Improved dask logging
  * Added Bookmarks
  * Added MISP export
  * Clear cache when worker start (useful in swarm mode)
  * Added page autorefresh control
</details>

<details>
  <summary><b>OROCHI 1.1.0 [2020/10/29]</b></summary>

  * API: dump workflow can be done from api
  * Volatility: support for new file interface
</details>

<details>
  <summary><b>OROCHI 1.0.0 [2020/09/25]</b></summary>

  * execute Volatility 3 plugins and show results in table
  * plugins parameters support
  * custom template for timeliner, pstree
  * compare multiple plugin results in tabular format
  * compare 2 plugin results in json diff
  * automatic scan dump files with clamav and virustotal
  * automatic parsing of hives with regipy
</details>

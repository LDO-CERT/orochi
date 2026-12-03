## Changelog
<details open>
  <summary><b>OROCHI 2.8.3</b> (unreleased)</summary>

  ### New Features

  #### Detection & Triage
  * **Transactional triage with stable findings**: a triage evaluation runs in one transaction under a per-dump lock, and automatic requests for the same dump are coalesced. Findings are upserted by a `fingerprint` (SHA-256 of rule, entity and canonical row), so a finding seen again keeps its id, disposition and case link. Sigma hunting rules stream each result once.
  * **Triage bulk actions & case loop**: select findings (**Select visible**) and mark them false positive, accepted, escalated or open, or add them to a case, with a single risk recalculation. Promoted findings show an **In case X** badge and are marked escalated. New `POST /api/dumps/{index}/triage/bulk` (by id or fingerprint).
  * **Retro-Hunt** (`/hunt/`): one text, YARA or Sigma query over every row of every dump you can see (optionally one host or case), run in the background with live progress. Hits are stored up to 10,000, and the run says when that cap is reached. Hits can be promoted to case evidence, saved as a watchlist or turned into a hunting rule (analysts' rules start disabled). API `/api/hunts/`.
  * **Cross-dump IOC pivot** (`/ioc/<type>/pivot?value=`): every visible dump and case where an indicator was seen, with a one-click watchlist.

  #### Governance & Security
  * **TLP 2.0 / PAP marking** on cases and dumps (default `OROCHI_DEFAULT_TLP`/`OROCHI_DEFAULT_PAP`, *green*). The effective marking of a case is the most restrictive of its dumps. Exports carry it (STIX markings, MISP tags, TheHive tlp/pap, SIEM fields, Markdown/PDF banner, case bundle). The levels in `OROCHI_TLP_BLOCK_EXTERNAL` (default `red`, `amber+strict`) cannot be sent to MISP, TheHive, Cortex, sandboxes, SIEM or a remote LLM; every attempt is audited.
  * **Unified privileges & service accounts**: the token `admin` scope is reserved to superusers, and one privilege check covers the website, the API and the tasks. `manage.py create_service_account` / `POST /api/admin/service-accounts` create non-interactive accounts limited to chosen cases, with a scoped token. API tokens record the last IP they were used from.
  * **Annotations survive re-runs**: before a re-run replaces the rows of a plugin, their annotations are kept with the row's hash and re-attached to the identical new row. Annotations whose row is gone stay visible as *orphaned* in **Run History**, and the re-run dialog says how many annotations are affected.

  #### Operations
  * **Scheduler on by default**: a `cron` service in `docker-compose.yml` and `docker-compose-swarm.yml` runs `run_scheduled_jobs --loop`. **Operations** shows each job's next run and warns when the scheduler heartbeat is missing.
  * **New maintenance jobs**: `stalled_results` (plugin runs still running after `STALLED_RESULT_HOURS`, default 6, are marked failed), `integrity_sweep` (re-hashes the dump verified least recently) and `log_retention` (task logs older than `TASKLOG_RETENTION_DAYS`, default 90; audit events only if `AUDIT_RETENTION_DAYS` is set).
  * **Fleet Host Directory** (`/hosts/`): every visible host with its dumps, maximum and latest risk, and last diff, with filters by name, criticality and tag, and delete. On hosts with criticality *high*, triage notifications are flagged `[PRIORITY]` and include Medium findings.

  #### Automation
  * **Team playbooks & automation packs**: playbooks can be *private*, *team* or *global* (global for admins only). **Export/Import** moves playbooks, watchlists and, for admins, hunting and suppression rules between instances as an `orochi-automation-pack/v1` JSON file, with a dry run (`/api/playbooks/pack/export`, `/api/playbooks/pack/import`).
  * **Workflow run viewer** (`/playbooks/run/<id>`): the graph of a workflow run, with each block coloured by what it did (done, yes/no branch, waiting, error, not reached), the execution log and earlier runs. It refreshes every 3 seconds while running, and **View run** on the dump's Playbooks page opens it.

  #### API & Python client
  * `GET /api/playbooks/runs/{id}`: state of a workflow run for token clients (per-node state and log).
  * The triage report returns each finding's `fingerprint`, `status`, `disposition_note` and `case_id`/`case_finding_id`.
  * **`orochi-client` 0.2.0**: triage (`get_triage`, `triage_bulk`, `set_triage_disposition`), Retro-Hunt (`start_hunt`, `wait_for_hunt`, `get_hunt_hits`), `get_workflow_run`, automation packs, watchlists, hosts, `update_case` (TLP/PAP), `create_service_account`. New CLI commands: `triage`, `hunt`, `pack`, `playbook run-status`.

  #### Events & IOCs
* **IOCs extracted automatically**: when a plugin result finishes, its indicators (public IPs, hashes, YARA matches, URLs, domains) are added to the dump's IOC Hub at once, before workflows advance. Opening the IOC tab is no longer needed, so the workflow blocks `enrich_iocs` and `malicious_iocs` work on unattended dumps. Background enrichment first catches up results processed before the upgrade.
* **Structured events `orochi.event/v1`** for webhooks and SIEM: every notification is one document with `schema`, `id`, `type` (`triage.findings`, `watchlist.hit`, `workflow.notify`, `hunt.finished`, `dump.status`, `task.finished`, ...), `severity`, `dump` (with host, criticality, TLP/PAP, risk), `case`, `findings` (with `fingerprint`), `url` and `data`. Webhook bodies keep the old `event`, `title`, `message` and `user` keys and add the `X-Orochi-Event-Schema` and `X-Orochi-Event-Type` headers.
* **Behaviour change:** the SIEM receives each event once, asynchronously, instead of once per user who could see the dump. Retro-hunts that finish are now sent too.
* **Event filter per service**: `Service.event_types` (Admin > Services) lists the types a Webhook or SIEM receives (`triage.*` matches a family; empty = all).
* `OROCHI_BASE_URL` (e.g. `https://orochi.example`) makes the event `url` absolute.

  #### Triage governance
  * **Suppression rules page** (`/triage/suppressions`, API `/api/triage/suppressions/`, client `list_suppressions`/`update_suppression`): the rules you can see with their state and suppressed findings; revoke, reactivate and change the expiry of the rules you manage.
  * **Behaviour change:** global suppression rules are reserved to the Admin role (analysts get host and case rules), and new rules expire after `TRIAGE_SUPPRESSION_DEFAULT_DAYS` (default 90, `0` = never). An identical active rule is reused instead of being duplicated.
  * A new, revoked, reactivated or re-dated rule is re-applied in the background to every dump of its scope; the daily `retention` job reopens the findings of expired rules.
  * The one-click **Suppress** button picks the dump's host, else its only case, else (admins) global, and is hidden when no scope is allowed.
  * `MISP_EVENT_DISTRIBUTION` sets the distribution of MISP events (default `0`, organisation only), capped by the TLP.

  #### Fixes & cleanups
  * **Case-scoped suppression rules** can now be created: the triage bulk bar has a suppression choice (this host, the selected case, everywhere) and the disposition API takes `suppression_case_id`. The case must be linked to the dump. A host-scoped rule on a dump without host is refused instead of being saved without effect.
  * One definition of "the dumps of a case" (evidence and case folder) for sharing, TLP/PAP, SIEM and ticketing export, retro-hunts and suppressions; the case report also includes the dumps of its graph nodes.
  * **Retro-Hunt** and **Hosts** are in the desktop navigation bar (icons, with labels from 1680 px).
  * Removed the unused `index_result_values_task` (search vectors are generated by PostgreSQL).
  * **Operations** showed Dask as *Disconnected* even with workers connected; it now shows the active workers.
  * The **Activity Center** showed periodic jobs, webhooks and audit entries that succeeded as *Failed*; they are now *Completed* (also in the status filters).
  * Importing an automation pack where nothing would be created no longer asks for confirmation.

  ### Upgrade notes
  * Migrations `website 0100`–`0105` and `users 0008`: the triage fingerprint migration removes duplicate findings, keeping the ones with a disposition. The annotation migration records the result and hash of existing annotations.
  * The new `cron` container needs the same image and environment as `django_wsgi`. If you already run `run_scheduled_jobs` from the host crontab, remove that entry.
  * `ValueAnnotation.value_id` can now be `null` in the API (orphaned annotations).
  * Webhook and SIEM receivers: the body is now the `orochi.event/v1` document. The old keys are still there, but a SIEM that counted one event per user now gets one per occurrence. Set `OROCHI_BASE_URL` to get absolute links.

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

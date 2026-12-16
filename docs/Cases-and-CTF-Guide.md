# Orochi Cases & CTF Mode Guide

_End-to-End Investigation Management, External IR Integrations, and Graded CTF Training Exercises_

---

## Table of Contents

- [Orochi Cases \& CTF Mode Guide](#orochi-cases--ctf-mode-guide)
  - [Table of Contents](#table-of-contents)
  - [Overview](#overview)
  - [Case Management Workflow](#case-management-workflow)
    - [1. Creating, Editing \& Changing Case Status](#1-creating-editing--changing-case-status)
    - [2. Collaboration \& Access Control](#2-collaboration--access-control)
    - [3. Collecting Evidence \& Promoting Findings](#3-collecting-evidence--promoting-findings)
    - [4. MITRE ATT\&CK Coverage Matrix \& Navigator Export](#4-mitre-attck-coverage-matrix--navigator-export)
    - [5. Multi-Host Graph, Timeline \& Real-Time Presence](#5-multi-host-graph-timeline--real-time-presence)
  - [Case Reporting \& External Integrations](#case-reporting--external-integrations)
    - [Interactive Case Report Modal \& AI Summaries](#interactive-case-report-modal--ai-summaries)
    - [Multi-Format Export (Case Bundle, PDF, Markdown, HTML, STIX 2.1)](#multi-format-export-case-bundle-pdf-markdown-html-stix-21)
    - [Case Bundle (`.orochi.zip`) Export \& Import](#case-bundle-orochizip-export--import)
    - [Investigation Timeline](#investigation-timeline)
    - [Cortex Analyzers on Extracted Files](#cortex-analyzers-on-extracted-files)
    - [TheHive 5 \& SIEM Forwarding](#thehive-5--siem-forwarding)
    - [CAPE / Cuckoo Sandbox Submission](#cape--cuckoo-sandbox-submission)
  - [CTF Challenge Mode (Graded Training Exercises)](#ctf-challenge-mode-graded-training-exercises)
    - [Roles \& Permissions in CTF Mode](#roles--permissions-in-ctf-mode)
    - [Instructor Walkthrough (Case Owner / Superuser)](#instructor-walkthrough-case-owner--superuser)
    - [Forensic Discovery Mode (Ground Truth vs. Discovery)](#forensic-discovery-mode-ground-truth-vs-discovery)
      - [Limits on regex criteria](#limits-on-regex-criteria)
      - [Authoring Ground Truth via Golden Case](#authoring-ground-truth-via-golden-case)
    - [Categories (Exercise Taxonomy)](#categories-exercise-taxonomy)
    - [Published Challenges \& Private Participant Cases](#published-challenges--private-participant-cases)
    - [Solver Walkthrough (Students \& Collaborators)](#solver-walkthrough-students--collaborators)
    - [Scoring, IR Metrics, Hints \& Anti-Brute-Force Rules](#scoring-ir-metrics-hints--anti-brute-force-rules)
    - [YAML / JSON Scenario Import \& Export](#yaml--json-scenario-import--export)
    - [Real-Time WebSocket Leaderboard](#real-time-websocket-leaderboard)
    - [Scoreboard Page \& ATT\&CK Progress](#scoreboard-page--attck-progress)
    - [Managing CTF Challenges via Django Admin \& REST API](#managing-ctf-challenges-via-django-admin--rest-api)

---

## Overview

Orochi's **Cases** workspace turns individual memory dump plugin results into structured, collaborative digital forensic investigations — and doubles as a **graded Capture-The-Flag (CTF) training platform** for memory forensics courses and incident-response drills.

```mermaid
flowchart LR
  Dumps["Memory Dumps & Plugins"] --> Ev["Evidence & Findings"]
  Search["Global Search / Triage / IOCs"] --> Ev
  Ev --> Case["Case Workspace (/case/<pk>)"]
  Case --> Matrix["MITRE ATT&CK Matrix"]
  Case --> Reports["PDF / HTML / MD / STIX 2.1"]
  Case --> IR["TheHive 5 / SIEM / CAPE Sandbox"]
  Case --> CTF["CTF Challenge Mode & Leaderboard"]
```

---

## Case Management Workflow

### 1. Creating, Editing & Changing Case Status

Cases are listed in the left sidebar under **Cases** and opened at `/case/<pk>`:

1. Click the **➕** button next to **Cases** (`/case_create`) to open the creation modal.
2. Enter a **Name**, optional **Folder**, **Description**, **Status** (`Open`, `In Progress`, `Closed`), **Collaborators**, and optionally enable the **CTF** flag or tick **Share case dumps with collaborators** (also available via `share_dumps: true` on `PATCH /api/cases/{id}`), which grants collaborators `website.can_see` on actor-visible dumps in the case's folder and evidences. The access given this way is taken back when the collaborator is removed from the case, when the dump is no longer linked to it (its evidence is deleted or the dump leaves the case folder) or when the case is deleted, unless another case still shares the dump with them. A collaborator who could already see a dump keeps that access, and a dump the owner shares directly with them (dump edit or *Admin › Dumps*) stays shared.
3. From the case header (`/case/<pk>`), click **Edit** (`/case_edit`) to update metadata, collaborators, or dump sharing, use the status badge dropdown (`/case_change_status/<pk>`) to transition status, or click **Delete** (`/case_delete/<pk>`) to remove the case.

![Case Detail View](images/084_case_detail.png)

### 2. Collaboration & Access Control

| Capability                                              | Case Owner / Superuser | Collaborator (`Analyst` / `Reviewer`) | Collaborator (`ReadOnly`) | Non-Member  |
| :------------------------------------------------------ | :--------------------: | :-----------------------------------: | :-----------------------: | :---------: |
| View Case, Evidence, Findings & Timeline                |           ✅            |                   ✅                   |             ✅             | ❌ (404/403) |
| Edit Case, Add/Edit/Delete Evidence & Findings          |           ✅            |                   ✅                   |          ❌ (403)          |      ❌      |
| Add/Edit Collaborative Notes                            |           ✅            |                   ✅                   |          ❌ (403)          |      ❌      |
| Export Reports (PDF / HTML / MD / STIX / MITRE)         |           ✅            |                   ✅                   |             ✅             |      ❌      |
| Forward to SIEM / Export to TheHive / Submit to Sandbox |           ✅            |                   ✅                   |     ❌ (hidden / 403)      |      ❌      |
| Create or Delete CTF Questions                          |           ✅            |                ❌ (403)                |          ❌ (403)          |      ❌      |
| Submit CTF Answers, Unlock Hints & View Leaderboard     |           ✅            |                   ✅                   |             ✅             |      ❌      |

> 🔒 **RBAC 403 Enforcement:** Authenticated users who lack permission for an action receive an explicit **HTTP 403 Forbidden** response (via `role_required` / `is_not_readonly`) rather than a login redirect.

### 3. Collecting Evidence & Promoting Findings

You can attach forensic artifacts to a case from four places across Orochi:

- **Case Detail Workspace (`/case/<pk>`)**: Click **Add Evidence** (`/evidence_create`) to link a memory dump, extracted file, or plugin result, then add one or more structured **Findings** (`/finding_create/<evidence_pk>`) with **Severity** (`Low`, `Medium`, `High`, `Critical`), Markdown **Notes**, **Tags**, and **MITRE ATT&CK** technique IDs.
- **Cross-Dump Global Search (`/global_search`)**: Click **Add to Case** (`/add_to_case_from_search`) on any search match to create evidence directly inside a target case.
- **Triage, Secrets & IOC Hubs**: Click **Add to Case** (`/promote_to_finding` or `POST /api/dumps/promote_finding`) to escalate behavioral detections, leaked credentials, or malicious IOCs into pre-populated case findings.
- **Plugin Result Row Annotations (`/value_annotations/<value_id>`)**: Annotate individual plugin rows with triage statuses (`Under Review`, `Suspicious`, `Verified Threat`, `Benign`) and escalate confirmed threats into the active case.

![Promote to Case Finding](images/079_promote_to_finding.png)

### 4. MITRE ATT&CK Coverage Matrix & Navigator Export

As findings are tagged with MITRE ATT&CK technique IDs (e.g., `T1055`, `T1059.001`, `T1036.005`), Orochi automatically populates an interactive **MITRE ATT&CK Coverage Matrix** inside the case workspace.

- Click **Export MITRE Layer** (`/case_mitre_export/<pk>`) to download a JSON layer compatible with the official [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).

![MITRE ATT&CK Coverage Matrix](images/070_cases_mitre_matrix.png)

### 5. Multi-Host Graph, Timeline & Real-Time Presence

- **Cross-Dump Multi-Host Forensic Graph**: Correlates processes, listening sockets, and memory injections across all dumps linked to the case (`POST /api/cases/{id}/graph/build`, `GET /api/cases/{id}/graph/`).
- **Unified Case Timeline**: Aligns events from Windows, Linux, and macOS captures into a single chronological sequence (`GET /api/cases/{id}/timeline/`).
- **Collaborative Notes & Live Presence**: Real-time analyst presence is broadcast over WebSockets (`wss://<host>/ws/case/{case_id}/presence/`), paired with shared Markdown notes (`GET/POST /api/cases/{id}/notes/`).

---

## Case Reporting & External Integrations

### Interactive Case Report Modal & AI Summaries

Click **Generate Report** in the case header (`POST /case_report/<pk>`) to render a formatted report from any installed HTML or DOCX `ReportTemplate` (seed defaults with `python manage.py seed_report_templates`):

1. Choose a **Report Template** (HTML or DOCX).
2. Optionally toggle **Generate AI Summary with Ollama** (when the **Ollama** service is configured under **Admin -> Services**).
3. Orochi compiles the case metadata, evidence, findings, MITRE techniques, and optional local LLM executive summary (`{{ ai_summary }}` / `{{ ai_summary_html }}`) without sending data to any external cloud.

DOCX templates use Jinja placeholders and run in a sandbox: they can read the case data, but not call methods that change it or reach Python internals. A template that tries is refused with an error, and the reason is in the server log. Values are escaped automatically.

![Generate Case Report Modal](images/085_case_report_modal.png)

### Multi-Format Export (Case Bundle, PDF, Markdown, HTML, STIX 2.1)

The **MITRE ATT&CK Navigator layer** (`/case_mitre_export/<pk>`) uses the `ics-attack` domain when the case's techniques are all ATT&CK for ICS (`T08xx`), `enterprise-attack` otherwise. A layer has a single domain: a case with techniques of both shows two downloads, one per domain (`?domain=enterprise-attack` and `?domain=ics-attack`).

Reports (PDF, Markdown, HTML) contain the executive summary, a **Scope** table (dump names, OS, MD5/SHA-256, banner), the findings, the **IOCs** extracted from the case's dumps, a **Forensic Timeline** in artefact time (process creation, connections, manual entries) and a **Technical Appendix** (plugins run with status and parameters, Volatility version). The REST API exports them:

```bash
# Publication-ready PDF (WeasyPrint)
curl -k -H "Authorization: Bearer oro_..." "https://localhost/api/cases/1/export?format=pdf" -o case_1.pdf

# Technical Markdown, standalone HTML, or OASIS STIX 2.1 bundle
curl -k -H "Authorization: Bearer oro_..." "https://localhost/api/cases/1/export?format=markdown" -o case_1.md
curl -k -H "Authorization: Bearer oro_..." "https://localhost/api/cases/1/export?format=html" -o case_1.html
curl -k -H "Authorization: Bearer oro_..." "https://localhost/api/cases/1/export?format=stix" -o case_1_stix.json
```

### Case Bundle (`.orochi.zip`) Export & Import

**Export bundle** on the case page (`/case_export/<pk>`, API `GET /api/cases/{id}/bundle`) downloads a portable archive for CERT-to-CERT handover or air-gapped work:

- `case.json`, `dumps.json` (names, OS, hashes, banner), `evidences.json`, `findings.json`, `notes.json`, `timeline.json`;
- `results/` — the plugin results referenced by evidences (up to 5,000 rows each), `files/` — the extracted files they reference;
- `custody.json` — chain of custody: the audit events (who created or changed the case, its evidences, findings, notes and timeline entries), every integrity check of the dumps, and every run of the referenced plugins (user, times, Volatility/plugin versions, symbol tables, parameters, row hash);
- `manifest.json` — format version, export time, Volatility version and the SHA-256 and size of every member.

Import it with the **Import** button (file icon next to *New Case* in the sidebar), with `POST /api/cases/import-bundle` (multipart field `bundle`, optional `name`) or with `OrochiClient.import_case_bundle()`. Import verifies every member against the manifest and refuses the bundle when a member is missing, added or modified. It creates the case for the importing user and restores the bundle's files and plugin results under `MEDIA_ROOT/case_bundles/<case id>/`. Evidences are linked to a dump only when the importing user can already see a dump with the same index, and a **Bundle Imported** event records who imported it from which export. The manifest is not signed: it detects corruption and edited members, not a bundle rebuilt from scratch.

![Import Case Bundle dialog](images/107_case_bundle_import.png)

### Investigation Timeline

The case page separates **Forensic artefact & manual time** — process, connection and registry times from the case's dumps and graph, plus manual entries — from the **Analyst activity log** (evidence added, finding created, notes, bundle imports). Analysts (not ReadOnly) add manual events from the form above the timeline, or through `POST /api/cases/{id}/timeline/` (`timestamp`, `event_type`, `description`), and delete them with `DELETE /api/cases/{id}/timeline/{event_id}/`. Artefact and manual events are listed together in time order (manual ones marked *Manual*, with a delete button). Activity events are custody records and cannot be deleted. `GET /api/cases/{id}/timeline/` returns both, each tagged with `metadata.timeline_kind` (`artefact`, `manual` or `activity`).

**Registry artefacts** come from the registry plugins that give a time: the last write of each key listed by `windows.registry.printkey.PrintKey`, and the last run of each program in `windows.registry.userassist.UserAssist`. They are listed as `Artifact (registry)` in the case page and the report, and as `Artifact First Seen (registry)` in the API. Keys without a valid time are left out. Each dump gives at most its 5000 most recent registry events, because a recursive `printkey` lists every key of every hive. With very large results the case page opens faster after the forensic graph has been built, because the events are then read from the graph.

**In the super-timeline**, the Timeliner view of a dump shows the manual and artefact events of its cases next to the Timeliner events, each marked with the case name and `manual` or `artefact`. You see the events of the cases you can open, and the artefacts of the dumps you can see.

![Forensic timeline of a case](images/106_case_forensic_timeline.png)

### Cortex Analyzers on Extracted Files
- **Where:** the **Cortex** button next to the file name of an evidence, in the Evidence panel of the case.
- **Available when:** an administrator has configured the **Cortex** service (Admin › Services, URL and API key of a Cortex organization user), the evidence references a file extracted from a dump (for example a process image from `pslist` with *dump*), and you are not a ReadOnly user. Evidences without an extracted file, or a TheHive service alone, show no button.

![Cortex button on an evidence with an extracted file](images/120_cortex_button_on_evidence.png)

1. Click **Cortex**: the dialog shows the file and its dump, and lists the analyzers enabled for files in the Cortex organization of the configured key (the Cortex superadmin organization cannot run analyzers: use a key of a regular organization).
2. Pick an analyzer and click **Run analyzer**: Orochi sends the file to Cortex and shows the job id.
3. While the job is *Waiting* or *InProgress*, click **Check result** to read it again. When it finishes, the dialog shows the status and the report taxonomies (for FileInfo, the file type).

![Run Cortex Analyzer dialog](images/108_cortex_analyzer.png)

![Cortex job result with the FileInfo taxonomy](images/116_cortex_job_result.png)

API: `POST /api/cases/{id}/cortex/analyze?evidence_id=<id>&analyzer_id=<analyzer>` submits the extracted file of a case evidence and returns the Cortex job id; `analyzer_id` accepts the analyzer id or its name (e.g. `FileInfo_8_0`). Only files inside the evidence's dump folder are accepted, ReadOnly users get `403`, and the URL and API key always come from the configured service.

### TheHive 5 & SIEM Forwarding

When configured under **Admin -> Services** (see [Services and MaxMind Guide](Services-and-MaxMind-Guide.md#siem-thehive-and-cape-sandbox)), two action buttons appear in the case header for non-ReadOnly users:

- **TheHive** (`POST /api/cases/{id}/export/thehive?push=true`): Creates a TheHive 5 case where findings become tasks, MITRE techniques become tags, and dump IOCs become observables. Pass `push=false` via API to preview the payload without pushing.
- **SIEM** (`POST /api/cases/{id}/siem/forward`): Forwards case findings (with severity and MITRE tags) and up to 200 IOCs to **Splunk HEC**, **Elastic**, or **Microsoft Sentinel**.

### CAPE / Cuckoo Sandbox Submission

When a **CAPE / Cuckoo Sandbox** service is configured in **Admin -> Services**:

1. Every plugin result row with an extracted binary (e.g., `windows.dumpfiles`, `windows.pslist --dump`, `windows.malfind`) shows a **Send to sandbox** flask icon beside its download button.
2. Case evidences referencing an extracted file also display a **Sandbox** button on the case detail page.
3. Clicking the button opens the **Sandbox Submit** modal (`/sandbox_submit`) where you can optionally specify an analysis VM (`machine`) and comma-separated `tags`.
4. After submission, the modal displays the created `task_id` and a direct link to the CAPE analysis task.
5. **Security Boundary**: Orochi strictly validates that the submitted file resides inside `<MEDIA_ROOT>/<dump_index>/` — any path outside the dump folder (or submitting when no CAPE service is configured) is rejected with HTTP `400`. `ReadOnly` users do not see the button and receive `403` on the API (`POST /api/dumps/{index}/sandbox/submit`).

---

## CTF Challenge Mode (Graded Training Exercises)

**CTF Mode** (`is_ctf=True`) transforms any Orochi case into an interactive, graded memory forensics exercise with questions, point-cost hints, answer hashing, brute-force throttling, and a live leaderboard.

> **Dedicated App & Toggle (`ENABLE_CTF_APP`)**: CTF logic (models, scoring engine, canonical matcher, views, admin, templates, and `/api/cases/*/ctf/*` endpoints) lives in the dedicated `orochi.ctf` Django app. Production IR teams that do not use CTF training can set `ENABLE_CTF_APP=False` in `.envs/.local/.django` to hide CTF navigation links, case panels, row-action buttons, and CTF routes.

### Roles & Permissions in CTF Mode

- **Instructor** (`can_manage`): The **Case Owner** (`case.user`) or any **Superuser**. Can create and delete questions, sees all hint texts automatically, and monitors the live leaderboard.
- **Solver** (Student / Trainee): Any user added to the case's **Collaborators** list — including **`ReadOnly` users**, making it safe to run classroom exercises where students can inspect memory dumps and plugin outputs without modifying dumps or running heavy plugins.
- **Participant**: Any user who started a **published** challenge from `/ctf/challenges`. Participants work in a private copy of the case and never see the challenge Evidence (see [Published Challenges & Private Participant Cases](#published-challenges--private-participant-cases)).

### Instructor Walkthrough (Case Owner / Superuser)

1. **Prepare the Case**: Create a case, attach the target memory dump(s) (via folder or evidence), add your students as **Collaborators**, and tick **CTF** in the case create/edit modal (or simply add your first question, which automatically enables `is_ctf=True`).
2. **Open the CTF Challenge Panel**: Open `/case/<pk>` (the panel loads from `/case/<pk>/ctf`).
3. **Add Questions** (`/case/<pk>/ctf/questions`):
   - **Question text**: The forensic question (e.g., *"Which external IP address is the C2 server?"*).
   - **Expected answer**: Normalized by stripping leading/trailing whitespace and lowercasing, then stored strictly as a **SHA-256 hash**. Plaintext answers are never persisted and cannot be read back.
   - **Points**: Base score awarded on a correct answer (default `100`).
   - **Order**: Display sequence number (default `1`).
   - **Hints** (optional, one per line): Use `cost | hint text` (e.g., `25 | Check windows.netscan ForeignAddr`). If no cost prefix is given, the hint defaults to `10` points.
4. **Manage Questions**: The instructor view shows every hint in clear text, an **Edit** form per question (`/case/<pk>/ctf/questions/<question_id>/edit`: text, points, order, hints and an optional new answer; leaving the answer blank keeps the current one) and a **Delete** button (`/case/<pk>/ctf/questions/<question_id>/delete`).
5. **Track Progress**: Monitor the live **Leaderboard** showing rank, username, total points, solved count, and last solve timestamp.
6. **Run the exercise again**: **Reset Submissions** (CTF panel header, `POST /case/<pk>/ctf/reset`) deletes every answer, discovery submission and hint unlock of the case, so the scores start from zero. Questions and objectives are kept. It cannot be undone.

![CTF Challenge — Instructor View (Light Mode)](images/086_ctf_instructor.png)
![CTF Challenge — Instructor View (Dark Mode)](images/087_ctf_instructor_dark.png)

### Forensic Discovery Mode (Ground Truth vs. Discovery)

In addition to Jeopardy questions, Orochi supports **Forensic Discovery Mode** (`CTFObjective` & `CTFDiscoverySubmission`), which evaluates analyst triage quality against ground-truth memory artifacts using a **3-tier canonical matching engine** (`orochi/ctf/matcher.py`):

1. **Tier 1 — Cross-Plugin Canonical Entity Matching**: Normalizes Volatility 3 output rows across Windows, Linux, and macOS plugins into canonical forensic entities:
   - `process` (`pslist`, `pstree`, `psscan`, `cmdline`, `dlllist`, `handles`, `bash`): `(pid, name, ppid, cmdline)` — discovering PID `4820` in `windows.pstree` matches a ground-truth objective authored from `windows.pslist`.
   - `network` (`netscan`, `netstat`, `sockstat`): `(foreign_ip, foreign_port, local_ip, local_port, proto, pid)`.
   - `injection` (`malfind`, `hollowprocesses`, `processghosting`, `ldrmodules`): `(pid, name, base_address, protection)` with automatic hex normalization (`0x7ffd0000` == `2147287040`).
   - `registry` (`printkey`, `userassist`, `hivelist`, `regipy`): `(key_path, value_name, value_data)` with `*` glob wildcard support.
   - `yara` (`yarascan`, `vadyarascan`): `(rule, pid, offset)`.
   - `file` (`filescan`, `dumpfiles`, `mftscan`, `elfs`): `(name, path, hash, pid)`.
2. **Tier 2 — Raw JSON Row Predicate Matching**: Case-insensitive fallback matching directly against raw plugin row fields.
3. **Tier 3 — Regex / Pattern Matching**: Optional `"regex"` / `"pattern"` criteria evaluated against the serialized row and extracted file name.

Every key of the criteria must match (logical AND), so a regex can be combined with field predicates, e.g. `{"foreign_port": 4444, "regex": "198\\.51\\.(\\d{1,3}\\.)\\d{1,3}"}`. Instructors add objectives by hand in **Add discovery objective** (CTF panel), with the API, with a scenario import or with **Golden Case**.

#### Limits on regex criteria

A regex is matched case-insensitively with the Python `regex` module, with Python `re` syntax and a per-search timeout (`OROCHI_REGEX_TIMEOUT_MS`, default 50 ms; a pattern that times out 3 times is disabled in that worker). To keep a badly written pattern from hanging the matcher, Orochi checks it when the objective is saved:

| Rule                                                                                      | Example refused                                 | Example accepted                                                |
| :---------------------------------------------------------------------------------------- | :---------------------------------------------- | :-------------------------------------------------------------- |
| At most **256 characters**.                                                               | a 300-character pattern                         | —                                                               |
| It must compile.                                                                          | `(`                                             | `flag\{[a-z0-9_]+\}`                                            |
| No unbounded quantifier (`+`, `*`, `{n,}`) inside another quantifier.                     | `^(a+)+$`, `(\w+\s)+x`, `(a*)*`, `(\d{1,3}\.)+` | `(evil\|bad)+\.exe`, `.*mimikatz.*`                             |
| Nested bounded quantifiers: the product of their maximum counts must not exceed **1000**. | `(a{1,100}){1,100}` (10,000)                    | `(\d{1,3}\.){3}\d{1,3}` (3 × 3), `([0-9a-f]{2}:){5}[0-9a-f]{2}` |

A pattern that breaks a rule is refused with a message that says why ("The regex nests quantifiers (e.g. (a+)+) ..."):

- in the **Add discovery objective** form, as an error on the **Criteria** field;
- by `POST /api/cases/{id}/ctf/objectives`, with HTTP `400` and `{"errors": "..."}`;
- by **Import Scenario** (YAML/JSON), with `Scenario import failed: Objective #N: ...`. The import is all or nothing: no objective or question of the file is created, and with **Replace existing** ticked the current ones are kept.

When a row is evaluated, only the first 65,536 characters (64 K) of its serialized text are searched. An objective saved before 2.8.3 with a pattern that breaks these rules is not deleted, but it never matches: edit its criteria in Django Admin (**CTF › CTF objectives**, which applies the same check) or delete and recreate it.

#### Authoring Ground Truth via Golden Case
Instructors can triage a dump normally (adding **Evidence** rows and **Findings** tagged with MITRE ATT&CK techniques) and click **Golden Case** (`POST /case/<pk>/ctf/objectives/promote`) to automatically convert those evidences into canonical `CTFObjective` ground-truth items — including their linked MITRE ATT&CK technique IDs.

![CTF Discovery Mode — Instructor View](images/093_ctf_discovery_instructor.png)

### Categories (Exercise Taxonomy)

Instructors can define their own categories for an exercise (for example *Initial access*, *Persistence*, *Week 3*) and see the score split by category. They complement the fixed objective types (`process`, `network`, ...), which still decide how an artifact is matched.

1. In the CTF panel open **Categories** and add, rename or delete the names. They belong to that exercise and are unique in it, ignoring case.
2. Choose the category of each objective with the menu on the objective, or in **Add discovery objective**. An objective has at most one category.

What changes:

- **Scores**: solvers see **My score by category** in the panel and everyone sees **Points by category** in the scoreboard. The **Other** entry holds the rest: questions, objectives without a category and false positive penalties. The entries add up to the total score; when penalties bring it below zero, the total stops at `0`.
- **Points do not change**: a category adds no bonus and no penalty. Moving an objective to another category, or deleting a category, moves the points already earned and leaves the totals as they were.
- **Solvers do not choose a category** when they submit: the objective's one counts. In Competition mode the scores by category are hidden like the others.

Without categories the panel, the scores and the exported scenarios are the same as before.

### Published Challenges & Private Participant Cases

Adding students as collaborators lets everyone work in the same case, which also shows them the instructor's Golden Case Evidence. For classroom or competition use, publish the challenge instead:

1. In **Scoring & Competition Settings**, tick **Publish challenge** and select the **Challenge dumps**. Dumps referenced by the case Evidence are always included.
2. Students open **CTF** in the top bar (`/ctf/challenges`; ReadOnly users have no CTF entry in the bar and open the URL directly, or `Ctrl+K` › *Go to CTF Challenges*) and click **Start challenge** (`POST /ctf/challenges/<pk>/start`).
3. Orochi creates a private case owned by the student (`ctf_template` points to the challenge), grants `can_see` on the challenge dumps and opens it. Starting again returns the same case.
4. The CTF panel of the private case shows the challenge objectives, questions and leaderboard; submissions and scores are recorded on the challenge, so the instructor sees every participant in one place. Students only see their own Evidence and cannot open the challenge case itself.

![Publishing a challenge and choosing its dumps](images/104_ctf_settings_publish.png)
![CTF Challenges page](images/102_ctf_challenges.png)

### Solver Walkthrough (Students & Collaborators)

1. Open the assigned CTF case from the left sidebar (`/case/<pk>`).
2. Inspect the attached memory dump(s), Volatility plugin tables, Process Tree, IOC Hub, and Timeline to investigate each question and discovery objective.
3. **Submit Forensic Discoveries**:
   - Click the **Submit as CTF Discovery** flag icon (`fa-flag-checkered`) directly on any Volatility plugin result row (`row_actions.html` -> `/ctf_discovery_submit`) to submit that row to your CTF case with an optional MITRE ATT&CK technique ID for bonus points.
   - Alternatively, select an existing Case Evidence item in the **Submit Forensic Discovery** box inside the CTF panel (`POST /case/<pk>/ctf/discoveries/submit`).
4. **Unlock Hints (Optional)**: Locked hints display their point cost (e.g., `-25 pts`). Clicking **Unlock hint** (`/case/<pk>/ctf/hints/<hint_id>/unlock` for questions, `/case/<pk>/ctf/objective_hints/<hint_id>/unlock` for discovery objectives) prompts for confirmation, reveals the hint text, and records the unlock so its cost will be deducted when you solve that question or discover that objective.
5. **Submit Jeopardy Answers**: Enter your answer in the question's input box and submit (`/case/<pk>/ctf/questions/<question_id>/submit`).
6. **View Your Score, IR Metrics & Live Rank**: In **Practice** mode, the CTF header displays your combined score, Precision / Recall / F1-Score, TP / FP / FN breakdown, MITRE bonuses, and First Blood count.

![CTF Challenge — Solver View](images/088_ctf_solver.png)
![CTF Discovery Mode — Solver View with IR Metrics](images/094_ctf_discovery_solver.png)
![Submit Artifact as CTF Discovery Modal](images/099_ctf_discovery_row_modal.png)

### Scoring, IR Metrics, Hints & Anti-Brute-Force Rules

All rules are enforced identically across both the Web UI and REST API (`orochi/ctf/services.py`):

- **Practice vs. Competition (Blind) Mode**: Instructors can toggle between **Practice** (instant match/FP feedback and live leaderboard) and **Competition** (blind grading: submissions are recorded silently and verdicts/standings remain hidden from solvers until switched back to Practice).
- **Information Retrieval (IR) Metrics & False Positive Penalty**:
  - **True Positive (TP)**: First match against a ground-truth objective awards `effective_base + first_blood_bonus + mitre_bonus - unlocked_hint_costs` (never below `0`).
  - **Duplicate**: Re-submitting an already-discovered entity (even via another plugin) records `is_duplicate=True` with `0` points and **no penalty**.
  - **False Positive (FP)**: Submitting a benign/unmatched artifact deducts `ctf_fp_penalty` (default `15` pts), preventing "select-all" brute forcing. Total score is clamped at `>= 0`.
  - **Precision / Recall / F1**: Computed live per solver (`Precision = TP / (TP + FP)`, `Recall = TP / (TP + FN)`, `F1 = 2 * P * R / (P + R)`).
- **MITRE ATT&CK Attribution Bonus**: Submitting a valid MITRE technique ID matching `objective.required_mitre` (including sub-technique matching, e.g., `T1055.001` satisfies `T1055`) awards `objective.mitre_bonus` points.
- **First Blood Bonus & Dynamic Scoring**: Optional per-case settings (`ctf_first_blood_bonus` percentage and `ctf_dynamic_scoring` CTFd-style decay with solve count).
- **Jeopardy Rules**: Case-insensitive SHA-256 matching, single correct solve enforced by database constraint, hint penalty subtraction, and **10 wrong answers/minute** throttling (`HTTP 429`).
- **Leaderboard Tie-Breaking**: Ranked by (1) highest combined `total_points`, (2) highest `solved_count`, (3) earliest `last_solve_at`.

### YAML / JSON Scenario Import & Export

Instructors can share or version-control entire CTF scenarios (settings, discovery objectives, and questions with hashed answers and hints):

- **Export**: Click **YAML** or **JSON** in the CTF panel (`GET /case/<pk>/ctf/scenario/export?format=yaml|json`).
- **Import**: Paste or upload a YAML/JSON scenario in **Import Scenario** (`POST /case/<pk>/ctf/scenario/import`), optionally replacing existing items. The scenario includes the [categories](#categories-exercise-taxonomy): a `categories` list of names and a `category` name on each objective. A missing category is created, one with the same name is reused.

### Real-Time WebSocket Leaderboard

Connected analysts receive live leaderboard updates over WebSockets at `wss://<host>/ws/case/<case_id>/ctf/` (`CTFLeaderboardConsumer`). Authentication and case-membership authorization are strictly enforced (`4401` for anonymous, `4403` for non-members); participants of a published challenge are members. The **Live** indicator next to the leaderboard turns green only while the WebSocket is connected and shows **Offline** otherwise.

### Scoreboard Page & ATT&CK Progress

- **Scoreboard** (`/case/<pk>/ctf/scoreboard`, also linked from the CTF panel): full standings with discovery and question points, TP / FP, Precision / Recall / F1, per-objective solve counts and a solve timeline with First Blood and MITRE markers. It refreshes live over the WebSocket and stays hidden from solvers in Competition mode.
![CTF Scoreboard with solve timeline](images/103_ctf_scoreboard.png)

- **ATT&CK Progress** (CTF panel side column, `GET /api/cases/{id}/ctf/attack-progress`): objectives with a `required_mitre` grouped by tactic. Instructors see every required technique with the number of analysts who attributed it correctly; solvers only see the techniques they attributed themselves, so unsolved objectives are not revealed.

### Managing CTF Challenges via Django Admin & REST API

- **Django Admin**: Superusers can manage questions, hints, discovery objectives, and audit read-only submissions under **CTF -> CTF questions / CTF objectives / CTF submissions / CTF discovery submissions** (served by the dedicated `orochi.ctf` app, which can be toggled via `ENABLE_CTF_APP` in settings/environment).
- **REST API** (supports both Session auth and `Authorization: Bearer oro_...`):

| Method   | Endpoint                                               | Who                           | Description                                                                                                                             |
| :------- | :----------------------------------------------------- | :---------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------- |
| `GET`    | `/api/cases/{id}/ctf/questions`                        | Case members                  | List questions, solve state, and hints (`hint_text` is `null` until unlocked unless manager).                                           |
| `POST`   | `/api/cases/{id}/ctf/questions`                        | Owner / Superuser             | Create a question (with optional `hints`) and enable `is_ctf=True`. Returns `403` for non-managers.                                     |
| `DELETE` | `/api/cases/{id}/ctf/questions/{question_id}`          | Owner / Superuser             | Delete a question. Returns `403` for non-managers.                                                                                      |
| `POST`   | `/api/cases/{id}/ctf/questions/{question_id}/submit`   | Case members                  | Submit an answer (`{"answer": "..."}`). Returns `429` if throttled.                                                                     |
| `POST`   | `/api/cases/{id}/ctf/hints/{hint_id}/unlock`           | Case members                  | Unlock a hint and reveal `hint_text`.                                                                                                   |
| `GET`    | `/api/cases/{id}/ctf/objectives`                       | Case members                  | List discovery objectives (`criteria` is `null` for non-managers).                                                                      |
| `POST`   | `/api/cases/{id}/ctf/objectives`                       | Owner / Superuser             | Create a ground-truth discovery objective. `400` for an unknown `entity_type` or an unsafe regex ([limits](#limits-on-regex-criteria)). |
| `DELETE` | `/api/cases/{id}/ctf/objectives/{objective_id}`        | Owner / Superuser             | Delete a discovery objective.                                                                                                           |
| `POST`   | `/api/cases/{id}/ctf/objectives/from-evidences`        | Owner / Superuser             | Golden Case: promote existing Case Evidences & linked MITRE Findings into discovery objectives.                                         |
| `POST`   | `/api/cases/{id}/ctf/discoveries/submit`               | Case members                  | Submit a Volatility plugin row or `evidence_id` (plus optional `submitted_mitre`) for evaluation.                                       |
| `GET`    | `/api/cases/{id}/ctf/metrics`                          | Case members                  | Retrieve the caller's IR quality metrics (`tp`, `fp`, `fn`, `precision`, `recall`, `f1_score`).                                         |
| `PATCH`  | `/api/cases/{id}/ctf/settings`                         | Owner / Superuser             | Update `ctf_mode`, `ctf_fp_penalty`, `ctf_first_blood_bonus`, `ctf_dynamic_scoring` and `ctf_published`.                                |
| `GET`    | `/api/cases/{id}/ctf/scenario/export`                  | Owner / Superuser             | Export CTF scenario (`?format=yaml\|json`).                                                                                             |
| `POST`   | `/api/cases/{id}/ctf/scenario/import`                  | Owner / Superuser             | Import a YAML or JSON CTF scenario (all or nothing; `400` with the reason when an item is invalid).                                     |
| `GET`    | `/api/cases/{id}/ctf/leaderboard`                      | Case members                  | Retrieve ranked combined leaderboard (including Precision, Recall, F1, and First Blood counts).                                         |
| `POST`   | `/api/cases/{id}/ctf/objective-hints/{hint_id}/unlock` | Case members and participants | Unlock a discovery objective hint; its cost is deducted when the objective is discovered.                                               |
| `GET`    | `/api/cases/{id}/ctf/attack-progress`                  | Case members and participants | ATT&CK progress (`{"blind": true}` in Competition mode for non-managers).                                                               |
| `GET`    | `/api/cases/ctf/challenges`                            | Authenticated users           | Published challenges, with `private_case_id` when already started.                                                                      |
| `POST`   | `/api/cases/ctf/challenges/{id}/start`                 | Authenticated users           | Create (or return) the private participant case and share the challenge dumps.                                                          |

See [API Guide — Graded Exercise / CTF Mode](API-Guide.md#graded-exercise--ctf-mode) for full JSON request and response examples.

---

© 2026 LDO-CERT — Collaborative Memory Forensics Platform

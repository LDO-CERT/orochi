# Orochi User Guide

_Collaborative Memory Forensics and Threat Intelligence Platform_

---

## Table of Contents

- [Orochi User Guide](#orochi-user-guide)
  - [Table of Contents](#table-of-contents)
  - [Quick Start](#quick-start)
  - [Concepts](#concepts)
    - [Architecture Overview](#architecture-overview)
  - [UI and Theming](#ui-and-theming)
  - [Login](#login)
  - [Plugins](#plugins)
    - [Granular Roles and Execution Permissions](#granular-roles-and-execution-permissions)
    - [Community Plugins Catalog (`orochi_plugins`) \& Custom `.zip` Upload](#community-plugins-catalog-orochi_plugins--custom-zip-upload)
  - [Symbols Management](#symbols-management)
    - [1. Symbols Hub \& Diagnostics (`/list_symbols`)](#1-symbols-hub--diagnostics-list_symbols)
    - [2. All Supported Symbol Generation \& Import Methods](#2-all-supported-symbol-generation--import-methods)
  - [Upload Dump \& Folder Organization](#upload-dump--folder-organization)
    - [Folder Organization \& Autocomplete](#folder-organization--autocomplete)
    - [Evidence Integrity](#evidence-integrity)
    - [TLP \& PAP marking](#tlp--pap-marking)
    - [Dump Lifecycle \& Available Actions](#dump-lifecycle--available-actions)
      - [Recycle Bin](#recycle-bin)
    - [Supported Formats](#supported-formats)
  - [Executing Plugins](#executing-plugins)
    - [MaxMind GeoIP \& ASN Resolution](#maxmind-geoip--asn-resolution)
  - [Activity Drawer and Task Management](#activity-drawer-and-task-management)
    - [1. Worker \& Dask Tasks Tab](#1-worker--dask-tasks-tab)
    - [2. History Log Tab](#2-history-log-tab)
  - [Searching and Exporting Data](#searching-and-exporting-data)
    - [Full-Text \& Column Filtering](#full-text--column-filtering)
    - [Run History (previous results)](#run-history-previous-results)
    - [Multi-Format Data Export](#multi-format-data-export)
    - [Unmistakable Dump Selection Recognition](#unmistakable-dump-selection-recognition)
  - [Cross-Dump Global Search](#cross-dump-global-search)
  - [Watchlists](#watchlists)
  - [Retro-Hunt](#retro-hunt)
  - [IOC Pivot](#ioc-pivot)
  - [Hosts directory](#hosts-directory)
  - [Comparing Plugin Results \& Temporal Diff](#comparing-plugin-results--temporal-diff)
    - [1. Single Plugin JSON Diff (Compare-2-Results)](#1-single-plugin-json-diff-compare-2-results)
    - [2. Temporal Diff — Same Host T1 vs T2](#2-temporal-diff--same-host-t1-vs-t2)
    - [3. Host page \& automatic diffs](#3-host-page--automatic-diffs)
  - [Plugin Result Row Annotations \& Triage Notes](#plugin-result-row-annotations--triage-notes)
    - [Key Capabilities](#key-capabilities)
  - [Secrets \& Credentials Hub](#secrets--credentials-hub)
    - [Features](#features)
  - [Forensic Behavioral Triage \& Risk Engine](#forensic-behavioral-triage--risk-engine)
    - [Behavioral Detection Capabilities](#behavioral-detection-capabilities)
    - [Triage Health \& Cumulative Risk Scoring](#triage-health--cumulative-risk-scoring)
    - [One-Click Finding Promotion](#one-click-finding-promotion)
  - [Interactive Process-Tree Visualizer](#interactive-process-tree-visualizer)
    - [Key Capabilities](#key-capabilities-1)
  - [Process 360° Dossier \& Single-Plugin Forensic Triage Ribbons](#process-360-dossier--single-plugin-forensic-triage-ribbons)
    - [Process 360° Dossier \& Progressive Plugin Coverage](#process-360-dossier--progressive-plugin-coverage)
    - [Single-Plugin Forensic Triage Ribbons](#single-plugin-forensic-triage-ribbons)
  - [Network Connection Graph \& Geo-Map Visualizer](#network-connection-graph--geo-map-visualizer)
  - [Auto-Triage Playbooks](#auto-triage-playbooks)
    - [Built-In Playbooks](#built-in-playbooks)
    - [Custom Playbooks](#custom-playbooks)
    - [Workflow Playbooks](#workflow-playbooks)
    - [Auto-Run on Upload](#auto-run-on-upload)
  - [Threat Intelligence \& IOC Extraction Hub](#threat-intelligence--ioc-extraction-hub)
    - [Automated Indicator Extraction](#automated-indicator-extraction)
    - [Multi-Source Threat Intelligence Enrichment](#multi-source-threat-intelligence-enrichment)
    - [Interactive Hub Features \& Actions](#interactive-hub-features--actions)
  - [Navigable Forensic Timeline Stream (Timesketch-like)](#navigable-forensic-timeline-stream-timesketch-like)
    - [Features](#features-1)
  - [AI Forensic Triage Narrative (Local Ollama Engine)](#ai-forensic-triage-narrative-local-ollama-engine)
    - [Strict Forensic Principles \& Safeguards](#strict-forensic-principles--safeguards)
    - [Structured Narrative Sections](#structured-narrative-sections)
    - [Interactive Controls \& Export](#interactive-controls--export)
  - [Sharing Dumps](#sharing-dumps)
  - [Bookmarks](#bookmarks)
  - [Personal API Tokens (Headless \& Automation)](#personal-api-tokens-headless--automation)
  - [Cases \& Investigation Management](#cases--investigation-management)
    - [Creating and Managing Cases](#creating-and-managing-cases)
    - [Evidence \& Artifact Collection](#evidence--artifact-collection)
    - [Findings \& MITRE ATT\&CK Mapping](#findings--mitre-attck-mapping)
    - [Cross-Dump Multi-Host Forensic Graph](#cross-dump-multi-host-forensic-graph)
    - [Collaborative Case Notes \& Real-Time Presence](#collaborative-case-notes--real-time-presence)
    - [Unified Cross-Dump Incident Timeline](#unified-cross-dump-incident-timeline)
    - [Multi-Format Case Reporting \& STIX 2.1 Bundles](#multi-format-case-reporting--stix-21-bundles)
    - [Sending a Case to TheHive or the SIEM](#sending-a-case-to-thehive-or-the-siem)
    - [Sending Extracted Files to the Sandbox](#sending-extracted-files-to-the-sandbox)
    - [Training Exercises (CTF Mode)](#training-exercises-ctf-mode)
  - [Export to MISP](#export-to-misp)
    - [Export Capabilities](#export-capabilities)
    - [Result in MISP](#result-in-misp)
  - [Deleting Dumps](#deleting-dumps)
  - [YARA](#yara)
    - [Example Workflow](#example-workflow)
    - [YARA Forensic Toolkit (Live Hunt, Artifact Scanning, MITRE Correlation \& Rule Generator)](#yara-forensic-toolkit-live-hunt-artifact-scanning-mitre-correlation--rule-generator)
  - [HEX Viewer](#hex-viewer)
  - [Interactive JSON Viewer](#interactive-json-viewer)
  - [Detection Rules Hub (`/rules-hub/`)](#detection-rules-hub-rules-hub)
  - [Version Information](#version-information)


---

## Quick Start

Get up and running with Orochi in minutes.

1. Prepare `.envs/.local/.django` with a unique `DJANGO_SECRET_KEY` (required):
   ```bash
   cp .envs/.local/.django.example .envs/.local/.django
   echo "DJANGO_SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(50))')" >> .envs/.local/.django
   ```
2. Start the stack:
   ```bash
   docker compose up -d
   ```
3. Access the interface at [https://localhost](https://localhost) and log in with `admin` / `admin` (or register via **Sign Up** if the administrator enabled `DJANGO_ACCOUNT_ALLOW_REGISTRATION=True` and confirm via **Mailpit** at `http://localhost:8025`).
4. Upload your first memory dump.
5. Run Volatility plugins (or launch an **Auto-Triage Playbook**) and view results.
6. (Optional) Group evidence in **Cases**, run **CTF** exercises, or export findings to **MISP / TheHive / SIEM / STIX 2.1**.

💡 **Tip:** Use a color label when uploading dumps — it helps distinguish results when comparing multiple memory images.

---

## Concepts

Orochi is an open-source, collaborative GUI built on **Django** for the **Volatility 3** memory forensics framework.  
It enables distributed, high-speed analysis of memory dumps and team-based investigation workflows.

### Architecture Overview

- **Django (WSGI)** – Handles regular web requests and REST APIs.
- **Django (ASGI)** – Manages real-time WebSocket notifications and updates.
- **Dask** – Distributes workload across multiple worker nodes for concurrent plugin execution.
- **Nginx** – Serves as the reverse proxy and HTTPS frontend.

Orochi combines these components to offer a scalable and responsive analysis environment.

---

## UI and Theming

Orochi provides a modern, responsive interface powered by Tailwind CSS. You can easily toggle between Light and Dark mode using the dropdown menu in the top navigation bar. The interface utilizes HTMX for seamless, dynamic updates without full page reloads, making navigating large memory dumps fast and efficient.

The interface supports **English (`EN`)** and **Italian (`IT`)**, defaulting to the browser's `Accept-Language` preference. Use the `EN` / `IT` switcher in the top-right user menu (or on the login navigation bar) to switch languages at any time; the choice is stored in the `django_language` cookie.

![language-switcher](images/137_language_switcher.png)

## Login

Access the Orochi GUI via Nginx. If you’re running Docker locally, open:

👉 [https://localhost](https://localhost)

On a fresh install sign in with the `admin` account created by the migrations (password `admin`: change it right away), then create the other users from the **Admin Page** (`/admin/`) and give each one a role group.

Self-registration is off by default. When the administrator sets `DJANGO_ACCOUNT_ALLOW_REGISTRATION=True`:

1. Go to the **Sign Up** page to create a new user.
2. Confirm your email via **Mailpit** (`http://localhost:8025`).
3. Log in with your new credentials.

![sign-in](images/001_sign_in.png)
![sign-up](images/002_sign_up.png)
![mailog](images/003_mailpit_mail.png)

> 🧩 **Troubleshooting:** If you don’t receive the confirmation email, open Mailpit directly and check the inbox.

---

## Plugins

Plugins are Volatility 3 modules that Orochi executes to extract forensic artifacts such as process lists, DLLs, and network connections.

Each user can select which plugins run automatically after uploading a dump.  
If none are selected, plugins can be executed manually later.

![plugin-selection](animations/plugins.gif)

### Granular Roles and Execution Permissions
Orochi enforces role-based execution boundaries (`Admin`, `Analyst`, `Reviewer`, and `ReadOnly`):

| Role                                                 | Can do                                                                                                                                                                                                                                                        |
| ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Admin** (superuser/staff or `Admin` group)         | Everything, including the Django Admin, Symbols, plugin install and admin API endpoints.                                                                                                                                                                      |
| **Analyst** (default for users without a role group) | Upload, edit and delete the dumps they can see, run plugins whose minimum role is Analyst, work on cases.                                                                                                                                                     |
| **Reviewer**                                         | Open the dumps shared with them, create folders and cases, add evidence, findings and annotations; no upload, edit or delete of dumps and no plugin runs unless a plugin's minimum role is Reviewer or an Admin grants an override.                           |
| **ReadOnly**                                         | Browse shared dumps and the cases they collaborate on, and view `/playbooks` and `/watchlists` in Read-Only Mode; every create, edit, delete, or run action (including YARA Rules management at `/users/<username>/rules/`) is hidden and refused (HTTP 403). |

- **Role Hierarchy**: Users assigned the **Analyst** role can execute standard analysis plugins (`PsList`, `NetScan`, `Malfind`, `Bash`, etc.). Intensive dumping plugins (such as `windows.dumpfiles.DumpFiles` and `windows.vadyarascan.VadYaraScan`) require **Admin** role or an explicit user override.
- **Permission Badges & 403 Enforcement**: In the left sidebar dump tree, plugins that your account is not authorized to execute display a locked icon (🔒). Attempting to trigger a restricted plugin or open an Admin-only page (such as Symbols upload) while signed in returns an explicit **HTTP 403 Forbidden** response rather than redirecting to login.
- **Rerun Controls**: In the plugin result view, the "Rerun" action is replaced with a locked badge if execution permissions are missing.
- **User Plugin Preferences**: **PLUGINS** in the top bar (`/users/<username>/plugins/`) opens **Manage Automatic Plugins**: for every plugin it shows the role it requires, your effective permission (`Role Allowed`, `Allowed (Explicit)`, `Denied (Explicit)` or `Role Restricted`) and the **Automatic** toggle; select rows and use **Enable** / **Disable** (**Auto Enable** / **Auto Disable** on the staff view) to change the auto-run set.
- **Per-user overrides**: Administrators set them in the Django Admin under **User plugins** with the actions *Explicitly ALLOW execution*, *Explicitly DENY execution* and *Reset execution to Role Default*.

![user-plugin-permissions](images/081_user_plugin_permissions.png)

> ⚙️ **Note:** Orochi supports both built-in and custom Volatility plugins added by administrators.

### Community Plugins Catalog (`orochi_plugins`) & Custom `.zip` Upload
Administrators can expand Orochi's Volatility 3 capabilities from the **New Plugins** tab of the **PLUGINS** page (`/users/<username>/plugins/`, shown to staff users next to **Manage Plugins**):
- **Community Plugins Catalog (`orochi_plugins`)**: Fetched via `GET /api/plugins/catalog` from the [`dadokkio/orochi_plugins`](https://github.com/dadokkio/orochi_plugins) repository and cross-referenced against locally installed plugins:
  - Each catalog entry displays separate **Description** and **Last Update** columns parsed directly from upstream `data.json` (`[YYYY-MM-DD] <description>`), both searchable via the table filter.
  - One-click **Install** (`POST /api/plugins/install`) downloads the `.zip` bundle, extracts `.py` plugin modules into `VOLATILITY_PLUGIN_PATH`, installs any bundled `requirements.txt` (via `uv pip install`) or setup scripts across Orochi and connected Dask workers, and registers all discovered `PluginInterface` subclasses for all users and compatible dumps.
  - Installed plugins display an **Installed** badge with a **Reinstall / Update** button; catalog entries that link to an upstream Git repository without a pre-packaged `.zip` display an **External Repo Only** badge.

![community-plugins-catalog](images/101_community_plugins_catalog.png)
- **Upload Custom Plugin (`.zip`)**: Upload any local `.zip` archive containing one or more Volatility 3 `.py` plugin files (and optional `requirements.txt`) directly from the **Upload Custom Plugin (.zip)** card (`POST /api/plugins/upload`) or via Django Admin (`/admin/website/plugin/add/`). Multi-plugin archives automatically register every discovered Volatility 3 plugin class.

---

## Symbols Management

Orochi features a centralized Symbols management interface accessible via the **Symbols** link in the top navigation bar (`/list_symbols`), alongside per-dump diagnostic tools.

Operating system debugging symbols and Intermediate Symbol Format (ISF) tables are essential for Volatility 3 to analyze Windows, Linux (x86_64 and ARM64/AArch64), and macOS kernels accurately.

### 1. Symbols Hub & Diagnostics (`/list_symbols`)
At the top of `/list_symbols`, Orochi displays a real-time **Symbols Diagnostics Overview** (`GET /api/symbols/diagnostics`):
- **PE Lookup Engine**: Verifies that intermediate Windows tables (`pe.json`, `pdb.json`, `kdbg.json`) and `volatility3.symbols.__path__` are intact and unshadowed.
- **Active Banners**: Total registered Linux and macOS kernel banners in Volatility's `SymbolFinder` cache.
- **Windows Profiles & Custom ISFs**: Count of local Windows PDB GUID directories and custom ISF tables under `added/`.
- **Smart Symbol Assistant for Analysts**: open it from a dump card's menu (Missing Symbols or Completed dumps). Analysts can diagnose, use the 1-click auto-resolve, **Retry Unsatisfied Plugins** once the symbols are in place (`POST /api/dumps/{index}/symbols/retry`) and **Build ISF via dwarf2json** by uploading the debug `vmlinux` of the kernel; the manual URL override and btf2json stay with administrators.

  ![Smart Symbol Assistant as an Analyst](images/113_symbol_assistant_analyst.png)
- **Dask Workers**: Number of connected Dask workers, with a **Verify & Sync Workers** button (`POST /api/symbols/sync_workers`) that distributes `ensure_symbol_environment()` and refreshes the SQLite symbol cache across all worker nodes.

### 2. All Supported Symbol Generation & Import Methods
From `/list_symbols`, per-dump action buttons, the REST API, or management commands, administrators can generate or import symbols using **8 methods**:

1. **Smart Symbol Assistant & 1-Click Auto-Resolve** (`GET /banner_symbols?index=<dump_index>` / `POST /api/dumps/{pk}/symbols/auto-resolve`):
   - Triggered from a dump card when a dump is in `Missing Symbols` status.
   - Automatically diagnoses the dump's OS, kernel banner, distribution (Ubuntu, Debian, Fedora, RHEL/CentOS, Generic Linux), and architecture (`amd64`, `arm64`, `i386`).
   - For **Windows**, repairs missing intermediate PE tables (`pe.json`, `pdb.json`, `kdbg.json`) and distributes them to workers.
   - For **Linux**, resolves the debug package of the **exact** kernel build of the banner, checking with HEAD that it exists:
     - **Debian**: `linux-image-<kernel>-dbg` at the version after `Debian` in the banner (e.g. `4.19.37-5`, `3.2.57-3+deb7u2`), from `snapshot.debian.org` (every version ever published), then the current `deb.debian.org` / `security.debian.org` pools.
     - **Ubuntu**: `linux-image[-unsigned]-<kernel>-dbgsym` at the banner version (e.g. `5.4.0-26.30`) on `ddebs.ubuntu.com` (including `linux-hwe-*` sources), then Launchpad.
     - Other distributions (Fedora, RHEL, custom kernels): upload the debug package or the ISF.
   - The **1-Click Auto-Resolve** button (or a manual URL via `POST /api/symbols/banner`) downloads the package on a Dask worker, compiles the `.json.xz` ISF via `dwarf2json`, refreshes the worker caches and then **runs your automatic plugins** on the dump.
   - **Automatic mode**: with the **`AUTO_RESOLVE_SYMBOLS`** Extra Setting enabled (Admin › Extra settings, off by default; initial value from the `AUTO_RESOLVE_SYMBOLS` env variable), the same build starts by itself right after upload when symbols are missing. Leave it off on air-gapped installations: packages are often hundreds of MB.
   - **Notifications**: every step is pushed to the users of the dump as a toast: missing or unrecognised banner, debug package found or not (with the reason), download size, extraction, ISF build, success with the number of plugins started, or the error.
2. **Upload Custom ISF Symbols** (**Upload Symbols** button -> `POST /api/symbols/upload`):
   - Upload one or more pre-built `.json` or `.json.xz` ISF files, or compressed archives (`.zip`, `.7z`, `.tar`, `.gz`, `.rar`) which are automatically unpacked into `VOLATILITY_SYMBOL_PATH/added/` and validated.
3. **Compile Symbols from Kernel Debug Packages or Windows PE Binaries** (**Packages (.deb/.rpm/.exe)** button -> `POST /api/symbols/upload_packages`):
   - **Linux Debug Packages (`.deb`, `.ddeb`, `.rpm`)**: Extracts `vmlinux` and/or `System.map` from the package and compiles a compressed `added_<kernel>.json.xz` ISF table via `dwarf2json`.
   - **Windows Kernel Executables (`ntoskrnl.exe`, `ntkrnlmp.exe`, `.exe`)**: Parses the PE `DIRECTORY_ENTRY_DEBUG` CodeView header to extract the PDB GUID/Age and filename, downloads the matching `.pdb` from Microsoft's Symbol Server via `PdbRetreiver`, converts it to an ISF JSON profile (`<GUID>.json`) via `PdbReader`, and registers it in `added/`.
   - **Multi-File `vmlinux` + `System.map` Upload**: Selecting both a `vmlinux*` binary and a `System.map*` file in the Packages uploader passes `--elf <vmlinux>` and `--system-map <System.map>` together to `dwarf2json`.
4. **Build Linux / ARM64 ISF directly from `vmlinux` + `System.map` (`dwarf2json`)**:
   - **Web UI**: Click **Build DWARF ISF (vmlinux)** in `/list_symbols` to upload an unstripped `vmlinux` ELF binary, an optional `System.map`, and an optional custom output filename (`added_<name>.json.xz`).
   - **REST API**: `POST /api/symbols/dwarf_generate` (supports either multipart file upload `elf` + `system_map` or JSON paths inside allowed upload directories).
   - **CLI Management Command**:
     ```bash
     python manage.py run_dwarf --elf /path/to/vmlinux --system-map /path/to/System.map --output-name custom_arm64.json.xz [--dump-pk 12] [--async]
     ```
5. **Build Linux ISF from BTF Metadata (`btf2json`)**:
   - Ideal for modern Linux kernels compiled with `CONFIG_DEBUG_INFO_BTF=y` where heavy `-dbgsym`/`-debuginfo` packages are unavailable: pass `/sys/kernel/btf/vmlinux` (or a stripped `vmlinux`), `System.map`, and the Linux kernel banner to Valentin Obst's [`btf2json`](https://github.com/vobst/btf2json).
   - **Web UI**: Click **Build BTF ISF (btf2json)** in `/list_symbols`, or expand **Build ISF via btf2json** directly inside a Linux dump's **Smart Symbol Assistant** modal (where the dump's kernel banner is automatically pre-filled).
   - **REST API**: `POST /api/symbols/btf_generate` (Admin only; accepts multipart file upload `btf` + `system_map` + `banner` + optional `dump_index`/`output_name`, or JSON paths inside allowed upload directories).
   - **CLI Management Command**:
     ```bash
     python manage.py run_btf --btf /path/to/vmlinux.btf --system-map /path/to/System.map --banner "Linux version 6.8.0-45-generic ..." --output-name custom_btf.json.xz [--dump-pk 12] [--async]
     ```
6. **Download from Remote ISF Server** (**ISF Server** button -> `POST /api/symbols/isf_download`):
   - Provide the HTTPS URL of a remote ISF `banners.json` manifest to bulk-download and index all listed `linux`, `mac`, and `windows` symbol tables into a domain-namespaced folder under `VOLATILITY_SYMBOL_PATH`.
7. **Per-Dump Reload Symbols** (`GET /api/dumps/{index}/reload_symbols`):
   - Re-runs `banners.Banners` (if needed), re-checks `check_runnable()` against the updated symbol cache, and transitions the dump from `Missing Symbols` to `Completed` once a matching kernel banner is found.
8. **Official Symbol Repository Synchronization** (`python manage.py symbols_sync [--wait]`):
   - Background task (`sync_volatility_symbols`) that checks remote `MD5SUMS`, downloads updated official symbol zip bundles (`windows.zip`, `linux.zip`, `mac.zip`), repairs intermediate PE tables, and broadcasts a cache refresh across all Dask workers.

![Symbols Management Hub](images/073_symbols_hub.png)
![Build Linux/ARM ISF via dwarf2json Modal](images/098_dwarf_isf_modal.png)
![Build Linux ISF via btf2json Modal](images/100_btf_isf_modal.png)

---

## Upload Dump & Folder Organization

To upload a memory dump:

1. Click the **➕** button near **DUMPS**.
2. Pick the **Source** — the two are exclusive, only the selected one is submitted:
   - **Upload file**: drag & drop or choose the image from your computer.
   - **From server folder**: choose a file already copied into the host folder `./uploads` (mounted at `LOCAL_UPLOAD_PATH=/uploads`; set `LOCAL_UPLOAD_HOST_PATH` to use another folder). Nothing is uploaded from the browser and the file is moved into the dump folder.
3. Set the name and select the target operating system.
4. (Optional) Assign a **Folder** and a distinct **color label** to organize and differentiate multiple dumps.
5. Wait for the upload to complete, then click **Create Index**.

![home-page](animations/upload.gif)

### Folder Organization & Autocomplete

The left sidebar has two tabs: **Workbench** (dumps and the plugins you can run on the selected ones) and **Cases**. The last tab used is remembered in your browser; a case page opens on Cases, and **Cases** in the top bar switches to it. In the top bar each entry keeps one colour (Cases purple, Plugins green, Symbols amber, CTF fuchsia, Playbooks indigo, Rules rose, Watchlists cyan), shown on hover and on the page you are on. The entries are shown in the bar on windows at least 1440 px wide; on narrower windows they move to the menu (☰) that opens below the bar. ReadOnly users only get **Cases** there, from 1440 px, and open the other pages they may view by URL (`/playbooks`, `/watchlists`, `/ctf/challenges`); the `Ctrl+K` `>` commands also include *Go to Playbooks* and *Go to CTF Challenges*. **Retro-Hunt** (crosshairs) and **Hosts** (server) follow Watchlists in the bar as icons, with their label from 1680 px; they are also in the ☰ menu, in `Ctrl+K` `>` *Go to Hosts* / *Go to Retro-Hunt*, on the **Retro-Hunt** button of Watchlists and on the back arrow of a host page.

Orochi allows you to organize multiple memory dumps into collapsible folders in the sidebar:

- **Smart Autocomplete**: Clicking or focusing the **Folder** input presents a list of all existing folders, each showing a folder icon and the number of existing dumps inside it.
- **On-the-Fly Folder Creation**: Typing a name that does not yet exist shows an interactive **Create folder "<name>"** action in the dropdown. Clicking it immediately registers the folder in the database.
- **Pre-Creation Safety Net**: Even if you submit the form without clicking the dropdown suggestion, Orochi automatically verifies and creates the new folder before saving the dump.

### Evidence Integrity
- **Where:** **Verify Integrity** in the dump's menu (the ⋮ button that appears when you hover a dump in the sidebar).
- **Available when:** the dump is *Completed* or *Missing Symbols*. The kept original is checked too for dumps uploaded with `KEEP_ORIGINAL_UPLOAD` on (Admin › Extra settings, on by default); dumps uploaded before 2.8.2 have no received hash, so only the memory image is re-hashed.

![Verify Integrity in the dump menu](images/117_dump_verify_integrity.png)

When a dump is uploaded, Orochi hashes the file exactly as received (before extraction) and, after extraction, the memory image; an uploaded archive is also kept as received in the dump folder. **Verify Integrity** re-hashes the image and the kept original in the background and notifies you of the outcome; a mismatch is notified to everyone who can see the dump.

Orochi also re-verifies the image before plugin analysis, AI narrative generation, external file analysis, and evidence-bearing exports or downloads. Missing reference hashes, unreadable files, or mismatches fail closed: analysis is blocked, exports are not produced, and the failed check is recorded and reported. A successful check is reused for up to 60 minutes (`INTEGRITY_REUSE_MINUTES`) while the files are unchanged, and the reuse is recorded too; **Verify Integrity** always hashes the files. Every check records its actor (the user or `system`) and time, is available from `GET /api/dumps/{index}/integrity`, and is included in the case bundle's custody log.

### TLP & PAP marking

Cases and dumps carry a **TLP 2.0** (`clear`, `green`, `amber`, `amber+strict`, `red`) and a **PAP** (`clear`, `green`, `amber`, `red`) marking, shown as a badge on the case and on the dump information panel and set in the case and dump edit forms (new ones get the instance default, usually *green*). A case is marked with the most restrictive level among itself and its dumps. Exports carry the marking: STIX bundles (TLP marking definitions), MISP events (`tlp:` / `PAP:` tags), TheHive cases, SIEM events, the Markdown and PDF reports (banner) and the case bundle. Markings blocked by the administrator (by default `red` and `amber+strict`) cannot leave Orochi: sending such a case or dump to MISP, TheHive, Cortex, a sandbox, a SIEM or a remote LLM is refused and recorded in the audit trail. Downloads by analysts are marked, never blocked.

### Dump Lifecycle & Available Actions

Every step pushes a toast to the users who can see the dump (WebSocket), including why symbols are missing and the progress of an automatic symbol build.

```mermaid
stateDiagram-v2
    [*] --> Processing: upload / Create Index
    Processing --> Unzipping: archive (.zip / .7z)
    Unzipping --> Processing: extracted, hashed
    Unzipping --> Error: extraction failed
    Processing --> MissingSymbols: banner without symbols (Linux/Mac)\nor no kernel profile (Windows)
    Processing --> Completed: automatic plugins finished
    Processing --> Error: ingestion failed / killed
    MissingSymbols --> Processing: ISF built (auto-resolve, Smart Symbol Assistant)\nautomatic plugins start
    MissingSymbols --> Completed: Reload Symbols / uploaded ISF\n(plugins enabled, run them manually)
    Error --> Processing: Retry Processing
    Completed --> Processing: Restart Auto Plugin
    Processing --> Deleted: Delete
    Completed --> Deleted: Delete
    Error --> Deleted: Delete
    MissingSymbols --> Deleted: Delete
    Deleted --> Completed: Restore (previous status)
    Deleted --> [*]: Delete permanently / retention expired
    MissingSymbols: Missing Symbols
```

| State                     | Meaning                                                        | Card actions (besides Info, Edit, Delete)                                                                                                                                               |
| ------------------------- | -------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Processing** (`1`)      | Uploaded, banner/symbol check done, automatic plugins running. | Analysis hubs (Narrative, Secrets, Triage, Playbooks, IOC, Process Tree, Network), Hex View, Download. Selectable in the sidebar.                                                       |
| **Unzipping** (`2`)       | Archive being extracted.                                       | Download hidden (the file is being moved); not selectable.                                                                                                                              |
| **Completed** (`3`)       | All automatic plugins ended.                                   | Analysis hubs, Hex View, **Restart Auto Plugin** (when you have automatic plugins), **Smart Symbol Assistant** (diagnosis, retry of plugins unsatisfied for missing symbols), Download. |
| **Error** (`5`)           | Extraction or ingestion failed, or the job was killed.         | **View Error**, **Retry Processing**, Download; not selectable.                                                                                                                         |
| **Missing Symbols** (`6`) | No symbols for the kernel: all plugins disabled.               | **Smart Symbol Assistant**, **Reload Symbols**, Hex View, Download; not selectable.                                                                                                     |
| **Deleted** (`4`)         | In the recycle bin: hidden everywhere, files and results kept. | Only in the **Recycle Bin** dialog: **Restore**, **Delete permanently**.                                                                                                                |

#### Recycle Bin

**Delete** on a dump card moves the dump to the recycle bin (trash icon next to *New Folder* in the sidebar). The dump disappears from the sidebar, searches, cases and the API, but its files and results stay on disk for `DUMP_RETENTION_DAYS` days (7 by default, Admin › Extra settings); then it is deleted permanently. From the Recycle Bin dialog you can **Restore** a dump, which comes back with the status it had (or reached, if it was still processing when deleted), or **Delete permanently** at once. Only Analysts and Admins who can see the dump can delete, restore or purge it. A new dump cannot reuse the name of one of your dumps in the recycle bin: restore or purge it first. With `DUMP_RETENTION_DAYS = 0` there is no recycle bin and Delete is immediate and permanent; the API also accepts `DELETE /api/dumps/<index>?permanent=true`.

![Recycle Bin dialog](images/105_recycle_bin.png)

The `banners.Banners` plugin is run during upload only for Linux and Mac dumps: Volatility looks for `Linux version` / `Darwin Kernel Version` strings, so on Windows (whose kernel is identified by its PDB) it only finds Linux kernels of guests or WSL2 in memory.

### Supported Formats

- Raw (`.raw`, `.mem`) and zipped (`.zip`) dumps
- Password-protected ZIP archives
- VMware snapshots (`.vmem` + `.vmss`) in a single ZIP

Large memory dumps are best copied into the host folder `./uploads` and selected with **From server folder** (or `local_folder` in the API). `python manage.py import_local --filepath <file under MEDIA_ROOT>` imports a file already in the media volume.

![upload-dump-swagger](images/061_upload_local_dump_manage.png)

After upload, press the **ℹ️** icon near the dump name to view details such as SHA-256 hash values, file size, and storage path.

![dump-info](animations/dump_info.gif)

---

## Executing Plugins

After selecting one or more dumps, the list of available Volatility plugins is displayed.

You can:

- ✅ View results for auto-executed plugins.
- ▶️ Run a plugin manually by clicking on it.
- 🔁 Re-run a plugin with custom parameters (e.g., `--dump`, `--pid`, or `--strings`).

WebSocket notifications provide real-time updates on plugin execution status.

![plugin-main](animations/main.gif)
![plugin-pstree](animations/pstree.gif)

If a plugin encounters an error, a red error log badge appears with one-click access to the full Volatility traceback.

![plugin-error](images/020_error_log.png)

### MaxMind GeoIP & ASN Resolution
When viewing results from network forensic plugins (such as `windows.netscan.NetScan`, `windows.netstat.NetStat`, and `linux.sockstat.Sockstat`), external IP address columns (`ForeignAddr`, `Destination Addr`) display an interactive map pin button:

```html
<a class="... maxmind-info" data-ip="..."><i class="fa-solid fa-map-location"></i></a>
```

Clicking the button queries Orochi's integrated MaxMind GeoLite2 engine to display the registered Autonomous System Number (ASN), ISP organization, city, country, and geographical coordinates in a popup modal.

> 📖 **Configuration:** To configure or update GeoIP databases, see the [Services and MaxMind Configuration Guide](Services-and-MaxMind-Guide.md).

---

## Activity Drawer and Task Management

Orochi features a unified **Activity Drawer** accessible from the top navigation bar, combining real-time background task monitoring with notification history.

The top navigation bar displays a live indicator:
- **Running Task Counter**: Live count of active jobs across the cluster.
- **Queued Badge**: Indicates pending jobs awaiting worker availability.
- **Animated Spinner**: Visually highlights active forensic tasks in progress.

Clicking the **Activity** button (at the right end of the top bar; below 640 px and between 1440 and 1535 px wide it shows only its icon and counters) opens the 38rem **Activity Center** slide-out drawer with two tabs:

### 1. Worker & Dask Tasks Tab

- **Live Dask Task Feed**: Tracks all operations running on Dask workers:
  - Archive extraction (`unzip`)
  - Dump ingestion & hash computation (`manage_upload`)
  - Volatility plugin analysis (`run_plugin`)
  - Maintenance & caching tasks (`TaskLog`)
- **Task Details Inspection**: Click the info icon (`ℹ️`) on any active task to inspect execution runtime duration, assigned worker node, dump OS/index metadata, plugin parameters, and live logs in a formatted inspection modal.
- **Kill / Cancel Task**: Users can safely cancel their own running tasks (and superusers can cancel any task) by clicking the cancel icon (`🚫`). The database status becomes cancelled at once and a queued plugin does not start. A plugin that is already computing stops at its next progress step; if it reports none, it runs to the end and its rows are discarded.
- **Prioritize Queued Plugins**: A queued plugin task is shown with a clock badge. Click its upward-arrow action to move it ahead in the Dask queue; this does not interrupt tasks that are already running. Between plugins of equal priority the users take turns, and an administrator can limit how many plugins each user runs at once: a plugin over the limit stays queued even if a worker is free.
- **Connected Workers**: View worker hostnames, CPU thread capacity, memory utilization, and busy/idle states.
- **Task History & Rerun**: Review recent background operations and click **Retry** to re-submit supported failed or completed tasks. Active tasks cannot be submitted again.

### 2. History Log Tab

- A persistent real-time event feed powered by WebSockets.
- Logs dump creations, plugin finishes, error notifications, and system events.
- Unread notification badges automatically dismiss when opening the drawer.

![Unified Activity Drawer & Task Management](images/097_activity_drawer.png)

---

## Searching and Exporting Data

Orochi provides a modernized DataTables interface wrapped in a clean, elevated card container for analyzing extracted forensic artifacts.

![result-search](animations/search.gif)

### Full-Text & Column Filtering
- **Global Search**: Instant full-text search across all extracted columns with modern focus-ring inputs and live filtering.
- **Column Footers**: Dedicated per-column filter inputs (`Filter <column>...`) in the table footer allow surgical filtering by specific attributes (e.g. PID, Process Name, IP Address).

### Run History (previous results)
- **Where:** the **History** button in the toolbar of a plugin result, next to the CSV / Excel / JSON / XML exports.
- **Available when:** one or more dumps and a plugin are selected in the workbench. Runs are recorded from version 2.8.2: rows stored before it appear as a single run with reason *before history*.

![History button in the plugin result toolbar](images/119_result_history_button.png)

Every execution of a plugin on a dump is recorded: who started it, when it started and ended, the Volatility and plugin versions, the symbol tables used (with their SHA-256), the parameters, the number of rows and the SHA-256 of those rows. When a plugin runs again (re-run, restart, playbook, retry) the rows it replaces are first archived as a compressed snapshot.

The History dialog lists the runs of the plugin on each selected dump, newest first; the run marked *current* holds the rows shown in the table:
- **Download** (archived runs only) gets the rows of that run as gzipped JSON lines, one row per line; the `X-Rows-SHA256` response header and the Rows column give the hash to check them against.
- **Visual Run Diff (`/result_run/diff/<run_a>/<run_b>`)**: compare any two recorded runs of the same plugin side by side using `jsondiffpatch` to highlight added, removed, or modified rows between executions.
- The **bin** icon deletes the archive of a run you no longer need (not available to ReadOnly users); the run record stays, marked *deleted by*.

API: `GET /api/dumps/{index}/plugin/{name}/runs`, `GET|DELETE .../runs/{n}/snapshot`.

![Run History of a plugin, with archived rows to download](images/115_result_run_history.png)

### Multi-Format Data Export
Export the **whole plugin result** from the toolbar: the server writes every stored row (not only the page shown), restricted to the table's current search text. CSV, JSON and XML are streamed while they are written, so the download starts at once even on large results; Excel files are built first and then sent. The file is named after the dump and plugin (`<dump>_<plugin>.<ext>`). Cells that a spreadsheet would run as a formula (`=`, `+`, `-`, `@` at the start, from attacker-controlled memory) are prefixed with `'` in CSV.
- **CSV**: Download clean comma-separated values for custom scripting.
- **Excel**: Export formatted spreadsheets for stakeholder reporting.
- **JSON**: Export complete JSON structures for ingestion into external threat intelligence tools.
- **XML**: Export structured XML documents.

### Unmistakable Dump Selection Recognition
When analyzing multiple memory dumps side by side, Orochi makes active selections unmistakable:
- **Color Accent Border**: Active dumps display a bold 4px left border dynamically colored with the dump's assigned color (`var(--dump-color)`).
- **Soft Tinted Row**: Selected dumps feature a subtle background tint in both light and dark modes.
- **Bold Titles & Checkmarks**: High-contrast typography and clear checkbox indicators show at a glance which memory images are included in the current analysis view.


> 🔍 **Tip:** Use this to correlate artifacts across different memory captures.

---

## Cross-Dump Global Search

In addition to filtering within individual plugin tables, Orochi provides a high-performance **Cross-Dump Global Search** powered by PostgreSQL full-text search.

The global search input is prominently located in the top navigation bar and accessible across all views.

Key capabilities:
- **Simultaneous Multi-Dump Querying**: Search across all memory dumps you have access to with a single query, matching process names, command lines, IP addresses, hashes, or arbitrary memory strings.
- **Ranked Match Results**: Results are returned grouped by dump and plugin, highlighted by relevance ranking.
- **Result tabs**: **All Data**, **Cases**, **Dumps** and **Plugin Results**, each with its match count; **Inspect** opens the hit in its dump and plugin.
- **Direct Investigation Linkage**: tick the result checkboxes (or **Select All Results**) and use **Add to Case** in the selection bar to attach them as evidence to an existing case or a new one.
- **Quick Search & `>` Command Palette (`Ctrl+K` / `Cmd+K` / `/`)**: press `Ctrl+K` (macOS `Cmd+K`) or `/` from anywhere to open the search modal. Type `>` followed by a keyword to switch to **Command Palette** mode for instant navigation (*Go to Workbench*, *Go to Cases*, *Go to Playbooks*, *Go to Hosts*, *Go to Retro-Hunt*, *Go to Bookmarks*, *Manage API Tokens*, *Go to CTF Challenges*, *Go to Operations Dashboard* / *Audit Trail Explorer* for staff, *Toggle Dark Mode*, *Toggle Sidebar*).
- **DataTables Keyboard Shortcuts**: when viewing a plugin results table (outside text inputs), use `j` / `k` to step down/up through visible rows, `d` to open the **Process 360° Dossier** for the focused row, `a` to open **Row Annotations**, and `p` to **Add to Case / Promote**.

![global-search](images/071_global_search.png)

---

## Watchlists

**Watchlists** (`/watchlists`, in the top bar) run a saved check on the rows of every plugin that completes on a dump you can see, and notify you of new matches:

- **Text**: a query in web-search syntax (`powershell -enc`, `"Invoke-Mimikatz"`, `cmd OR wscript`). A single word with no operators also matches as a substring, like the global search: `powershell` finds `powershell.exe`. In the global search, **Save as watchlist** creates one from the current query.
- **YARA**: inline rules, one of your (or the public) custom rules, else your default ruleset; the rules are compiled when you save.

Optional filters restrict a watchlist to one operating system or to specific plugins, and **Enabled** / **Notify** toggles control live matching and alerts. Each match is stored once (dump, plugin, a preview of the row and, for YARA, the matching rules) and you get one notification per watchlist and plugin result. The **Hits** count and the hits panel only list matches on dumps you can still see: if a dump is no longer shared with you, its hits are hidden. The history button (`Run on existing dumps`) runs a watchlist on the existing results of your dumps. ReadOnly users can open `/watchlists` directly in read-only mode (the top-bar link is hidden) but cannot create, edit, delete, or retro-run watchlists.

![Watchlists management table, hits panel, and creation form](images/126_watchlists.png)

---

## Retro-Hunt

**Retro-Hunt** (`/hunt/`, the crosshairs icon of the navigation bar, the ☰ menu, the command palette and the Watchlists header) searches **every row** of every plugin result on the dumps you can see with one query:

- **Text**: the same web-search syntax as watchlists and the global search.
- **YARA**: inline rules, compiled before the hunt starts.
- **Sigma**: one Sigma rule, matched row by row like a hunting rule (the `logsource.plugin` restricts the plugins unless you set a plugin filter). A `|re` value must compile, be at most 512 characters and not nest unbounded quantifiers (`(a+)+`); each match has a time limit, and a pattern that keeps hitting it stops matching.

You can narrow a hunt to one host or one case, and to plugins whose name ends with a filter (e.g. `pslist.PsList`). Hunts run in the background: the detail page shows dumps scanned, rows read and hits so far, refreshes every 2 seconds and has **Cancel**. All hits are stored up to 10,000. When the cap is reached the run is marked *cap reached* instead of stopping silently. From the hits you can **promote** selected rows to a case as evidence, **save the query as a watchlist** (text and YARA) or **create a hunting rule** (Sigma; a rule created by an analyst starts disabled, an administrator enables it). You get a notification when the hunt ends.

![Retro-Hunt console with the query form and the list of hunts](images/129_retro_hunt_console.png)

![Retro-Hunt detail with progress, promotion to a case and the hits](images/130_retro_hunt_detail.png)

## IOC Pivot

The sighting badge of an indicator in the IOC Hub opens its **pivot** page (`/ioc/<type>/pivot?value=<indicator>`): every dump you can see where the indicator was extracted, with host, case and enrichment verdict, newest first. **Watch this IOC** creates a text watchlist named `IOC <value>`, so new plugin results that contain it notify you.

## Hosts directory

**Hosts** (`/hosts/`, the server icon of the navigation bar, the ☰ menu, the command palette and the back arrow of a host page) lists every host with at least one dump you can see. For each host it shows the criticality, tags, number of visible dumps, the highest risk score, the latest dump with its risk, and the last automatic diff. Counts and risk only use dumps you can see. You can filter by name, criticality and tag (click a tag to filter by it). High-criticality hosts come first, then higher risk. Admins, and users who authored every dump of a host, can delete it: its dumps are kept without a host, and its diffs and host-scoped suppression rules are removed.

**Criticality matters**: when a dump of a host with criticality *High* gets new triage findings, the notification is flagged `[PRIORITY]` and Medium findings are reported too (for other hosts only High and Critical are).

![Hosts directory with criticality, tags, visible dumps, max risk and last diff](images/128_hosts_directory.png)

---

## Comparing Plugin Results & Temporal Diff

### 1. Single Plugin JSON Diff (Compare-2-Results)
When two dumps are selected, choose a common plugin to compare their results side by side.  
Colors help identify results per dump, and a JSON diff highlights differences. The diff runs in your browser, so it shows at most 1,000 rows per dump at a time: on larger results a notice gives the rows shown for each dump and **Previous** / **Next** links move through the pages (`?page=N`).

![result-compare](animations/diff.gif)

### 2. Temporal Diff — Same Host T1 vs T2
For timeline and delta analysis of the same machine captured at two points in time (or any two selected captures):

- **Baseline Ordering**: Orochi orders the dumps by **upload date** into **T1** (uploaded first) and **T2**, and shows the time between the uploads (e.g. `Δ upload: 2h 15m`); the acquisition time is not stored, so upload them in capture order or click **Swap T1 / T2** to invert the perspective.
- **Processes Delta**:
  - **`+ NEW in T2`**: Processes spawned after baseline capture T1 (highlighted in emerald green).
  - **`- Terminated`**: Processes that were running in T1 but terminated before T2 (highlighted in rose).
  - **`Persisted`**: Long-running background processes active across both captures.
- **Injected Memory Regions (Malfind)**:
  - Surfaces code injection, shellcode, and hollowed binaries discovered in T2 that were absent in T1.
  - Automatically flags PE (`MZ`) and ELF executables hidden in dynamic memory.
- **Network Connections Delta**:
  - Highlights new outbound and inbound sockets active in T2.
  - One-click MaxMind GeoIP integration for foreign IP addresses.
- **All Plugins Diff (Compare-2-Results Integration)**:
  - Lists all common plugins executed across both captures, indicating whether deltas were detected, with direct access to full side-by-side JSON diffs.

### 3. Host page & automatic diffs
Every host has a page (`/host/<id>/`, opened via `/host/by-name?name=<host>` when clicking the host name in the sidebar): it requires at least one visible dump (returning `404` otherwise) and shows its dumps you can see, newest first, with risk score, High/Critical triage findings and malicious IOCs, a Plotly chart of the risk score over time, and the list of changes between consecutive dumps. Admins, and non-ReadOnly users who can see every dump of the host, can set the host **criticality** and **tags** and run **Compute missing diffs** there; with only some of its dumps visible (or as ReadOnly) the page is read-only. The risk chart appears once at least two dumps are visible.

When a dump of a host completes, Orochi compares it with the previous completed dump of the same host and stores the result; if there are new processes, injected regions or connections, the users who can see **both** dumps get an in-app notification with the number of new processes, injected regions and connections; open the host from **Hosts** (`/hosts/`). **Compute missing diffs** (or `manage.py backfill_host_diffs`) fills in the diffs of dumps uploaded before this feature. **Full diff** opens the Temporal Diff of a pair, and the **Compare ... with ... Diff** bar diffs any two dumps of the host.

![Host detail page with risk trend chart, automatic consecutive dump diffs, and visible dumps table](images/127_host_detail_diffs.png)

You can launch Temporal Diff directly by clicking the **Temporal Diff** button in the analysis toolbar whenever two dumps are active, or via the notification banner when checking two dumps in the workbench.

![temporal-diff](images/072_temporal_diff.png)

---

## Plugin Result Row Annotations & Triage Notes

In complex investigations, multiple analysts often inspect the same forensic output concurrently. Orochi features **Row-Level Annotations & Collaborative Triage Notes**, allowing investigators to record findings, false positive classifications, and forensic hypotheses directly on individual plugin result rows.

### Key Capabilities
- **Multi-User Threaded Notes**: Click on any row within a plugin result table to view its historical investigation thread and post timestamped comments attributed to your analyst profile. Through the API a comment can answer another one (`parent_id` in `POST /api/dumps/values/{id}/annotations`); the list returns each annotation with its nested `replies`.
- **Triage Status Badges**: Assign standardized triage classifications to individual rows:
  - `Under Review` (Cyan): Initial triage stage under active analysis.
  - `Suspicious` (Amber): Anomalous indicator requiring cross-dump verification.
  - `Verified Threat` (Rose): Confirmed malicious activity or attacker artifact.
  - `Benign / False Positive` (Emerald): Legitimate system behavior dismissed from active investigation.
- **Inline Table Indicators**: Rows with notes or triage statuses display high-contrast status pills directly within the results table, ensuring team members immediately see what has already been triaged.
- **Direct Case Finding Escalation**: Any annotated row can be promoted into an active investigation case as a formal **Finding** with a single click.

![row-annotations](images/076_row_annotations.png)

**Threads**: each annotation has a **Reply** link; replies are listed under it (they do not change the row's triage status) and can be deleted by their author or an administrator.

**Re-runs keep annotations**: re-running a plugin replaces its rows (the old ones are archived in **Run History**). The annotations and their replies are carried over to the identical row of the new run: same content, compared by SHA-256 of the canonical row. An annotation whose row does not come back is kept as **orphaned**, together with a copy of the original row, in the plugin's **Run History** under *Annotations without a current row*. The **Rerun Plugin with Parameters** dialog warns how many annotations are on the current rows.

![Annotation thread with replies](images/109_annotation_thread.png)

---

## Secrets & Credentials Hub

Hardcoded secrets, API tokens, and credentials left in process memory represent high-value lateral movement artifacts. Orochi provides an integrated **Secrets & Credentials Hub** that rapidly extracts and aggregates sensitive material across memory captures using multi-threaded YARA-X pattern analysis.

### Features
- **Curated High-Entropy Detection**: Scans memory structures for AWS access keys, Azure tokens, GCP service accounts, SSH/RSA private keys (`PEM`), JWT authentication tokens, Slack webhooks, and database connection strings (`Postgres`, `MySQL`, `MongoDB`).
- **Category Filtering & Redaction**: Filter hits seamlessly by category pills (e.g. *AWS Credentials*, *Private Key PEM*, *JWT Tokens*, *API Keys*, *Database URIs*). Sensitive credential characters are masked by default to protect live operational secrets during presentations or collaborative reviews.
- **Process & Virtual Offset Attribution**: Matched secrets are correlated with originating virtual offsets and process identifiers (e.g. PID `4096` - `cmd.exe`), bridging memory extraction with process provenance.
- **One-Click Case Promotion**: Click **Add to Case** on any detected credential to escalate it into an incident case finding with pre-populated evidence metadata.

![secrets-hub](images/077_secrets_hub.png)

---

## Forensic Behavioral Triage & Risk Engine

To accelerate triage without requiring analysts to manually review thousands of benign rows, Orochi incorporates a **Forensic Behavioral Triage & Risk Engine**. The engine evaluates declarative, structured detection rules across Volatility plugin outputs (`pslist`, `pstree`, `psscan`, `malfind`, `netscan`, `cmdline`, `privileges`).

### Behavioral Detection Capabilities
- **Process Tree Anomalies**: Flags suspicious process parentage, such as critical system processes (`svchost.exe`, `lsass.exe`, `csrss.exe`) spawned outside session 0 service hierarchies or launched from interactive shells (`cmd.exe`, `powershell.exe`).
- **Direct Kernel Object Manipulation (DKOM)**: Flags live processes found by the pool scan (`psscan`) but missing from the active process list (`pslist`). Exited processes and processes created before the current boot (leftovers of a previous session still in RAM) are not reported.
- **Memory Code Injection (Malfind)**: Rates each `malfind` region by its evidence: Critical when it starts with a PE (`MZ`) or ELF header, High for writable and executable (RWX) memory, Medium for other executable regions (often heaps or shared sections).
- **Living-off-the-Land & Command Line LOLBins**: Flags encoded or hidden PowerShell execution switches (`-enc`, `-w hidden`, base64 command lines) and unauthorized privilege escalations (`SeDebugPrivilege`).

### Triage Health & Cumulative Risk Scoring
- **Dynamic Risk Gauge (0 - 100)**: Sum of the finding scores, capped by the worst finding so the level never exceeds the strongest evidence:
  - `Clean` (0): No behavioral anomalies detected.
  - `Low` (1 - 24): Minor heuristic notices.
  - `Medium` (25 - 49): Suspicious artifacts observed.
  - `High` (50 - 74): Probable malicious execution or tampering.
  - `Critical` (75 - 100): At least one Critical finding (e.g. injected PE image, unlinked process).
- **MITRE ATT&CK Correlation**: Automatically aggregates and displays all detected ATT&CK techniques (e.g. `T1036.005`, `T1055`, `T1059.001`, `T1014`, `T1071`).
- **Triage Dispositions & Suppression Rules**: Analysts (non-ReadOnly) can mark any finding as **False Positive (`FP`)**, **Accepted**, **Escalated**, or **Re-open** directly from the Triage Dashboard (or via `PATCH /api/dumps/{index}/triage/{finding_id}/disposition`). Clicking **Suppress** creates a scoped suppression rule that suppresses matching findings on every dump of its scope and recalculates `risk_score` excluding them: the dump's **host** when it has one, otherwise its **case** when it is linked to exactly one case you can work on, otherwise (administrators only) **global**; with no allowed scope the button is not shown. **Global rules are reserved to administrators.** New rules expire after 90 days by default, and an identical active rule is reused instead of creating a duplicate. The new rule is applied in the background to the other dumps of its scope right away, without waiting for their next triage evaluation. Triage re-evaluation runs asynchronously in the background with an in-progress banner.
- **Bulk actions & case loop**: tick the findings to act on (**Select visible** ticks every card left by the search and severity filters, or clears them), choose *Mark false positive*, *Accept risk*, *Escalate*, *Reopen* or *Add to case…* (with the case) and an optional note, then **Apply to selected**: the risk score is recalculated once. With *Mark false positive* you can also create a suppression rule for each finding: *Suppress on this host* (dumps with a host), *Suppress in the selected case* (the case must be linked to the dump, by evidence or folder; the rule then covers the case's other dumps) or *Suppress everywhere*. A finding added to a case (here or with **Add to Case**) is linked to the case finding, shown with an **In case X** badge that opens the case, and marked *Escalated*; a finding already in a case is skipped. Findings keep their identity (a fingerprint of rule, entity and row) across re-evaluations, so dispositions and case links survive re-runs of triage.

  ![Triage dashboard with two findings selected for a bulk action](images/132_triage_bulk_actions.png)

- **Suppression rules page** (`/triage/suppressions`, the **Suppression rules** link of the triage bulk bar): every rule you can see (global rules, rules on hosts and cases you can see, and those you created; administrators see all), filtered by state (*Active*, *Expired*, *Revoked*, *All*) and scope, with the number of findings each one suppresses. On the rules you manage (administrators: all; others: the host and case rules they created) you can **Revoke** (the findings it suppressed go back to open, or to another rule that still matches), **Reactivate** and change the **expiry** (blank = never). Every change re-evaluates the dumps the rule covers in the background; findings of expired rules are reopened by the daily retention job.

  ![Suppression rules page with a revoked global rule, an active host rule and an active case rule](images/134_triage_suppression_rules.png)

![triage-risk-dashboard](images/078_triage_risk_dashboard.png)

### One-Click Finding Promotion
Every behavioral finding and extracted secret features a **💼 Add to Case** action button. Clicking this button opens the **Promote to Case Finding** dialog, allowing investigators to:
- Select an existing active investigation case or create a new case on the fly.
- Pre-populate severity classification, MITRE ATT&CK technique IDs, and structured forensic evidence snippets.
- Tag and document the finding for immediate inclusion in the incident timeline and audit reports.

![promote-to-finding](images/079_promote_to_finding.png)

---

## Interactive Process-Tree Visualizer

Understanding process execution ancestry and lineage anomalies is fundamental to memory forensics. Orochi introduces an **Interactive Process-Tree Visualizer** accessible from the dump card menu, behavioral triage view, and the dedicated **Process Tree** analysis tab.

### Key Capabilities
- **Multi-Parent Hierarchical Graph**: Reconstructs complete parent-child hierarchies from `windows.pstree.PsTree` or `linux.pstree.PsTree` outputs and cross-checks them against `pslist` to surface unlinked or orphan processes.
- **Infection Chain Tracing**: Clicking **Trace Attack Chain** on any suspicious process instantly traces the lineage upwards to its root ancestor and highlights all descendant children with animated attack path indicators.
- **Enriched Node Telemetry**: Each process node displays PID, PPID, executable image name, command-line arguments, create timestamp, thread/handle counts, and color-coded risk flags.
- **Slide-Over Process Inspector**: Clicking any process node opens a detailed side drawer containing full command lines, binary image paths, associated behavioral triage findings, discovered memory secrets, and quick actions (**Dossier**, **Hex**, **Trace**, **Case**).
- **Interactive Controls**: Features intuitive mouse drag-to-pan, wheel/pinch zoom, zoom reset, Fit-to-Screen auto-layout, Light/Dark theme canvas support, search-as-you-type highlighting, and filter toggles (e.g., *Suspicious Only*).
- **Embedded Analysis Tab**: The process tree view is integrated directly into the dump analysis workspace alongside Volatility plugin tables (`pslist` and Wunderbaum `pstree`), allowing seamless switching between tabular data and visual hierarchy.

![process-tree](images/089_process_tree.png)

---

## Process 360° Dossier & Single-Plugin Forensic Triage Ribbons

### Process 360° Dossier & Progressive Plugin Coverage
Investigating a suspicious process typically requires pivoting across 8–10 separate Volatility plugins. Orochi provides a unified **Process 360° Dossier** (`/dump/<index>/process/<pid>/dossier`) that can be opened in one click from:
- Any **`PID` or `PPID` badge** inside a single-dump DataTable.
- The **`Dossier`** action button inside the Interactive Process-Tree Inspector drawer.

Key features of the Process 360° Dossier:
- **Interactive Lineage & Child Pivots**: Displays the complete ancestor chain (`System (4) > services.exe (400) > powershell.exe (1337)`) and spawned child processes; clicking any ancestor or child pivots directly to that process's 360° Dossier.
- **Forensic Plugin Coverage Bar & Dask Runner**: Automatically evaluates which OS-specific forensic plugins (`pslist`, `cmdline`/`psaux`, `envars`, `netscan`/`sockstat`/`netstat`, `malfind`, `ldrmodules`/`proc.Maps`, `privileges`/`capabilities`, `getsids`, `handles`/`lsof`, `consoles`/`bash`) have already been executed (`✓ Executed`, `⏳ Running on Dask`, `⚪ Not Executed`). Analysts can launch any unexecuted plugin individually (`[▶ Run]`) or click **`[⚡ Run N Missing Plugins]`** to queue all missing plugins on Dask with high priority without leaving the dossier.
- **Cross-Plugin Artifact Correlation**: Aggregates command-line execution context, virtual memory offset (with 1-click **Hex View** deep link), behavioral triage findings, extracted secrets, injected memory regions (`malfind`), interactive console/shell buffers, active network sockets, environment variables (highlighting sensitive keys like `KEY`, `TOKEN`, `SECRET`, `PASS`, `AWS_`), unlinked PEB modules or `RWX` memory maps, privileges/SIDs/capabilities, and open handles/files — with a 1-click **Add Dossier to Case** button.

![process-dossier](images/091_process_dossier.png)

### Single-Plugin Forensic Triage Ribbons
Even when inspecting a single plugin in isolation, Orochi enriches the main analysis workspace with zero-dependency forensic triage cards and DataTable cell badges:
- **Services & Driver Persistence Breakdown (`windows.svcscan.SvcScan`)**: Summarizes total services, `RUNNING` vs. `STOPPED` states, `KERNEL_DRIVER` / `FILE_SYSTEM_DRIVER` counts, and services executing from suspicious user-writable paths (`AppData`, `Temp`, `ProgramData`, `Users`, `Public`).
- **PEB Module Linkage Audit (`windows.ldrmodules.LdrModules`)**: Detects modules unlinked from one or more PEB lists (`InLoad`, `InInit`, `InMem = False`, excluding the normal `InInit=False` on the main `.exe` image) and provides a 1-click **`Unlinked Only`** filter pill.
- **Memory Protection & Anonymous Exec Triage (`windows.vadinfo.VadInfo`, `linux.proc.Maps`, `mac.proc_maps.Maps`)**: Counts and filters writable+executable (`PAGE_EXECUTE_READWRITE` / `rwx`) and anonymous/in-memory executable mappings (`memfd`, `(deleted)`, `/dev/shm`, `[heap]`, `[stack]`).
- **Active Logon Sessions (`windows.sessions.Sessions`)**: Displays active session counts and 1-click filter pills for every discovered user account.
- **Extended Console & Command Replay**: Renders an interactive terminal replay above `linux.bash.Bash`, `mac.bash.Bash`, `windows.consoles.Consoles`, `windows.cmdscan.CmdScan`, `windows.cmdline.CmdLine`, and `psaux`.

---

## Network Connection Graph & Geo-Map Visualizer

Orochi includes a dedicated **Network Connection Graph & Geo-Map Visualizer** (`/dump/<index>/network`) that aggregates sockets from `windows.netscan.NetScan`, `windows.netstat.NetStat`, `linux.sockstat.Sockstat`, and `mac.netstat.Netstat`:

- **Force-Directed Topology Graph**: Visualizes local processes linked to listening ports and external IP endpoints, highlighting suspicious or external C2 connections.
- **Interactive GeoIP World Map**: Plots foreign IP endpoints on a dark-tile world map using local **MaxMind GeoLite2** databases (ASN, organization, city, country, coordinates).
- **Socket Table & Inspector Drawer**: Filter connections by protocol, state, PID, or remote IP, inspect full process context in the side drawer, and export the currently filtered (visible) sockets to **CSV**. The CSV button is disabled when no sockets match the active filter.
- **DNS names**: Volatility has no DNS plugin, so install **dnscache** from the [Community Plugins Catalog](#community-plugins-catalog-orochi_plugins--custom-zip-upload) and run it on the dump. It lists the answers (A, AAAA, CNAME, PTR) in the memory of the Windows DNS Client service, expired ones not yet overwritten included. The names are shown next to the remote addresses in the graph, the socket table and the CSV, following aliases back to the name that was asked for; the full list is below the socket table.
  - A name next to a connection means that the host resolved it to that address, not that this connection used it: several names can share one address.
  - The service must be in the image and its memory not paged out. Programs with their own resolver (DNS over HTTPS in browsers, some malware) do not use this cache.
  - There is no equivalent for Linux and macOS. Another custom plugin is read as well if its name ends in `dnscache.DnsCache` or `dns.Dns` and its columns are `Domain`, `Type` and `Address`.
- **GeoIP status**: without the GeoLite2 databases in `/maxmind` the map says so instead of showing no location (see [MaxMind GeoIP & ASN Resolution](#maxmind-geoip--asn-resolution)).
- **REST API**: Programmatically accessible via `GET /api/dumps/{index}/network`, DNS records and GeoIP status included.

![network-hub](images/090_network_hub.png)

![Socket table with the DNS records section](images/112_network_dns_table.png)

---

## Auto-Triage Playbooks

**Auto-Triage Playbooks** (`/playbooks` and `/dump/<index>/playbooks`) let analysts launch curated, OS-specific chains of Volatility 3 plugins with a single click and automatically trigger behavioral triage scoring once the plugins finish.

### Built-In Playbooks
Orochi ships with 7 predefined incident response recipes:
- **`win_injection_followup`** (Windows, workflow): Injected Code Follow-up — runs `PsList` and `Malfind`; when Malfind finds injected regions it runs `DumpFiles` on the injected PIDs, re-evaluates triage and notifies you, otherwise it tells you the dump looks clean (see [Workflow Playbooks](#workflow-playbooks))
- **`win_malware_quick`** (Windows): Quick Malware Triage (`PsList`, `NetScan`, `Malfind`)
- **`win_ransomware_hunt`** (Windows): Ransomware Hunt (`PsList`, `Handles`, `FileScan`, `MutantScan`)
- **`win_stealth_rootkit`** (Windows): Stealth Rootkit Hunt (`PsScan`, `LdrModules`, `SSDT`, `DriverScan`)
- **`linux_quick_triage`** (Linux): Linux Quick Triage (`PsList`, `Sockstat`, `Lsmod`)
- **`linux_rootkit_hunt`** (Linux): Linux Rootkit & Persistence Hunt (`Check_syscall`, `Check_modules`, `Malfind`, `Bash`)
- **`mac_quick_triage`** (Mac): macOS Quick Triage (`PsList`, `Netstat`, `Malfind`)

### Custom Playbooks
Non-ReadOnly users can create, edit, and delete their own custom playbooks from the **Playbooks** navigation page (`/playbooks`) — **ReadOnly** users see `/playbooks` in Read-Only Mode without the Create/Edit modal, delete buttons, or auto-run toggles:
1. Click **New Custom Playbook**, set a name, target OS, icon/color, tags, and select one or more Volatility plugins.
2. Filter playbooks with the pills (`All`, `Windows`, `Linux`, `macOS`, `Custom`, `Built-in`) or the search box.
3. From any dump's action menu, open **Playbooks** (`/dump/<index>/playbooks`) and click **Launch** to queue the chained plugins on Dask workers (or trigger via `POST /api/playbooks/{playbook_id}/launch/{index}`). Plugins that already completed on the dump are kept, not re-run: tick **Re-run completed**, next to **Launch Playbook** on each playbook card (API `?force=true`), to run them again; their previous rows go to the run History. The card shows which chained plugins are already done (green tick) before you launch.

   ![Re-run completed next to Launch Playbook](images/118_playbook_rerun_completed.png)
4. Custom playbooks carry a version (`v2`, `v3`, ...) that increases at every edit.
5. **Visibility**: a playbook is *Private* (only you), *Team* (every user can see and launch it, only you edit it) or *Global* (a shared library, set by administrators). The card shows a badge for team and global playbooks.
6. **Export / Import** (on `/playbooks`): export your visible custom playbooks and your watchlists (administrators also export the enabled hunting rules and global suppression rules) as an `orochi-automation-pack/v1` JSON file, and import such a file on another instance. Import first validates every item like the editor does in a dry run, shows what would be created, skipped (you already have one with that name) or rejected, and imports only after you confirm; when nothing would be created it only shows the report. Imported playbooks are private to you. Only administrators can import packs containing hunting or suppression rules.

   ![Playbooks page with the Export pack and Import pack buttons](images/133_playbooks_visibility_pack.png)

### Workflow Playbooks
A playbook can also be a **workflow**: a graph of blocks that runs on the dump while its plugins finish, so a later step can depend on what an earlier plugin found. Open the editor with **New Workflow** on `/playbooks`, or with the **Workflow** / **Graph** button of a playbook card (a plain playbook opens as *Start → Run plugins*, ready to be extended).

| Block                                         | What it does                                                                                                                                                                                                                                                      |
| --------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Start**                                     | Where the workflow begins when the playbook is launched (or auto-run on upload)                                                                                                                                                                                   |
| **Run plugins**                               | Queues the selected plugins; the next blocks run when all of them have finished. *Parameter from filtered values* passes the values kept by an earlier **Filter rows** block as a plugin parameter (e.g. `pid`)                                                   |
| **Has result**                                | *yes* when the plugin stored at least N rows, otherwise *no*                                                                                                                                                                                                      |
| **Filter rows**                               | *yes* when at least one row of the plugin matches the condition on a column (`equals`, `contains`, `regex`, `greater than`, ...); its distinct values (max 20) go to the next blocks. A `regex` follows the same limits as Sigma `\|re` (checked by **Validate**) |
| **If**                                        | Compares the dump's risk score, its High/Critical triage findings, its malicious IOCs or its OS with a value                                                                                                                                                      |
| **Run triage** · **Enrich IOCs** · **Notify** | Re-evaluate triage, enrich the dump's indicators, send you a notification (toast, plus e-mail / webhook / Slack per your preferences)                                                                                                                             |

Drag blocks from the left (or click them), connect an output to the input of the next block — conditions have a green **yes** and a red **no** output — and configure the selected block on the right. **Validate** checks the graph (one Start, installed plugins, no loops); **Save** stores it. Built-in workflows open read-only: **Duplicate to edit** saves a copy as your own playbook.

Each block runs at most once per launch. A condition on a plugin that is still running waits for it; a completed plugin is not re-run unless *Re-run completed plugins* is ticked or the block passes parameters. The dump's **Playbooks** page shows the latest workflow run and what every block decided; **View run** opens the run viewer (`/playbooks/run/<id>`): the graph as it was at launch, each block coloured by what it did (green done or *yes*, amber *no* branch, blue waiting for plugins, red error, faded not reached), the execution log and links to earlier runs of the same playbook on the dump. While the run is running the page refreshes every 3 seconds.

![Workflow run viewer with the blocks coloured by outcome and the execution log](images/131_workflow_run_viewer.png)

![Workflow Playbooks editor with blocks palette, Drawflow canvas, and node inspector](images/125_workflow_playbook_editor.png)

### Auto-Run on Upload
The **Auto-run: ON/OFF** toggle on each playbook card (built-in or custom) is personal, like the automatic flag of plugins: when it is on, every dump *you* upload with the playbook's operating system queues the playbook as soon as the automatic plugins are dispatched (or after its missing symbols have been built automatically). `GET /api/playbooks/{playbook_id}/status/{index}` reports the state and row count of each plugin of the playbook on a dump.

![Auto-Triage Playbooks](images/096_auto_triage_playbooks.png)

![Playbooks page with the Auto-run toggle](images/110_playbooks_auto_run.png)

On a dump's **Playbooks** page each chained plugin shows its state on that dump (done, running, failed, not run) and the rows it stored, with a *done/total* counter per playbook:

![Per-dump playbook status](images/111_dump_playbook_status.png)

---

## Threat Intelligence & IOC Extraction Hub

Identifying and cataloging indicators of compromise (IOCs) across memory artifacts is essential for incident attribution and enterprise threat intelligence sharing. Orochi introduces an automated per-dump **Threat Intelligence & IOC Extraction Hub** accessible from the dump card menu, behavioral triage view, process tree, and narrative screens.

### Automated Indicator Extraction
Each Volatility plugin result is scanned as soon as it finishes, so the IOC Hub is filled without opening it and the workflow **Enrich IOCs** block and **Malicious IOCs** condition see the indicators of unattended dumps. The extraction engine keeps high-confidence indicators:
- **Public Network IPs**: Extracts foreign endpoints from `windows.netscan.NetScan`, `windows.netstat.NetStat`, and `linux.sockstat.Sockstat`. Automatically excludes RFC 1918 private subnets, loopbacks, link-local, multicast, documentation ranges (RFC 5737), and wildcards (`0.0.0.0`, `255.255.255.255`).
- **File Hashes**: Gathers SHA-256 and MD5 checksums of files extracted by `windows.dumpfiles.DumpFiles`, `windows.malfind.Malfind`, and `windows.procdump.ProcDump`.
- **YARA Matches**: Catalogs detected YARA rules and signatures from `windows.vadyarascan.VadYaraScan` and memory scans with corresponding PIDs and virtual memory offsets.
- **Web Indicators**: Extracts domains and HTTP/HTTPS URLs from command lines (`windows.cmdline.CmdLine`, `linux.bash.Bash`) and process execution parameters.

### Multi-Source Threat Intelligence Enrichment
Extracted indicators can be enriched in 1-click using configured threat intelligence services:
- **VirusTotal**: Retrieves detection ratios (`positives/total`), malicious vendor counts, scan dates, and direct analysis permalinks for file hashes, IPs, and domains.
- **AbuseIPDB**: Retrieves abuse confidence scores (0-100%), total community abuse reports, ISP, and hosting/infrastructure classifications for public IPs.
- **AlienVault OTX**: Cross-references indicators against open threat exchange pulses, extracting adversary tags, targeted sectors, and malware family attributions.
- **GreyNoise**: Evaluates internet noise and scanner activity, distinguishing opportunistic mass scans and benign cloud infrastructure (`riot: true`) from targeted malicious attacks (`malicious`).
- **NetAPI** (optional, informational): Shows whether a public IPv4 address or domain is on NetAPI's current list of honeypot attacker IPs and malware / phishing domains (*listed now*), was listed before (*listed before*, with first and last seen in the tooltip) or is not listed (*not listed*, which does not mean benign). Matches through a parent domain are marked *(parent)*. URLs are checked by host only. NetAPI results never change the threat score. Data: NetAPI, CC BY 4.0.
- **Composite Threat Scoring**: Automatically calculates a composite risk score (0-100) and marks high-confidence malicious indicators (`threat_score >= 50`).
- **Honest results**: an indicator a provider does not know is shown as *not seen* with a link to the provider's page (VirusTotal `404`, GreyNoise `404` "IP not observed scanning the internet"; AbuseIPDB and OTX always answer, with score 0 or no pulses). A failed lookup (wrong key, quota, network error) is shown as *error* with the reason in the tooltip, and a rate limit (`429`, e.g. the 4 requests/minute of the VirusTotal free tier) is retried after the `Retry-After` delay. *Enrich all* runs asynchronously in the background (with an in-progress banner) and reports how many indicators were checked, how many had provider data, how many were unknown and how many failed. AbuseIPDB also flags Tor exit nodes.
- **Global Indicator Archive & Cross-Dump Correlation**: every extracted `DumpIOC` links to a shared global `Indicator` record that caches Threat Intelligence enrichment across dumps for `IOC_ENRICHMENT_TTL_HOURS` (default `24` hours, configurable in *Admin › Extra settings*) to conserve external API quotas. The IOC Hub displays `can_see`-scoped **cross-dump** and **cross-case sighting badges** whenever an indicator has been observed in other dumps or cases you have permission to view.

![Enrichment from AbuseIPDB, VirusTotal, OTX and GreyNoise on two IPs: a Tor exit node and an IP GreyNoise has not seen](images/121_ioc_enrichment_badges.png)

### Interactive Hub Features & Actions
- **KPI Summary Ribbon**: Displays total indicators, malicious count, average threat score, and break-downs by indicator type (IPs, Hashes, Domains, URLs, YARA rules).
- **Service Integration Badges**: Visual status pills indicating configured and active threat intelligence sources (VirusTotal, AbuseIPDB, AlienVault OTX, GreyNoise, NetAPI, MISP).
- **Search & Filter Tabs**: Filter indicators by type or status (All, Malicious Only, Clean/Unknown), or search across indicator values and originating plugins in real time.
- **1-Click MISP Export**: Export selected indicators or all malicious indicators directly into a new or existing MISP event with IDS attributes and tags (`orochi`, `memory-forensics`, `threat-intel`).
- **1-Click Add to Case**: Escalate any indicator as an investigation finding inside the Orochi Case Management workspace.
- **Multi-Format Export**: Download the indicator feed in three standard formats:
  - **STIX 2.1 JSON Bundle**: Industry-standard CTI bundle containing identity, indicator, and relationship objects.
  - **CSV Spreadsheet**: Clean spreadsheet for tabular reporting and analysis.
  - **JSON Report**: Comprehensive structured JSON containing full context, threat scores, and enrichment payloads.

![Threat Intelligence & IOC Extraction Hub](images/095_ioc_extraction_hub.png)

---

## Navigable Forensic Timeline Stream (Timesketch-like)

Traditional tabular outputs from Volatility's `timeliner.Timeliner` plugin can be overwhelming when inspecting thousands of disparate forensic events. Orochi introduces a **Timesketch-like Navigable Forensic Timeline Stream**, replacing the tabular-only view with a rich, interactive chronological investigation interface.

### Features
- **Visual Activity Density & Velocity Histogram**: A 30-bucket time histogram visualizes event frequency over time. Click any column bar to zoom into and isolate that specific temporal slice, or use zoom presets (`All`, `Initial 25%`, `Final 25%`, `Spikes`) to rapidly pinpoint bursts of attacker activity.
- **Incident Velocity & Stats Ribbon**: Highlights critical temporal telemetry at a glance: total event count, full incident timespan (e.g. `3 hours, 18 mins`), earliest event, latest event, and peak event velocity per bucket.
- **Categorized Event Stream**: Events are automatically classified into standardized forensic domains with dedicated color-coded badges and icons:
  - **Process Activity** (Purple - `fa-gears`): Process creation, thread scans, and termination events.
  - **Network Sockets** (Blue - `fa-network-wired`): Inbound/outbound connections and listening ports.
  - **Filesystem & MFT** (Emerald - `fa-file-lines`): File creation, modification, and access timestamps.
  - **Command Shell** (Rose - `fa-terminal`): Command prompt and bash history execution replays.
- **Forensic MACB Activity Badges**: Full parsing of SleuthKit Bodyfile v3 timestamp columns (`atime`, `mtime`, `ctime`, `crtime`) and DB values (`Modified Date`, `Accessed Date`, `Changed Date`, `Created Date`) rendered as high-visibility activity badges on every event card:
  - `M` (Amber): File / Record Modified
  - `A` (Sky Blue): File / Record Accessed
  - `C` (Purple): MFT / Metadata Changed
  - `B` (Emerald): File / Record Created / Born
- **Case Events**: The manual and artefact events of the cases the dump belongs to are listed in the stream, marked with the case name and their source; type the case name, `manual` or `artefact` in the search box to isolate them. You see only the cases you can open and the artefacts of dumps you can see. The scatter view and the table show the Timeliner results only.
- **Findings Overlay**: Events that explicitly name the PID of a process with triage findings (`TriageFinding`) or extracted secrets (`DumpSecret`), e.g. `Pid 620` or `Process: 620 winlogon.exe`, are marked with the finding and counted in **Linked to findings**; histogram bars containing them are highlighted.
- **Invalid timestamps**: Pre-1970 dates (null or corrupt FILETIMEs such as 1601) are listed after the dated events, left out of the time span and histogram, and counted under **Total Events**.
- **Incident-Adaptive Plotly Scatter & Swimlanes**: Dynamic zoom range buttons (`10s`, `30s`, `1m`, `2m`, `All` for short bursts ≤ 300s, up to days/weeks for long timelines) with Timesketch categorical color coding and outlier-preserving decimation prioritizing rare process, network, and registry anomalies.
- **Bi-Directional Cross-Filtering**: Brushing, zooming, or lassoing on the Plotly scatter plot dynamically filters the timeline event stream below; clicking individual points scrolls directly to the corresponding forensic event card.
- **Client-Side Forensic Export**: Instant, zero-server-load pure-JS export of current filtered events to **Filtered CSV**, **SleuthKit Bodyfile v3** (`MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime`), and **Timesketch JSONL**.
- **3-Way View Mode Switcher**: Instant tab toggling between **Timeline Stream** (event cards & histogram), **Scatter & Swimlanes** (interactive Plotly view), and **Tabular Grid** (classic data table).
- **Relative Delta Badging**: Each event card calculates and displays the relative elapsed time offset from the start of the incident (e.g. `+0s`, `+15s`, `+2m 30s`, `+1h 12m`), enabling instant incident replay comprehension.
- **Real-Time Search & Dual-Order Toggle**: Instant client-side filtering by process name, PID, command line, IP, or path. Toggle between **Oldest First** (incident replay order) and **Newest First** (recent triage order) with a single click.
- **Integrated Triage & Case Escalation**: Every timeline card provides direct quick actions:
  - `💬 Annotate Row`: Add triage notes and collaborative analyst comments directly to the underlying event record.
  - `💼 Add to Case`: Escalate critical timeline events as case evidence.
  - `📋 Copy Description`: Copy clean command strings and timestamps to the system clipboard.
  - `🔍 Pivot`: Filter the timeline feed by the originating plugin or entity with one click.

![timeliner-stream](images/080_timeliner_stream.png)

---

## AI Forensic Triage Narrative (Local Ollama Engine)

Interpreting thousands of structured plugin rows across an unfamiliar memory dump often requires substantial initial orientation time. Orochi provides an **AI Forensic Triage Narrative** engine that delivers an executive, first-pass investigative summary across executed plugins while strictly preserving forensic integrity and legal chain of custody.

![ai-triage-narrative](images/082_ai_triage_narrative.png)

### Strict Forensic Principles & Safeguards
1. **Inference on your Ollama service**:
   - The narrative is generated by the Ollama endpoint configured in **Admin › Services** (default: the bundled `http://ollama:11434` container, model `llama3.2:1b` or a model you pulled). The panel shows the host in use.
   - With the bundled container, dump data never leaves your infrastructure. If you point the service to a remote Ollama host, the evidence context (process names, command lines, masked secrets, IPs) is sent to that host.
2. **Immutable Chain of Custody & Evidence Hash**:
   - The exact evidence context sent to the local model is hashed using **SHA-256** and permanently recorded in the database alongside the model version, author, and timestamp.
   - Any analyst or auditor can verify that the narrative was generated strictly from the recorded forensic evidence snapshot.
3. **Deterministic Algorithmic Anti-Hallucination Layer**:
   - LLMs can occasionally hallucinate plausible-looking numbers, process IDs, or virtual memory addresses.
   - Orochi checks every PID, hex offset, IPv4 address and MD5/SHA-256 hash quoted in the model output against the evidence sent to the model.
   - Values not found in the evidence are flagged with warning badges, e.g. `⚠️ Unverified PID: 666`, `⚠️ Unverified Offset: 0x7ffd9b8`, `⚠️ Unverified IP: 203.0.113.9`.
   - Offsets quoted on a line that names one PID must belong to that process: an offset of `winlogon.exe` attributed to `services.exe (PID 672)` is reported as misattributed. Offsets without an owning process (e.g. found by the raw file scan) cannot be checked this way.
   - Other claims, timelines and conclusions are not verified: review the narrative before acting on it.
4. **No raw identifiers outside citations**:
   - The narrative you read never states a PID, memory offset or hash outside a citation: they are replaced with *omitted — see citation* and the cited record carries the value. The model's raw answer is kept with the narrative for audit, and the checks above run on it.
5. **Mandatory Forensic Row Citations**:
   - Every factual assertion, anomaly, and suspicious finding cites the exact originating plugin row or triage record (e.g. `[TriageFinding:2]`, `[DumpSecret:1]`, `[Value:142]`).
   - Citations are rendered as interactive, clickable blue badges. Clicking any badge highlights its exact provenance in the **Cited Evidence Rows** inspector drawer on the right.

### Structured Narrative Sections
The generated triage briefing is organized into standardized DFIR categories:
- **Executive Triage Summary**: High-level incident orientation, suspected malware families, and critical risk findings.
- **Process Execution & Suspicious Anomalies**: Process tree anomalies, hidden rootkit processes, command lines, and suspicious privilege escalations.
- **Network Communications & External Infrastructure**: External connections, listening sockets, and jump host communications.
- **Memory Injections & Exposed Credentials**: Injected memory segments (`PAGE_EXECUTE_READWRITE`), embedded PE executables (`MZ`), and hardcoded secrets/passwords found in process memory.
- **Recommended Investigative Actions**: Concrete, prioritized next steps referencing cited findings to guide subsequent timeline, binary dump, and disk analysis.

### Interactive Controls & Export
- **Model Selector**: Switch between installed local Ollama models (e.g. `llama3.2:1b`, `mistral`, `llama3`).
- **One-Click Regeneration**: Click **Regenerate Narrative** (`✨`) to produce an updated triage assessment as new plugins complete.
- **Markdown Export**: Click **Export Markdown** (`📥`) to download a standardized report containing evidence hashes, guardrail audit statuses, and citation lists for immediate inclusion in case documentation.

---

## Sharing Dumps

You can share dumps and their results between users.

- The uploader becomes the **owner**.
- Shared users can:
  - View dumps and plugin results
  - Run or re-run plugins
  - ❌ Cannot delete dumps

| Action      | Owner | Shared User |
| ----------- | ----- | ----------- |
| View dump   | ✅     | ✅           |
| Run plugin  | ✅     | ✅           |
| Delete dump | ✅     | ❌           |

![dump-share](images/016_users_share_dump.png)

> 🤝 **Collaboration Tip:** Shared dumps enable multi-user investigation on the same evidence set.

---

## Bookmarks

Bookmarks let you quickly return to specific filtered results.

1. While viewing a result, click the **Bookmark** icon.
2. Assign a name, choose an icon (from [MTG](https://magic.wizards.com/) sets), and optionally star it for quick access.

![bookmarks](animations/bookmarks.gif)

Starred bookmarks appear in the quick-access **Bookmarks** dropdown in the top bar. All bookmarks (starred and unstarred) are accessible under **Bookmarks › Manage Bookmarks** (`/users/<username>/bookmarks/`) as well as in the Django Admin under **Bookmarks**.

> 💡 **Tip:** Bookmarks can reference queries across multiple dumps.

---

## Personal API Tokens (Headless & Automation)

Orochi supports programmatic authentication via **Personal API Tokens** (`Authorization: Bearer oro_...`) for headless scripts, CI/CD pipelines, and DFIR orchestration platforms:

1. Open **User Dropdown › API Tokens** (or **Account Settings › API Tokens** at `/users/tokens/`, or press `Ctrl+K` and type `>token`) — or call `POST /api/auth/tokens/`.
2. Provide a descriptive label (e.g. `DFIR-Orchestrator`), choose optional **Scopes** (`read`, `write`, and `admin` for staff users; leave unchecked for full access), and pick an **Expiration** (`30` days by default, `7`, `90`, `365` days, or `Never expires`). A token created through `POST /api/auth/tokens/` with another Bearer token cannot have broader scopes (`read` < `write` < `admin` or no scope) or a later expiry than that token, and inherits its expiry when none is given.
3. Copy the generated token immediately from the emerald confirmation banner—due to zero-trust SHA-256 storage, the plaintext token is displayed only once.
4. Revoke any token at any time from the **Active & Existing Tokens** table.
5. Authenticate HTTP requests:
   ```bash
   curl -k -H "Authorization: Bearer oro_your_secret_token_here" https://localhost/api/cases/
   ```

![Personal API Tokens](images/124_user_api_tokens.png)

---

## Cases & Investigation Management

> 📖 **Dedicated Guide:** For a complete step-by-step walkthrough of the Case Management lifecycle, Evidence & Findings, Case Reports, CAPE Sandbox submission, SIEM/TheHive export, and **CTF Challenge Mode** (for both Instructors and Solvers), see the **[Cases & CTF Mode Guide](Cases-and-CTF-Guide.md)**.

Orochi transforms memory forensics from isolated analysis into a structured incident response workflow through its built-in **Cases** management system.

Located in the **Cases** tab of the left sidebar (also opened by **Cases** in the top bar), this suite enables DFIR analysts to group evidence, document attacker activity, map findings to MITRE ATT&CK techniques, and export executive-ready incident reports.

### Creating and Managing Cases
- **Case Workspaces**: Create an investigation case by clicking the **➕** button next to **Cases**. Assign a name, folder, description, and status (**Open**, **In Progress**, **Closed**).
- **Status Management & Quick Actions**: Change status seamlessly at any time via the interactive status badge dropdown (Open, In Progress, Closed) or click the **Close Case** / **Reopen Case** action button directly in the case header.
- **CTF Mode**: Toggle the **CTF** flag for training or capture-the-flag exercises (see [Training Exercises (CTF Mode)](#training-exercises-ctf-mode)).
- **Collaboration**: Add team members as collaborators in the case modal. Collaborators can concurrently view, edit, attach evidence, and document findings on shared cases, with visual collaborator indicators in the sidebar and header.

### Evidence & Artifact Collection
Investigators can collect and attach forensic evidence to a case from multiple sources:
- **Memory Dumps**: Associate entire memory dumps to the case context.
- **Extracted Files**: Attach dumped executables, injected DLLs, or unpacked payloads.
- **Plugin Result Rows**: Directly link suspicious process entries, network connections, or injected memory sections as individual evidence items.

### Findings & MITRE ATT&CK Mapping
For each piece of evidence, analysts can record structured **Findings**:
- **Severity Classification**: Categorize findings by risk level (**Low**, **Medium**, **High**, **Critical**).
- **Investigation Notes**: Detailed markdown notes and technical commentary explaining the forensic significance.
- **Custom Tags**: Label findings with keywords (e.g. `persistence`, `lateral-movement`, `c2`).
- **MITRE ATT&CK Techniques**: Associate findings with standard ATT&CK technique IDs (e.g. `T1059` Command and Scripting Interpreter, `T1055` Process Injection).

![case-workspace](images/069_cases_workspace.png)

### Cross-Dump Multi-Host Forensic Graph
Investigations involving enterprise intrusions span multiple endpoints. Orochi automatically reconstructs cross-dump relational graphs:
- **Entity Nodes**: Maps processes, bound listening sockets, injected memory regions, and system services across all dumps attached to the case.
- **Relational Edges**: Discovers parent-child execution lineages, socket bindings, and cross-host network interactions.
- **Interactive Inspection**: Filter nodes by host, process name, or severity, and drill down directly into the underlying plugin evidence.

### Collaborative Case Notes & Real-Time Presence
- **Live Collaborative Presence**: Active analysts working on the case are tracked in real-time via WebSockets (`/ws/case/{case_id}/presence/`), showing live presence avatars and preventing duplicate analytical effort.
- **Shared Case Notes**: Investigators can record chronological, formatted Markdown notes directly in the case workspace (`/api/cases/{case_id}/notes/`), annotating hypothesis validations, lateral movement trails, and IOC correlation.

### Unified Cross-Dump Incident Timeline
As evidence, findings, and notes are compiled, Orochi sequences all forensic artifacts into a unified **Cross-Dump Timeline** (`/api/cases/{case_id}/timeline/`). Events from heterogeneous machines (Windows, Linux, macOS) are aligned chronologically, exposing attacker dwell time and kill-chain stages.

### Multi-Format Case Reporting & STIX 2.1 Bundles
Export comprehensive case dossiers tailored for executives, incident response teams, and threat intelligence sharing:
- **Publication-Ready PDF**: Professional, branded PDF incident reports formatted with cover page, finding tables, and executive summaries generated via WeasyPrint (`GET /api/cases/{id}/export?format=pdf`).
- **Technical Markdown**: Full technical report in portable GitHub Flavored Markdown (`?format=markdown`).
- **Standalone HTML**: Self-contained HTML report with responsive styling for offline archiving (`?format=html`).
- **OASIS STIX 2.1 Threat Intel Bundle**: Full machine-readable STIX 2.1 bundle (`?format=stix`) exporting custom `report`, `observed-data`, and cyber observable objects for seamless ingestion into MISP, OpenCTI, or SIEM platforms.
- **MITRE ATT&CK Enterprise Navigator**: Export tailored MITRE ATT&CK Navigator JSON layers (`/case_mitre_export/<id>`).

![case-mitre-matrix](images/070_cases_mitre_matrix.png)

### Sending a Case to TheHive or the SIEM
When the administrator has configured the services, the case header shows two extra buttons:
- **TheHive** creates a TheHive case: findings become tasks, the IOCs of the case dumps become observables, MITRE techniques become tags.
- **SIEM** sends the findings and the IOCs to Splunk, Elastic or Sentinel.

A notification confirms the result. Read-only users cannot use them.

### Sending Extracted Files to the Sandbox
When a CAPE / Cuckoo sandbox is configured, files extracted by plugins (e.g. `windows.pslist --dump`, `windows.dumpfiles`) get a **Send to sandbox** button (flask icon) next to the download button of their row, and evidences with an extracted file show a **Sandbox** button on the case page. Pick an analysis VM and tags if needed and submit: the modal shows the created task with a link to its CAPE page. Only files extracted from the dump can be sent, and read-only users do not see the button.

### Training Exercises (CTF Mode)
A case can be used as a graded memory forensics exercise on one or more dumps. When the **CTF** flag is enabled, the case page displays a **CTF Challenge** panel supporting both **Forensic Discovery (Ground Truth)** and **Jeopardy Questions**.

**Instructor (case owner)**
1. Create the case, link the dumps (folder or evidence), add students as **collaborators**, and tick **CTF** in **Edit**.
2. **Forensic Discovery Objectives**: Click **Golden Case** to auto-generate canonical ground-truth objectives from your Case Evidences (and linked MITRE ATT&CK findings), add objectives manually, or import/export full scenarios in **YAML / JSON**.
3. **Jeopardy Questions**: Open **Add question** to define question text, expected answer (stored strictly as a SHA-256 hash), points, order, and optional hints (`cost | hint text`).
4. **Scoring & Mode Settings**: Toggle **Practice** (instant feedback) vs. **Competition (Blind)**, configure **False Positive penalty**, **First Blood bonus %**, and **Dynamic point decay**, or click **Reset Submissions** between cohorts.

**Students (collaborators)**
- Submit forensic artifacts directly from any Volatility plugin table via the **Submit as CTF Discovery** flag icon (`row_actions`), or from the case CTF panel, optionally attaching a **MITRE ATT&CK** technique ID for bonus points.
- Cross-plugin canonical matching ensures discovering an artifact in `pstree` matches a ground-truth objective authored from `pslist`; benign submissions incur a False Positive penalty, and Precision / Recall / F1-Score are tracked live.
- Unlock hints on Jeopardy questions (deducted on solve) and monitor the **real-time WebSocket Leaderboard** (`wss://<host>/ws/case/<id>/ctf/`).

For the full Instructor & Solver walkthrough, scoring formulas, and REST API reference, see the [Cases & CTF Mode Guide](Cases-and-CTF-Guide.md#ctf-challenge-mode-graded-training-exercises) and [API Guide](API-Guide.md#graded-exercise--ctf-mode).

![CTF Discovery — Instructor View](images/093_ctf_discovery_instructor.png)
![CTF Discovery — Solver View](images/094_ctf_discovery_solver.png)

---

## Export to MISP

Orochi integrates natively with **MISP** (Malware Information Sharing Platform) for converting memory forensics discoveries into actionable cyber threat intelligence.

### Export Capabilities
1. **Extracted Binary Artifacts**:
   - In any plugin results table containing dumped files (`windows.dumpfiles`, `windows.malfind`, `windows.procdump`), click the **Export to MISP** button.
   - Orochi creates an event containing a `FileObject` with the binary artifact, automatically correlating any **ClamAV** detections (`av-signature` object) and **VirusTotal** analysis reports.
2. **Indicators of Compromise (IOCs)**:
   - Inside the **IOC Extraction Hub** (`/dump/<index>/iocs`), select one or more extracted indicators (or use the *Export Malicious to MISP* shortcut).
   - Orochi creates a tagged MISP event (`orochi`, `memory-forensics`, `threat-intel`) and attaches indicators as MISP attributes (`ip-dst`, `sha256`, `md5`, `domain`, `url`, `yara`) with automatic IDS detection flags.
3. **Robust Multi-Storage Resolution**:
   - Resolves dumped files across arbitrary storage directory depths and volume mounts.
   - Pre-validates physical file existence on disk before event submission, displaying clear, actionable alerts if files were removed.
   - Built-in connection testing utility under **Admin -> Services** (`/service/test-connection`) verifies MISP auth keys and reports instance versions.

![dump-share](images/048_misp_export.png)

### Result in MISP

Exported files, indicators, and AV signatures appear as correlated MISP objects and attributes ready for correlation across your security operations center.

![dump-share](images/050_misp_export.png)

> 🔗 **Note:** Ensure MISP API credentials and URL are configured under **Admin -> Services** before exporting.

---

## Deleting Dumps

Deleting a dump moves it to the **Recycle Bin** (hidden from the sidebar, search, cases, and API while keeping its files and results on disk for `DUMP_RETENTION_DAYS` days, `7` by default), where Analysts and Admins can **Restore** it or **Delete permanently**.

![dump-delete](animations/delete.gif)

> ⚠️ **Warning:** Clicking **Delete permanently** in the Recycle Bin (or deleting a dump when `DUMP_RETENTION_DAYS = 0`, or via `DELETE /api/dumps/<index>?permanent=true`) removes the dump, its files, and all associated plugin results immediately and cannot be undone.

---

## YARA

Orochi provides a dedicated interface for managing YARA rules used by Volatility plugins (`/users/<username>/rules/`). This management interface and its rule/ruleset mutation APIs require a **Non-ReadOnly** role (`ReadOnly` users receive HTTP `403 Forbidden`).

![yara-user](images/065_yara_user.png)

You can:

- View rules imported and enabled by the admin.
- Perform full-text search through PostgreSQL integration.
- Build compiled YARA files for Volatility.
- Choose whether compiled files are **private** or **public**.

![yara-user-manage](images/066_yara_user_manage.png)

### Example Workflow

1. Search for rules containing “credential”.
2. Select relevant ones.
3. Build a compiled YARA file.
4. Run the Volatility `yara` plugin using that file.

![yara-user-results](images/067_yara_user_results.png)

> 🧠 **Tip:** Only the compiled file marked _default_ is used by the Volatility YARA plugin.

### YARA Forensic Toolkit (Live Hunt, Artifact Scanning, MITRE Correlation & Rule Generator)
Beyond Volatility's memory scan plugins, Orochi leverages `yara-x` directly in the workbench and in the dedicated **YARA Hunt Sandbox** tab inside `/users/<username>/rules/` (accessible directly via `#hunt`):
- **YARA Live Tester & Sandbox** (`POST /api/rules/test` & `POST /api/rules/scan_file`):
  - **Retro-Hunt Console (`/hunt/`)**: For full asynchronous YARA, Sigma, or Text retro-hunts across all accessible dumps (one-shot or recurring standing hunts), use the dedicated **Retro-Hunt Console** linked directly from the Sandbox header.
  - **Extracted Dump Files (`dumped_files`)**: Scan every binary/file extracted by `dumpfiles`, `malfind --dump`, or `pslist --dump` under `/media/<dump_index>/` and save `.yara.json` sidecar reports alongside `.vt.json` and ClamAV results.
  - **Ad-hoc Text Buffer & Sample Upload**: Instantly test new rules against pasted command lines, payloads, or an uploaded suspicious sample file before compiling them into a production ruleset.
- **YARA Forensic Match Intelligence & MITRE ATT&CK Correlation**:
  - When viewing results from `yarascan.YaraScan`, `windows.vadyarascan.VadYaraScan`, or `linux.vmayarascan.VmaYaraScan`, Orochi displays a **YARA Forensic Match Intelligence Ribbon** that cross-references each matched rule against the Rule DB to display its `description`, `author`, `ruleset`, clickable DataTable filter, direct **Source** link, and extracted **MITRE ATT&CK technique badges** (`T1xxx`) parsed from `meta:`.
- **1-Click YARA Rule Generator from `malfind` (`POST /api/rules/generate`)**:
  - Each injected memory region card in `malfind` includes a **Generate YARA** button that automatically extracts the hex byte sequence from the `Hexdump`, populates forensic `meta:` fields (`source_dump`, `process`, `pid`, `mitre_att = "T1055"`), validates the rule with `yara-x`, saves it directly into your personal `<username>-Ruleset`, and copies the rule text to your clipboard for immediate retro-hunting.

![yara-hunt-sandbox](images/092_yara_hunt_sandbox.png)

---

## HEX Viewer

Orochi includes a remote HEX viewer for browsing dumps directly in the browser.

![hex-view](animations/hex.gif)

You can:

- Browse through offsets.
- Jump to a specific address.
- Search for ASCII or hexadecimal values.
- View both hex and ASCII representations.

> ⚡ **Performance Tip:** Large dumps may take several seconds to load depending on size and system resources. If the underlying dump file is missing or unavailable on storage, the HEX Viewer displays an inline error banner (`Dump file unavailable`) and `get_hex` / `search_hex` return HTTP `404` JSON instead of a server error.

![HEX Viewer Memory Offset Deep-Link](images/083_hex_memory_deeplink.png)

## Interactive JSON Viewer

Orochi incorporates a modern, full-featured interactive JSON viewer (`vanilla-jsoneditor`) to inspect complex forensic structures, plugin configurations, and raw Volatility data.

You can:
- Switch effortlessly between **Tree Mode** (collapsible nodes with property counts), **Table Mode** (flattened tabular view), and **Code Mode** (raw formatted JSON syntax).
- Search, filter, and extract nested keys within large data structures without downloading external files.
- Automatically inherits your selected **Dark** or **Light** theme preference.

![json-viewer](images/074_json_viewer.png)

---

## Detection Rules Hub (`/rules-hub/`)

The **Detection Rules Hub** (`/rules-hub/`) provides a unified registry across all detection and hunting rule modes (**Triage Sigma**, **Reactive Watchlists**, **Standing Hunts**, and **Suppression Rules**):

- Filter by mode tab, engine (`Text`, `YARA`, `Sigma`, `IOC`, `Suppression`), or free-text search.
- Create rules with RBAC visibility (`Private`, `Team`, and `Global` for administrators) validated centrally by `rules_engine/`.
- Launch a **Retro-Hunt** directly from any Text, YARA, or Sigma rule in one click (**Hunt** button), or toggle/delete rules you manage.
- Also accessible programmatically via `/api/detection-rules/` and portable via `orochi-automation-pack/v2`.

![Detection Rules Hub](images/136_rules_hub.png)

---

## Version Information

- **Application:** Orochi (see the [CHANGELOG](../CHANGELOG.md) for the current release)
- **Frameworks:** Django, Dask, Volatility 3
- **License:** MIT
- **Repository:** [https://github.com/LDO-CERT/orochi](https://github.com/LDO-CERT/orochi)

---

© 2026 LDO-CERT — Collaborative Memory Forensics Platform


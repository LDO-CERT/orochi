# Orochi

[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![GitHub license](https://img.shields.io/github/license/ldo-cert/orochi.svg)](https://github.com/LDO-CERT/orochi/blob/master/LICENSE)
[![Built with Cookiecutter Django](https://img.shields.io/badge/built%20with-Cookiecutter%20Django-ff69b4.svg)](https://github.com/pydanny/cookiecutter-django/)
[![docker-compose-actions-workflow](https://github.com/LDO-CERT/orochi/actions/workflows/push.yml/badge.svg)](https://github.com/LDO-CERT/orochi/actions/workflows/push.yml)
[![CodeQL](https://github.com/LDO-CERT/orochi/actions/workflows/codeql-analysis.yml/badge.svg)](https://github.com/LDO-CERT/orochi/actions/workflows/codeql-analysis.yml)
[![CII Best Practices](https://bestpractices.coreinfrastructure.org/projects/5014/badge)](https://bestpractices.coreinfrastructure.org/projects/5014)
[![Join the chat at https://gitter.im/ldo-cert-orochi/community](https://badges.gitter.im/LDO-CERT/orochi.svg)](https://gitter.im/ldo-cert-orochi?utm_source=badge&utm_medium=badge&utm_campaign=pr-badge&utm_content=badge)

---

> 🧠 **Orochi** — A modern, distributed web interface for collaborative memory forensics built on **Volatility 3**, **Django**, and **Dask**.

![Orochi](docs/images/orochi.png)

---

## Table of Contents

- [Orochi](#orochi)
  - [Table of Contents](#table-of-contents)
  - [About Orochi](#about-orochi)
  - [🚀 Fastest Way to Try Orochi](#fastest-way-to-try-orochi)
  - [⚙️ Architecture Overview](#architecture-overview)
  - [🧰 Getting Started](#getting-started)
    - [Installation](#installation)
      - [Clone the Repository](#clone-the-repository)
      - [Configure Environment Variables](#configure-environment-variables)
      - [Fast Docker Startup Flags](#fast-docker-startup-flags)
      - [Build or Pull the Images](#build-or-pull-the-images)
      - [Start the Stack](#start-the-stack)
      - [Update Plugins, Symbols \& Vendored Libraries](#update-plugins-symbols--vendored-libraries)
    - [⚡ Quick Start Guide](#quick-start-guide)
    - [🧪 Running Tests](#running-tests)
  - [🎥 Video Guide](#video-guide)
    - [📘 Documentation](#documentation)
  - [👥 Community](#community)
  - [🤝 Contributing](#contributing)
  - [🐉 Origin of the Name](#origin-of-the-name)

---

## About Orochi

**Orochi** is an open-source framework for collaborative forensic memory dump analysis.
It lets multiple analysts upload, analyze, and correlate memory dumps simultaneously via an intuitive web interface.

### Key Capabilities
- **Multi-OS Memory Forensics (Windows, Linux x86_64 & AArch64, macOS)**: Powered by Volatility 3 and distributed Dask workers with interactive **Process Tree**, **Process 360° Dossier**, **Network Topology & Geo-Map**, **Unified Timeline**, and **Single-Plugin Triage Ribbons**.
- **YARA-X Forensic Toolkit**: Centralized ruleset management (`/users/<username>/rules/`) with a dedicated **YARA Sandbox** tab (extracted `dumped_files` scanning with `.yara.json` sidecars, ad-hoc text & sample file scanning, and direct link to full **Retro-Hunt**), **MITRE ATT&CK metadata correlation** on `YaraScan`/`VadYaraScan`/`VmaYaraScan`, and 1-click **Generate YARA** rule builder from `malfind` injections.
- **Smart Symbol Assistant, DWARF & BTF ISF Builders**: Automated Windows PE table repair, Ubuntu/Debian debug package auto-resolution, `.deb`/`.rpm`/`.exe` package compilation, direct `vmlinux` + `System.map` `dwarf2json` ISF generation, and lightweight Linux BTF-based ISF generation via [`btf2json`](https://github.com/vobst/btf2json).
- **Collaborative Cases, CTF Mode & Integrations**: Shared investigation workspaces with evidence/findings, optional case dump sharing, MITRE ATT&CK coverage matrix, PDF/HTML/Markdown/STIX 2.1 reports (default DOCX/HTML templates auto-seeded), **dual-track CTF mode** (dedicated `orochi.ctf` app toggleable via `ENABLE_CTF_APP` with Jeopardy questions + Forensic Discovery vs. Ground Truth, Golden Case authoring, MITRE bonus, First Blood, YAML/JSON scenarios, and real-time WebSocket leaderboard), and integrations with MISP, TheHive 5, Cortex, SIEM (Splunk/Elastic/Sentinel), VirusTotal, ClamAV, and CAPE/Cuckoo.
- **Detection Rules Hub, Watchlists, Threat Intel Feeds & Host Baseline**: Unified **Detection Rules Hub** (`/rules-hub/`, `/api/detection-rules/`) covering Triage Sigma, Reactive Watchlists (including **MISP/STIX 2.1/CSV IOC feeds** with aging and automatic TLP propagation), Standing Hunts, and Suppression Rules; visual **Workflow Playbook Editor** (`/playbooks/workflow`) with conditional branching; and **Host Detail** pages (`/host/<id>/`) with Plotly risk trends, **Host Baseline** ("Set as Baseline" / "Diff vs Baseline" + `host.baseline_drift` events), and consecutive dump diffs.
- **Retro-Hunt, IOC Pivot & Fleet Hosts**: **Retro-Hunt** (`/hunt/`) runs one-shot or recurring **Standing Hunts** (text, YARA, or Sigma) sharded across Dask workers with live progress and an explicit 10,000-hit SQL cap, backed by a PostgreSQL `pg_trgm` scalar JSONB index. The **IOC Pivot** (`/ioc/<type>/pivot`) lists every dump and case where an indicator was seen. The **Hosts** directory (`/hosts/`) shows risk and diffs per host, and *high*-criticality hosts get priority notifications.
- **Triage Workbench & Workflow Runs**: triage findings keep a stable fingerprint across re-evaluations and support bulk dispositions and promotion to a case ("In case X"). Each workflow run has a live graph viewer (`/playbooks/run/<id>`). Team/global playbooks and **automation packs** (`orochi-automation-pack/v1`) move playbooks, watchlists and rules between instances.
- **Governance**: **TLP 2.0 / PAP** marking on cases and dumps, carried by every export and blocking RED / AMBER+STRICT data from MISP, TheHive, Cortex, sandboxes, SIEM and remote LLMs (audited). **Service accounts** with case-scoped tokens. A scheduler that runs by default (`cron` service) with retention, integrity sweep and stalled-run jobs. Row annotations survive plugin re-runs.
- **Triage Dispositions, Global IOC Correlation & Operations**: Analyst triage dispositions (`False Positive` / `Accepted` / `Escalated`) with scoped suppression rules, a shared **Global Indicator Archive** with TTL-cached Threat Intel enrichment and cross-dump/cross-case sighting badges, Admin **Operations** (`/operations`) and **Audit Trail** (`/audit`) dashboards, scoped/expiring API tokens with Redis rate limiting, HMAC-signed async webhooks (`X-Orochi-Signature`), visual `ResultRun` diffs, and keyboard-first navigation (`Ctrl+K` `>` Command Palette and DataTables `j`/`k`/`d`/`a`/`p` shortcuts).
- **Bilingual Web Interface (EN / IT)**: Full English and Italian UI and JavaScript localization (`django` + `djangojs` catalogs via `set_language` cookie and `Accept-Language` fallback) with a CSP-safe `EN` / `IT` switcher across navigation, Workbench, Cases, Triage & Forensics, Search & Playbooks, Operations, Symbols, User Settings, and CTF workspaces.

![Orochi-main](docs/animations/000_orochi_main.gif)

---

## 🚀 Fastest Way to Try Orochi <a id="fastest-way-to-try-orochi"></a>

If you just want to get hands-on immediately:

```bash
git clone https://github.com/LDO-CERT/orochi.git
cd orochi
cp .envs/.local/.django.example .envs/.local/.django
echo "DJANGO_SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(50))')" >> .envs/.local/.django
docker compose up
```

Then open [https://localhost](https://localhost) and log in with:
**Username:** `admin` **Password:** `admin`

> 🔒 **Note:** Self-registration is disabled by default (`DJANGO_ACCOUNT_ALLOW_REGISTRATION=False`). Set it to `True` in `.envs/.local/.django` if you want users to register via **Sign Up**.

At first run, Orochi will need to download **Volatility plugins** and **symbol files**.
You can do this directly from the **Admin Page** or by running the management commands described below.

---

## ⚙️ Architecture Overview <a id="architecture-overview"></a>

Orochi combines the power of Volatility 3 with distributed task management and a modern web stack:

- 🧩 **[Volatility 3](https://github.com/volatilityfoundation/volatility3):** Memory forensics framework for extracting digital artifacts.
- ⚙️ **[Dask](https://github.com/dask/dask):** Parallel computing library that distributes plugin execution across workers.
- 🗄️ **[PostgreSQL](https://www.postgresql.org/):** Database for user and analysis metadata.
- ✉️ **[Mailpit](https://github.com/axllent/mailpit):** Local SMTP service for user registration emails.
- 🧱 **[Django WSGI / ASGI](https://www.djangoproject.com/):** Core web backend, including real-time WebSocket updates.
- 🔁 **[Redis](https://github.com/redis/redis):** Message broker and cache for asynchronous communications.
- 🌐 **[Nginx](https://github.com/nginx/nginx):** Reverse proxy providing HTTPS termination.
- 🐳 **[Docker Compose](https://docs.docker.com/compose/):** Orchestrates the entire Orochi stack for both x64 and arm64 platforms.

```mermaid
flowchart TB
  %% Orientation: Top -> Bottom

  %% Frontend (visible label)
  subgraph FRONTEND[Frontend]
    direction TB
    client["Client (Browser)"]
    nginx["Nginx (Reverse Proxy)"]
  end

  %% Application Layer
  subgraph APP[Application Layer]
    direction TB
    wsgi["Django WSGI (REST / Pages)"]
    asgi["Django ASGI (WebSockets / Realtime)"]
  end

  %% Core Services
  subgraph CORE[Core Services]
    direction TB
    postgres["PostgreSQL (Primary Datastore)"]
    redis["Redis (Cache & Channels)"]
    mailpit["Mailpit (SMTP for Sign-up)"]
  end

  %% Distributed Execution
  subgraph DASK[Distributed Execution]
    direction TB
    scheduler["Dask Scheduler"]
    worker1["Dask Worker 01 (Volatility 3)"]
    worker2["Dask Worker 02 (Volatility 3)"]
  end

  storage["Uploads Storage (/media/uploads)"]

  %% Ingress
  client -->|HTTPS| nginx
  nginx --> wsgi
  nginx --> asgi

  %% Database access
  wsgi <-->|auth, metadata, results R/W| postgres
  asgi -->|state / R/W| postgres

  %% Redis roles
  wsgi -->|cache| redis
  asgi -->|channels| redis

  %% Email (SMTP)
  wsgi -->|SMTP| mailpit

  %% Task submission & execution
  wsgi -->|submit tasks| scheduler
  scheduler --> worker1
  scheduler --> worker2

  %% Files
  wsgi <-->|upload/download| storage
  worker1 <-->|read/write| storage
  worker2 <-->|read/write| storage
  worker1 -->|store analysis results| postgres
  worker2 -->|store analysis results| postgres
```

---

## 🧰 Getting Started <a id="getting-started"></a>

### Installation

Orochi supports **multi-architecture builds** for both `x64 (amd64)` and `arm64` systems (e.g., Apple Silicon).

#### Clone the Repository

```bash
git clone https://github.com/LDO-CERT/orochi.git
cd orochi
```

#### Configure Environment Variables

Set your environment configuration in `.envs/.local/.postgres` (or copy from the template):

```ini
POSTGRES_HOST=postgres
POSTGRES_PORT=5432
POSTGRES_DB=orochi
POSTGRES_USER=debug
POSTGRES_PASSWORD=debug
DATABASE_URL=postgresql://debug:debug@postgres:5432/orochi
```

And copy the example `.envs/.local/.django` configuration:

```bash
cp .envs/.local/.django.example .envs/.local/.django
```

Then set a unique `DJANGO_SECRET_KEY` (mandatory, Orochi refuses to start without it; it also protects the encrypted service API keys):

```bash
echo "DJANGO_SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(50))')" >> .envs/.local/.django
```

> ⚠️ **Upgrading from ≤ 2.7.0 without `DJANGO_SECRET_KEY`?** Your instance was using the public default key. Set a new key, put the old default from the `config/settings/local.py` history (now `production.py`) in `DJANGO_SECRET_KEY_FALLBACKS`, then run `python manage.py reencrypt_service_keys` (see the Admin Guide). Postgres, Redis and the Dask scheduler are now published on `127.0.0.1` only.

```ini
USE_DOCKER=yes
IPYTHONDIR=/app/.ipython
REDIS_URL=redis://redis:6379/0
DASK_SCHEDULER_URL=tcp://scheduler:8786
# Plus paths for YARA, symbols, uploads, and optional LDAP settings
```

> 💡 **Tip:** You can adjust the number of Dask workers in `docker-compose.yml` by editing the `replicas` value under the **worker** service.

#### Fast Docker Startup Flags

The `django_wsgi` startup script (`compose/local/django/start`) supports these environment variables to speed up container restarts in production or development (it also reads `GUNICORN_WORKERS` and `GUNICORN_THREADS`, see the [Admin Guide](docs/Admin-Guide.md#fast-docker-startup-flags), which also explains how to rebuild the Tailwind CSS):

| Variable                 | Default | Description                                                                                                        |
| :----------------------- | :-----: | :----------------------------------------------------------------------------------------------------------------- |
| `TAILWIND_REBUILD`       |   `0`   | Set to `1` to rebuild `tailwind_dist.css` on start; defaults to `0` so production containers start offline using the image's pre-built CSS. |
| `COLLECTSTATIC_ON_START` |   `0`   | Runs `collectstatic` only when `1`, on first boot, or when files in `orochi/static` are newer than the stamp file. |
| `TAILWIND_WATCH`         |   `0`   | Set to `1` in local frontend development to run `python manage.py tailwind watch` in the background.               |

#### Build or Pull the Images

To pull prebuilt images:

```bash
docker compose pull
```

Or build locally with automatic architecture detection:

```bash
# Auto-detects your system architecture (amd64/arm64) and builds accordingly
docker compose build
```

**For production deployment** with bind mounts and ModSecurity WAF:

Create a local `docker-compose.override.yml` file (not tracked in git) to customize:
- Volume bind mounts for persistent data (`../orochi_data/nginx/`, etc.)
- Environment variables and proxy settings
- Service-specific configurations

The build automatically detects your system architecture (ARM64 for Apple Silicon, Raspberry Pi, AWS Graviton; x86_64 for standard servers) and compiles all services accordingly—no manual configuration or TARGETARCH export needed.

See `docker-compose.override.yml.example` in the repo for reference on the structure and available options.

#### Start the Stack

```bash
docker compose up
```

Check the running containers:

```bash
docker ps -a
```

Example output:

```
NAME                 IMAGE                                COMMAND                  SERVICE       STATUS
orochi-worker-2      ghcr.io/ldo-cert/orochi_worker:new   "/usr/bin/tini -g --…"   worker        Up 5 weeks
orochi_nginx         ghcr.io/ldo-cert/orochi_nginx:new    "/docker-entrypoint.…"   nginx         Up 2 weeks (healthy)   0.0.0.0:443->443/tcp
...
```

Once the containers are running, Orochi will be available at:
🔗 [https://127.0.0.1](https://127.0.0.1)

#### Update Plugins, Symbols & Vendored Libraries

```bash
# Sync Volatility plugins and symbols
docker compose run --rm django_wsgi python manage.py plugins_sync
docker compose run --rm django_wsgi python manage.py symbols_sync

# Check for newer releases of vendored JS/CSS libraries (DataTables, Marked, SweetAlert2, etc.)
docker compose run --rm django_wsgi python manage.py update_vendor_js --check

# Safely download and update vendored libraries with integrity & token verification
docker compose run --rm django_wsgi python manage.py update_vendor_js --update
```

> ⚙️ These commands can also be executed directly from the Admin page or container CLI.

---

### ⚡ Quick Start Guide <a id="quick-start-guide"></a>

1. Log in as `admin` / `admin` (or enable `DJANGO_ACCOUNT_ALLOW_REGISTRATION=True` in `.envs/.local/.django` to register via **Sign Up**)
2. Upload a memory dump (supports `.raw`, `.mem`, and zipped files), organize it into a folder, and choose an OS and color label
3. Orochi automatically runs enabled Volatility plugins in parallel via **Dask** with real-time tracking in the **Activity Drawer** (or launch an **Auto-Triage** or **Workflow Playbook**)
4. View results in the modernized DataTables workbench, inspect the **Process Tree**, **IOC Hub**, **Network Graph**, **Timeline Stream**, **Watchlists**, and **Host** risk/diff timelines, and export to CSV/Excel/JSON/XML/STIX/MISP
5. Group evidence and findings into **Cases** (with MITRE ATT&CK mapping, PDF/HTML/Markdown/STIX reports, SIEM/TheHive/CAPE Sandbox integrations, and **CTF Challenge Mode** for training)


**Default URLs:**

| Service         | URL                                                                                         |
| --------------- | ------------------------------------------------------------------------------------------- |
| Orochi Homepage | [https://127.0.0.1](https://127.0.0.1)                                                      |
| Admin Panel     | [https://127.0.0.1/admin](https://127.0.0.1/admin)                                          |
| Mailpit         | [http://127.0.0.1:8025](http://127.0.0.1:8025)                                              |
| Dask Dashboard  | [https://127.0.0.1/dask/](https://127.0.0.1/dask/) (or `http://127.0.0.1:8787` w/ override) |

---

### 🧪 Running Tests <a id="running-tests"></a>

Orochi includes comprehensive automated tests with **pytest** covering API routers, dual-auth gateways, Dask concurrency, forensic graphs, UI views, and vendored frontend assets:

```bash
# Run the complete test suite via Docker Compose
docker compose exec django_wsgi pytest

# Run API, security, and collaborative forensic tests
docker compose exec django_wsgi pytest orochi/api/tests/test_backend_api_and_security.py
docker compose exec django_wsgi pytest orochi/website/tests/test_graph_and_case_collaboration.py
docker compose exec django_wsgi pytest orochi/website/tests/test_security_and_dask_refactoring.py
docker compose exec django_wsgi pytest orochi/website/tests/test_frontend_and_htmx_views.py

# Run the frontend vendor asset verification test
docker compose exec django_wsgi pytest orochi/website/tests/test_vendor_assets.py

# Or run locally with uv, from the repository root (requires PostgreSQL on localhost:5432; no env file needed):
uv run pytest
uv run ruff check .
uv run ruff format --check .
```

> The published images leave out the test tools: build them with `--build-arg INSTALL_DEV=true` to run `pytest` inside the containers. The full suite takes about 10 minutes; run one pytest process at a time, since the tests share the test database.

For the gated image publication and release-tag process, see the [Release Guide](docs/Release-Guide.md).

---

## 🎥 Video Guide <a id="video-guide"></a>

[![Watch on YouTube](https://img.youtube.com/vi/9g8EfC0OK7k/0.jpg)](https://youtu.be/9g8EfC0OK7k)

**Watch a complete 15-minute setup and walkthrough** showing how to install, configure, and use Orochi.

**Guide Timestamps:**

- **00:00** ➡️ _Introduction:_ Cloning the GitHub repository
- **00:30** ➡️ _Docker Launch:_ Starting Orochi with `docker-compose up`
- **03:00** ➡️ _Platform Access:_ Opening the web interface
- **03:35** ➡️ _Admin Configuration:_ Downloading plugins & symbols
- **04:00** ➡️ _Dask Monitoring:_ Observing parallel analysis tasks
- **05:20** ➡️ _Memory Dump Upload:_ Uploading and analyzing a file
- **10:45** ➡️ _Download Process:_ Retrieving dumped artifacts
- **12:15** ➡️ _Regipy Plugins:_ Viewing parsed registry data
- **12:40** ➡️ _Hex Viewer:_ Navigating memory data in hex
- **14:35** ➡️ _Bookmarks:_ Saving and revisiting filtered results

---

### 📘 Documentation <a id="documentation"></a>

- [Users Guide](docs/Users-Guide.md)
- [Cases & CTF Mode Guide](docs/Cases-and-CTF-Guide.md)
- [Admin Guide](docs/Admin-Guide.md)
- [Services & MaxMind Guide](docs/Services-and-MaxMind-Guide.md)
- [API Guide](docs/API-Guide.md)
- [Deploy to Swarm Guide](docs/Deploy-to-Swarm-Guide.md)
- [Postgres Upgrade Guide](docs/Postgres-Upgrade-Guide.md)

---

## 👥 Community <a id="community"></a>

Join discussions and get help on [Gitter](https://gitter.im/ldo-cert-orochi/community).
We welcome questions, feedback, and new ideas to improve Orochi!

> 💡 **Tip:** You can also open GitHub Discussions or Issues directly in this repository.

---

## 🤝 Contributing <a id="contributing"></a>

We love community contributions!
Please review the [Contributing Guidelines](CONTRIBUTING.md) and [Code of Conduct](CODE_OF_CONDUCT.md).

> 🧩 Pull requests are welcome — from typo fixes to new integrations and plugin improvements.

---

## 🐉 Origin of the Name <a id="origin-of-the-name"></a>

> _"Its eyes are like akakagachi, it has one body with eight heads and eight tails. Moss and cypress grow on its back, its belly is constantly bloody and inflamed."_

[Read the full legend on Wikipedia →](https://en.wikipedia.org/wiki/Yamata_no_Orochi)

🗡️ _Let's go cut tails and find your Kusanagi-no-Tsurugi!_

---

© 2026 LDO-CERT — Collaborative Memory Forensics Platform

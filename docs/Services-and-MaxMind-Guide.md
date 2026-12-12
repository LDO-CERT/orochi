# Orochi Services and MaxMind Configuration Guide

_Comprehensive Integration Manual for External Threat Intelligence, Local LLMs, Notifications, and Geolocation Forensics_

---

## Table of Contents

- [Orochi Services and MaxMind Configuration Guide](#orochi-services-and-maxmind-configuration-guide)
  - [Table of Contents](#table-of-contents)
  - [Overview \& Architecture](#overview--architecture)
  - [Managing Services in Orochi](#managing-services-in-orochi)
    - [Service Schema \& Global Proxy Configuration](#service-schema--global-proxy-configuration)
      - [Proxy Configuration Syntax](#proxy-configuration-syntax)
  - [External Services Configuration](#external-services-configuration)
    - [1. VirusTotal](#1-virustotal)
      - [Admin Form Configuration:](#admin-form-configuration)
      - [How It Operates:](#how-it-operates)
      - [Peculiar Details \& Rate Limiting:](#peculiar-details--rate-limiting)
    - [2. MISP (Malware Information Sharing Platform)](#2-misp-malware-information-sharing-platform)
      - [Admin Form Configuration:](#admin-form-configuration-1)
      - [How It Operates:](#how-it-operates-1)
      - [Peculiar Details \& Robustness:](#peculiar-details--robustness)
    - [3. Ollama (Local Large Language Model)](#3-ollama-local-large-language-model)
      - [Docker Compose Profile Activation](#docker-compose-profile-activation)
      - [Managing Models (Add, List, Test, Remove)](#managing-models-add-list-test-remove)
        - [1. Pulling / Adding Models](#1-pulling--adding-models)
        - [2. Listing Installed Models](#2-listing-installed-models)
        - [3. Testing Model Execution Interactively](#3-testing-model-execution-interactively)
        - [4. Removing / Deleting Models](#4-removing--deleting-models)
      - [Orochi Admin Configuration](#orochi-admin-configuration)
      - [Forensic Case Executive Summaries](#forensic-case-executive-summaries)
        - [Data Flow \& Template Context Variables](#data-flow--template-context-variables)
        - [Sample Custom Report Template](#sample-custom-report-template)
        - [Air-Gapped Inference \& Chain of Custody](#air-gapped-inference--chain-of-custody)
      - [Hardware Acceleration (GPU Passthrough)](#hardware-acceleration-gpu-passthrough)
    - [4. Webhook Notifications](#4-webhook-notifications)
      - [Admin Form Configuration:](#admin-form-configuration-2)
      - [Outbound Headers, Payload & Reliable Delivery](#outbound-headers-payload--reliable-delivery)
    - [5. Slack Alerts](#5-slack-alerts)
      - [Admin Form Configuration:](#admin-form-configuration-3)
      - [Slack Message Format:](#slack-message-format)
    - [6. Email Notifications](#6-email-notifications)
      - [Admin Form Configuration:](#admin-form-configuration-4)
      - [Mail Server Delivery Settings:](#mail-server-delivery-settings)
    - [7. AbuseIPDB (IP Reputation Forensics)](#7-abuseipdb-ip-reputation-forensics)
      - [Admin Form Configuration:](#admin-form-configuration-5)
      - [Forensic Capabilities:](#forensic-capabilities)
    - [8. AlienVault OTX (Open Threat Exchange)](#8-alienvault-otx-open-threat-exchange)
      - [Admin Form Configuration:](#admin-form-configuration-6)
      - [Forensic Capabilities:](#forensic-capabilities-1)
    - [9. GreyNoise (Internet Scanner \& Noise Reduction)](#9-greynoise-internet-scanner--noise-reduction)
      - [Admin Form Configuration:](#admin-form-configuration-7)
      - [Forensic Capabilities:](#forensic-capabilities-2)
    - [10. NetAPI (Honeypot Attacker IPs and Malware / Phishing Domains)](#10-netapi-honeypot-attacker-ips-and-malware--phishing-domains)
      - [Admin Form Configuration:](#admin-form-configuration-8)
      - [Privacy: what leaves Orochi](#privacy-what-leaves-orochi)
      - [Results and limits:](#results-and-limits)
    - [11. SIEM, TheHive and CAPE Sandbox](#11-siem-thehive-and-cape-sandbox)
      - [SIEM (Splunk HEC / Elastic / Microsoft Sentinel)](#siem-splunk-hec--elastic--microsoft-sentinel)
      - [TheHive 5](#thehive-5)
      - [CAPE / Cuckoo Sandbox](#cape--cuckoo-sandbox)
    - [Testing External Service Connections](#testing-external-service-connections)
  - [User Notification Preferences](#user-notification-preferences)
  - [MaxMind GeoIP \& ASN Forensics Configuration](#maxmind-geoip--asn-forensics-configuration)
    - [Overview \& Forensic Capabilities](#overview--forensic-capabilities)
    - [Required Database Files](#required-database-files)
    - [Obtaining Databases from MaxMind](#obtaining-databases-from-maxmind)
    - [File Placement \& Container Ingestion](#file-placement--container-ingestion)
      - [Build-Time Ingestion (Default)](#build-time-ingestion-default)
    - [Zero-Rebuild Volume Mount (Recommended)](#zero-rebuild-volume-mount-recommended)
    - [Automating Updates with geoipupdate](#automating-updates-with-geoipupdate)
    - [Enabling Plugin MaxMind Checks in Admin](#enabling-plugin-maxmind-checks-in-admin)
    - [Verification \& Testing](#verification--testing)
      - [1. Verify Files Inside the Running Container](#1-verify-files-inside-the-running-container)
      - [2. Test the REST API Endpoint](#2-test-the-rest-api-endpoint)
      - [3. Inspect the UI](#3-inspect-the-ui)
  - [Troubleshooting \& Diagnostics](#troubleshooting--diagnostics)

---

## Overview & Architecture

Orochi provides modular extension points to enrich volatile memory analysis with threat intelligence, automated notifications, local AI reasoning, and IP geolocation:

```mermaid
flowchart TD
  subgraph Orochi Core
    Admin["Django Admin (/admin/website/service/)"]
    Engine["Analysis Engine & Dask Workers"]
    Cases["Case Management Workspace"]
    UI["Web UI & Analysis Tables"]
  end

  subgraph Threat Intelligence
    VT["VirusTotal API v3"]
    MISP["MISP Instance"]
  end

  subgraph Local AI Reasoning
    Ollama["Ollama LLM Engine (:11434)"]
  end

  subgraph Notification Pipelines
    Webhook["External Webhooks / SOAR"]
    Slack["Slack Incoming Webhook"]
    Email["SMTP / Mailpit"]
  end

  subgraph Geolocation & ASN
    MaxMind["MaxMind GeoLite2 (/maxmind/*.mmdb)"]
  end

  Admin -->|Configures| Engine
  Engine -->|Hash Lookup| VT
  UI -->|Export Artifacts| MISP
  Cases -->|Executive Summary| Ollama
  Engine -->|Dump & Task Alerts| Webhook
  Engine -->|Dump & Task Alerts| Slack
  Engine -->|Dump & Task Alerts| Email
  UI -->|IP Geolocation Lookup| MaxMind
```

---

## Managing Services in Orochi

All external services are managed centrally from the **Orochi Admin Interface**:

1. Log into Orochi as a superuser at `https://localhost/admin`.
2. Under **WEBSITE**, click **Services** (`/admin/website/service/`).
3. Click **Add Service** (`/admin/website/service/add/`).

![Admin Services Types](images/075_admin_services_types.png)

### Service Schema & Global Proxy Configuration

Every service record in Orochi consists of five standard fields:

| Field          | Type            | Description                                                                                                                                                                                                                                                                         |
| :------------- | :-------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Name**       | Dropdown Choice | One of the 14 supported service types: `VirusTotal`, `MISP`, `Ollama`, `Webhook`, `Slack`, `Email`, `AbuseIPDB`, `AlienVault OTX`, `GreyNoise`, `SIEM (Splunk HEC / Elastic / Sentinel)`, `TheHive`, `CAPE / Cuckoo Sandbox`, `Cortex`, `NetAPI`. Each service type is unique in the database. |
| **Url**        | CharField (250) | Endpoint URL, host connection string, or target email address depending on the service.                                                                                                                                                                                             |
| **Key**        | CharField (250) | API AuthKey, Bearer token, or Model Name (in the case of Ollama). **Encrypted at rest with AES-256-GCM.**                                                                                                                                                           |
| **Proxy**      | JSONField       | Optional JSON dictionary configuring HTTP/HTTPS proxy gateways.                                                                                                                                                                                                                     |
| **Verify ssl** | BooleanField    | Verify the service TLS certificate (MISP, SIEM, TheHive, CAPE). Enabled for new services; services created before the upgrade keep it disabled to preserve the previous behaviour. Disable only for self-hosted instances with self-signed certificates.                            |

> [!NOTE]
> **Zero-Trust Encryption at Rest:**
> All service credentials stored in the `Key` field are encrypted at rest using AES-256-GCM derived from Django's `SECRET_KEY`. Values in the database are prefixed with `enc:`. The application automatically decrypts keys upon access via the `Service.decrypted_key` property. Plaintext keys are migrated automatically on save. After rotating `DJANGO_SECRET_KEY`, run `python manage.py reencrypt_service_keys` (see the Admin Guide).

#### Proxy Configuration Syntax

When Orochi operates within an enterprise intranet or air-gapped network requiring an outbound proxy, configure the **Proxy** field as a valid JSON object:

```json
{
  "http": "http://proxy.corp.internal:8080",
  "https": "http://proxy.corp.internal:8080"
}
```

If the proxy requires authentication:

```json
{
  "http": "http://username:password@proxy.corp.internal:8080",
  "https": "http://username:password@proxy.corp.internal:8080"
}
```

> [!TIP]
> Leave the **Proxy** field blank if Orochi connects directly to the Internet or to internal Docker containers (e.g. `http://ollama:11434`).

---

## External Services Configuration

### 1. VirusTotal

The **VirusTotal** integration automatically calculates the SHA-256 checksums of executable files and binary artifacts dumped by Volatility plugins (such as `windows.dumpfiles.DumpFiles`, `windows.malfind.Malfind`, and `windows.procdump.ProcDump`) and queries VirusTotal via the official `vt-py` client.

![admin-services-vt](images/037_admin_services.png)

#### Admin Form Configuration:
- **Name:** Select `VirusTotal`
- **Url:** Optional / informational (can be set to `https://www.virustotal.com/api/v3` or left blank)
- **Key:** Your **VirusTotal API Key** (32 or 64 hex characters)
- **Proxy:** Optional proxy JSON object if outbound access requires routing

#### How It Operates:
1. In the Admin panel (**WEBSITE -> Plugins**), ensure plugins that dump files have the `vt_check` checkbox enabled.
2. When Dask workers finish dumping files to `/media/uploads/<dump_index>/<plugin>/`, Orochi's background task executes `run_vt(filepath)` asynchronously.
3. The file's SHA-256 hash is computed and queried against VirusTotal (`/files/{sha256}`).
4. If found, a cached report `<filepath>.vt.json` is generated containing detection statistics (`positives`, `total`, `scan_date`, `permalink`).
5. The web interface displays colored detection badges on extracted files. Clicking the badge reveals engine detection metrics and links directly to the VirusTotal analysis report.

#### Peculiar Details & Rate Limiting:
> [!WARNING]
> **Public vs. Enterprise API Quotas:**  
> Free public VirusTotal API keys are strictly limited to **4 requests per minute** and **500 requests per day**. If a memory plugin dumps 150 executables simultaneously, the worker will hit API rate limits (`[VT] QuotaExceededError`).  
> - For production environments with high dump volume, use an Enterprise/Private API key.  
> - With a public API key, restrict `vt_check` to targeted plugins (e.g. `windows.malfind` only) rather than broad dumpers like `windows.dumpfiles`.

---

### 2. MISP (Malware Information Sharing Platform)

The **MISP** service allows forensic investigators to export extracted memory dumps, executable binaries, and associated threat metadata directly into an existing MISP threat sharing instance.

#### Admin Form Configuration:
- **Name:** Select `MISP`
- **Url:** Full URL of your MISP instance (e.g., `https://misp.cyber.internal`)
- **Key:** MISP **Automation AuthKey** (generated under *MISP -> Administration -> List Users -> View User -> Auth Key*)
- **Proxy:** Optional proxy JSON object

#### How It Operates:
1. In Orochi's dumped file view, click the **Export to MISP** button (`/export?path=...`).
2. Orochi initializes `PyMISP(url, key, ssl=service.verify_ssl, proxies=proxy)`.
3. Orochi automatically creates a new MISP event titled:
   ```
   From orochi: <plugin_name>@<dump_name>
   ```
4. It attaches a `FileObject` containing the actual dumped binary artifact.
   The event distribution is `MISP_EVENT_DISTRIBUTION` (default `0`, your organisation only), never wider than the dump's TLP allows: AMBER, AMBER+STRICT and RED stay in your organisation, GREEN at most in your community. IOC exports from the IOC Hub use the same rule.
5. **Automated Signature Correlation:**
   - If **ClamAV** scanned the dumped file and discovered malware, Orochi automatically attaches an `av-signature` object (`software: clamav`, `signature: <signature_name>`) and references it to the file with an `attributed-to` relationship.
   - If **VirusTotal** analysis exists (`<filepath>.vt.json`), detection counts and permalinks are included in the event notes.

#### Peculiar Details & Robustness:
> [!NOTE]
> TLS certificate verification is controlled per service via the **Verify ssl** (`Service.verify_ssl`) checkbox: enabled by default for newly created services, and disableable for internal labs using self-signed CA certificates.
>
> **File export robustness ([#1547](https://github.com/LDO-CERT/orochi/issues/1547)):**
> - **Flexible Path Resolution:** Eliminates previous fixed-depth string assumptions (`split('/')`), supporting arbitrary storage mount depths and direct query parameter overrides (`?dump=<idx>&plugin=<plugin>`).
> - **Pre-Flight Disk Verification:** Verifies the physical presence of dumped files on disk before creating `FileObject`, returning clear 400 errors if files were purged.
> - **Connection Testing:** Administrators can test live connectivity and verify API keys in **Admin -> Services** via `/service/test-connection`.

---

### 3. Ollama (Local Large Language Model)

Orochi integrates with **Ollama** to provide private, on-premise AI-driven executive summaries for forensic cases (`Case` model). It summarizes extracted findings, MITRE ATT&CK techniques, and suspicious activity into human-readable forensic reports without transmitting sensitive memory artifacts outside your environment.

#### Docker Compose Profile Activation

Ollama is pre-configured as a container service in `docker-compose.yml` under Docker Compose profile `[ "ollama" ]`:

```yaml
  ollama:
    image: ollama/ollama:latest
    profiles: [ "ollama" ]
    container_name: orochi_ollama
    hostname: ollama
    restart: always
    ports:
      - "127.0.0.1:11434:11434"
    volumes:
      - ./ollama_data:/root/.ollama
```

Because it uses a profile, `docker compose up` will **not** start Ollama automatically. You must activate the profile:

```bash
# Start Ollama alongside existing running containers
docker compose --profile ollama up -d ollama

# Or start the entire Orochi stack including Ollama
docker compose --profile ollama up -d
```

Verify that the Ollama container is running:
```bash
docker ps --filter "name=orochi_ollama"
```

#### Managing Models (Add, List, Test, Remove)

All Ollama models are stored in the host volume `./ollama_data` (mapped to `/root/.ollama` inside the container), guaranteeing models persist across container rebuilds.

##### 1. Pulling / Adding Models
Download your preferred LLM into the Ollama container:

```bash
# Pull default recommended model (Llama 3 8B)
docker exec -it orochi_ollama ollama pull llama3

# Alternative high-performance models:
docker exec -it orochi_ollama ollama pull mistral
docker exec -it orochi_ollama ollama pull qwen2.5:7b
docker exec -it orochi_ollama ollama pull gemma2:9b

# Lightweight model for CPU-only environments:
docker exec -it orochi_ollama ollama pull llama3.2:1b
```

##### 2. Listing Installed Models
To view all models currently downloaded and available:

```bash
docker exec -it orochi_ollama ollama list
```
*Example output:*
```text
NAME               ID              SIZE      MODIFIED
llama3:latest      365c0bd3c000    4.7 GB    2 hours ago
mistral:latest     2ae6f6dd7a3d    4.1 GB    1 day ago
```

##### 3. Testing Model Execution Interactively
Verify inference directly from the CLI:

```bash
docker exec -it orochi_ollama ollama run llama3 "Summarize the primary purpose of memory forensics in one paragraph."
```

##### 4. Removing / Deleting Models
To free disk space, remove models that are no longer needed:

```bash
docker exec -it orochi_ollama ollama rm mistral
```

#### Orochi Admin Configuration

In the Orochi Admin interface (**WEBSITE -> Services -> Add Service**):

- **Name:** Select `Ollama`
- **Url:** `http://ollama:11434`  
  *(When running within the Docker Compose network, use the service hostname `ollama`. If hosting Ollama on another dedicated machine, provide `http://<ip-or-hostname>:11434`)*
- **Key:** **The Model Name to use** (e.g. `llama3`, `mistral`, `qwen2.5:7b`)  
  *(If left blank, Orochi defaults to `llama3`)*
- **Proxy:** Leave blank (direct container communication)

> [!IMPORTANT]
> **The `Key` field represents the Model Name:**  
> In Orochi's implementation (`orochi/website/views/cases.py`), the `Key` field (`decrypted_key`) is mapped directly to the target LLM:
> ```python
> model_name = ollama_service.decrypted_key or "llama3"
> ```
> If you pulled a different model (e.g., `qwen2.5:7b`), enter `qwen2.5:7b` into the **Key** field!

#### Forensic Case Executive Summaries

Once configured:
1. Open any Case from the left sidebar (`/case/<pk>`).
2. Click **Generate Report** on the case detail screen.
3. Select an executive report template and toggle **Generate AI Summary with Ollama** to `true`.
4. Orochi compiles all logged findings, severity rankings, and MITRE ATT&CK techniques, prompts Ollama via `/api/generate`, and injects the synthesized report into the rendered document.

##### Data Flow & Template Context Variables
When generating an automated report (`POST /case_report/<id>`), Orochi passes the following structured variables to the selected `ReportTemplate`:

| Context Variable  | Type                      | Description                                                                                         |
| :---------------- | :------------------------ | :-------------------------------------------------------------------------------------------------- |
| `case`            | `Case` object             | The case entity (name, description, author, creation timestamp).                                    |
| `findings`        | `QuerySet[Finding]`       | All findings logged under the case, including `severity`, `note`, `mitre_attack_technique`, `tags`. |
| `evidences`       | `QuerySet[Evidence]`      | Associated memory dumps and disk artifacts.                                                         |
| `timeline_events` | `QuerySet[TimelineEvent]` | Chronological forensic timeline milestones.                                                         |
| `ai_summary`      | `str`                     | Raw markdown output generated by the local Ollama LLM.                                              |
| `ai_summary_html` | `str`                     | Pre-rendered HTML converted from markdown using `marko`.                                            |

##### Sample Custom Report Template
Admins can upload customized HTML/Jinja templates via **Report Templates** in the admin or cases interface:

```html
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Incident Report - {{ case.name }}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; padding: 2rem; color: #1e293b; }
    .header { border-bottom: 2px solid #3b82f6; padding-bottom: 1rem; margin-bottom: 1.5rem; }
    .ai-box { background: #f8fafc; border-left: 4px solid #3b82f6; padding: 1.25rem; border-radius: 0.5rem; margin: 1.5rem 0; }
    .finding-badge { font-weight: bold; padding: 2px 8px; border-radius: 4px; font-size: 0.85em; }
    .severity-Critical { background: #fee2e2; color: #dc2626; }
    .severity-High { background: #ffedd5; color: #ea580c; }
  </style>
</head>
<body>
  <div class="header">
    <h1>Incident Report: {{ case.name }}</h1>
    <p><strong>Date:</strong> {{ case.created_at|date:"Y-m-d H:i:s" }} | <strong>Lead Analyst:</strong> {{ case.user.username }}</p>
  </div>

  <h2>1. AI Executive Summary (Ollama)</h2>
  <div class="ai-box">
    {% if ai_summary_html %}
      {{ ai_summary_html|safe }}
    {% elif ai_summary %}
      {{ ai_summary|linebreaks }}
    {% else %}
      <em>No AI executive summary generated.</em>
    {% endif %}
  </div>

  <h2>2. Detailed Forensic Findings</h2>
  <ul>
    {% for f in findings %}
      <li>
        <span class="finding-badge severity-{{ f.severity }}">{{ f.severity }}</span>
        <strong>{{ f.mitre_attack_technique|default:"Observation" }}:</strong> {{ f.note }}
      </li>
    {% empty %}
      <li>No findings logged for this case.</li>
    {% endfor %}
  </ul>
</body>
</html>
```

##### Air-Gapped Inference & Chain of Custody
- **Zero Data Leakage:** Inference is performed strictly via local HTTP within the Docker Compose network (`http://ollama:11434`). Prompts never transit third-party cloud APIs.
- **Auditable Prompts:** The prompt strictly incorporates structured incident facts (`case.name`, `findings.severity`, `findings.mitre_attack_technique`, and `findings.note`), guaranteeing forensic reproducibility.

#### Hardware Acceleration (GPU Passthrough)

To accelerate Ollama with an NVIDIA GPU, edit the `ollama` block in `docker-compose.yml`:

```yaml
  ollama:
    image: ollama/ollama:latest
    profiles: [ "ollama" ]
    container_name: orochi_ollama
    hostname: ollama
    restart: always
    ports:
      - "127.0.0.1:11434:11434"
    volumes:
      - ./ollama_data:/root/.ollama
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: all
              capabilities: [gpu]
```

---

### 4. Webhook Notifications

The **Webhook** service dispatches outbound HTTP POST requests to third-party endpoints (SOAR platforms like Shuffle or Tines, SIEM ingress, or custom APIs) whenever memory dump processing finishes or background tasks complete.

#### Admin Form Configuration:
- **Name:** Select `Webhook`
- **Url:** Target HTTP/HTTPS endpoint (e.g. `https://soar.corp.internal/webhook/orochi-alerts`)
- **Key:** Optional **Shared Secret / Bearer Token**. If populated, Orochi automatically appends both:
  - `Authorization: Bearer <key>`
  - `X-Orochi-Signature: sha256=<hmac-sha256-hex>` (computed over the compact sorted-key UTF-8 JSON request body)
- **Proxy:** Optional proxy JSON object
- **Verify ssl:** Enabled by default (`Service.verify_ssl`); uncheck only for internal endpoints using self-signed certificates.

#### Outbound Headers, Payload & Reliable Delivery:
Every webhook request includes `X-Orochi-Event: <dump|task|finding>`, `X-Orochi-Schema: 1.0`, `X-Orochi-Event-Schema: orochi.event/v1`, `X-Orochi-Event-Type: <type>` and `X-Orochi-Event-Id: <id>`.

**One delivery per event.** Each event is sent to the webhook **once**, however many users are notified of it: Orochi queues it in an outbox (one *Event delivery* row per event and service, unique on the event `id`) and sends it after the change is saved. Use the event `id` (body or `X-Orochi-Event-Id` header) to de-duplicate on the receiver side if a retry arrives after a timeout. A failed attempt is retried by the scheduler (`cron` service) on its next loops, after 5 min, 15 min, 1 h and 4 h: at most **5 attempts** on network errors, `5xx`, `408` and `429`; any other `4xx` fails at once. Pending and failed deliveries are listed on the **Operations** page and in *Admin › Website › Event deliveries* (with a **Retry the selected deliveries now** action). Errors are stored without the URL path and query, which may hold a token.

The body is an `orochi.event/v1` document plus the legacy keys (`schema_version`, `timestamp`, `event`, `title`, `message`, `user`) and `recipients`, so receivers written for earlier versions keep working. `title` and `message` are plain text. `user` is the user the event is about (`actor`) or, when there is none, the first recipient; `recipients` lists the users who asked for webhook notifications of this event:

```json
{
  "schema": "orochi.event/v1",
  "id": "5f0c3e9e-2b1a-4c4e-9d6f-0f5b3f1f9a10",
  "type": "triage.findings",
  "event": "finding",
  "occurred_at": "2026-12-03T10:00:00+00:00",
  "severity": "High",
  "title": "New triage findings on WS-01-mem",
  "message": "2 High findings ...",
  "actor": null,
  "dump": {"index": "b3c1...", "name": "WS-01-mem", "operating_system": "Windows", "host": "WS-01",
           "host_criticality": "high", "tlp": "amber", "pap": "green", "risk_score": 72},
  "case": null,
  "findings": [{"fingerprint": "9e1f...", "rule_id": "PROC_UNUSUAL_PARENT", "rule_name": "Unusual parent",
                "severity": "High", "entity": "powershell.exe", "mitre_technique": "T1059.001"}],
  "url": "https://orochi.example/dump/b3c1.../triage",
  "data": {"counts": {"High": 2}, "priority": true},
  "schema_version": "1.0",
  "timestamp": "2026-12-03T10:00:00+00:00",
  "user": "analyst_alice",
  "recipients": ["analyst_alice", "analyst_bob"]
}
```

| `type`            | `event` (legacy) | When |
| ----------------- | ---------------- | ---- |
| `triage.findings` | `finding`        | New High/Critical triage findings on a dump (Medium too on high-criticality hosts) |
| `watchlist.hit`   | `finding`        | New watchlist matches in a plugin result |
| `workflow.notify` | `finding`        | A workflow playbook reached a **Notify** block |
| `hunt.finished`   | `task`           | A retro-hunt finished (done, error or hit cap reached) |
| `dump.status`     | `dump`           | A dump changed status (processed, deleted, ...) |
| `task.finished`   | `task`           | Any other background task finished |
| `notification`    | `finding`        | Any other notification |

`url` is absolute when `OROCHI_BASE_URL` is set (Admin > Settings), otherwise a path. `findings` holds at most 50 items.

**Event types filter:** the service's **Event types** field (JSON list) restricts what it receives, e.g. `["triage.*", "watchlist.hit"]`. `family.*` matches every type of the family; an empty list sends everything. The webhook still depends on the users' notification preferences: an event is sent only if at least one of the users notified of it has `notify_via_webhook` enabled (and accepts that kind of notification), and then it is sent once for all of them.

---

### 5. Slack Alerts

Posts real-time forensic activity notifications directly into a designated Slack channel.

#### Admin Form Configuration:
- **Name:** Select `Slack`
- **Url:** Slack **Incoming Webhook URL**  
  *(e.g., `https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX`)*
- **Key:** Leave blank (not required)
- **Proxy:** Optional proxy JSON object
- **Verify ssl:** Enabled by default (`Service.verify_ssl`); uncheck only for internal/self-signed Slack-compatible webhooks. Services without a configured URL are skipped.

#### Slack Message Format:
Orochi formats messages with markdown styling and user attribution:
```text
*Dump Analysis Complete*
Memory dump 'DC01-RAM' finished processing 24 plugins.
_User: admin_
```

---

### 6. Email Notifications

Sends notification emails upon completion of memory dumps and tasks to individual analysts or team mailing lists.

#### Admin Form Configuration:
- **Name:** Select `Email`
- **Url:** Optional fallback destination email address (e.g. `soc-alerts@corp.internal`). Orochi prefers each notified user's registered account email (`user.email`) and falls back to `Url` only when `user.email` is empty.
- **Key:** Leave blank (not required)
- **Proxy:** Leave blank

#### Mail Server Delivery Settings:
Email delivery is handled via Django's SMTP backend. In `.envs/.local/.django`:
- For local testing, all emails are caught by **Mailpit** at `http://localhost:8025`.
- In production, set `EMAIL_HOST`, `EMAIL_PORT`, `EMAIL_HOST_USER`, and `EMAIL_HOST_PASSWORD` to point to your corporate SMTP relay.

---

### 7. AbuseIPDB (IP Reputation Forensics)

The **AbuseIPDB** service queries the AbuseIPDB v2 REST API to evaluate the threat reputation of public foreign IP addresses extracted from network plugins (`windows.netscan.NetScan`, `linux.sockstat.Sockstat`, etc.).

#### Admin Form Configuration:
- **Name:** Select `AbuseIPDB`
- **Url:** `https://api.abuseipdb.com/api/v2/check` (optional / informational)
- **Key:** Your **AbuseIPDB API Key** (from *Account -> API*)
- **Proxy:** Optional proxy JSON object

#### Forensic Capabilities:
- **Abuse Confidence Score:** Returns a composite 0-100% confidence score based on recent community abuse reports.
- **Reporting Metrics:** Tracks total abuse reports, distinct reporting users, and last reported date.
- **Infrastructure Context:** Extracts ISP name, domain, and usage type (Data Center/Hosting/Transit vs Residential).
- **Threat Tagging:** Detections with an abuse confidence score ≥ 50% are automatically flagged as malicious with an increased risk score.

---

### 8. AlienVault OTX (Open Threat Exchange)

The **AlienVault OTX** integration enables cross-referencing extracted indicators (IP addresses, file hashes, domains, and URLs) against AlienVault's open community threat pulses.

#### Admin Form Configuration:
- **Name:** Select `AlienVault OTX`
- **Url:** `https://otx.alienvault.com/api/v1` (optional / informational)
- **Key:** Your **OTX API Key** (from *Settings -> OTX Key*)
- **Proxy:** Optional proxy JSON object

#### Forensic Capabilities:
- **Pulse Correlation:** Correlates indicators with published threat pulses created by threat researchers and security teams.
- **Malware & Campaign Attribution:** Discovers adversary group tags, malware families, and targeted industries associated with the memory indicators.
- **Indicator Cross-References:** Links related indicators and sub-pulses directly within the IOC Extraction Hub drawer.

---

### 9. GreyNoise (Internet Scanner & Noise Reduction)

The **GreyNoise** service differentiates malicious targeted threat actors from background internet scanner noise, mass port scans (e.g. Shodan, Censys), and benign cloud crawlers.

#### Admin Form Configuration:
- **Name:** Select `GreyNoise`
- **Url:** `https://api.greynoise.io/v3/community` (optional / informational)
- **Key:** Your **GreyNoise Community or Enterprise API Key**
- **Proxy:** Optional proxy JSON object

#### Forensic Capabilities:
- **Classification:** Categorizes observed IPs into `malicious`, `benign`, or `unknown`.
- **Noise Filtering:** Identifies mass opportunistic scanning traffic (`noise: true`) to help analysts filter out false leads.
- **RIOT Integration:** Identifies benign corporate services and cloud providers (`riot: true`, Rule It Out) like Googlebot, Microsoft 365, and Cloudflare.
- **Actor Attribution:** Identifies known scanner actors and research scanning tools.

---

### 10. NetAPI (Honeypot Attacker IPs and Malware / Phishing Domains)

The optional **NetAPI** service checks public IPv4 addresses and domains against NetAPI's compromised lists through its keyless `compromised-check` API: attacker IPs seen by its honeypot sensors, and malware / phishing domains. It is disabled until an administrator adds it, and it is **informational only**: it never changes `threat_score` or `is_malicious`.

#### Admin Form Configuration:
- **Name:** Select `NetAPI`
- **Url:** leave empty; `https://netapi.com/api-json/` is the only endpoint Orochi sends NetAPI lookups to, any other URL is refused
- **Key:** leave empty, the API needs no key
- **Proxy:** Optional proxy JSON object
- **Verify ssl:** not used for NetAPI: the TLS certificate is always verified and redirects are never followed

#### Privacy: what leaves Orochi
> [!IMPORTANT]
> NetAPI is an external service. Each lookup sends the indicator value to `netapi.com` through Cloudflare, which sits in front of it. NetAPI keeps the time, the queried value and the client IP of each request for 30 days for its rate limits and abuse protection. The same notice is shown when the service is saved in Admin.

- Only the indicator value is sent: no dump, case, host or plugin context.
- IP indicators: only public IPv4 addresses (`is_public_ip()`). Private, loopback, link-local, reserved and documentation ranges are never sent, and IPv6 is skipped because NetAPI's lists are IPv4.
- Domain indicators: `localhost`, single-label names and internal suffixes (`.local`, `.localhost`, `.localdomain`, `.internal`, `.lan`, `.home.arpa`, `.intranet`) are never sent.
- URL indicators: only the host is sent, never the scheme, credentials, port, path, query or fragment, and the host goes through the same IP and domain filters.

#### Results and limits:
- **Listed now / listed before / not listed:** `listed_now` (on the current list) is kept apart from `listed_ever` and `first_seen` / `last_seen`. For an IP, "listed before" means listed in the last 30 days; for a domain, listed at some time. *Not listed* only means the indicator is not on NetAPI's lists, not that it is benign.
- **Parent matches:** when a subdomain matches through a listed parent domain, `matched_value` names that parent and the badge says *(parent)*.
- **Errors:** a timeout, a connection error or a `5xx` answer is retried once; a redirect, an unexpected answer or an answer that does not match the query (another `value` or `type`, `listed_now` without `listed_ever`, a `matched_value` that is not the value or one of its parent domains) is shown as *error* and is not cached. Error texts and log lines name only the value that was sent (an IP or a host), never a full URL, and an HTTP error keeps only the status and NetAPI's error code, never the response body.
- **Cache:** answers are cached on the global `Indicator` for `IOC_ENRICHMENT_TTL_HOURS` like the other providers. When that cache is fresh but holds no NetAPI answer (NetAPI failed or was rate limited while another provider answered, or NetAPI was added later), NetAPI alone is asked again on the next enrichment; the other providers stay cached. A NetAPI answer keeps its own lookup time, so a refresh of another provider alone does not extend it: once it is older than the TTL, NetAPI is asked again. A NetAPI lookup that fails removes the earlier NetAPI answer from the cache (and only that one), so an old result never comes back as fresh.
- **Rate limits:** NetAPI allows 30 requests a minute and 1,000 a day per client IP. Orochi counts every outbound request in the shared cache (retries and the Admin connection test included) and stops before either limit; on a `429` it pauses NetAPI lookups (and only NetAPI) for the `Retry-After` delay instead of waiting, so the other providers keep running (the pause is also kept in the worker process, so it holds even if the cache write fails). If the cache cannot be read or written, NetAPI lookups are skipped with an error and the other providers keep running. This includes a cache that drops operations silently (django-redis with `IGNORE_EXCEPTIONS`): a counter that cannot be created or read stops the lookup, and a pause that did not reach the cache is logged.
- **Attribution:** the data is published under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Each badge links to the matching list page (`https://netapi.com/compromised-ips/` or `https://netapi.com/compromised-urls/`) and the IOC Hub shows "NetAPI data: NetAPI, CC BY 4.0" while the service is configured.

---

### 11. SIEM, TheHive and CAPE Sandbox<a id="siem-thehive-and-cape-sandbox"></a>

These incident response integrations send case data out of Orochi. Leave **Verify ssl** enabled unless the target uses a self-signed certificate. HTTP proxies come from the **Proxy** JSON (`{"http": ..., "https": ...}`).

#### SIEM (Splunk HEC / Elastic / Microsoft Sentinel)

| Field     | Value                                                                                                                                                                                                                                                                                |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Name**  | `SIEM (Splunk HEC / Elastic / Sentinel)`                                                                                                                                                                                                                                             |
| **Url**   | Splunk: `https://splunk:8088/services/collector/event` · Elastic: `https://es:9200/<index>/_doc` · Sentinel: the Logs Ingestion API URL of your Data Collection Rule (`https://<dce>.ingest.monitor.azure.com/dataCollectionRules/<dcr-id>/streams/<stream>?api-version=2023-01-01`) |
| **Key**   | Splunk HEC token, Elastic API key, or a bearer token for Azure. A value starting with `Splunk `, `ApiKey ` or `Bearer ` is sent as the full `Authorization` header.                                                                                                                  |
| **Proxy** | Optional. Add `"provider": "splunk" \| "elastic" \| "sentinel"` to force the format, otherwise it is guessed from the URL (default Splunk).                                                                                                                                          |

What is sent:
- **Every event** (`orochi.event/v1`, see [Webhook Notifications](#4-webhook-notifications)) once per occurrence, asynchronously, whoever is notified, through the same outbox and retries as the webhook. The SIEM is an organisation audit stream, so personal notification preferences do not apply. The **Event types** field of the service filters the types it receives (empty = all).
- **On demand**, a case summary (findings, severity, up to 200 IOCs) from the **SIEM** button of the case page or `POST /api/cases/{id}/siem/forward`.

Formats: Splunk HEC envelope (`sourcetype=orochi:forensics:json`), Elastic Common Schema document (`event.dataset=orochi.forensics`), Sentinel record array (`TimeGenerated`, `Title`, `Severity`, `Payload`).

> [!WARNING]
> Azure bearer tokens expire after about one hour, so the Sentinel integration is only practical with a token refreshed outside Orochi. The legacy HTTP Data Collector API (SharedKey signature) is not supported.

#### TheHive 5

| Field    | Value                                                                                       |
| -------- | ------------------------------------------------------------------------------------------- |
| **Name** | `TheHive` / `Cortex`                                                                        |
| **Url**  | TheHive root URL, e.g. `https://thehive.local:9000` (a trailing `/api/v1/case` is accepted) |
| **Key**  | API key of a TheHive user allowed to create cases                                           |

The **TheHive** button of the case page (or `POST /api/cases/{id}/export/thehive`) creates a case with severity derived from the findings, MITRE techniques as tags, findings as tasks and the dump IOCs as observables (IPs, domains, URLs, hashes).

#### CAPE / Cuckoo Sandbox

| Field    | Value                                                                               |
| -------- | ----------------------------------------------------------------------------------- |
| **Name** | `CAPE / Cuckoo Sandbox`                                                             |
| **Url**  | CAPE root URL, e.g. `https://cape.local` (Orochi calls `/apiv2/tasks/create/file/`) |
| **Key**  | CAPE API token (sent as `Authorization: Token <key>`)                               |

Analysts send files extracted from a dump with the **Send to sandbox** button of the plugin result rows or of the case evidences (or `POST /api/dumps/{index}/sandbox/submit`). Only files inside the dump folder can be submitted. The **Url** can be the CAPE root, `.../apiv2` or the full `.../apiv2/tasks/create/file/` endpoint.

### Testing External Service Connections

Orochi provides a built-in connection testing diagnostic utility for administrators:

- **Endpoint:** `POST /service/test-connection`
- **Parameter:** `service` (name or ID of configured service)
- **Supported Integrations:**
  - **MISP:** Verifies API key authentication and retrieves the live MISP instance version.
  - **VirusTotal:** Tests v3 API authentication with a test query.
  - **AbuseIPDB:** Tests API token authentication against the v2 check endpoint.
  - **AlienVault OTX:** Tests user profile authentication (`/api/v1/user/me`).
  - **GreyNoise:** Tests Community/Enterprise API token against the community lookup endpoint.
  - **NetAPI:** Runs one `compromised-check` lookup of `8.8.8.8` through the same endpoint, limits and answer checks as the enrichment.

---

## User Notification Preferences

Configuring a notification service in Admin enables the platform capability, but individual users control their own alerting channels.

Users configure their preferences at `https://localhost/users/notifications/`:

![User Notification Settings](images/028_admin_users_edit.png)

Available toggles:
- **Enable Notifications:** Master switch.
- **Notify via Email:** Toggle delivery to email address.
- **Notify via Webhook:** Toggle delivery to registered Webhook URL.
- **Notify via Slack:** Toggle delivery to Slack channel.
- **Notify on Dump Completion:** Triggers when a memory dump finishes all Volatility plugins.
- **Notify on Task Completion:** Triggers when individual background tasks finish.

---

## MaxMind GeoIP & ASN Forensics Configuration

### Overview & Forensic Capabilities

When analyzing network memory artifacts (such as active connections, listening sockets, and historical TCP endpoints), resolving external IP addresses to their physical country, city, and Autonomous System Number (ASN) is vital for rapid triage.

Orochi integrates **MaxMind GeoLite2 / GeoIP2** databases natively:
- **Network Plugins:** Automatically decorates IP columns (`LocalAddr`, `ForeignAddr`, `Source Addr`, `Destination Addr`) in plugins like `windows.netscan.NetScan`, `windows.netstat.NetStat`, and `linux.sockstat.Sockstat`.
- **Interactive Map Pin:** Renders an interactive map icon (`<i class="fa-solid fa-map-location"></i>`) beside every external IP address.
- **Click-to-Lookup Modal:** Clicking any IP executes `GET /api/utils/maxmind?ip=<target_ip>` and opens a modal displaying:
  - **ASN Details:** Autonomous System Number and Registered ISP / Organization Name.
  - **Location Details:** Country, Country Code, City, and Postal Code.
  - **Coordinates:** Latitude and Longitude.
- **Temporal Diff:** Enables instant GeoIP resolution while comparing network state across two dumps taken at different times.

```mermaid
sequenceDiagram
  autonumber
  actor Analyst as Forensic Analyst
  participant UI as Orochi Web UI (DataTables)
  participant API as Orochi API (/api/utils/maxmind)
  participant MMDB as MaxMind MMDB Files (/maxmind/*.mmdb)

  Analyst->>UI: Inspects NetScan output (e.g. 198.51.100.24)
  UI-->>Analyst: Displays Map Pin Button [fa-map-location]
  Analyst->>UI: Clicks Map Pin Button
  UI->>API: GET /api/utils/maxmind?ip=198.51.100.24
  API->>MMDB: Queries ASN, City, Country Readers
  MMDB-->>API: Returns GeoIP & Organization JSON
  API-->>UI: HTTP 200 {city, country, asn, ...}
  UI-->>Analyst: Renders Geolocation Information Modal
```

---

### Required Database Files

Orochi looks for three standard MaxMind `.mmdb` binary files inside the `/maxmind` container directory:

1. `GeoLite2-ASN.mmdb` — Autonomous System Numbers and ISP names.
2. `GeoLite2-City.mmdb` — Geographic coordinates, cities, regions, and postal codes.
3. `GeoLite2-Country.mmdb` — ISO country codes and country names.

> [!NOTE]
> If at least one of these files exists in `/maxmind`, Orochi enables the GeoIP enrichment engine. Having all three provides complete ASN and geographic resolution.

---

### Obtaining Databases from MaxMind

Due to MaxMind's licensing terms, database files cannot be redistributed publicly without registration. Follow these steps to obtain the latest databases:

1. **Register an Account:** Create a free account at [MaxMind GeoLite2 Sign Up](https://www.maxmind.com/en/geolite2/signup).
2. **Generate a License Key:** In your MaxMind account portal, go to **Manage License Keys** and generate a new key.
3. **Download Database Archives:**
   - Navigate to [Download Databases](https://www.maxmind.com/en/accounts/current/geoip/downloads).
   - Download the **Gzip / Tar.gz** archives for:
     - `GeoLite2 ASN`
     - `GeoLite2 City`
     - `GeoLite2 Country`
4. **Extract the Files:** Extract the `.tar.gz` archives on your host machine to extract the `.mmdb` files:
   - `GeoLite2-ASN.mmdb`
   - `GeoLite2-City.mmdb`
   - `GeoLite2-Country.mmdb`

---

### File Placement & Container Ingestion

Place the extracted `.mmdb` files into the following directory within the Orochi repository:

```text
orochi/
└── compose/
    └── local/
        └── maxmind/
            ├── GeoLite2-ASN.mmdb
            ├── GeoLite2-City.mmdb
            ├── GeoLite2-Country.mmdb
            └── README.txt
```

#### Build-Time Ingestion (Default)

During `docker compose build`, both `compose/local/django/Dockerfile` and `compose/local/dask/Dockerfile` execute:

```dockerfile
RUN mkdir -p $local_folder /maxmind
COPY ./compose/local/maxmind /maxmind
```

When you rebuild the containers (`docker compose build`), the files are packaged into the Docker images.

---

### Zero-Rebuild Volume Mount (Recommended)

To update your MaxMind databases periodically without having to rebuild Docker images, add a read-only volume mount to `docker-compose.yml`:

```yaml
  django_wsgi:
    volumes:
      - media_path:/media
      - symbols_path:/symbols
      - plugin_path:/plugins
      - yara_path:/yara
      - cache_path:/root/.cache/volatility3
      - ./compose/local/maxmind:/maxmind:ro   # <--- Add this line

  django_asgi:
    volumes:
      - media_path:/media
      - symbols_path:/symbols
      - plugin_path:/plugins
      - yara_path:/yara
      - cache_path:/root/.cache/volatility3
      - ./compose/local/maxmind:/maxmind:ro   # <--- Add this line

  worker:
    volumes:
      - media_path:/media
      - symbols_path:/symbols
      - plugin_path:/plugins
      - yara_path:/yara
      - cache_path:/root/.cache/volatility3
      - clamav_path:/var/lib/clamav
      - ./compose/local/maxmind:/maxmind:ro   # <--- Add this line
```

With this mapping in place, simply replace the `.mmdb` files in `compose/local/maxmind/` on the host machine. The new data is instantly recognized by Orochi!

---

### Automating Updates with geoipupdate

To automate recurring weekly updates:

1. Install `geoipupdate` on your Docker host:
   ```bash
   sudo apt install geoipupdate
   ```
2. Configure `/etc/GeoIP.conf`:
   ```ini
   AccountID YOUR_ACCOUNT_ID
   LicenseKey YOUR_LICENSE_KEY
   EditionIDs GeoLite2-ASN GeoLite2-City GeoLite2-Country
   DatabaseDirectory /path/to/orochi/compose/local/maxmind
   ```
3. Run an initial test:
   ```bash
   geoipupdate -v
   ```
4. Schedule a weekly cron job (`/etc/cron.weekly/geoipupdate`).

---

### Enabling Plugin MaxMind Checks in Admin

1. Open the Admin dashboard at `https://localhost/admin`.
2. Go to **WEBSITE -> Plugins** (`/admin/website/plugin/`).
3. Filter by network plugins (e.g. `windows.netscan.NetScan`, `windows.netstat.NetStat`).
4. Ensure the **Maxmind check** (`maxmind_check`) checkbox is enabled.

---

### Verification & Testing

#### 1. Verify Files Inside the Running Container
Check that the MMDB files exist and are readable:

```bash
docker compose exec django_wsgi ls -lh /maxmind
```
*Expected output:*
```text
-rw-r--r-- 1 root root  8.0M Mar  1 10:00 GeoLite2-ASN.mmdb
-rw-r--r-- 1 root root 64.0M Mar  1 10:00 GeoLite2-City.mmdb
-rw-r--r-- 1 root root  6.0M Mar  1 10:00 GeoLite2-Country.mmdb
```

#### 2. Test the REST API Endpoint
Send a test query to the MaxMind API router using a personal Bearer API token (generated via `POST /api/auth/tokens/`):

```bash
curl -k -H "Authorization: Bearer oro_your_token_here" "https://localhost/api/utils/maxmind?ip=8.8.8.8"
```
*Expected response (HTTP 200):*
```json
{
  "autonomous_system_number": 15169,
  "autonomous_system_organization": "GOOGLE",
  "country": {
    "iso_code": "US",
    "name": "United States"
  },
  "city": {
    "name": null
  },
  "location": {
    "latitude": 37.751,
    "longitude": -97.822
  }
}
```

#### 3. Inspect the UI
Open any memory dump analysis containing network connections (e.g. `windows.netscan`). Each IP in `ForeignAddr` will feature a map pin button. Click the button to see the geolocation modal in action.

---

## Troubleshooting & Diagnostics

| Symptom                                                             | Probable Cause                                         | Resolution                                                                                                                                                                   |
| :------------------------------------------------------------------ | :----------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **MaxMind map pin icon missing in analysis tables**                 | Missing `.mmdb` files or plugin column not matched.    | Verify files exist in container (`docker compose exec django_wsgi ls /maxmind`). Ensure the plugin outputs `ForeignAddr`, `LocalAddr`, `Source Addr`, or `Destination Addr`. |
| **Ollama connection refused (`Failed to connect to ollama:11434`)** | Ollama container not started or profile not specified. | Start with profile: `docker compose --profile ollama up -d ollama`. Check status with `docker ps`.                                                                           |
| **Ollama returns `model 'llama3' not found`**                       | The specified model has not been pulled.               | Run `docker exec -it orochi_ollama ollama pull llama3`. If using a different model, update the **Key** field in Admin to match.                                              |
| **VirusTotal rate limit exceeded (`QuotaExceededError`)**           | Public VT API key hit 4 req/min limit.                 | Use a private VT API key, or disable `vt_check` on plugins that dump large quantities of files.                                                                              |
| **MISP export fails with connection/SSL error**                     | Invalid MISP URL, key, or network routing failure.     | Test connectivity from container: `docker compose exec django_wsgi curl -k <misp_url>`. Verify AuthKey in Admin.                                                             |
| **Slack / Webhook alerts not delivered**                            | User notification toggles disabled.                    | Navigate to `https://localhost/users/notifications/` and ensure both **Enable Notifications** and the respective channel are toggled on.                                     |

---

© 2026 LDO-CERT — Collaborative Memory Forensics Platform

# PatronAI

[![Apache 2.0 License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/downloads/)
[![Tests](https://img.shields.io/badge/tests-380%20passing-brightgreen.svg)](ghost-ai-scanner/tests/)
[![Docker](https://img.shields.io/badge/docker-ready-blue.svg)](ghost-ai-scanner/Dockerfile)

**Open-source AI endpoint monitoring for shadow AI, ghost AI, and unmanaged model usage.**

PatronAI helps security, platform, and AI governance teams discover unknown AI
endpoints, detect abandoned AI assets, and monitor model usage across applications,
agents, cloud services, and developer environments.

It ingests VPC Flow Logs, Packetbeat, and Zeek telemetry, normalises to
[OCSF](https://schema.ocsf.io/), and matches against a deny-all list of 70+ AI
providers. A code-scanning layer (**Marauder Scan**) detects AI framework imports
(LangChain, CrewAI, AutoGen, 40+ others), MCP server registrations, and hardcoded
API keys at git commit time. An on-prem AI chat assistant (LFM2.5-1.2B-Thinking via
llama.cpp) answers questions over your findings — data never leaves your environment.

Single Docker container. Multi-cloud. Grafana dashboards pre-built and provisioned on
first boot. Apache 2.0.

---

## Why PatronAI

| Problem | PatronAI response |
|---|---|
| Shadow AI — employees connecting to AI services that IT never approved | Network layer matches traffic to 70+ AI providers; fires alert within one scan cycle |
| Ghost AI — abandoned models, forgotten API keys, stale integrations | Code layer detects framework imports, API key literals, and MCP server configs in every commit |
| Blind spots on developer laptops | Hook agent scans pip/npm/brew packages, running processes, browser history, IDE plugins every 30 min |
| "We don't know what AI our teams are using" | AI Inventory view aggregates per-owner, per-category, per-provider — clickable mind map |
| Compliance audit trail | R6 Compliance report: SHA-256 hash of all findings for a period, immutable, one-click PDF |

---

## What It Detects

### Network layer (VPC Flow Logs · Packetbeat · Zeek)

- Outbound calls to 70+ AI provider domains (OpenAI, Anthropic, Cohere, Mistral, Groq,
  Stability AI, Replicate, Together AI, HuggingFace, Bedrock, Vertex AI, Azure OpenAI, …)
- Calls to any domain on the customer deny list (`config/unauthorized_custom.csv`)

### Code layer (Marauder Scan — git pre-commit hook)

- **AI framework imports** — LangChain, LlamaIndex, CrewAI, AutoGen, Haystack, DSPy,
  Semantic Kernel, Instructor, Guidance, and 40+ others
- **MCP server registrations** — reads Claude Desktop, Cursor, Continue, Cline JSON
  config files; fires `MCP_CONFIG_CHANGED` when a config changes
- **Agent workflows** — n8n, Flowise, langflow JSON/YAML files sitting on disk
- **Hardcoded API keys** — OpenAI `sk-proj-`, Anthropic `sk-ant-`, HuggingFace `hf_`,
  and generic bearer token patterns
- **Vector databases** — Chroma, FAISS, LanceDB, Qdrant, Milvus files in home caches
  or repos

### Endpoint layer (hook agent — every 30 min)

| Surface | What is checked |
|---|---|
| Packages | pip / npm / brew / choco / winget — AI-package patterns |
| Processes | `ps aux` / `tasklist` — n8n, Ollama, Cursor, LM Studio, etc. |
| Browser history | Safari · Chrome · Firefox · Edge · Brave · Arc · Opera · Vivaldi |
| IDE plugins | VS Code, Cursor, vscode-server, all JetBrains IDEs |
| Containers | `docker ps -a` image names + last 500 log lines |
| Shell history | bash, zsh, fish, PowerShell ConsoleHost_history |

---

## How It Works

```mermaid
flowchart TD
    subgraph edge["Edge — developer devices"]
        hook["Git pre-commit hook\n(Marauder Scan)"]
        scan["Endpoint scan\nevery 30 min"]
        hb["Heartbeat\nevery 5 min"]
    end

    subgraph net["Network layer"]
        vpc["VPC Flow Logs"]
        pb["Packetbeat / Zeek"]
    end

    subgraph s3["S3 — single source of truth"]
        ocsf["ocsf/ raw events"]
        findings["findings/ YYYY/MM/DD/"]
        config["config/\nprovider lists + settings"]
    end

    subgraph platform["PatronAI — single Docker container"]
        scanner["Scanner engine\nNormalise → Match → Alert"]
        dash["Streamlit UI\nExec · Manager · Support · Home"]
        grafana["Grafana\ndashboards"]
        llm["LFM2.5-1.2B-Thinking\nchat LLM (llama.cpp)"]
    end

    hook -->|OCSF event| ocsf
    scan -->|OCSF event| ocsf
    hb  -->|OCSF event| ocsf
    vpc -->|OCSF event| ocsf
    pb  -->|OCSF event| ocsf

    ocsf   --> scanner
    config --> scanner
    scanner --> findings
    scanner -->|SNS / webhook| alerts["Alerts\n(SNS · Slack · PagerDuty)"]
    findings --> dash
    findings --> grafana
    dash <-.->|AI chat · tool calls| llm
```

**Data never leaves your cloud account.** All telemetry writes to your own S3 bucket;
the scanner reads from S3 every scan cycle; no third-party cloud plane.

---

### What is Marauder Scan?

Marauder Scan is PatronAI's discovery layer for hidden AI usage. It maps AI activity
across source code, configuration files, MCP definitions, API calls, provider domains,
network telemetry, and deployed endpoints to help teams find shadow AI, ghost AI assets,
and unmanaged model usage.

In short: **PatronAI is the platform; Marauder Scan is the mapping and discovery
engine inside it.**

---

## Quickstart

> **Before you start — 3 things to know:**
> - **Email-only login.** PatronAI has no password field. Add your email to
>   `ALLOWED_EMAILS` in `.env` and that becomes your login credential.
> - **First-boot LLM download.** On first `docker compose up`, PatronAI
>   auto-downloads LFM2.5-1.2B-Thinking (~750 MB) into a Docker volume. The
>   dashboard opens immediately; AI chat activates once the download
>   finishes (~3-5 min on a typical EC2 connection).
> - **SNS confirmation email.** If you use `prereqs.sh`, AWS sends a
>   subscription confirmation to `ADMIN_EMAILS`. You must click it — if you
>   miss it, alert emails are silently dropped with no error logged.

---

### ⚡ Try it locally (5 min, no AWS needed)

Requires: Docker Desktop + an existing S3 bucket (or [LocalStack](https://localstack.cloud)).

```bash
git clone https://github.com/giggsoinc/patronai.git
cd patronai/ghost-ai-scanner

cp .env.example .env
# Open .env and fill in the 5 REQUIRED lines:
#   PATRONAI_BUCKET, COMPANY_NAME, COMPANY_SLUG, ADMIN_EMAILS, ALLOWED_EMAILS

docker compose up -d
open http://localhost:8501   # macOS — or navigate in any browser
```

Log in with any email you added to `ALLOWED_EMAILS`. No password required.

**Run unit tests first (optional, ~40 s, no Docker needed):**

```bash
pip install -r requirements.txt
cd .. && pytest ghost-ai-scanner/tests/unit/ -q
# → 380 passed
```

Full local guide: [`docs/quickstart-local.md`](docs/quickstart-local.md)

---

### 🚀 Deploy to production (AWS EC2)

Run all commands from the repo root (`patronai/`).

```bash
# Step 1 — Deploy EC2, transfer code, install Docker + LLM
bash deploy_to_ec2.sh

# Step 2 — SSH in when the script finishes, then run interactive setup
#   (creates S3 bucket, SNS topic, IAM role + policy, VPC Flow Logs, writes .env)
bash prereqs.sh

# Step 3 — Start the stack  (3 containers: patronai, grafana, nginx)
docker compose up -d

# Step 4 — Populate ENI metadata cache (run once after first deploy)
docker exec patronai python3 scripts/refresh_eni_cache.py
```

| Surface | URL |
|---|---|
| PatronAI UI | `http://<ec2-ip>/` |
| Grafana | `http://<ec2-ip>/grafana/` |

```bash
# Teardown — removes EC2, S3, SNS, IAM, VPC Flow Log
bash teardown.sh
```

---

## Environment Variables

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `PATRONAI_BUCKET` | Yes | — | S3 bucket name (preferred name) |
| `MARAUDER_SCAN_BUCKET` | Yes | — | Legacy alias for `PATRONAI_BUCKET`; accepted if `PATRONAI_BUCKET` is not set |
| `COMPANY_NAME` | No | — | Shown in UI header |
| `ADMIN_EMAILS` | Yes | — | Comma-separated admin emails |
| `CLOUD_PROVIDER` | No | `aws` | `aws` / `gcp` / `azure` |
| `ALERT_SNS_ARN` | No | — | SNS topic ARN for alerts |
| `SCAN_INTERVAL_SECS` | No | `300` | Scan cycle frequency |
| `LOOKBACK_MINUTES` | No | `60` | First-boot lookback window |
| `AWS_REGION` | No | `us-east-1` | AWS region |
| `PUBLIC_HOST` | No | — | EC2 public IP or DNS (no protocol) |
| `STRICT_MIN_RULES` | No | `50` | Minimum provider rules before degraded alert |
| `INCLUDE_CLASSIFIER` | No | `0` | `1` bakes LFM2.5-1.2B-Thinking GGUF (~750 MB) into the image |
| `LLM_PROVIDER` | No | `openai_compat` | LLM backend for AI chat: `openai_compat` or `anthropic` |
| `LLM_BASE_URL` | No | `http://localhost:8080` | Base URL for OpenAI-compatible LLM endpoint |
| `RAVEN_HUB_BASE_URL` | No | — | The Raven Hub's root (`https://<hub>`), for agent updates. Standalone installs set this one |
| `RAVEN_HUB_URL` | No | — | Set only by a Raven-bundled install's setup. Never set it on a standalone install: it adds `/patronai` to every agent link |
| `RAVEN_SERVER_TOKEN` | No | — | The Hub's server token for this org's PatronAI. Turns on the agent update relay. Never logged |
| `PATRONAI_SIGNED_MODE` | No | unset | `signed` makes agent publishing refuse, as releases then come only from the Hub, and stops the old update path offering anything but the Hub's bootstrap. Leave unset until the bootstrap release |
| `OLD_PATH_WATCH_SECS` | No | `900` | How often the server reads the Hub's update settings and, when the old update path's state changed, re-mints every agent's `urls.json` |

> **Bucket variable:** `PATRONAI_BUCKET` is the canonical name going forward.
> `MARAUDER_SCAN_BUCKET` is accepted as a backward-compatible alias (existing
> deployments do not need to change). Both are passed through `docker-compose.yml`.

All settings are also writable from the Streamlit **Settings** tab. Values persist
to `s3://{bucket}/config/settings.json` and apply within one scan cycle. The last
four are the exception: they are read from `.env` only, and take effect when the
container is recreated (`docker compose up -d --force-recreate scanner`).

---

## VPC Flow Log Filtering

PatronAI applies a 5-type ENI denylist **before** normalisation to eliminate noise:

| Type | Match | Reason |
|---|---|---|
| EFS mount target | Description starts with `"EFS mount target"` | Storage protocol — all rows NODATA |
| NAT Gateway | `InterfaceType = nat_gateway` | Aggregates traffic — masks real src |
| VPC Endpoint | `InterfaceType = vpc_endpoint` | AWS PrivateLink only |
| Load Balancer | Description starts with `"ELB "` | Inbound forwarder |
| Lambda idle ENI | Description starts with `"AWS Lambda VPC ENI"` | Idle NODATA floods |

Only ENIs where `RequesterManaged=False` **and** `OwnerId` matches the customer
account are normalised. ENI metadata cached in S3, refreshed every 6 hours.
Cache miss = **fail open** — unknown ENIs are never silently dropped.

Add new ENI types without code changes: `config/eni_denylist.yaml`.

---

## Provider Lists

| File | Who edits | Purpose |
|---|---|---|
| `config/unauthorized.csv` | Giggso baseline (read-only) | 70+ network-side AI providers |
| `config/unauthorized_custom.csv` | Customer, via UI | Additions; `(domain, port)` collisions: custom wins |
| `config/unauthorized_code.csv` | Giggso baseline | 90+ code-side AI framework patterns |
| `config/unauthorized_code_custom.csv` | Customer, via UI | Code-side additions |
| `config/authorized.csv` | Customer, via UI | Suppress alerts for approved endpoints |

Lists reload on every scan cycle — no container restart needed. Invalid rows are
rejected at write time by `src/matcher/rule_model.py` (same validation runs in the UI
and the scanner).

**Discovered AI tools queue** — the Provider Lists tab surfaces novel AI domains that
hit the network in the last 7 days ranked by event count. Admins promote to deny
list (one click) or dismiss.

---

## AI Inventory

Findings from the code layer are aggregated into the **Manager → AI INVENTORY** tab:

- **MCP servers** — name, command, args, env-var keys (no values)
- **Agent workflows** — n8n, Flowise, langflow files on developer machines
- **Scheduled agents** — cron / launchd entries mentioning AI keywords
- **Vector databases** — Chroma, FAISS, LanceDB, Qdrant, Milvus
- **Tool registrations** — `@tool` / `@function_tool` decorator counts (no source shipped)

All findings pass through the secret redactor before upload. Findings that still
contain secrets after redaction are dropped entirely.

Click any owner in the AI INVENTORY tab → **AI Asset Mind Map** (radial graph, drill
filter on click) and **Asset Map** (treemap: Owner → Repo → Category → Asset).

---

## Hook Agent Delivery

Admins generate personalised installers from **Settings → Deploy Agents**:

1. Enter recipient name, email, and platform (Mac / Linux / Windows).
2. Optionally set per-user authorised tool domains.
3. Click **Generate & Send** — renders OTP-locked `.sh` + `.ps1`, builds macOS DMG and
   Windows EXE on EC2 (no Mac or Windows machine needed), emails a 48-hour presigned
   download link + 6-digit OTP to the recipient.
4. Status updates from `PENDING` → `INSTALLED` as agents check in.
5. Update any user's tool whitelist without reinstalling: **Whitelist** button in table.

**Install (Mac/Linux):**
```bash
curl -fsSL "<presigned-link-from-email>" | bash
# Enter 6-digit OTP when prompted
```

**Diagnose:**
```bash
bash ~/.patronai/diagnose.sh      # macOS / Linux
powershell -File ~/.patronai/diagnose.ps1   # Windows
```

### Agent updates

Agents installed from this build update themselves every hour with `apply_update.sh`
(`apply_update.ps1` on Windows), and take only releases signed by Giggso and offered
by your Raven Hub:

1. The agent asks this server's `GET /agent/update-check` with `api=1`, its install
   token in the `X-PatronAI-Token` header. The server relays the question to the Hub
   (`RAVEN_HUB_BASE_URL`, `RAVEN_SERVER_TOKEN`) and answers with the Hub's decision
   and 15-minute links in this bucket. Without those settings it answers
   `relay: not_configured`, and the agent installs nothing.
2. The agent checks the signed `release.json` against its own key file, the bundle's
   size and SHA-256, the build and its blocked releases, and waits for the update
   window set on the Hub.
3. It backs up its scripts and switches them, the updater included. If the new
   updater doesn't run, no heartbeat is accepted within about three minutes or the
   scan script is incomplete, it puts the backup back and blocks that release on the
   machine.
4. For 24 hours the release is in probation: it passes with 12 accepted heartbeats
   and one scan, and an hour of refused heartbeats rolls it back.
5. Each result (`switched`, `failed`, `rolled_back`) goes to the Hub through
   `POST /agent/update-report`. The server passes on at most 25 per agent a minute;
   the agent keeps the rest and sends them again.

Its files are in `~/.patronai/` (`%USERPROFILE%\.patronai\` on Windows): `device_id`,
`trusted_keys.json`, `update-state.json`, `update-journal.json` (only during a switch)
and `update-reports.json` (results not yet relayed). `agent.log` gets `update_success`,
`update_failed` and `update_rolled_back` lines. An hour with no offer writes nothing:
the server's `agent_update_relay` log line says why.

Agents installed before this build keep today's updater until the bootstrap release.
With `PATRONAI_SIGNED_MODE=signed` the publish button and
`scripts/build_agent_update_bundle.py` refuse; `--out-dir <dir>` builds the two
bundles for signing without uploading them. While
`agent/install/agent-trusted-keys.json` has no usable public key, no installer is
rendered and no bundle built: an agent without a key could never update. Setting up the relay, its `relay` codes
and backing out: raven-enterprise's `docs/ops/agent-auto-update-runbook.md`,
sections 10.5 and 10.9.

#### The old update path

Today's updater takes the update fields of `urls.json` (`update_available`,
`latest_agent_version`, `update_bundle_url`, `update_bundle_sha256`), which the daily
re-mint and `/agent/url-refresh/{token}` write. With the Hub settings above, the server
asks the Hub before it writes them (`POST /api/v1/agent/relay/legacy`, with the user's
email, the agent's last heartbeat version, the version offered and, once the machine
has used the signed path, its device ID) and offers only what the Hub allows:

- before the Hub has a signed release, today's published bundle, if the Hub's
  automatic updates are on (and not in signed mode);
- after it, only the bootstrap release, as the bundle the Hub mirrored into
  `_updates/agent-releases/<release>/`, to the users in the Hub's current ring;
- nothing when the Hub's automatic updates are off, the old path is halted, the
  machine has moved to the signed path, the Hub doesn't answer, or the old path is
  closed (30 days after the bootstrap reached everyone): agents still on today's
  updater then need a reinstall.

With the Hub settings, the **Agent Auto-Update** toggle on the Deploy Agents tab is
disabled and the Hub's settings show read-only beside it. Every 15 minutes the server
reads the Hub's settings (`GET /api/v1/agent/relay/settings`) and re-mints every
agent's `urls.json` when the automatic-updates switch or the old path's state (its
bootstrap, ring stage, halt or end) changed, so a halt stops new offers within about
20 minutes (today's heartbeat reads `urls.json` every 5 minutes). An agent that had
already noted the update in `pending_update.json` still installs it at its next
hourly run: today's updater never clears that file, and only the bootstrap's updater
asks live. Without the Hub settings nothing changes, except that signed mode offers
nothing on the old path. The `agent_update_relay legacy` log line gives each answer's
reason.

#### The bootstrap: from today's updater to the signed one

The bootstrap release's bundle carries the signed updater (`apply_update.*`,
`patronai_update.py`, `product_update_core.py`, `raven_ed25519.py` and
`agent-trusted-keys.json`). Today's updater installs only its five scripts, so the new
`heartbeat.*` moves the rest:

1. Today's updater runs the new heartbeat as its smoke test while its unzipped bundle
   is still in the temp folder (`patronai-update-extract-*`). The heartbeat copies the
   updater files into `~/.patronai/_bootstrap_stage/`.
2. A later heartbeat installs them once no update is running (no `update.lock` younger
   than 2 hours). First it copies today's updater, heartbeat and scripts, from today's
   newest `_backup_<version>_*`, into `~/.patronai/_pre_bootstrap_<seconds>/`. Then it
   merges the bundle's keys into `trusted_keys.json`, puts `apply_update.*` in place
   last, and records `bootstrap.json`. If that fails, today's updater stays, the log
   says `bootstrap_install_failed` with the reason, and it tries again a day later.
3. At its next hourly run the signed updater checks the installed files against the
   release the server passes on as `current` (`update_adopted`) and watches them for
   24 hours, taking no other release meanwhile. If the check fails it puts the
   pre-bootstrap copy back and reports `rolled_back` with reason
   `bootstrap:selfcheck`; if probation fails it does the same with
   `bootstrap:health:<signal>`. Either way today's updater runs again and the Hub
   stops offering the bootstrap to that machine: as soon as the server relays that
   report, it re-mints the machine's `urls.json`, which then carries no update. A
   passed probation deletes the copy (`bootstrap_known_good`).

A machine whose heartbeat never installs the updater (no Python, or today's updater
rolled the bootstrap back) stays on today's updater; the Hub shows it as not moved.

---

## S3 Bucket Structure

```
s3://{bucket}/
├── config/
│   ├── authorized.csv               customer allow list
│   ├── unauthorized.csv             Giggso baseline deny (overwritten on deploy)
│   ├── unauthorized_custom.csv      customer additions (survives rebuilds)
│   ├── unauthorized_code.csv        code-layer baseline
│   ├── unauthorized_code_custom.csv code-layer customer additions
│   └── HOOK_AGENTS/
│       ├── catalog.json             index of all provisioned agents
│       ├── _updates/agent-releases/{release}/   signed releases the Raven Hub mirrors
│       └── {token}/
│           ├── meta.json            recipient metadata + expiry
│           ├── device.json          the machine this token is bound to (signed updates)
│           ├── setup_agent.sh       macOS/Linux installer
│           ├── setup_agent.ps1      Windows installer
│           └── status.json          install status (PENDING → INSTALLED)
├── ocsf/YYYY/MM/DD/                 incoming OCSF normalised events
├── ocsf/agent/scans/{token}/        latest endpoint scan per agent
├── findings/YYYY/MM/DD/
│   ├── critical.jsonl
│   ├── high.jsonl
│   ├── medium.jsonl
│   └── unknown.jsonl
├── summary/daily/                   pre-aggregated stats (dashboards read from here)
└── chat/{sha256(email)[:16]}/{view}/YYYY-MM-DD.jsonl   AI chat history
```

---

## Dashboards

### Streamlit UI (`/`)

| View | Who sees it | Content |
|---|---|---|
| **Home** | Everyone | Welcome, how-it-works, docs, AI chat |
| **Exec** | All roles | KPI metrics, Sankey, provider exposure map |
| **Manager** | Admin / Support | AI Inventory mind map, Risk table, Log export |
| **Support** | Admin / Support | Rules health, fleet, code signals, pipeline |
| **Reports** | Admin / Support | 7 PDF report types (R1–R7) |

### Grafana (`/grafana/`)

Two pre-built dashboards provisioned on first boot:

- **Exec** — AI governance: bubble chart, world map, MCP topology, risk heatmap
- **Manager** — Inventory, risks, raw OCSF browser, alerts

---

## AI Chat Interface

Every dashboard view includes a persistent **🤖 Ask PatronAI** side panel.
Powered by llama.cpp running [LiquidAI LFM2.5-1.2B-Thinking](https://huggingface.co/LiquidAI/LFM2.5-1.2B-Thinking-GGUF)
(Q4_K_M, ~750 MB) on the same EC2 host — no data leaves your environment.
Backed by per-user / per-tenant hourly S3 rollups so answers cite real
data with S3 paths, not LLM hallucinations. BM25 retrieval over the
HTML+MD docs answers product/how-to questions.

Supports tool calls for 10 analytics + help functions:

`get_summary_stats` · `get_top_risky_users` · `get_user_risk_profile` ·
`query_findings` · `get_fleet_status` · `get_shadow_ai_census` ·
`get_recent_activity` · `compare_periods` · `get_help` · `refresh_docs`

**Pluggable LLM:** set `LLM_PROVIDER=anthropic` or point `LLM_BASE_URL` at any
OpenAI-compatible endpoint (Ollama, Groq, Together AI, LM Studio). API keys
read from env vars or AWS Parameter Store (`/patronai/llm/*`).

**MCP server** (`scripts/patronai_mcp_server.py`) — exposes the same 8 analytics tools to
Claude Desktop and any MCP-compatible agent over SSH stdio (V1, no HTTP port).

---

## Notifications & On-Demand Action Items

All outbound email goes through one module — [`src/notify/email.py`](ghost-ai-scanner/src/notify/email.py) —
which is the **single SES call site** for the codebase. Any new feature
that needs to send email imports from here:

```python
from notify.email import send, send_welcome, send_agent_otp, send_alert, ensure_verified
```

Three convenience wrappers compose subject + body for each domain:

| Trigger | Wrapper | Sent to | Where in UI |
|---|---|---|---|
| Admin adds a new user | `send_welcome(...)` | The new user | Settings → Users → **Add User** |
| Admin generates an agent install package | `send_agent_otp(...)` | The recipient typed in the form | Settings → **Deploy Agents** → Generate |
| **On-demand action-item alert** | `send_alert(recipients, events)` | `ALERT_RECIPIENTS` env var (comma-separated) | Manager → **Risks** → tick rows → **✉ Send Alert Email** |

All three call `notify.email.send()` underneath, which (a) resolves
`SES_SENDER_EMAIL` (or legacy `PATRONAI_FROM_EMAIL`) → falls back to
`patronai@<company>.com` with a WARN log; (b) calls `ensure_verified()`
on every recipient unless `auto_verify=False` so SES sandbox mode
unblocks itself as new users are added; (c) logs the boto3 ErrorCode
on failure so the next time something breaks you can `grep notify.email`
and read the cause.

For background SNS / webhook alerts on HIGH and CRITICAL findings see
`ALERT_SNS_ARN`, `TRINITY_WEBHOOK_URL`, and `LOGANALYZER_WEBHOOK_URL`
in [`ghost-ai-scanner/.env.example`](ghost-ai-scanner/.env.example).

> **SES sandbox warning:** new SES accounts can send only to verified
> recipients (200/day cap). The `notify.email.send()` path auto-verifies
> recipients, but they still have to click AWS's verification email
> before subsequent sends to them succeed. Long-term fix: request **SES
> production access** in the AWS Console → SES → Account dashboard.
> ~24h approval, removes the sandbox constraint entirely.

---

## Code Map

Where to find things. This index is the source of truth — keep it up
to date when you add or move modules.

**Companion artifacts** (machine-readable):
- [`CODE_MAP.csv`](CODE_MAP.csv) — every file with `path, layer, purpose, key_exports, depends_on, notes`. Greppable, AI-tool-ingestable.
- [`Roadmap.csv`](Roadmap.csv) — backlog: P0/P1/P2/OPS items + done log with `id, title, category, priority, effort, status, owner, target_release, notes`.
- [`docs/codebase-tree.html`](docs/codebase-tree.html) — printable visual tree of the same content (open in browser).

```
patronai/
├── README.md                                 # this file
├── SECURITY.md                               # vulnerability reporting policy
├── SECURITY_CONSIDERATIONS.md                # production hardening checklist
├── docs/
│   ├── quickstart-local.md                   # local Docker setup
│   ├── github-metadata.md
│   ├── launch-issues.md
│   └── archive/                              # superseded HTML guides (Mac agent guide is here)
└── ghost-ai-scanner/                         # the actual product
    ├── main.py                               # container entrypoint — spawns scanner / chat / rollup / streamlit threads
    ├── docker-compose.yml                    # 3 services: scanner, grafana, nginx
    ├── Dockerfile / Dockerfile.grafana
    ├── requirements.txt                      # all Python deps, license-pinned
    ├── iam-policy.json                       # AWS IAM policy for the runtime role
    │
    ├── src/                                  # business logic
    │   ├── bootstrap.py                      # validate_env, build_store, load_settings
    │   ├── threads.py                        # scanner_loop, alerter_backlog, url_refresh_loop, streamlit_proc
    │   ├── agent_update_relay.py             # agents' signed-update check and report, relayed to the Raven Hub
    │   ├── code_analyser.py                  # AMBIGUOUS-snippet classifier (llama-cli subprocess)
    │   ├── code_fallback.py                  # regex fallback when classifier is offline
    │   ├── rule_health.py                    # validate merged rule counts
    │   │
    │   ├── normalizer/                       # event flattening + provider-name normalisation
    │   │   ├── schema.py                     # OCSF flat schema definition
    │   │   ├── agent_explode.py              # agent payload → flat findings
    │   │   └── provider_names.py             # raw provider → human name (e.g. claude.ai → "Anthropic Claude")
    │   │
    │   ├── matcher/                          # network-side rule engine
    │   ├── alerter/dispatcher.py             # SNS + Trinity webhook fan-out
    │   ├── ingestor/                         # S3-walk → pipeline → findings store
    │   │
    │   ├── store/                            # S3 persistence layer (BlobIndexStore)
    │   │   ├── base_store.py                 # SigV4-forced boto3 client
    │   │   ├── findings_store.py             # findings/YYYY/MM/DD/{sev}.jsonl
    │   │   ├── agent_store.py                # OTP-gated agent installer packages
    │   │   ├── users_store.py                # users/users.json — RBAC source of truth
    │   │   └── …                             # cursor, dedup, identity, report, summary, settings
    │   │
    │   ├── jobs/                             # background workers spawned from main.py
    │   │   ├── hourly_rollup.py              # findings → per-user / per-tenant dimension rollups
    │   │   └── docs_refresh.py               # mtime-watch the docs RAG index
    │   │
    │   ├── query/                            # read-side helpers for chat tools
    │   │   └── rollup_reader.py              # parallel S3 GETs + dimension-aware merge + LRU
    │   │
    │   ├── chat/                             # LLM agent (the "brain") — used by widget AND MCP server
    │   │   ├── engine.py                     # tool-call loop
    │   │   ├── tools.py                      # 8 analytics tools
    │   │   ├── tools_schema.py               # JSON schemas
    │   │   ├── prompts.py                    # system prompt builder
    │   │   ├── help.py                       # get_help + refresh_docs
    │   │   ├── docs_index.py                 # BM25 over docs/**/*.{md,html}
    │   │   ├── history.py                    # S3 chat-history persistence + lifecycle policy
    │   │   └── llm/                          # provider-agnostic transport
    │   │       ├── __init__.py               # factory: env / SSM → client
    │   │       ├── base.py                   # LLMClient ABC
    │   │       ├── openai_compat.py          # llama.cpp / Ollama / OpenAI / Groq
    │   │       └── anthropic.py              # Anthropic Messages API
    │   │
    │   └── notify/                           # SINGLE email surface for the codebase
    │       ├── __init__.py                   # public re-exports
    │       └── email.py                      # send() / send_welcome / send_agent_otp / send_alert / ensure_verified
    │
    ├── dashboard/                            # Streamlit UI (entry: ghost_dashboard.py)
    │   ├── ghost_dashboard.py
    │   ├── auth.py / auth_gate.py            # email-allowlist auth (SSO is roadmap)
    │   └── ui/
    │       ├── chat/widget.py                # ONLY chat code in dashboard/ — Streamlit panel
    │       ├── manager_tab_*.py              # Manager view tabs (inventory, risks, actions, …)
    │       ├── exec_tab_*.py / support_tab_*.py
    │       ├── tabs/users.py                 # Users RBAC CRUD — calls notify.email.send_welcome
    │       ├── tabs/deploy_agents.py         # Agent OTP packages — calls render_agent_package
    │       └── …
    │
    ├── scripts/                              # operator scripts (NOT business logic)
    │   ├── setup.sh                          # interactive first-run setup (creates AWS infra + .env)
    │   ├── start.sh                          # safe `docker compose up` wrapper (env-shadow guard, STS verify)
    │   ├── prefetch_model.sh                 # populate /models named volume before container start
    │   ├── deploy_to_ec2.sh                  # SCP code → EC2 + remote install
    │   ├── render_agent_package.py           # OTP + presigned URL + DMG/EXE builder; calls notify.email.send_agent_otp
    │   ├── patronai_mcp_server.py            # FastMCP exposure of chat tools to Claude Desktop / Cursor
    │   └── …
    │
    ├── config/                               # default rules + provider lists (CSV / YAML)
    ├── routers/agent_update.py               # GET /agent/update-check, POST /agent/update-report
    ├── agent/                                # hook-agent fragment templates (sh + ps1)
    │   └── install/                          # apply_update.{sh,ps1}, patronai_update.py, product_update_core.py,
    │                                         #   raven_ed25519.py + PINS.json (Raven's copies), agent-trusted-keys.json
    ├── grafana/ · nginx/                     # provisioning + reverse-proxy
    ├── tests/                                # 397 unit tests + integration suite
    └── docs/                                 # active product docs (HTML + MD)
        ├── architecture_chat_mcp.html        # chat + MCP architecture deep-dive
        ├── user_guide.html                   # end-user dashboard guide
        ├── patronai-agent-{linux,windows}-guide.html
        ├── chat-rollups.md                   # how the per-tenant hourly rollups work
        ├── vpc_flow_filtering.md
        └── archive/                          # superseded versions of older guides
```

**One-rule guideline:** if you're about to write a `boto3.client("ses")`
call, stop and use `notify.email` instead. If your new feature needs
something `notify.email` doesn't have, extend that module — don't fork.

---

## Regression Testing

```bash
# Unit tests only (~40 seconds, no Docker/LocalStack needed)
cd ghost-ai-scanner
pytest tests/unit/ -q
# → 380 passed

# Full suite including integration
bash scripts/run_regression.sh          # unit + integration + docker build
bash scripts/run_regression.sh --unit-only
```

**380 tests across 38 files** covering normaliser, matcher, alerter, code engine,
agent delivery, endpoint scan, fleet heartbeat, chat tools, pipeline health, and more.

---

## Multi-Cloud

```bash
CLOUD_PROVIDER=aws    # default
CLOUD_PROVIDER=gcp    # implements providers/gcp/ adapter
CLOUD_PROVIDER=azure  # implements providers/azure/ adapter
```

| Lock-in level | Services |
|---|---|
| HIGH | VPC Flow Logs, IAM, CloudTrail, EC2 describe |
| MEDIUM | S3, SNS, Parameter Store — config change only to swap |
| NONE | Docker, Grafana, Streamlit, Polars — zero change |

---

## Residual Gaps

Four scenarios not fully detectable (documented for transparency):

1. **Fully offline local inference** — model on disk, data copied via USB. The
   endpoint scan detects the installed package and running process, but not the
   data movement itself.
2. **Personal cloud accounts** — personal AWS/GCP with personal credit card. Out of
   scope for the network layer.
3. **Web UI manual copy-paste** — partially mitigated by browser history check.
4. **Personal laptop outside VPN** — unmanaged device; accepted organisation risk.

---

## Roadmap

| Item | Status |
|---|---|
| LocalStack single-command demo | Planned |
| Azure AD / Entra ID identity binding | Planned |
| SIEM export (Splunk / Elastic / Sentinel) | Planned |
| AWS Bedrock provider detection | Planned |
| Azure OpenAI endpoint detection | Planned |
| GitHub Actions SARIF output | Planned |
| Terraform provider for infrastructure | Planned |
| V2 MCP server — HTTP transport + IAM auth | Planned |
| Provider deny-list community contributions | Open for PRs |

---

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for:

- Local setup and test instructions
- Coding standards (150 LOC cap per file, type hints, try/except on every
  external call)
- How to add a new AI provider to the deny list
- PR checklist

**Quick contribution path — add a new AI provider:**

```bash
# 1. Add a row to config/unauthorized.csv or config/unauthorized_code.csv
# 2. The rule_model validates automatically — no code change needed
# 3. Submit a PR with evidence (URL, API pattern, risk category)
```

---

## Security

Please **do not open a public GitHub issue** for security vulnerabilities.

Report privately: **security@giggso.com**

See [SECURITY.md](SECURITY.md) for the full disclosure policy and supported versions.

---

## License

[Apache License 2.0](LICENSE) — © 2026 Giggso Inc / Ravi Venugopal

Open-source dependencies:

| Library | License |
|---|---|
| Streamlit | Apache 2.0 |
| boto3 | Apache 2.0 |
| requests | Apache 2.0 |
| Polars | MIT |
| Plotly | MIT |
| Grafana | AGPL v3 |
| Packetbeat | Apache 2.0 |
| Zeek | BSD |
| ReportLab | BSD |
| weasyprint | BSD |
| fastmcp | MIT |
| bcrypt | Apache 2.0 |

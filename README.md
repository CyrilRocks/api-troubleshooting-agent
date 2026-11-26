# AI-Powered API Troubleshooting Agent

![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)
![Redis](https://img.shields.io/badge/Redis-7-DC382D.svg)
![Prometheus & Grafana](https://img.shields.io/badge/Observability-Prometheus%20%2B%20Grafana-E6522C.svg)

A **production-oriented prototype** of an AI API Troubleshooting Agent built with FastAPI. It demonstrates defense-in-depth patterns—pre-LLM credential scrubbing, deterministic sub-millisecond triage, hybrid BM25 + character n-gram Markdown RAG, post-generation command validation, Redis alert-storm deduplication, and Prometheus/Grafana instrumentation—designed for local and containerized evaluation prior to production load-testing and distributed hardening.

---

## Key Capabilities & Prototype Boundaries

### Implemented Patterns
- **Pre-LLM Credential Scrubbing (`app/classifier.py`):** Masks Bearer JWTs, Basic auth headers, `sk-*` API keys, cookies, and URL query secrets before any external LLM prompt leaves the process.
- **Deterministic Triage:** Categorizes `401`, `403`, `429`, `4xx`, `500`, `502/503`, `504/Timeouts`, and `TLS/DNS/TCP` transport errors with retryability flags.
- **Bounded LLM Tool Calling + Hybrid Runbook RAG (`app/tools.py`, `app/rag.py`):** Exposes 5 read-only local diagnostic tools (`max_tool_rounds=3`)—JWT claim expiry inspection, `Retry-After` jitter calculation, gateway timeout-cliff detection, stack-trace signature matching, and a key-free Okapi BM25 + character 4-gram Markdown runbook retriever.
- **Post-LLM Safety & Coherence Gate (`app/validator.py`):** Blocks destructive or insecure advice (`verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `curl -k`, `rm -rf`, `DROP TABLE`, `chmod 777`), enforces category-to-remediation semantic alignment, retries once for self-correction, and falls back to curated SRE playbooks on persistent validation failure or LLM outage.
- **Alert-Storm Deduplication (`app/dedup.py`):** Normalizes dynamic path IDs and UUIDs into a SHA-256 incident fingerprint backed by Redis (with automatic in-memory fallback and per-worker async single-flight locking) to suppress duplicate LLM calls and duplicate Slack/PagerDuty pages.
- **Security & Observability (`app/security.py`, `app/metrics.py`):** Constant-time `X-API-Key` verification (`secrets.compare_digest`), per-caller inbound rate limiting (`429` + `Retry-After`), Prometheus `/metrics`, an auto-provisioned 8-panel Grafana dashboard, and an automated golden-dataset CI evaluation harness (`scripts/eval_agent.py`).

### Known Prototype Boundaries (Prior to Distributed Production)
- **Single-Process Lock Scope:** `IncidentDeduplicator` serializes concurrent cold-cache bursts within an async worker via `asyncio.Lock`. Multi-replica Kubernetes deployments would replace this with a distributed Redis lock (`SET NX PX`) to prevent cross-pod cold-cache stampedes.
- **Pattern-Based Secret Redaction:** `SECRET_PATTERNS` scrubs standard headers, Bearer/Basic schemes, `sk-*` keys, and query parameters; proprietary token formats embedded in free-form JSON bodies require schema allowlisting or entropy-based DLP scanning.

---

## System Architecture

```mermaid
flowchart TD
    Client["Client / Log Forwarder"] -->|"POST /api/v1/troubleshoot + X-API-Key"| Sec["Security Gate (app/security.py)<br/>Constant-Time API Key + Redis Rate Limiter"]
    Sec --> Triage["Deterministic Classifier (app/classifier.py)<br/>Categorize 401/403/429/5xx/Timeout + Fingerprint"]
    Triage --> Dedup{"Incident Deduplicator<br/>(Redis / Memory TTL)"}
    Dedup -->|"Cache Hit (Alert Storm)"| Suppress["Increment occurrence_count<br/>Suppress Duplicate Webhooks"]
    Dedup -->|"Cache Miss"| Sanitize["PII & Secret Sanitizer<br/>Mask JWTs, API Keys & Query Tokens"]
    Sanitize --> Agent["Async LLM Orchestrator (app/agent.py)<br/>Bounded Tool-Calling Loop (max_rounds=3)"]
    Agent <--> Tools["Diagnostic Toolkit (app/tools.py & app/rag.py)<br/>• JWT Claims & Expiry<br/>• Retry-After Jitter Math<br/>• Gateway Timeout Cliffs<br/>• Hybrid BM25/4-gram Runbook RAG"]
    Agent --> Gate{"Safety & Coherence Gate<br/>(app/validator.py)"}
    Gate -->|"Pass / Self-Corrected"| Store["Cache in Redis + Record Prometheus Metrics"]
    Gate -->|"Unsafe or Offline"| Fallback["Deterministic SRE Runbook Playbook"]
    Fallback --> Store
    Store --> Notify["Incident Notifier (app/notifier.py)<br/>Slack Block Kit + PagerDuty Events v2"]
    Suppress --> Resp["Validated JSON Remediation Response"]
    Notify --> Resp
```

---

## Quickstart

### Option A: Local Python Mode (No Docker or API Keys Required)

When `OPENAI_API_KEY` and `REDIS_URL` are unset, the service automatically executes local diagnostic tools, hybrid Markdown RAG, deterministic SRE playbooks, and in-memory deduplication.

```bash
python3 -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -e ".[dev]"

# Run formatting check, static types, unit tests (>=85% cov), and golden eval suite
ruff format app tests scripts
ruff check app tests scripts
mypy app scripts --ignore-missing-imports
pytest --cov-fail-under=85
python scripts/eval_agent.py --output artifacts/eval-report.json

# Start FastAPI server
uvicorn app.main:app --reload --port 8000
```

Open **`http://127.0.0.1:8000/docs`** to test endpoints interactively in Swagger UI.

---

### Option B: Full 4-Container Stack (FastAPI + Redis 7 + Prometheus + Grafana)

```bash
cp .env.example .env
docker compose up --build
```

| Service | Local URL | Default Credentials |
| :--- | :--- | :--- |
| **FastAPI Swagger UI** | `http://127.0.0.1:8000/docs` | `X-API-Key: dev-secret-api-key` |
| **Prometheus Metrics** | `http://127.0.0.1:8000/metrics` | Open *(internal scrape endpoint)* |
| **Prometheus UI** | `http://127.0.0.1:9090` | None |
| **Grafana Dashboard** | `http://127.0.0.1:3000` | `admin` / `admin` *(Folder: SRE AI Operations)* |

---

## Example cURL Request

```bash
curl -s -X POST "http://127.0.0.1:8000/api/v1/troubleshoot" \
  -H "Content-Type: application/json" \
  -H "X-API-Key: dev-secret-api-key" \
  -d '{
    "service_name": "billing-ledger",
    "environment": "prod",
    "error_log": "sqlalchemy.exc.TimeoutError: QueuePool limit of size 10 overflow 5 reached on tx 84920",
    "http_context": {
      "method": "POST",
      "url": "https://api.billing.internal/v1/invoices/84920?api_key=sk-secret9876543210abcdef",
      "status_code": 500
    },
    "force_refresh": false
  }' | python3 -m json.tool
```

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `AGENT_API_KEYS` | `""` *(open locally)* | Comma-separated keys checked against `X-API-Key` using `secrets.compare_digest`. |
| `INBOUND_RATE_LIMIT_REQUESTS` | `60` | Allowed `/api/v1/*` requests per caller per window. |
| `INBOUND_RATE_LIMIT_WINDOW_SECONDS` | `60` | Fixed rate-limit window duration in seconds. |
| `OPENAI_API_KEY` | `""` | OpenAI key for live tool-calling; uses deterministic SRE playbooks if unset. |
| `LLM_MODEL` | `gpt-4o-mini` | Model passed to `AsyncOpenAI` chat completions. |
| `REDIS_URL` | `""` | Async Redis URL (`redis://redis:6379/0`); fails open to in-memory TTL store if unset or unreachable. |
| `DEDUP_TTL_SECONDS` | `300` | Seconds during which identical incident fingerprints are deduplicated. |
| `RUNBOOK_DIR` | `./runbooks` | Directory scanned for `*.md` runbooks at startup. |
| `SLACK_WEBHOOK_URL` | `""` | Optional Slack Incoming Webhook URL for Block Kit alerts. |
| `PAGERDUTY_ROUTING_KEY` | `""` | Optional PagerDuty Events v2 integration key (`dedup_key` bound to fingerprint). |
| `ALERT_MIN_SEVERITY` | `HIGH` | Minimum severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) that triggers webhooks. |

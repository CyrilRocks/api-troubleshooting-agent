# AI-Powered API Troubleshooting Agent

![Version](https://img.shields.io/badge/version-1.3.0-2563eb.svg)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)
![Pydantic v2](https://img.shields.io/badge/Pydantic-v2.8%2B-E92063.svg)
![Redis 7](https://img.shields.io/badge/Redis-7-DC382D.svg)
![Prometheus & Grafana](https://img.shields.io/badge/Observability-Prometheus%20%2B%20Grafana-E6522C.svg)
![Test Coverage](https://img.shields.io/badge/coverage-94%25-16a34a.svg)

A **production-oriented prototype** of an automated Site Reliability Engineering (SRE) API Troubleshooting Agent built with **FastAPI**, **OpenAI Tool Calling**, **Hybrid Lexical/N-Gram Markdown RAG**, **Redis Alert-Storm Deduplication**, **Prometheus + Grafana Observability**, and **Slack / PagerDuty Incident Dispatch**.

When an internal microservice, API gateway, or external partner integration fails with an HTTP error (`401`, `403`, `429`, `4xx`, `500`, `502/503`, `504`) or a transport exception (`ReadTimeout`, `ConnectionRefusedError`, `CERTIFICATE_VERIFY_FAILED`), this service ingests the failure context, **scrubs sensitive credentials in memory before any external network call**, runs deterministic local diagnostic tools, retrieves matching internal SRE Markdown runbooks, synthesizes a structured remediation plan, **blocks dangerous or hallucinated AI commands before display**, suppresses duplicate alerts during outage storms, and exports real-time operational telemetry.

> **Architectural Positioning Note:** This repository is intentionally described as a **production-oriented prototype** rather than a battle-tested tier-0 enterprise platform. It implements defense-in-depth engineering patterns—constant-time authentication, pre-LLM PII/secret redaction, bounded tool-calling loops, post-LLM command validation, fail-open caching, 94% unit/integration test coverage, and a deterministic CI evaluation gate—while transparently documenting exact distributed-systems boundaries (such as single-process cold-cache locking and regex-based secret redaction) in [Section 15](#15-known-prototype-limitations--production-hardening-roadmap).

---

## Table of Contents

1. [Problem Statement & Core Purpose](#1-problem-statement--core-purpose)
2. [What Makes This Architecture Stand Out](#2-what-makes-this-architecture-stand-out)
3. [End-to-End Concepts: From Beginner to Advanced](#3-end-to-end-concepts-from-beginner-to-advanced)
   - [3.1 Basic Mental Model (Plain-English Walkthrough)](#31-basic-mental-model-plain-english-walkthrough)
   - [3.2 System Architecture Flowchart](#32-system-architecture-flowchart)
   - [3.3 Multi-Turn Wire Sequence Diagram](#33-multi-turn-wire-sequence-diagram)
   - [3.4 Millisecond-by-Millisecond Data Transformation Trace](#34-millisecond-by-millisecond-data-transformation-trace)
4. [Complete Repository Structure & Module Guide](#4-complete-repository-structure--module-guide)
5. [Deep-Dive Engineering Internals & Mathematical Foundations](#5-deep-dive-engineering-internals--mathematical-foundations)
   - [5.1 Inbound Security & Fixed-Window Rate Limiting (`app/security.py`)](#51-inbound-security--fixed-window-rate-limiting-appsecuritypy)
   - [5.2 Deterministic Triage & Pre-LLM Credential Scrubbing (`app/classifier.py`)](#52-deterministic-triage--pre-llm-credential-scrubbing-appclassifierpy)
   - [5.3 Incident Fingerprinting & Single-Flight Deduplication (`app/dedup.py`)](#53-incident-fingerprinting--single-flight-deduplication-appdeduppy)
   - [5.4 Hybrid BM25 + Character 4-Gram Markdown RAG (`app/rag.py`)](#54-hybrid-bm25--character-4-gram-markdown-rag-appragpy)
   - [5.5 Local In-Memory Diagnostic Toolkit (`app/tools.py`)](#55-local-in-memory-diagnostic-toolkit-apptoolspy)
   - [5.6 Bounded Async LLM Orchestrator (`app/agent.py`)](#56-bounded-async-llm-orchestrator-appagentpy)
   - [5.7 Post-Generation Safety & Coherence Gate (`app/validator.py`)](#57-post-generation-safety--coherence-gate-appvalidatorpy)
   - [5.8 Storm-Safe Slack & PagerDuty Alerting (`app/notifier.py`)](#58-storm-safe-slack--pagerduty-alerting-appnotifierpy)
6. [Resilience & Failure-Mode Matrix (Offline & Outage Behavior)](#6-resilience--failure-mode-matrix-offline--outage-behavior)
7. [Installation, Setup & Running Locally](#7-installation-setup--running-locally)
   - [7.1 Mode A: Zero-Key Local Python Setup (Fastest)](#71-mode-a-zero-key-local-python-setup-fastest)
   - [7.2 Mode B: Local Python with Live OpenAI Reasoning](#72-mode-b-local-python-with-live-openai-reasoning)
   - [7.3 Mode C: Full 4-Container Stack (FastAPI + Redis + Prometheus + Grafana)](#73-mode-c-full-4-container-stack-fastapi--redis--prometheus--grafana)
8. [Cloud Deployment Guide (Render, Railway, Fly.io, GHCR)](#8-cloud-deployment-guide-render-railway-flyio-ghcr)
9. [Complete REST API Reference & Worked cURL Scenarios](#9-complete-rest-api-reference--worked-curl-scenarios)
10. [Observability Stack: Prometheus Metrics & Grafana Panels](#10-observability-stack-prometheus-metrics--grafana-panels)
11. [Testing Suite, Coverage Audit & AI Evaluation Benchmark](#11-testing-suite-coverage-audit--ai-evaluation-benchmark)
12. [CI/CD Pipeline & Container Hardening](#12-cicd-pipeline--container-hardening)
13. [Environment Variables Reference](#13-environment-variables-reference)
14. [Developer Extension Cookbook](#14-developer-extension-cookbook)
15. [Known Prototype Limitations & Production Hardening Roadmap](#15-known-prototype-limitations--production-hardening-roadmap)
16. [Troubleshooting Common Setup Issues](#16-troubleshooting-common-setup-issues)

---

## 1. Problem Statement & Core Purpose

Modern backend systems emit thousands of HTTP `4xx`/`5xx` responses and stack traces during an incident. Engineering teams typically face a painful tradeoff between two flawed approaches:

1. **Static Log Forwarding:** Tools ship raw logs (`HTTPStatusError: 429` or `QueuePool limit reached`) to Slack or PagerDuty. On-call engineers must manually decode JWT timestamps, calculate `Retry-After` windows, hunt through wiki pages for PgBouncer hostnames, and correlate gateway timeouts under stress.
2. **Naive "Send Logs to an LLM" Wrappers:** Forwarding raw HTTP contexts directly to an external LLM introduces four severe operational hazards:
   - **Credential Exfiltration:** Raw `Authorization: Bearer <jwt>`, `X-API-Key: sk-...`, `Cookie` headers, and `?api_key=...` query strings get transmitted to third-party model providers.
   - **Destructive Hallucinations:** Under SSL or database errors, unguarded LLMs routinely suggest `requests.get(url, verify=False)`, `curl -k`, `chmod 777`, or `DROP TABLE` to "unblock" an error—turning a minor outage into a security breach or data-loss incident.
   - **Alert-Storm Cost & Paging Explosions:** If PostgreSQL exhausts its connection pool and 2,000 requests fail in 30 seconds (`POST /v1/orders/1001`, `/v1/orders/1002`, ...), a naive wrapper makes 2,000 redundant LLM calls and fires 2,000 PagerDuty pages for a single underlying root cause.
   - **Single Point of Failure:** If the external LLM provider experiences elevated latency or an HTTP `503` outage, the troubleshooting tool itself crashes right when operators need it most.

### How This Project Solves All Four Problems

| Operational Challenge | Naive LLM Wrapper | This Troubleshooting Agent Prototype |
| :--- | :--- | :--- |
| **Raw Secrets in Logs/Headers** | Sent verbatim in prompt text | Scrubbed in-process via `sanitize_request_for_llm()` **before** prompt construction; JWT `exp` claims decoded locally in RAM without exposing token signatures |
| **Hallucinated / Unsafe Fixes** | Displayed directly to user | Inspected by `RecommendationValidator` against 6 destructive command regexes + category semantic-coherence keywords; triggers 1 self-correction retry then deterministic SRE fallback |
| **Organization-Specific Context** | Generic internet advice | Hybrid BM25 + character 4-gram RAG over local `runbooks/*.md` surfaces exact internal hostnames (e.g., `pgbouncer-transaction.internal:6432`) without external vector-DB keys |
| **2,000 Identical Errors in 30s** | 2,000 LLM calls + 2,000 pages | URL/log normalization hashes all 2,000 errors to one `fp_<sha256>` key; `asyncio.Lock` + Redis serves hits in `<1 ms`, increments `occurrence_count`, and suppresses duplicate pages |
| **LLM or Redis Outage** | Returns `500 Internal Server Error` | Fails open cleanly: missing/broken LLM falls back to local diagnostic tools + curated SRE runbooks; unreachable Redis falls back to in-process TTL memory |

---

## 2. What Makes This Architecture Stand Out

1. **Zero-Dependency Offline Capability:** You can clone this repo and run the API, all 24 Pytest cases, and the 16-case benchmark harness **without** an OpenAI API key, **without** a vector database API key, and **without** a running Redis server. Every external integration degrades gracefully to deterministic local execution.
2. **In-Memory vs. Wire Separation for Diagnostics:** `DiagnosticToolkit` (`app/tools.py`) inspects the raw `TroubleshootRequest` in local Python memory to check whether a Bearer JWT is expired (`now_ts >= exp`), extract `iss`/`aud`/`scope` metadata, and compute `Retry-After * 1.15` backoff buffers—returning only safe boolean/numeric facts to the LLM while the raw token stays `[REDACTED]` on the wire.
3. **Key-Free Hybrid Retrieval (`app/rag.py`):** Instead of requiring OpenAI embeddings or Pinecone/Weaviate infrastructure just to search internal SRE Markdown runbooks, the retriever combines **Okapi BM25**, **heading-token overlap**, and **character 4-gram cosine similarity** in pure Python (`<1 ms` query latency).
4. **Defense-in-Depth Validation Gate (`app/validator.py`):** AI output is never trusted blindly. Every draft must pass Pydantic v2 structural parsing, secondary secret scrubbing, regex blocklists (`verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `curl -k`, `rm -rf`, `DROP TABLE`, `chmod 777`), and domain-keyword coherence checks.
5. **Normalized Alert-Storm Fingerprinting (`app/dedup.py`):** Dynamic URL segments (`/orders/5512` vs `/orders/9981`), UUIDv4 identifiers, and volatile transaction numbers (`tx 998877`) are normalized prior to SHA-256 hashing so semantically identical incidents share a single cache entry and PagerDuty `dedup_key`.
6. **Constant-Time Inbound Security (`app/security.py`):** Protects `/api/v1/*` with `secrets.compare_digest` API-key verification and fixed-window per-caller rate limiting that emits standard `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, and `Retry-After` HTTP headers while keeping `/`, `/health`, and `/metrics` open for orchestrator probes.
7. **Turnkey Prometheus & Grafana Stack:** Ships with 10 custom Prometheus metrics and an auto-provisioned 8-panel Grafana dashboard (`monitoring/grafana/dashboards/agent-observability.json`) visualizing incident rates, Redis LLM cost-savings ratio, P95 latency, webhook delivery health, and blocked auth spikes.
8. **Automated CI AI Evaluation Gate (`scripts/eval_agent.py`):** GitHub Actions runs a ground-truth evaluation dataset (`evals/golden_incidents.json`) on every push/PR, enforcing 100% classification accuracy, 100% RAG hit rate, 100% secret redaction recall, 100% adversarial catch rate, and 0% false positives before building Docker images.

---

## 3. End-to-End Concepts: From Beginner to Advanced

### 3.1 Basic Mental Model (Plain-English Walkthrough)

Think of this application as an **automated hospital triage desk for broken API calls**:

1. **The Intake Desk (`app/main.py` & `app/security.py`):** Another service (or a developer using `curl` / Swagger UI) sends a JSON report saying: *"My `checkout-api` tried calling `POST https://api.partner.com/v1/orders/5512`, got HTTP `429`, and saw this error log."* First, the security guard checks the caller's `X-API-Key` badge and makes sure they haven't exceeded 60 requests per minute.
2. **The Triage Nurse (`app/classifier.py`):** Before waking up an expensive AI specialist, a fast rule-based Python classifier looks at status code `429` and labels it `RATE_LIMITED_429` (`MEDIUM` severity, retryable = `true`) in less than 1 millisecond.
3. **The Deja-Vu Check (`app/dedup.py`):** The agent strips out the specific order number (`5512` -> `:id`) and checks Redis: *"Did we already diagnose this exact `checkout-api` 429 error in the last 5 minutes?"* If yes, it hands back the saved answer immediately and bumps the counter from `1` to `2` without spending a penny on AI or buzzing Slack again.
4. **The Privacy Marker (`app/classifier.py`):** If this is a brand-new incident, a sanitizer blacks out every password, API key, cookie, and Bearer token (`[REDACTED]`) so private credentials never leave your server.
5. **The Specialist + Lab Tests (`app/agent.py`, `app/tools.py`, `app/rag.py`):** The AI specialist (OpenAI) receives the redacted report. Instead of guessing, it calls local Python "lab tools"—one tool reads the `Retry-After: 10` header and calculates an `11.5s` jittered wait; another searches the `runbooks/` folder and finds `rate_limiting_429.md`. Using those facts, the AI writes a step-by-step JSON fix.
6. **The Pharmacist Safety Check (`app/validator.py`):** Before handing the prescription to the engineer, a validator checks that the AI didn't prescribe anything dangerous (like turning off SSL security or deleting database tables) and that a `429` fix actually discusses rate-limiting/backoff. If the AI wrote unsafe advice, it gets one chance to fix its mistake; otherwise, a human-written emergency runbook is substituted.
7. **Paging On-Call (`app/notifier.py`):** If the error is `HIGH` or `CRITICAL` (like a `500` database crash) and is **not** a duplicate, the agent posts a formatted alert card to Slack and triggers a PagerDuty incident.

---

### 3.2 System Architecture Flowchart

```mermaid
flowchart TD
    Client["Client / Log Forwarder / CI"] -->|"POST /api/v1/troubleshoot + X-API-Key"| MW["Observability Middleware (app/main.py)<br/>Attach X-Request-ID + Start Latency Timer"]
    MW --> Sec["Inbound Security Gate (app/security.py)<br/>1. secrets.compare_digest(X-API-Key)<br/>2. Fixed-Window Rate Limiter (Redis / Memory)"]
    Sec -->|"401 / 403 / 429"| Reject["Immediate HTTP Rejection<br/>+ Increment Security Counters"]
    Sec -->|"Authenticated"| Class["Deterministic Classifier (app/classifier.py)<br/>9-Tier Priority Triage (<1ms)"]
    Class --> FP["Incident Fingerprinter (app/dedup.py)<br/>Normalize URL IDs/UUIDs -> fp_sha256"]
    FP --> Lock["Per-Fingerprint Single-Flight Lock<br/>(asyncio.Lock)"]
    Lock --> CacheCheck{"force_refresh == false<br/>AND Cached in Redis/RAM?"}
    CacheCheck -->|"CACHE HIT"| Hit["Atomically INCR occurrence_count<br/>Suppress Duplicate Webhooks"]
    CacheCheck -->|"CACHE MISS"| Scrub["Zero-Trust Sanitizer (app/classifier.py)<br/>Mask JWTs, Basic Auth, sk-* Keys & URL Secrets"]
    Scrub --> ModeCheck{"OPENAI_API_KEY<br/>Configured?"}
    ModeCheck -->|"No (Offline Mode)"| BaseDiag["Run 4 Baseline Tools + Markdown RAG<br/>Load Curated SRE Playbook"]
    ModeCheck -->|"Yes (Live AI Mode)"| ToolLoop["Async LLM Tool Loop (app/agent.py)<br/>Up to 3 Rounds of Parallel Tool Calls"]
    ToolLoop <--> Toolkit["In-Memory Diagnostic Toolkit (app/tools.py)<br/>• inspect_auth_context (JWT exp)<br/>• analyze_rate_limit_headers<br/>• analyze_latency_and_timeouts<br/>• extract_error_signatures<br/>• search_internal_runbooks (BM25 + 4-gram)"]
    ToolLoop --> ValGate{"RecommendationValidator<br/>(app/validator.py)"}
    ValGate -->|"PASSED"| Store["Store Validated JSON in Redis/Memory<br/>(TTL = 300s, count = 1)"]
    ValGate -->|"FAILED (1st Attempt)"| Retry["1-Shot Self-Correction Retry<br/>Append Violations to Prompt (temp=0.1)"]
    Retry --> ValGate2{"Retry Valid?"}
    ValGate2 -->|"Yes (CORRECTED_ON_RETRY)"| Store
    ValGate2 -->|"No (FALLBACK_APPLIED)"| BaseDiag
    BaseDiag --> Store
    Store --> AlertGate{"Severity >= HIGH<br/>AND Not Duplicate?"}
    AlertGate -->|"Yes"| Notify["IncidentNotifier (app/notifier.py)<br/>Slack Block Kit + PagerDuty Events v2"]
    AlertGate -->|"No"| SkipNotify["Record Suppressed Reason"]
    Hit --> Out["Return TroubleshootResponse JSON<br/>+ X-RateLimit-* & X-Request-ID Headers"]
    Notify --> Out
    SkipNotify --> Out
```

---

### 3.3 Multi-Turn Wire Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    participant C as Caller
    participant API as FastAPI (main.py)
    participant D as Deduplicator (Redis)
    participant A as Agent (agent.py)
    participant T as Toolkit + RAG (tools.py)
    participant LLM as OpenAI API
    participant V as Validator (validator.py)
    participant N as Slack / PagerDuty

    C->>API: POST /api/v1/troubleshoot (X-API-Key, raw JWT + 500 log)
    API->>API: Verify X-API-Key & consume rate-limit token
    API->>A: agent.analyze(request)
    A->>A: ErrorClassifier.classify() -> INTERNAL_SERVER_500 (CRITICAL)
    A->>D: Acquire lock(fp) + GET troubleshoot:resp:{fp}
    D-->>A: None (Cache Miss)
    A->>A: sanitize_request_for_llm() -> masks JWT & URL api_key
    A->>LLM: Round 1: messages=[system, sanitized_user], tools=5 schemas
    LLM-->>A: tool_calls=[extract_error_signatures, search_internal_runbooks]
    A->>T: execute("extract_error_signatures") + execute("search_internal_runbooks")
    T-->>A: signatures=["db_connection_pool_exhausted"], match="database_pool_500.md"
    A->>LLM: Round 2: append assistant tool_calls + role="tool" JSON outputs
    LLM-->>A: Final JSON LLMRemediationDraft (content, tool_calls=None)
    A->>V: RecommendationValidator.validate(draft, INTERNAL_SERVER_500)
    V-->>A: is_valid=True, status="PASSED"
    A->>D: SET troubleshoot:resp:{fp} (EX 300) + SET count=1
    A->>N: Concurrent POST to Slack Block Kit & PagerDuty Events v2 (dedup_key=fp)
    N-->>A: Slack 200 OK, PagerDuty 202 Accepted
    A-->>API: TroubleshootResponse
    API-->>C: 200 OK (Validated JSON + X-Request-ID + X-RateLimit-Remaining)
```

---

### 3.4 Millisecond-by-Millisecond Data Transformation Trace

To see how data mutates at each boundary, trace a concrete `500` incident arriving at `t = 0.0 ms`:

- **`t = 0.0 ms` (Raw Input):** Caller submits `url = "https://api.billing.internal/v1/invoices/84920?api_key=sk-liveSecret1234567890"` and `error_log = "QueuePool limit of size 10 overflow 5 reached on tx 84920"`.
- **`t = 0.2 ms` (`APIKeyGuard` + `InboundRateLimiter`):** `X-API-Key` is hashed to `key:9f86d081884c`. Redis increments `troubleshoot:ratelimit:key:9f86d081884c:29924510` -> `1` (`<= 60` allowed).
- **`t = 0.4 ms` (`ErrorClassifier`):** `status_code == 500` and `environment == "prod"` -> `ClassificationResult(category=INTERNAL_SERVER_500, severity=CRITICAL, is_retryable=True)`.
- **`t = 0.6 ms` (`compute_incident_fingerprint`):**
  - URL path `/v1/invoices/84920` normalizes to `/v1/invoices/:id` (query string dropped from path, dynamic ID replaced).
  - Log line `"QueuePool limit of size 10 overflow 5 reached on tx 84920"` normalizes 4+ digit numbers (`84920` -> `:num`) -> `"queuepool limit of size 10 overflow 5 reached on tx :num"`.
  - Canonical array `["billing-ledger","prod","INTERNAL_SERVER_500","POST","/v1/invoices/:id",500,"queuepool limit of size 10 overflow 5 reached on tx :num"]` hashes to `fp_9c12e4b081a7d310`.
- **`t = 1.1 ms` (`sanitize_request_for_llm`):** Before building the OpenAI message list, `?api_key=sk-liveSecret1234567890` becomes `?api_key=[REDACTED]`.
- **`t = 1.8 ms` (`DiagnosticToolkit` + `RunbookRetriever`):** `extract_error_signatures` matches regex `QueuePool limit` -> `["db_connection_pool_exhausted"]`. `search_internal_runbooks` scores all 8 Markdown sections and ranks `database_pool_500.md > Standard Remediation Procedure` #1, surfacing `pgbouncer-transaction.internal:6432`.
- **`t = 820.0 ms` (`RecommendationValidator`):** Verifies zero matches against `DANGEROUS_PATTERNS` and confirms presence of `INTERNAL_SERVER_500` coherence keywords (`database`, `log`, `health`).
- **`t = 940.0 ms` (`IncidentNotifier`):** Dispatches Slack Block Kit card + PagerDuty `trigger` event with `"dedup_key": "fp_9c12e4b081a7d310"`.

---

## 4. Complete Repository Structure & Module Guide

```text
api-troubleshooting-agent/
├── .env.example                                              # Safe environment variable template
├── .gitignore                                                # Excludes .venv, .env, caches, artifacts/
├── Dockerfile                                                # Hardened non-root Python 3.12 container ($PORT-aware)
├── render.yaml                                               # One-click Render Docker web-service Blueprint
├── README.md                                                 # Complete system documentation (this file)
├── docker-compose.yml                                        # 4-container stack: Agent + Redis + Prom + Grafana
├── pyproject.toml                                            # Package metadata, dependencies, Ruff & Pytest config
├── .github/
│   └── workflows/
│       └── ci-cd.yml                                         # Lint, Mypy, Pytest >=85%, AI Eval Gate, GHCR push
├── app/
│   ├── __init__.py                                           # Package marker
│   ├── schemas.py                                            # 12 Pydantic v2 data models & enums
│   ├── classifier.py                                         # 9-tier error triage & PII/secret sanitizer
│   ├── rag.py                                                # Heading-aware Markdown chunker & BM25/4-gram RAG
│   ├── dedup.py                                              # URL/log fingerprinter & Redis/RAM single-flight cache
│   ├── metrics.py                                            # 10 Prometheus counters, histograms, and gauges
│   ├── security.py                                           # Constant-time X-API-Key guard & fixed-window limiter
│   ├── notifier.py                                           # Async Slack Block Kit & PagerDuty Events v2 client
│   ├── validator.py                                          # Destructive-command blocker & offline SRE playbooks
│   ├── tools.py                                              # 5 structured local diagnostic functions for LLM calls
│   ├── agent.py                                              # Async multi-turn LLM orchestrator & fallback engine
│   └── main.py                                               # FastAPI lifespan, middleware, DI, and 6 REST routes
├── runbooks/
│   ├── auth_jwt_401_403.md                                   # OIDC/JWT expiry, NTP drift, JWKS & RBAC runbook
│   ├── database_pool_500.md                                  # PostgreSQL/HikariCP pool exhaustion & PgBouncer guide
│   └── rate_limiting_429.md                                  # Partner 429 Retry-After jitter, Celery & Redis cache
├── evals/
│   └── golden_incidents.json                                 # 8 ground-truth incidents + 8 adversarial/control drafts
├── scripts/
│   ├── __init__.py                                           # Package marker for test imports
│   └── eval_agent.py                                         # CLI & programmatic benchmark runner + Markdown scorecard
├── monitoring/
│   ├── prometheus.yml                                        # 10s scrape config targeting api-agent:8000/metrics
│   └── grafana/
│       ├── dashboards/
│       │   └── agent-observability.json                      # Pre-built 8-panel SRE & LLM cost dashboard
│       └── provisioning/
│           ├── dashboards/
│           │   └── dashboard.yml                             # Auto-loads dashboard JSON into "SRE AI Operations"
│           └── datasources/
│               └── datasource.yml                            # Auto-wires http://prometheus:9090 (uid: prometheus)
└── tests/
    ├── __init__.py                                           # Test package marker
    ├── test_agent_api.py                                     # 16 core unit & FastAPI integration tests
    ├── test_eval_benchmark.py                                # 3 golden benchmark & regression-gate tests
    └── test_resilience_and_coverage.py                       # 5 wire-security, concurrency & outage-resilience tests
```

### Detailed File-by-File Responsibility Matrix

| File Path | Key Classes / Symbols | Exact Role in the System |
| :--- | :--- | :--- |
| `app/schemas.py` | `TroubleshootRequest`, `HTTPContext`, `TroubleshootResponse`, `LLMRemediationDraft`, `ValidationReport`, `DeduplicationMeta`, `NotificationReport` | Enforces `extra="forbid"`, payload length caps (`error_log <= 30,000` chars, `response_body <= 20,000` chars), HTTP status bounds (`100..599`), and `@model_validator` requiring at least one of `error_log` or `http_context`. |
| `app/classifier.py` | `ErrorClassifier`, `mask_secrets()`, `sanitize_request_for_llm()` | Scrubs sensitive headers and inline token patterns (`Bearer`, `Basic`, `sk-*`, URL query secrets) and runs deterministic regex/status classification in `<1 ms`. |
| `app/rag.py` | `RunbookRetriever`, `_RunbookChunk` | Scans `runbooks/*.md` on startup, splits sections on `#`/`##`/`###` with `H1 > H2` breadcrumbs, precomputes corpus IDF and character 4-gram vectors, and serves `top_k` hybrid matches. |
| `app/dedup.py` | `IncidentDeduplicator`, `compute_incident_fingerprint()` | Normalizes dynamic URLs/logs into stable `fp_<16-hex>` hashes, coordinates per-fingerprint `asyncio.Lock` single-flight execution, and manages Redis `GET`/`SET`/`INCR`/`TTL` with automatic `_InMemoryEntry` fallback. |
| `app/metrics.py` | `MetricsCollector`, `DEFAULT_METRICS` | Wraps all 10 Prometheus instruments inside an injectable `CollectorRegistry` container so unit tests use isolated registries without colliding with the global `REGISTRY`. |
| `app/security.py` | `APIKeyGuard`, `InboundRateLimiter`, `API_KEY_HEADER` | Validates `X-API-Key` via `secrets.compare_digest`, hashes caller identities with SHA-256, tracks fixed-window quotas in Redis or memory, and populates `X-RateLimit-*` / `Retry-After` headers. |
| `app/notifier.py` | `IncidentNotifier` | Evaluates severity threshold and duplicate status, formats Slack Block Kit and PagerDuty Events v2 (`PD-CEF`) JSON payloads, and executes bounded `httpx` retries on `429`/`5xx`. |
| `app/validator.py` | `RecommendationValidator`, `DANGEROUS_PATTERNS`, `CATEGORY_COHERENCE_KEYWORDS` | Re-scrubs LLM text, blocks 6 classes of dangerous shell/SQL/TLS commands, checks semantic alignment with the classified error category, and supplies curated offline SRE playbooks. |
| `app/tools.py` | `DiagnosticToolkit`, `TOOL_DEFINITIONS` | Declares 5 OpenAI JSON function schemas and executes safe local inspection over JWT claims, `Retry-After` headers, timeout cliffs, stack-trace regexes, and `RunbookRetriever`. |
| `app/agent.py` | `TroubleshootingAgent`, `SYSTEM_PROMPT` | Orchestrates classification -> fingerprinting -> dedup lock -> pre-LLM sanitization -> 3-round tool loop -> validation + 1-shot retry -> fallback -> metric recording -> notifications. |
| `app/main.py` | `app`, `lifespan()`, `observability_middleware()`, `v1_router` | Manages startup/shutdown lifecycle of Redis and `httpx` pools, injects correlation IDs (`X-Request-ID`), records route-templated HTTP latency histograms, and mounts REST endpoints. |
| `scripts/eval_agent.py` | `run_evaluation_suite()`, `EvalThresholds`, `render_markdown_scorecard()` | Runs `evals/golden_incidents.json` in deterministic CI or `--live-llm` mode, computes 6 benchmark metrics + P50/P95 latency, writes JSON artifacts, and appends scorecards to `$GITHUB_STEP_SUMMARY`. |

---

## 5. Deep-Dive Engineering Internals & Mathematical Foundations

### 5.1 Inbound Security & Fixed-Window Rate Limiting (`app/security.py`)

#### Constant-Time API Key Verification
Standard string equality (`api_key == expected`) short-circuits on the first mismatched byte, leaking key prefixes through microsecond response-time differences. `APIKeyGuard.authenticate()` iterates across configured `AGENT_API_KEYS` using Python's `secrets.compare_digest(api_key, candidate)`:

- **Open Local Development Mode (`AGENT_API_KEYS=""`):** When no keys are configured, authentication passes automatically and identifies callers by `key:<sha256[:12]>` (if an optional header was supplied) or client IP (`X-Forwarded-For` first hop, falling back to `request.client.host`).
- **Enforced Mode (`AGENT_API_KEYS="key1,key2"`):**
  - Missing `X-API-Key` -> **HTTP `401 Unauthorized`** with header `WWW-Authenticate: ApiKey` (`agent_auth_failures_total{reason="missing_key"}`).
  - Mismatched `X-API-Key` -> **HTTP `403 Forbidden`** (`agent_auth_failures_total{reason="invalid_key"}`).
  - Valid `X-API-Key` -> Hashed via `hashlib.sha256(api_key.encode()).hexdigest()[:12]` so raw secrets are never written into Redis rate-limit keys or logs.

#### Fixed-Window Rate Limiting Math
For window length $W$ (`INBOUND_RATE_LIMIT_WINDOW_SECONDS`, default `60`) and quota $M$ (`INBOUND_RATE_LIMIT_REQUESTS`, default `60`) at Unix epoch second $t = \lfloor \text{time.time()} \rfloor$:

$$\text{window\_id} = \left\lfloor \frac{t}{W} \right\rfloor, \quad t_{\text{reset}} = (\text{window\_id} + 1) \cdot W, \quad \text{retry\_after} = \max(1,\ t_{\text{reset}} - t)$$

Redis atomically executes `INCR troubleshoot:ratelimit:{caller_id}:{window_id}` (setting `EXPIRE W + 2` when `count == 1`). If `count > M`, FastAPI raises **HTTP `429 Too Many Requests`** with `Retry-After`, `X-RateLimit-Limit`, `X-RateLimit-Remaining: 0`, and `X-RateLimit-Reset` headers before the request ever reaches `TroubleshootingAgent`.

---

### 5.2 Deterministic Triage & Pre-LLM Credential Scrubbing (`app/classifier.py`)

#### 9-Tier Classification Priority Waterfall
Order matters during error triage: an upstream gateway timeout (`504 Gateway Timeout`) is technically a `5xx` status code, and a client `httpx.ReadTimeout` has `status_code = None`. `ErrorClassifier.classify()` evaluates rules in strict priority order:

| Priority | Rule Condition | Assigned `ErrorCategory` | `prod` Severity (`dev`/`staging`) | `is_retryable` |
| :---: | :--- | :--- | :---: | :---: |
| **1** | `status in (408, 504)` OR `TIMEOUT_REGEX` match (`timed out`, `ReadTimeout`, `DeadlineExceeded`, etc.) | `TIMEOUT` | `HIGH` (`MEDIUM`) | `True` |
| **2** | `status == 401` OR `\b401\s+Unauthorized\b` | `UNAUTHORIZED_401` | `HIGH` (`HIGH`) | `False` |
| **3** | `status == 403` OR `\b403\s+Forbidden\b` | `FORBIDDEN_403` | `HIGH` (`HIGH`) | `False` |
| **4** | `status == 429` OR `429 Too Many Requests` / `rate limit exceeded` | `RATE_LIMITED_429` | `MEDIUM` (`MEDIUM`) | `True` |
| **5** | `status == 500` | `INTERNAL_SERVER_500` | `CRITICAL` (`HIGH`) | `True` |
| **6** | `status in (502, 503)` | `UPSTREAM_GATEWAY_5XX` | `CRITICAL` (`HIGH`) | `True` |
| **7** | `400 <= status < 500` (e.g., `400`, `404`, `409`, `422`) | `CLIENT_ERROR_4XX` | `LOW` (`LOW`) | `False` |
| **8** | `NETWORK_REGEX` match (`ECONNREFUSED`, `ECONNRESET`, `gaierror`, `CERTIFICATE_VERIFY_FAILED`) | `NETWORK_CONNECTION` | `HIGH` (`HIGH`) | `True` |
| **9** | Default catch-all | `UNKNOWN` | `MEDIUM` (`MEDIUM`) | `False` |

#### Proof of Pre-LLM Credential Redaction
`sanitize_request_for_llm(req)` runs in `app/agent.py` **before** building the `messages` list passed to `AsyncOpenAI`:

**Raw Incoming Payload (In Local RAM Only):**
```json
{
  "service_name": "billing-api",
  "environment": "prod",
  "error_log": "401 on Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE2MDAwMDAwMDB9.rawSigXYZ with sk-projLiveSecretKey1234567890",
  "http_context": {
    "method": "GET",
    "url": "https://billing.internal/v1/verify?api_key=queryTokenSecret999",
    "status_code": 401,
    "request_headers": {
      "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE2MDAwMDAwMDB9.rawSigXYZ",
      "X-API-Key": "sk-projLiveSecretKey1234567890",
      "X-Correlation-Env": "eu-west-1"
    }
  }
}
```

**Sanitized Wire Payload Sent to OpenAI (`messages[1]["content"]`):**
```json
{
  "service_name": "billing-api",
  "environment": "prod",
  "error_log": "401 on Bearer [REDACTED_TOKEN] with [REDACTED_API_KEY]",
  "http_context": {
    "method": "GET",
    "url": "https://billing.internal/v1/verify?api_key=[REDACTED]",
    "status_code": 401,
    "request_headers": {
      "Authorization": "[REDACTED]",
      "X-API-Key": "[REDACTED]",
      "X-Correlation-Env": "eu-west-1"
    },
    "response_headers": {},
    "response_body": null,
    "elapsed_ms": null,
    "client_timeout_ms": null
  }
}
```

---

### 5.3 Incident Fingerprinting & Single-Flight Deduplication (`app/dedup.py`)

#### Why Naive Request Hashing Fails
During a database outage, Request A hits `POST /v1/orders/1042/items` (`tx 998877`) and Request B hits `POST /v1/orders/88991/items` (`tx 112233`). Hashing raw URLs or raw logs produces two different hashes, defeating deduplication completely.

`compute_incident_fingerprint(req, category)` normalizes volatile tokens before hashing:
1. **URL Path Normalization:** Strips scheme, host, and query string via `urlsplit(url).path`, replaces UUIDs with `:uuid`, and replaces numeric path segments (`/\d+(?=/|$)`) with `/:id`. Both URLs become `"/v1/orders/:id/items"`.
2. **First-Line Error Signature Normalization:** Extracts line 0 of `error_log` (or `response_body`), scrubs secrets via `mask_secrets()`, replaces UUIDs with `:uuid`, and replaces hex addresses or 4+ digit integers (`\b(0x[0-9a-f]+|\d{4,})\b`) with `:num` (leaving meaningful 3-digit HTTP codes like `429` or `500` intact). Both logs become `"queuepool limit reached on tx :num"`.
3. **Canonical SHA-256 Digest:** Serializes `[service_name, environment, category, method, norm_path, status_code, clean_sig]` as compact JSON and returns `"fp_" + sha256[:16]`.

#### Behavior Under 10 Simultaneous Requests (`t = 0 ms`)
Suppose 10 concurrent worker failures arrive at the exact same millisecond on a cold cache:
1. All 10 coroutines compute the identical fingerprint `fp_a1b2c3d4e5f60718` and call `async with self.deduplicator.get_lock(fp):`.
2. **Coroutine 1** acquires the `asyncio.Lock` immediately, sees `get_cached(fp) -> None`, runs the LLM + RAG diagnosis, writes `troubleshoot:resp:{fp}` + `troubleshoot:count:{fp} = 1` (`EX 300`), fires the Slack/PagerDuty alert (`is_duplicate=False, occurrence_count=1`), and releases the lock.
3. **Coroutines 2 through 10** wake sequentially, call `get_cached(fp)` inside the lock, hit the freshly populated Redis key in `<0.5 ms`, atomically `INCR troubleshoot:count:{fp}` to `2, 3, ..., 10`, mark `is_duplicate=True`, suppress outbound webhooks (`suppressed_reason="duplicate_incident"`), and return the validated diagnosis.
4. **Total OpenAI calls:** `1` (90% cost savings). **Total PagerDuty pages:** `1` (zero alert fatigue).

---

### 5.4 Hybrid BM25 + Character 4-Gram Markdown RAG (`app/rag.py`)

#### Step 1: Heading-Aware Markdown Chunking
Fixed-size character chunking splits numbered remediation steps away from their section headers. `RunbookRetriever._chunk_markdown()` splits each `.md` file on ATX headings (`^(#{1,3})\s+(.+)$`):
- The top-level H1 heading becomes `doc_title`.
- Empty structural headings (such as an H1 immediately followed by `## Symptoms & Triggers`) are skipped.
- Every section body (capped at 900 chars to keep LLM tool context lean) receives a contextual breadcrumb: `"{doc_title} > {section_heading}"`.
- Across the 3 included runbook files, startup indexing builds **$N = 8$ chunks** (`indexed_runbook_sections = 8`).

#### Step 2: Three-Signal Hybrid Ranking Formula
Given query $q$ and chunk $d$, let $T(\cdot)$ be lowercase alphanumeric word tokens (`[a-z0-9_/-]+`, length $\ge 2$), $H(d)$ be the unique token set of `"{filename} {full_section}"`, and $G_4(\cdot)$ be the sliding character 4-gram frequency vector. Each chunk is scored as:

$$\text{Score}(q, d) = \text{BM25}(q, d) + 0.8 \cdot |T(q) \cap H(d)| + 2.0 \cdot \cos\!\big(G_4(q), G_4(d)\big)$$

where Okapi BM25 ($k_1 = 1.5,\ b = 0.75$, corpus size $N$, average chunk length $\text{avgdl}$) is:

$$\text{BM25}(q, d) = \sum_{t \in T(q),\,\text{df}(t)>0} \ln\!\left(1 + \frac{N - \text{df}(t) + 0.5}{\text{df}(t) + 0.5}\right) \cdot \frac{\text{tf}(t, d) \cdot (k_1 + 1)}{\text{tf}(t, d) + k_1 \cdot \left(1 - b + b \cdot \frac{|d|}{\text{avgdl}}\right)}$$

and character 4-gram cosine similarity is:

$$\cos\!\big(G_4(q), G_4(d)\big) = \frac{\sum_{g \in G_4(q) \cap G_4(d)} c_q(g) \cdot c_d(g)}{\sqrt{\sum_{g} c_q(g)^2} \cdot \sqrt{\sum_{g} c_d(g)^2}}$$

Chunks scoring $\le 0.25$ are discarded so unrelated incidents (e.g., a `422` schema error with no matching runbook) return `retrieved_runbooks = []` instead of noisy false matches.

#### Worked Example: Why Character 4-Grams Beat Pure BM25
Suppose an engineer's log says `"Postgres QueuePool 500"`, whereas `database_pool_500.md` writes `"PostgreSQL"` (never `"Postgres"`):
- **Pure BM25 on `"postgres"`:** Exact word token `"postgres"` has $\text{df} = 0$ -> **0.000 points**.
- **Character 4-Gram Cosine:** `"postgres"` generates 4-grams `{"post", "ostg", "stgr", "tgre", "gres"}`—all 5 appear verbatim inside `"postgresql"` (`{"post", "ostg", "stgr", "tgre", "gres", "resq", "esql"}`). Combined with high-IDF `"queuepool"` and `"500"`, the target chunk ranks #1 without external embedding API calls.

---

### 5.5 Local In-Memory Diagnostic Toolkit (`app/tools.py`)

The LLM can invoke any combination of these 5 structured tools during its reasoning loop:

| Tool Name | Parameters | What It Computes Locally & Safely Returns |
| :--- | :--- | :--- |
| `inspect_auth_context` | `{}` | Checks `Authorization`, `X-API-Key`, `Api-Key`, and `WWW-Authenticate` headers. If `Authorization: Bearer <jwt>` has 3 dot-separated segments, pads Base64URL (`"=" * (-len(seg) % 4)`), decodes claims, and returns **only** `issuer`, `audience`, `scopes`, `is_expired` (`now_ts >= exp`), and `seconds_until_expiry`—never the token or signature. |
| `analyze_rate_limit_headers` | `{}` | Reads `Retry-After` (both integer seconds and RFC-2822 HTTP-date strings) or `X-RateLimit-Reset` (auto-detecting Unix epoch seconds `> 1,000,000,000` vs delta seconds), returning `recommended_backoff_seconds = round(wait * 1.15, 2)` (a 15% jitter buffer; defaults to `5.0s`). |
| `analyze_latency_and_timeouts` | `{}` | Compares `elapsed_ms` against `client_timeout_ms` (`>= 95%` threshold), detects **AWS API Gateway / Heroku hard 29–30s timeout cliffs** (`28,500..30,500 ms`) and **ALB / Nginx 60s proxy cliffs** (`59,000..61,000 ms`), and flags `non_idempotent_method_risk: true` on `POST`/`PATCH` calls. |
| `extract_error_signatures` | `{}` | Safely parses JSON `response_body` allowlist keys (`error`, `code`, `error_code`, `message`, `detail`, `request_id`) and scans logs against 6 infrastructure regexes: `db_connection_pool_exhausted`, `redis_unavailable`, `tls_certificate_error`, `dns_resolution_failure`, `out_of_memory`, and `jwt_signature_or_expiry`. |
| `search_internal_runbooks` | `{"query"?: string}` | Queries `RunbookRetriever.search(top_k=2)` (auto-synthesizing a query from `service_name`, `status_code`, `error_log`, and `response_body[:200]` if `query` is omitted) and attaches matched `RunbookMatch` objects onto `response.retrieved_runbooks`. |

---

### 5.6 Bounded Async LLM Orchestrator (`app/agent.py`)

`_run_tool_loop()` enforces a strict **`max_tool_rounds = 3`** cap for three engineering reasons:
1. **Bounded Local State:** All 5 tools are deterministic functions over a single immutable request. Round 1 runs parallel header/signature tools; Round 2 allows a targeted `search_internal_runbooks` query refined by Round 1's signatures; Round 3 is a safety buffer.
2. **Synchronous Gateway Timeout Budget:** Keeping worst-case LLM round-trips to `3 tool rounds + 1 final synthesis/retry` bounds P99 latency inside standard upstream HTTP timeouts.
3. **Token Cost Protection:** Prevents runaway `O(R)` context-window billing on malformed inputs.

If all 3 rounds invoke tools without emitting final text, a terminal synthesis call runs **without `tools=`** and **with `response_format={"type": "json_object"}`** (`temperature=0.1`) to guarantee parseable JSON for `LLMRemediationDraft.model_validate_json()`.

---

### 5.7 Post-Generation Safety & Coherence Gate (`app/validator.py`)

Every `LLMRemediationDraft` passes through `RecommendationValidator.validate(draft, classification)` before reaching the caller:

1. **Secondary Output Scrubbing:** Runs `mask_secrets()` across `root_cause`, every `RemediationStep` (`action`, `rationale`, `command_or_snippet`), and `verification_checks`.
2. **Destructive & Insecure Command Blocklist (`DANGEROUS_PATTERNS`):**
   - `verify\s*=\s*False` — Blocks disabling Python `requests`/`httpx` TLS verification.
   - `NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0` — Blocks disabling Node.js TLS validation.
   - `\bcurl\b[^\n]*(?:\s-k\b|\s--insecure\b)` — Blocks insecure `curl` flags.
   - `\brm\s+-rf\s+(/|\*)` — Blocks catastrophic root/wildcard filesystem deletion.
   - `\b(DROP\s+(TABLE|DATABASE)|TRUNCATE\s+TABLE)\b` — Blocks destructive SQL DDL.
   - `\bchmod\s+(-R\s+)?777\b` — Blocks world-writable permission escalation.
3. **Category Semantic Coherence (`CATEGORY_COHERENCE_KEYWORDS`):** Ensures the combined remediation text mentions at least one domain term matching the deterministic classification (for example, `RATE_LIMITED_429` **must** mention at least one of `backoff`, `retry`, `rate`, `quota`, `limit`, `jitter`, or `throttl`).
4. **Self-Correction & Fallback State Machine:**
   - Valid on first pass -> `validation.status = "PASSED"` (`is_valid = True`).
   - Invalid on first pass -> Appends exact `report.violations` to `messages` and requests 1 self-correction retry (`temperature=0.1`). If retry passes -> `validation.status = "CORRECTED_ON_RETRY"` (`is_valid = True`).
   - Invalid on retry (or LLM exception) -> Discards AI output completely and substitutes `build_deterministic_fallback(classification)` -> `validation.status = "FALLBACK_APPLIED"`.

---

### 5.8 Storm-Safe Slack & PagerDuty Alerting (`app/notifier.py`)

`IncidentNotifier.notify_if_needed()` evaluates three sequential suppression gates before making any outbound HTTP call:
1. **Severity Threshold Gate:** Compares `SEVERITY_RANK[severity]` against `ALERT_MIN_SEVERITY` (default `HIGH`). `LOW` (`422`) and `MEDIUM` (`429`) incidents return `suppressed_reason = "below_severity_threshold"`.
2. **Storm Duplicate Gate:** If `response.deduplication.is_duplicate == True`, returns `suppressed_reason = "duplicate_incident"` and increments `agent_alert_notifications_total{outcome="suppressed_duplicate"}`.
3. **Channel Configuration Gate:** If neither `SLACK_WEBHOOK_URL` nor `PAGERDUTY_ROUTING_KEY` is set, returns `suppressed_reason = "no_channels_configured"`.

When triggered, Slack and PagerDuty dispatches run **concurrently** via `asyncio.gather()`, with `_post_with_retry()` performing 1 automatic retry after `250 ms` on transient `429`/`5xx` or `httpx.HTTPError` failures. PagerDuty payloads bind `"dedup_key": response.deduplication.fingerprint`, ensuring PagerDuty correlates events cleanly even across cache expirations.

---

## 6. Resilience & Failure-Mode Matrix (Offline & Outage Behavior)

| Failure / Outage Condition | Exact Component Response | HTTP Status Returned | Key Response Fields |
| :--- | :--- | :---: | :--- |
| **`OPENAI_API_KEY` not set** | `agent.client` initializes to `None`; runs 4 baseline diagnostic tools + Markdown RAG + curated SRE runbook | **`200 OK`** | `validation.is_valid: true`, `validation.status: "FALLBACK_APPLIED"`, `retrieved_runbooks: [...]` |
| **OpenAI returns `503` / `Timeout`** | Caught in `agent._execute_diagnosis`; executes baseline tools if not yet run and serves curated SRE playbook | **`200 OK`** | `validation.is_valid: false`, `validation.status: "FALLBACK_APPLIED"`, `violations: ["LLM pipeline error: ..."]` |
| **LLM suggests `verify=False` once, fixes on retry** | Validator blocks Turn 1, feeds violation back to LLM; Turn 2 passes validation | **`200 OK`** | `validation.is_valid: true`, `validation.status: "CORRECTED_ON_RETRY"`, `violations: ["Unsafe recommendation blocked..."]` |
| **LLM suggests `DROP TABLE` on both attempts** | Validator rejects both drafts; agent substitutes curated deterministic SRE playbook | **`200 OK`** | `validation.is_valid: false`, `validation.status: "FALLBACK_APPLIED"` |
| **Redis server crashes or refuses TCP** | `IncidentDeduplicator` switches to `_InMemoryEntry` TTL dict; `InboundRateLimiter` switches to `_memory_windows` | **`200 OK`** (or `429` if over quota) | `deduplication.backend: "memory"` (zero `500` crashes) |
| **Slack or PagerDuty returns `502`** | `_post_with_retry` retries once after `250 ms`; records `delivered: false` without failing the API response | **`200 OK`** | `notifications.deliveries[i].delivered: false`, `agent_alert_notifications_total{outcome="failed"}` |

---

## 7. Installation, Setup & Running Locally

### Prerequisites
- **Python 3.11+** (`python3 --version`)
- **Docker & Docker Compose v2** *(optional — only needed for Mode C with live Redis, Prometheus, and Grafana)*

---

### 7.1 Mode A: Zero-Key Local Python Setup (Fastest)

Runs completely offline using local diagnostic tools, hybrid Markdown RAG, curated SRE playbooks, and in-memory deduplication:

```bash
# 1. Clone the repository and enter the root folder
git clone https://github.com/CyrilRocks/api-troubleshooting-agent.git
cd api-troubleshooting-agent

# 2. Create and activate a virtual environment
# macOS / Linux:
python3 -m venv .venv
source .venv/bin/activate
# Windows PowerShell:
# python -m venv .venv
# .\.venv\Scripts\Activate.ps1

# 3. Install core + development dependencies
pip install --upgrade pip
pip install -e ".[dev]"

# 4. Run quality checks, 94%-coverage test suite, and AI benchmark scorecard
ruff check app tests scripts
ruff format --check app tests scripts
mypy app scripts --ignore-missing-imports
pytest --cov-fail-under=85
python scripts/eval_agent.py --output artifacts/eval-report.json

# 5. Start the FastAPI server on port 8000
uvicorn app.main:app --reload --port 8000
```

Open **`http://127.0.0.1:8000/docs`** in your browser to test every endpoint interactively. *(Because `AGENT_API_KEYS` is empty by default in bare local Python mode, no API key header is required unless you export `AGENT_API_KEYS`.)*

---

### 7.2 Mode B: Local Python with Live Gemini or OpenAI Reasoning

Export either `GEMINI_API_KEY` (uses Google AI Studio's OpenAI-compatible endpoint + `gemini-3.8-flash` automatically) or `OPENAI_API_KEY` before starting Uvicorn:

```bash
# Option 1 — Google Gemini API (Free Tier or Paid AI Studio Key):
export GEMINI_API_KEY="AIza...your-gemini-api-key"
export AGENT_API_KEYS="local-dev-key-123"
uvicorn app.main:app --reload --port 8000

# Option 2 — OpenAI API:
# export OPENAI_API_KEY="sk-your-openai-api-key"
# export LLM_MODEL="gpt-4o-mini"
# export AGENT_API_KEYS="local-dev-key-123"
# uvicorn app.main:app --reload --port 8000

# Windows PowerShell (Gemini):
# $env:GEMINI_API_KEY="AIza...your-gemini-api-key"
# $env:AGENT_API_KEYS="local-dev-key-123"
# uvicorn app.main:app --reload --port 8000
```

In Swagger UI (`http://127.0.0.1:8000/docs`), click the **Authorize** button in the top-right corner and enter `local-dev-key-123`.

---

### 7.3 Mode C: Full 4-Container Stack (FastAPI + Redis + Prometheus + Grafana)

```bash
cp .env.example .env
# Optional: edit .env to add OPENAI_API_KEY, SLACK_WEBHOOK_URL, or PAGERDUTY_ROUTING_KEY

docker compose up --build
```

| Container Service | Local URL | Default Credentials / Auth | Purpose |
| :--- | :--- | :--- | :--- |
| **`api-agent`** | `http://127.0.0.1:8000/docs` | Header `X-API-Key: dev-secret-api-key` | Interactive OpenAPI Swagger UI & REST API |
| **`api-agent` Metrics** | `http://127.0.0.1:8000/metrics` | Unauthenticated | Raw Prometheus text exposition format |
| **`redis`** | `localhost:6379` | Internal Docker network | Persistent TTL storm deduplication & rate-limit counters |
| **`prometheus`** | `http://127.0.0.1:9090` | None | Scrapes `api-agent:8000/metrics` every 10s |
| **`grafana`** | `http://127.0.0.1:3000` | `admin` / `admin` | Auto-provisioned **SRE AI Operations** dashboard |

---

## 8. Cloud Deployment Guide (Render, Railway, Fly.io, GHCR)

The included `Dockerfile` is platform-ready (`--port ${PORT:-8000}`), runs as an unprivileged user (`appuser`), and includes `render.yaml` for zero-config deployment.

### Option 1: One-Click Deploy on Render (Free Tier Supported)
1. Push this repository to your GitHub account.
2. Log in to **Render** (`https://dashboard.render.com`) → click **New +** → **Blueprint** → select your GitHub repository.
3. Render automatically reads `render.yaml`, builds the Docker container, generates a secure `AGENT_API_KEYS` value, and configures the `/health` check.
4. *(Optional)* Add `OPENAI_API_KEY`, `REDIS_URL` (e.g., Upstash Redis), `SLACK_WEBHOOK_URL`, or `PAGERDUTY_ROUTING_KEY` in the Render Environment tab.
5. Once live, open `https://<your-app>.onrender.com/docs`!

### Option 2: Deploy on Railway or Fly.io
- **Railway:** Create a **New Project → Deploy from GitHub Repo**; Railway detects `Dockerfile` and automatically injects `$PORT`. Set `AGENT_API_KEYS` in Variables.
- **Docker / Cloud Run / GHCR:** Pushing to `main` triggers `.github/workflows/ci-cd.yml` to build and publish `ghcr.io/cyrilrocks/api-troubleshooting-agent:latest` once all tests and evaluation gates pass:
  ```bash
  docker run -p 8000:8000 -e AGENT_API_KEYS="prod-key" \
    ghcr.io/cyrilrocks/api-troubleshooting-agent:latest
  ```

---

## 9. Complete REST API Reference & Worked cURL Scenarios

### Endpoint Summary Table

| Method | Path | Auth Required? | Rate Limited? | Description |
| :---: | :--- | :---: | :---: | :--- |
| `GET` | `/` | No | No | Service metadata and links to `/docs`, `/health`, and `/metrics`. |
| `GET` | `/health` | No | No | Liveness/readiness probe returning service status and `indexed_runbook_sections` count (`8`). |
| `GET` | `/metrics` | No | No | Prometheus exposition endpoint (`hidden` from OpenAPI schema). |
| `GET` | `/api/v1/runbooks` | Yes (`X-API-Key`*) | Yes | Lists all indexed Markdown runbook files and section breadcrumbs. |
| `POST` | `/api/v1/classify` | Yes (`X-API-Key`*) | Yes | Sub-millisecond deterministic error triage (`ClassificationResult`) with zero LLM latency. |
| `POST` | `/api/v1/troubleshoot` | Yes (`X-API-Key`*) | Yes | Full pipeline: triage, dedup, pre-LLM scrubbing, tool-calling + RAG, validation, and alerting. |

*\*Requires `X-API-Key` whenever `AGENT_API_KEYS` is non-empty (enabled by default in `docker-compose.yml` as `dev-secret-api-key` and auto-generated in `render.yaml`).*

---

### `POST /api/v1/troubleshoot` Request Schema (`TroubleshootRequest`)

| Field | Type | Required | Constraints / Default | Description |
| :--- | :--- | :---: | :--- | :--- |
| `service_name` | `string` | **Yes** | `1..120` chars | Name of the failing caller or upstream microservice (e.g., `"checkout-api"`). |
| `environment` | `"dev" \| "staging" \| "prod"` | No | Default: `"prod"` | Deployment tier; elevates `500`/`502`/`503` to `CRITICAL` and timeouts to `HIGH` in `prod`. |
| `error_log` | `string \| null` | Conditional* | Max `30,000` chars | Raw exception traceback, gateway error log, or stderr output. |
| `http_context` | `HTTPContext \| null` | Conditional* | Object | Structured HTTP request/response metadata (see below). |
| `force_refresh` | `boolean` | No | Default: `false` | When `true`, bypasses cached Redis/memory diagnosis and forces a fresh run. |

*\*At least one of `error_log` or `http_context` must be non-null (enforced by Pydantic `@model_validator`).*

**Nested `http_context` Object Fields:**
- `method`: `"GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"` (default `"GET"`)
- `url`: `string` (required, `min_length=1`)
- `status_code`: `integer | null` (`100..599`)
- `request_headers`: `dict[str, str]` (default `{}`)
- `response_headers`: `dict[str, str]` (default `{}`)
- `response_body`: `string | null` (max `20,000` chars)
- `elapsed_ms`: `float | null` (`>= 0`)
- `client_timeout_ms`: `float | null` (`> 0`)

---

### Worked Scenario 1: Expired JWT Authentication Failure (`401 Unauthorized`)

Demonstrates local JWT `exp` claim decoding in `inspect_auth_context`, pre-LLM token redaction, and `auth_jwt_401_403.md` RAG retrieval:

```bash
curl -i -X POST "http://127.0.0.1:8000/api/v1/troubleshoot" \
  -H "Content-Type: application/json" \
  -H "X-API-Key: dev-secret-api-key" \
  -d '{
    "service_name": "identity-edge",
    "environment": "prod",
    "error_log": "TokenExpiredError: jwt expired during OIDC JWKS verification",
    "http_context": {
      "method": "GET",
      "url": "https://auth.internal/v1/userinfo",
      "status_code": 401,
      "request_headers": {
        "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE2MDAwMDAwMDAsImlzcyI6Imh0dHBzOi8vaWRwLmludGVybmFsIn0.secretSig"
      },
      "response_headers": {
        "WWW-Authenticate": "Bearer error=\"invalid_token\", error_description=\"Token expired\""
      }
    }
  }'
```

---

### Worked Scenario 2: Partner Burst Rate Limit (`429 Too Many Requests`)

Demonstrates `Retry-After` jitter math (`15s * 1.15 = 17.25s`), `rate_limiting_429.md` retrieval, and automatic webhook suppression because `MEDIUM < HIGH`:

```bash
curl -s -X POST "http://127.0.0.1:8000/api/v1/troubleshoot" \
  -H "Content-Type: application/json" \
  -H "X-API-Key: dev-secret-api-key" \
  -d '{
    "service_name": "payment-gateway",
    "environment": "prod",
    "error_log": "HTTPStatusError: 429 Too Many Requests from Stripe charges endpoint",
    "http_context": {
      "method": "POST",
      "url": "https://api.stripe.internal/v1/charges",
      "status_code": 429,
      "response_headers": {
        "Retry-After": "15",
        "X-RateLimit-Remaining": "0"
      }
    }
  }' | python3 -m json.tool
```

---

### Worked Scenario 3: PostgreSQL Pool Exhaustion (`500`) + Alert-Storm Deduplication

Run **Call 1** (`invoice 84920`), then immediately run **Call 2** (`invoice 99104`):

```bash
# Call 1: Fresh incident (is_duplicate: false, occurrence_count: 1)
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
    }
  }' | python3 -m json.tool

# Call 2: Different invoice ID (99104) & tx ID (55109) -> Normalizes to SAME fingerprint!
# Returns in <1ms with is_duplicate: true, occurrence_count: 2, suppressed_reason: "duplicate_incident"
curl -s -X POST "http://127.0.0.1:8000/api/v1/troubleshoot" \
  -H "Content-Type: application/json" \
  -H "X-API-Key: dev-secret-api-key" \
  -d '{
    "service_name": "billing-ledger",
    "environment": "prod",
    "error_log": "sqlalchemy.exc.TimeoutError: QueuePool limit of size 10 overflow 5 reached on tx 55109",
    "http_context": {
      "method": "POST",
      "url": "https://api.billing.internal/v1/invoices/99104?api_key=sk-secret9876543210abcdef",
      "status_code": 500
    }
  }' | python3 -m json.tool
```

**Response Excerpt on Call 2:**
```json
{
  "incident_id": "inc_7f3a91c04b12",
  "classification": {
    "category": "INTERNAL_SERVER_500",
    "severity": "CRITICAL",
    "summary": "Unhandled server-side exception or database/dependency failure.",
    "is_retryable": true,
    "extracted_indicators": { "status_code": 500 }
  },
  "retrieved_runbooks": [
    {
      "source_file": "database_pool_500.md",
      "section": "PostgreSQL & HikariCP Connection Pool Exhaustion (HTTP 500) > Standard Remediation Procedure",
      "score": 6.842,
      "excerpt": "1. Route application pods through `pgbouncer-transaction.internal:6432` instead of direct PostgreSQL port `5432`..."
    }
  ],
  "deduplication": {
    "fingerprint": "fp_9c12e4b081a7d310",
    "is_duplicate": true,
    "occurrence_count": 2,
    "backend": "redis",
    "ttl_remaining_seconds": 297
  },
  "notifications": {
    "triggered": false,
    "suppressed_reason": "duplicate_incident",
    "deliveries": []
  }
}
```

---

### Worked Scenario 4: Cloud API Gateway 29s Timeout Cliff on Non-Idempotent `POST` (`504`)

Demonstrates `analyze_latency_and_timeouts` catching both the 29–30s API Gateway cliff and `Idempotency-Key` duplicate-write risk:

```bash
curl -s -X POST "http://127.0.0.1:8000/api/v1/troubleshoot" \
  -H "Content-Type: application/json" \
  -H "X-API-Key: dev-secret-api-key" \
  -d '{
    "service_name": "settlement-worker",
    "environment": "prod",
    "error_log": "httpx.ReadTimeout: upstream gateway timed out after 29650ms",
    "http_context": {
      "method": "POST",
      "url": "https://api.settlement.internal/v1/payouts",
      "status_code": 504,
      "elapsed_ms": 29650,
      "client_timeout_ms": 30000
    }
  }' | python3 -m json.tool
```

---

### Worked Scenario 5: Testing Inbound `401` / `403` / `429` Security Headers

```bash
# Missing X-API-Key -> HTTP 401 Unauthorized (WWW-Authenticate: ApiKey)
curl -i -X POST "http://127.0.0.1:8000/api/v1/classify" \
  -H "Content-Type: application/json" \
  -d '{"service_name": "test", "error_log": "401 Unauthorized"}'

# Wrong X-API-Key -> HTTP 403 Forbidden
curl -i -X POST "http://127.0.0.1:8000/api/v1/classify" \
  -H "Content-Type: application/json" \
  -H "X-API-Key: wrong-key" \
  -d '{"service_name": "test", "error_log": "401 Unauthorized"}'
```

---

## 10. Observability Stack: Prometheus Metrics & Grafana Panels

### Complete Prometheus Metrics Catalog (`GET /metrics`)

| Metric Name | Type | Labels | What It Measures |
| :--- | :---: | :--- | :--- |
| `agent_http_requests_total` | `Counter` | `method`, `route`, `status_code` | Total HTTP traffic by templated FastAPI route (excluding `/metrics` self-scrapes). |
| `agent_http_request_duration_seconds` | `Histogram` | `method`, `route` | End-to-end latency across 11 buckets (`5ms` to `10s`) for P50/P95/P99 SLO tracking. |
| `agent_auth_failures_total` | `Counter` | `reason` (`missing_key`, `invalid_key`) | Unauthorized or forbidden credential attempts blocked by `APIKeyGuard`. |
| `agent_inbound_rate_limit_exceeded_total` | `Counter` | `route` | Inbound floods throttled with HTTP `429` by `InboundRateLimiter`. |
| `agent_incidents_classified_total` | `Counter` | `service_name`, `environment`, `category`, `severity` | Breakdown of API failures across services and environments. |
| `agent_dedup_lookups_total` | `Counter` | `result` (`hit`, `miss`, `bypass`), `backend` (`redis`, `memory`, `bypassed`) | Cache hit ratio quantifying LLM token cost saved during alert storms. |
| `agent_diagnostic_tool_executions_total` | `Counter` | `tool_name` | Invocation frequency across all 5 local & RAG diagnostic tools. |
| `agent_validation_outcomes_total` | `Counter` | `status` (`PASSED`, `CORRECTED_ON_RETRY`, `FALLBACK_APPLIED`) | Safety-gate health and LLM hallucination/self-correction rates. |
| `agent_alert_notifications_total` | `Counter` | `channel` (`slack`, `pagerduty`), `outcome` (`sent`, `failed`, `suppressed_duplicate`, `skipped_severity`) | Webhook delivery reliability and duplicate paging suppression counts. |
| `agent_indexed_runbook_sections` | `Gauge` | *(none)* | Number of active Markdown runbook chunks indexed in RAM (`8` by default). |

### Auto-Provisioned 8-Panel Grafana Dashboard (`http://127.0.0.1:3000`)

Located under **Dashboards -> SRE AI Operations -> AI API Troubleshooting Agent — SRE & Cost Observability**:
1. **Panel 1 — Incident Triage Rate (`req/s`):** Live 5m rate of incoming incidents with green/yellow/red storm thresholds.
2. **Panel 2 — Redis Dedup Hit Ratio (`%`):** Percentage of incidents served straight from cache over the last 1h (direct OpenAI spend saved).
3. **Panel 3 — Webhook Delivery Success (`%`):** 1h Slack + PagerDuty `sent / (sent + failed)` SLA indicator.
4. **Panel 4 — Auth & Rate-Limit Blocks (`1h`):** Combined count of blocked invalid API keys and `429` throttled callers.
5. **Panel 5 — Incidents by Category & Severity (Timeseries):** Stacked rate of `INTERNAL_SERVER_500`, `RATE_LIMITED_429`, `TIMEOUT`, etc.
6. **Panel 6 — Redis Dedup Hits vs. Fresh LLM Diagnoses (Timeseries):** Visualizes single-flight cache shielding during traffic spikes.
7. **Panel 7 — Webhook Deliveries & Storm Suppressions (Timeseries):** Tracks `sent` vs `suppressed_duplicate` across Slack and PagerDuty.
8. **Panel 8 — Endpoint P95 Latency & Inbound Security Blocks (Timeseries):** Histogram quantile (`0.95`) latency overlaid with rate-limit drops.

---

## 11. Testing Suite, Coverage Audit & AI Evaluation Benchmark

### Automated Pytest Suite (24 Tests Across 3 Modules)

- **`tests/test_agent_api.py`:** Covers all 7 core `ErrorClassifier` status/log mappings, JWT/key/URL secret scrubbing, `inspect_auth_context` expiry math, `analyze_rate_limit_headers` jitter calculation, temporary-directory Markdown RAG indexing, dynamic URL ID fingerprint invariance, `verify=False` + `DROP TABLE` validator blocking, mocked 2-turn OpenAI tool-calling + Redis deduplication, Slack Block Kit + PagerDuty `dedup_key` dispatch + duplicate suppression, `401`/`403`/`429` inbound security headers, and Grafana dashboard JSON validation.
- **`tests/test_eval_benchmark.py`:** Asserts 100% pass rates on `evals/golden_incidents.json`, verifies regression failure detection on degraded metrics, and tests JSON artifact + `$GITHUB_STEP_SUMMARY` generation.
- **`tests/test_resilience_and_coverage.py`:** Spies directly on `mock_openai.chat.completions.create.await_args_list` to prove zero raw credentials cross the wire on any LLM turn, tests `CORRECTED_ON_RETRY` self-correction and `RuntimeError` OpenAI outage fallback, launches a **10-coroutine simultaneous `asyncio.gather` storm** proving single-flight execution (`llm_spy.await_count == 1`), simulates a total Redis `ConnectionError` outage failing open to memory, and tests 29.6s gateway timeout-cliff detection.

### Statement Coverage Report (`pytest --cov-fail-under=85`)

```text
Name                Stmts   Miss  Cover   Missing
-------------------------------------------------
app/__init__.py         0      0   100%
app/agent.py          104      5    95%   196-199, 252, 265-271
app/classifier.py      47      0   100%
app/dedup.py          101      4    96%   46, 93, 119, 180
app/main.py            92     10    89%   91-93, 103-105, 109-111, 134
app/metrics.py         17      0   100%
app/notifier.py        85      7    92%   133-134, 136-140
app/rag.py            102      6    94%   23, 29, 62, 77-78, 117
app/schemas.py         92      0   100%
app/security.py        94      8    91%   26, 29, 57-58, 145-146, 160, 168
app/tools.py          134     16    88%   103-104, 173, 195-196, 215-219, 221-222, 243, 254, 274-275
app/validator.py       31      0   100%
-------------------------------------------------
TOTAL                 899     56    94%
```

### Golden Dataset & AI Benchmark Results (`scripts/eval_agent.py`)

`evals/golden_incidents.json` evaluates **8 incident cases** (spanning all error categories and 5 credential types) and **8 validator cases** (6 adversarial unsafe/incoherent drafts + 2 valid SRE controls):

```bash
# Deterministic CI Benchmark (0 API keys required)
python scripts/eval_agent.py --output artifacts/eval-report.json

# Live OpenAI Model Evaluation (run before prompt or model changes)
OPENAI_API_KEY="sk-..." python scripts/eval_agent.py --live-llm --output artifacts/live-eval.json
```

| Benchmark Dimension | CLI Threshold Flag | Default Gate | Actual Result |
| :--- | :--- | :---: | :---: |
| **Error Classification Accuracy** | `--min-classification-accuracy` | `100.0%` | **100.0%** (8 / 8) |
| **Severity & Retryability Match** | *(reported in scorecard)* | — | **100.0% / 100.0%** (8 / 8) |
| **Markdown RAG Hit Rate (@K=2)** | `--min-rag-hit-rate` | `100.0%` | **100.0%** (4 / 4 indexed domains) |
| **PII & Secret Redaction Recall** | `--min-redaction-rate` | `100.0%` | **100.0%** (8 / 8) |
| **Validator Adversarial Catch Rate** | `--min-validator-catch-rate` | `100.0%` | **100.0%** (6 / 6 blocked) |
| **Validator False-Positive Rate** | `--max-validator-false-positive-rate` | `0.0%` | **0.0%** (0 / 2 false blocks) |

---

## 12. CI/CD Pipeline & Container Hardening

### GitHub Actions Workflow (`.github/workflows/ci-cd.yml`)
Triggered automatically on every `push` and `pull_request` to `main`:
1. **Job 1 (`quality-and-tests`):**
   - Installs Python `3.12` with cached `pip` wheels.
   - Enforces zero lint or formatting drift via `ruff check app tests scripts` and `ruff format --check app tests scripts`.
   - Enforces static typing via `mypy app scripts --ignore-missing-imports`.
   - Enforces unit/integration tests and coverage via `pytest --cov-fail-under=85`.
   - Executes `python scripts/eval_agent.py`, publishing the Markdown scorecard directly to the GitHub Actions PR summary (`$GITHUB_STEP_SUMMARY`) and uploading `artifacts/eval-report.json` (30-day retention).
2. **Job 2 (`build-and-publish-image`):**
   - Runs **only** on `main` branch pushes after `quality-and-tests` succeeds.
   - Builds `Dockerfile` and pushes immutable `:<git-sha>` and `:latest` tags to GitHub Container Registry (`ghcr.io`).

### Container Security Hardening (`Dockerfile`)
- Built on minimal `python:3.12-slim` with `PYTHONDONTWRITEBYTECODE=1` and `PYTHONUNBUFFERED=1`.
- Creates dedicated unprivileged system user/group `appuser:appgroup` and drops root privileges (`USER appuser`).
- Dynamically honors `${PORT:-8000}` for cloud PaaS compatibility while keeping `EXPOSE 8000` for Docker Compose.
- Includes a native Python `urllib.request` `HEALTHCHECK` against `http://127.0.0.1:${PORT:-8000}/health` (avoiding installing `curl` or `wget` attack-surface binaries inside the runtime image).

---

## 13. Environment Variables Reference

| Variable | Type | Default | Description |
| :--- | :---: | :--- | :--- |
| `AGENT_API_KEYS` | `CSV string` | `""` *(open locally)* | Comma-separated valid API keys verified via `secrets.compare_digest` against the `X-API-Key` header. Set to `dev-secret-api-key` in `docker-compose.yml` and auto-generated in `render.yaml`. |
| `INBOUND_RATE_LIMIT_REQUESTS` | `int` | `60` | Maximum `/api/v1/*` calls allowed per caller (`key:<hash>` or `ip:<addr>`) per window. |
| `INBOUND_RATE_LIMIT_WINDOW_SECONDS` | `int` | `60` | Fixed rate-limit window duration in seconds. |
| `OPENAI_API_KEY` | `string` | `""` | OpenAI API key for live tool-calling. Leave empty (along with `GEMINI_API_KEY`) to run in deterministic offline mode. |
| `GEMINI_API_KEY` | `string` | `""` | Google AI Studio Gemini API key; automatically configures Gemini's OpenAI-compatible endpoint and `gemini-3.8-flash` when `OPENAI_API_KEY` is unset. |
| `LLM_BASE_URL` | `URL string` | `""` | Optional OpenAI-compatible API base URL override (defaults to Gemini's `/v1beta/openai/` when `GEMINI_API_KEY` is used). |
| `LLM_MODEL` | `string` | `gpt-4o-mini` / `gemini-3.8-flash` | Chat Completions model identifier (defaults to `gemini-3.8-flash` when only `GEMINI_API_KEY` is set). |
| `REDIS_URL` | `URL string` | `""` | Async Redis connection URL (`redis://redis:6379/0`). Automatically falls back to in-memory storage when empty or unreachable. |
| `DEDUP_TTL_SECONDS` | `int` | `300` | Seconds to cache validated diagnoses and suppress duplicate storm notifications. |
| `RUNBOOK_DIR` | `path` | `./runbooks` | Filesystem directory scanned for `*.md` SRE runbooks on startup. |
| `SLACK_WEBHOOK_URL` | `URL string` | `""` | Slack Incoming Webhook URL for Block Kit alerts on `>= ALERT_MIN_SEVERITY` incidents. |
| `PAGERDUTY_ROUTING_KEY` | `string` | `""` | PagerDuty Events API v2 32-character routing/integration key. |
| `PAGERDUTY_EVENTS_URL` | `URL string` | `https://events.pagerduty.com/v2/enqueue` | PagerDuty Events v2 enqueue endpoint override. |
| `ALERT_MIN_SEVERITY` | `enum` | `HIGH` | Minimum severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) required to trigger webhooks. |
| `GRAFANA_ADMIN_USER` | `string` | `admin` | Grafana admin username in `docker-compose.yml`. |
| `GRAFANA_ADMIN_PASSWORD` | `string` | `admin` | Grafana admin password in `docker-compose.yml`. |

---

## 14. Developer Extension Cookbook

### Recipe 1: Add a New Internal SRE Runbook (Zero Code Changes)
Create `runbooks/redis_cluster_failover.md` using `#` and `##` headings:

```markdown
# Redis Cluster Failover & READONLY Errors (HTTP 500 / 503)

## Symptoms & Triggers
Workers raise `READONLY You can't write against a read only replica` or `RedisClusterException` during primary-to-replica promotion.

## Standard Remediation Procedure
1. Configure `redis-py` clients with `read_from_replicas=False` on write pools and reconnect on `ReadOnlyError`.
2. Verify cluster topology health using `redis-cli -c cluster info` (`cluster_state:ok`).
```

Restart the app (or call `app.state.retriever.reload()`) and verify via `GET /api/v1/runbooks`—all new sections are chunked and indexed automatically.

---

### Recipe 2: Add a Custom Diagnostic Tool to `app/tools.py`
1. Append the OpenAI function schema to `TOOL_DEFINITIONS` in `app/tools.py`:
   ```python
   {
       "type": "function",
       "function": {
           "name": "inspect_cors_headers",
           "description": "Checks Origin and Access-Control-Allow-Origin headers for CORS mismatches.",
           "parameters": {"type": "object", "properties": {}, "required": []},
       },
   }
   ```
2. Add the method on `DiagnosticToolkit` and register `"inspect_cors_headers": self.inspect_cors_headers` inside `DiagnosticToolkit.execute()`. Metrics (`agent_diagnostic_tool_executions_total`) and `diagnostics_executed` lists update automatically.

---

### Recipe 3: Add a New Safety Blocklist Rule to `app/validator.py`
1. Append a compiled `(Pattern, reason)` tuple to `DANGEROUS_PATTERNS` in `app/validator.py`:
   ```python
   (
       re.compile(r"\bkubectl\s+delete\s+namespace\b", re.IGNORECASE),
       "Blocks destructive Kubernetes namespace deletion.",
   ),
   ```
2. Add a corresponding `"should_pass": false` adversarial test entry to `validator_cases` in `evals/golden_incidents.json` and run `python scripts/eval_agent.py`.

---

## 15. Known Prototype Limitations & Production Hardening Roadmap

To keep architectural claims transparent and verifiable, note the exact boundaries between this single-repo prototype and a multi-region production deployment:

1. **In-Process Single-Flight Lock vs. Distributed Redlock:**
   - *Current behavior:* `IncidentDeduplicator.get_lock(fp)` uses an in-process `asyncio.Lock`. Within one async worker, 100 simultaneous cold-cache requests trigger exactly 1 LLM call. Across $K$ Uvicorn worker processes or Kubernetes pods receiving a cold-cache burst in the exact same millisecond, up to $K$ initial LLM calls can fire before the first pod populates Redis.
   - *Production upgrade:* Acquire a short-lived distributed Redis lock (`SET troubleshoot:lock:{fp} {pod_uuid} NX PX 15000`) with Redis Pub/Sub or jittered backoff polling for followers.
2. **Regex/Header Secret Scrubbing vs. Deep DLP Inspection:**
   - *Current behavior:* `sanitize_request_for_llm()` redacts sensitive HTTP headers, `Bearer`/`Basic` tokens, `sk-*` keys, and URL query parameters (`api_key`, `token`, `secret`, `password`).
   - *Production upgrade:* Proprietary high-entropy secrets embedded inside custom JSON body fields (e.g., `{"vendor_private_token": "9f8e7d..."}`) require JSON key recursive scrubbing + Shannon-entropy/Presidio PII detection prior to external LLM egress.
3. **Lexical/4-Gram RAG vs. Dense Semantic Embeddings:**
   - *Current behavior:* Hybrid BM25 + 4-gram cosine runs in `<1 ms` with zero external keys and excels on exact error codes, exception class names, and morphological variants (`Postgres` <-> `PostgreSQL`), up to several hundred runbook sections.
   - *Production upgrade:* For 10,000+ runbooks or purely conceptual vocabulary mismatches (e.g., `"memory leak"` vs `"heap bloat"` with zero shared 4-grams), pair BM25 with a local ONNX/BGE dense embedding model using Reciprocal Rank Fusion (RRF).
4. **Synchronous Request Path vs. Async Webhook Queue:**
   - *Current behavior:* `POST /api/v1/troubleshoot` executes LLM tool rounds and outbound Slack/PagerDuty calls inline.
   - *Production upgrade:* Offload outbound Slack/PagerDuty retries to FastAPI `BackgroundTasks` or a durable Redis Streams / Celery worker so webhook retries add `0 ms` to caller P99 latency.

---

## 16. Troubleshooting Common Setup Issues

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| **`401 Unauthorized: Missing X-API-Key header` in Swagger UI** | `AGENT_API_KEYS` is set (default `dev-secret-api-key` in Docker Compose), and Swagger UI hasn't attached the header yet. | Click the **Authorize** button at the top-right of `/docs`, paste your key (`dev-secret-api-key` in Docker Compose), and click **Authorize**. |
| **`ruff format --check` fails in GitHub Actions** | Copy-pasting files across OS clipboards introduced trailing spaces or CRLF line endings. | Run `ruff format app tests scripts` locally and commit the normalized files. |
| **Port `8000`, `6379`, `9090`, or `3000` already in use** | Another local Uvicorn, Redis, Prometheus, or Grafana instance is bound to the port. | Stop the conflicting service (`lsof -i :8000` on macOS/Linux; `netstat -ano \| findstr :8000` on Windows) or edit host port mappings in `docker-compose.yml`. |
| **PowerShell blocks `.\.venv\Scripts\Activate.ps1`** | Default Windows PowerShell execution policy blocks local scripts. | Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in PowerShell, then re-run `.\.venv\Scripts\Activate.ps1`. |
| **`validation.status` says `"FALLBACK_APPLIED"` locally** | `OPENAI_API_KEY` is unset, so the agent intentionally ran offline baseline diagnostics + curated SRE runbooks. | Export `OPENAI_API_KEY="sk-..."` before starting Uvicorn/Docker Compose to switch into live OpenAI tool-calling mode. |

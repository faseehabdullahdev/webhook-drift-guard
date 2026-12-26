<div align="center">

<img src="docs/assets/logo.svg" alt="webhook-drift-guard logo" width="88" />

# **webhook-drift-guard**

### *The Open Source Webhook Schema Drift &amp; Dead-Pipeline Guard for AI Agents*

<p>
  <a href="#60-second-quickstart">Quickstart</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#cli-reference">CLI</a> ·
  <a href="#yaml-config">Config</a> ·
  <a href="#security">Security</a>
</p>

<p>
  <img src="https://img.shields.io/badge/license-MIT-1AEBFF?style=flat-square&amp;labelColor=0D1B2A" alt="License: MIT" />
  <img src="https://img.shields.io/badge/python-3.12%2B-2B7FFF?style=flat-square&amp;labelColor=0D1B2A" alt="Python 3.12+" />
  <img src="https://img.shields.io/badge/FastAPI-0.115%2B-009688?style=flat-square&amp;labelColor=0D1B2A" alt="FastAPI" />
  <img src="https://img.shields.io/badge/Docker-ready-2496ED?style=flat-square&amp;labelColor=0D1B2A" alt="Docker" />
</p>

<p>
  <img src="https://img.shields.io/badge/SQLite-WAL%20mode-1AEBFF?style=flat-square&amp;labelColor=0D1B2A" alt="SQLite" />
  <img src="https://img.shields.io/github/actions/workflow/status/faseehabdullahdev/webhook-drift-guard/ci.yml?branch=main&amp;label=CI&amp;style=flat-square&amp;labelColor=0D1B2A" alt="CI Status" />
  <img src="https://img.shields.io/badge/PRs-welcome-22C55E?style=flat-square&amp;labelColor=0D1B2A" alt="PRs Welcome" />
</p>

<br />

<img src="docs/assets/hero-preview.svg" alt="webhook-drift-guard live diff preview" width="860" />

</div>

---

## Works With

<p align="center">
  <img src="https://img.shields.io/badge/Meta%20Lead%20Ads-0668E1?style=for-the-badge&amp;logo=meta&amp;logoColor=white" alt="Meta Lead Ads" />
  <img src="https://img.shields.io/badge/Stripe-635BFF?style=for-the-badge&amp;logo=stripe&amp;logoColor=white" alt="Stripe" />
  <img src="https://img.shields.io/badge/GoHighLevel-155EEF?style=for-the-badge" alt="GoHighLevel" />
  <img src="https://img.shields.io/badge/HubSpot-FF7A59?style=for-the-badge&amp;logo=hubspot&amp;logoColor=white" alt="HubSpot" />
  <img src="https://img.shields.io/badge/n8n-EA4B71?style=for-the-badge&amp;logo=n8n&amp;logoColor=white" alt="n8n" />
  <img src="https://img.shields.io/badge/LangGraph-1C3C3C?style=for-the-badge" alt="LangGraph" />
</p>

---

## Why `webhook-drift-guard`?

Upstream webhooks break quietly—a renamed field, a number suddenly sent as a string, a `null` phone number, or a CRM trigger that simply stops firing. When those payloads hit AI agents directly, you get silent lead loss and poisoned downstream state.

| Capability | Raw Webhooks | Basic Request Logging | **`webhook-drift-guard`** |
| :--- | :---: | :---: | :---: |
| Catch missing required JSON keys | No | Post-mortem only | **Yes (`422 BLOCKED` or alert)** |
| Catch type changes (`int` -> `str`) & unexpected `null` | No | Post-mortem only | **Yes (sub-ms recursive diff)** |
| Zero-config baseline schema locking | No | No | **Yes (first payload locks schema)** |
| Detect dead / silent webhook pipelines | No | No | **Yes (`max_silence_seconds` monitor)** |
| Fail-open vs. strict blocking per source | No | No | **Yes (`fail_open: true \| false`)** |
| Constant-time HMAC & Stripe signature verification | DIY | No | **Yes (built-in)** |
| Alert webhook fan-out (Slack, Discord, PagerDuty, etc.) | No | Manual | **Yes (deduplicated alerts)** |
| Overhead on hot path | 0ms | Low | **&lt;5ms (in-memory schema cache)** |

---

## Architecture

```mermaid
flowchart LR
    P["Providers (Meta, Stripe, GoHighLevel, HubSpot)"] --> I["POST /ingest/{source_id}"]
    I --> H["HMAC Verify (constant-time)"]
    H --> D["Schema Diff Engine (sub-5ms)"]
    D -->|Valid or fail_open| A["Downstream AI Agent / Workflow"]
    D -->|Breaking drift| B["422 Blocked Response"]
    D -->|Drift event| S["Alert Webhook Sink"]
    D --> DB["SQLite Store (WAL mode)"]
    HB["Heartbeat Monitor"] --> DB
    HB -->|Silence threshold exceeded| S
```

---

## 60-Second Quickstart

Spin up both `webhook-drift-guard` (`:8081`) and the included `mock_downstream` AI agent + alert sink (`:9000`):

```bash
docker compose up -d --build
```

### 1. Lock the Baseline Schema (`meta-leads`)

The first valid payload locks the schema in SQLite and forwards cleanly to `mock_downstream`:

```bash
curl -i -X POST http://localhost:8081/ingest/meta-leads \
  -H "Content-Type: application/json" \
  -d '{
    "lead_id": "lead_90421",
    "full_name": "Jordan Rivera",
    "email": "jordan.rivera@example.com",
    "phone": "+1-555-0148",
    "budget": 15000,
    "campaign": "q4_meta_retargeting"
  }'
```

Expected: `HTTP/1.1 200 OK` with `X-WGuard-Status: schema_locked`.

### 2. Trigger Drift Alert (`422 BLOCKED`)

Send a mutated payload missing `email`, changing `budget` from integer to string, and setting `phone` to `null`:

```bash
curl -i -X POST http://localhost:8081/ingest/meta-leads \
  -H "Content-Type: application/json" \
  -d '{
    "lead_id": "lead_90422",
    "full_name": "Jordan Rivera",
    "phone": null,
    "budget": "$15,000",
    "campaign": "q4_meta_retargeting"
  }'
```

Expected: `HTTP/1.1 422 Unprocessable Entity` with `X-WGuard-Status: blocked`, listing `missing_required` (`$.email`), `type_mismatch` (`$.budget`), and `unexpected_null` (`$.phone`). The broken payload never reaches the downstream AI agent.

### 3. Check Heartbeat Status & Captured Events

`gohighlevel-crm` is configured with `max_silence_seconds: 30` in `docker/wguard.docker.yaml`. After ~30 seconds of silence, inspect its heartbeat status and the alerts captured by `mock_downstream`:

```bash
# Source health & silence state
curl -s http://localhost:8081/sources/gohighlevel-crm/status | python3 -m json.tool

# All forwarded webhooks and emitted alerts
curl -s http://localhost:9000/events | python3 -m json.tool
```

When finished:

```bash
docker compose down -v
```

---

## CLI Reference

Run locally via `pip install -e ".[dev]"` and the `wguard` binary:

| Command | Description | Key Options |
| :--- | :--- | :--- |
| `wguard init` | Generate a starter `wguard.yaml` with Meta, Stripe, and GoHighLevel examples. | `-o, --output`, `--force` |
| `wguard validate` | Load, expand `${ENV_VAR}` placeholders, and validate a YAML config file. | `-c, --config` |
| `wguard start` | Start the FastAPI reverse proxy and background heartbeat monitor. | `-c, --config`, `--host`, `--port` |
| `wguard status` | Display schema lock state, heartbeat health, and drift/block counters from SQLite. | `--db` |
| `wguard simulate` | Run a zero-port in-memory demo showing schema lock, `422` drift block, and alert capture. | *(none)* |

---

## YAML Config

`wguard.yaml` supports environment variable expansion (`${VAR_NAME}`), per-source blocking policies, HMAC verification, silence thresholds, and alert fan-out:

```yaml
version: "1"
database_path: "wguard.db"
heartbeat_check_interval_seconds: 5.0
forward_timeout_seconds: 10.0
max_payload_bytes: 1048576
allow_private_targets: true

global_alert_webhook_urls:
  - "https://hooks.slack.com/services/T000/B000/XXXX"

sources:
  - id: meta-leads
    provider: meta
    target_url: "http://127.0.0.1:9000/agent/webhook"
    fail_open: false
    max_silence_seconds: 3600
    alert_on_non_breaking: false
    hmac:
      header: "X-Hub-Signature-256"
      secret: "${META_APP_SECRET}"
      algorithm: sha256
      prefix: "sha256="

  - id: stripe-payments
    provider: stripe
    target_url: "http://127.0.0.1:9000/agent/webhook"
    fail_open: true
    max_silence_seconds: 1800
    alert_on_non_breaking: false
    hmac:
      header: "Stripe-Signature"
      secret: "${STRIPE_WEBHOOK_SECRET}"
      algorithm: sha256
      prefix: ""

  - id: gohighlevel-crm
    provider: gohighlevel
    target_url: "http://127.0.0.1:9000/agent/webhook"
    fail_open: false
    max_silence_seconds: 300
    alert_on_non_breaking: true
```

---

## Suite Links

Built as part of the open-source AI agent reliability toolkit by [@faseehabdullahdev](https://github.com/faseehabdullahdev):

- **GitHub Profile &amp; Suite**: [https://github.com/faseehabdullahdev](https://github.com/faseehabdullahdev)
- **Repository**: [https://github.com/faseehabdullahdev/webhook-drift-guard](https://github.com/faseehabdullahdev/webhook-drift-guard)

---

## Contributing

Contributions, bug reports, and provider config examples are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, Ruff formatting checks, and testing guidelines.

---

## Security

- **Constant-time HMAC verification**: Both standard (`sha256=<hex>`) and Stripe-style (`t=<ts>,v1=<hex>`) headers are verified with `hmac.compare_digest`.
- **Bounded payload reads**: Requests exceeding `max_payload_bytes` (default 1 MB, max 10 MB) are rejected with `413` before JSON parsing.
- **No secret leakage in demo sinks**: `demo/mock_downstream.py` strips `authorization`, `signature`, `secret`, `token`, `cookie`, and `api-key` headers before recording events.
- **Non-root container**: The Docker runtime image runs as unprivileged user `wguard` (UID `10001`).

If you discover a security vulnerability, please open a private advisory or contact the maintainer via [GitHub](https://github.com/faseehabdullahdev/webhook-drift-guard/security) rather than filing a public issue.

---

## License

Released under the [MIT License](LICENSE) — Copyright © 2026 faseehabdullahdev.

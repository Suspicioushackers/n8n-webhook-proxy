# n8n Webhook Proxy (Rust — Tuned for 0.1 CPU / 512 MB RAM)

A lightweight Rust (`axum` + single-threaded `tokio` + `reqwest`/`rustls`) webhook proxy that sits in front of your self-hosted n8n instance, tuned specifically for **0.1 vCPU and 512 MB RAM** containers (such as Render Free Tier).

## Why Rust for 0.1 CPU / 512 MB RAM

- **Single-threaded Tokio runtime (`flavor = "current_thread"`):** Avoids multi-thread scheduling overhead on `0.1` vCPU.
- **Minimal memory footprint:** Uses `rustls` (no OpenSSL bloat), `pool_max_idle_per_host(4)`, release `opt-level = "s"` + LTO + stripped binary, and zero-buffering request/response streaming when HMAC verification is not active.
- **Bounded payload protection:** Enforces `MAX_BODY_BYTES` (default `1048576` bytes / `1 MiB`) both on `Content-Length` and mid-stream so oversized webhooks cannot exhaust `512 MB` RAM.

## Features

- **Path isolation:** Only forwards `/webhook/*`, `/webhook-test/*`, and `/webhook-waiting/*` (configurable via `ALLOWED_PATH_PREFIXES`). Blocks traversal segments (`.`, `..`, `%2e`, `%2e%2e`), `/`, `/rest/*`, `/api/*`, and the n8n editor UI.
- **Optional Bearer / Header Auth (`PROXY_AUTH_TOKEN`):** Constant-time SHA-256 verification via `Authorization: Bearer <token>` or `X-Webhook-Secret: <token>`.
- **Optional HMAC-SHA256 verification (`WEBHOOK_HMAC_SECRET`):** Verifies `X-Hub-Signature-256` (`sha256=<hex>`) or `X-Signature-256` in constant time with a bounded body reader (`MAX_BODY_BYTES`).
- **Origin verification header (`ORIGIN_SHARED_SECRET`):** Strips any client-supplied `X-N8N-Proxy-Secret` header and injects your trusted secret so n8n Webhook nodes (Header Auth) can confirm requests came through this proxy.
- **Healthcheck:** `GET /healthz` returns `200` JSON (`{"ok":true,"service":"n8n-webhook-proxy","requestId":"..."}`), and the binary supports `--healthcheck` for Docker Compose.

## Local Development & Tests (Rust)

```powershell
cargo test
cargo clippy --all-targets
cargo build --release
```

Run locally:

```powershell
$env:N8N_ORIGIN_URL = "http://127.0.0.1:5678"
$env:PORT = "8787"
cargo run --release
```

## Docker Compose (0.1 CPU / 512 MB RAM Simulation)

Both `n8n` and `webhook-proxy` in [docker-compose.yml](docker-compose.yml) are capped at `cpus: "0.1"` and `mem_limit: 512m`:

```powershell
docker compose up -d --build
```

Or start the stack together with a free `trycloudflare.com` Quick Tunnel:

```powershell
.\start-n8n-quick-tunnel.ps1
```

## Deploy to Render Free Tier (0.1 CPU / 512 MB RAM)

Use [Dockerfile](Dockerfile) (Rust `n8n-webhook-proxy`), [Dockerfile.n8n](Dockerfile.n8n) (n8n server), and [render.yaml](render.yaml) to deploy on Render's Free plan:

1. **External PostgreSQL (for n8n persistence on Render Free):** Render Free web services have an ephemeral filesystem and no outbound IPv6. Use an IPv4-reachable external PostgreSQL endpoint (for Supabase, use **Session pooler** on port `5432`, e.g. `aws-1-eu-west-1.pooler.supabase.com`, with `DB_POSTGRESDB_SSL_ENABLED=true` and `DB_POSTGRESDB_SSL_REJECT_UNAUTHORIZED=false`).
2. **Rust Proxy Service (`n8n-webhook-proxy`):** Set `N8N_ORIGIN_URL` to your n8n service URL (e.g. `https://<your-n8n-service>.onrender.com`), plus optional `PROXY_AUTH_TOKEN`, `WEBHOOK_HMAC_SECRET`, and `ORIGIN_SHARED_SECRET`.
3. **Port binding:** Both [Dockerfile](Dockerfile) and [Dockerfile.n8n](Dockerfile.n8n) respect Render's dynamic `PORT` environment variable automatically.

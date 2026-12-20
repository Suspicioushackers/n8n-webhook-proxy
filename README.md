# n8n Webhook Edge Proxy (Cloudflare Workers Free Plan)

A lightweight TypeScript Cloudflare Worker that sits in front of your self-hosted n8n instance and runs within the **Cloudflare Workers Free plan** (`10 ms` CPU time, `128 MB` memory, `100,000` requests/day) using Cloudflare's free domains.

## Free Domain Architecture (`$0`, No Domain Purchase Needed)

1. **Public Webhook URL (static, free):** `https://n8n-webhook-proxy.<your-subdomain>.workers.dev`
2. **Origin Tunnel URL (free):** `https://<random>.trycloudflare.com` via `cloudflared` Quick Tunnel pointing at your local Docker n8n container (`http://127.0.0.1:5678`).
3. Because a Quick Tunnel's `trycloudflare.com` URL changes on restart, [start-n8n-quick-tunnel.ps1](start-n8n-quick-tunnel.ps1) starts Docker n8n + `cloudflared`, captures the `trycloudflare.com` URL, and updates `N8N_ORIGIN_URL` on your deployed Worker automatically.

*(If you later add a custom domain to Cloudflare DNS Free, switch to a named `cloudflared` tunnel and set `N8N_ORIGIN_URL` once in [wrangler.jsonc](wrangler.jsonc).)*

## What the Worker Does

- **Path isolation:** Only forwards `/webhook/*`, `/webhook-test/*`, and `/webhook-waiting/*` (configurable via `ALLOWED_PATH_PREFIXES`). Blocks access to `/`, `/rest/*`, `/api/*`, and the n8n editor UI.
- **Zero-buffering streaming by default:** Streams request and response bodies directly when HMAC verification is not enabled.
- **Optional Bearer / Header Auth (`PROXY_AUTH_TOKEN`):** Constant-time SHA-256 verification via `Authorization: Bearer <token>` or `X-Webhook-Secret: <token>`.
- **Optional HMAC-SHA256 verification (`WEBHOOK_HMAC_SECRET`):** Verifies `X-Hub-Signature-256` (`sha256=<hex>`) or `X-Signature-256` using Web Crypto with a bounded body reader (`MAX_BODY_BYTES`, default `1048576`).
- **Origin verification header (`ORIGIN_SHARED_SECRET`):** Strips any client-supplied `X-N8N-Proxy-Secret` header and injects your trusted secret so your n8n Webhook nodes (Header Auth) can confirm requests came through this Worker.
- **Observability:** Structured JSON logs and Workers Logs + Traces enabled in [wrangler.jsonc](wrangler.jsonc).

## Quick Start

1. Install dependencies, generate types, and run tests:
   ```powershell
   npm install
   npm run check
   ```

2. Deploy the Worker to your free `*.workers.dev` subdomain:
   ```powershell
   npm run deploy
   ```

3. (Optional) Set production secrets interactively:
   ```powershell
   npx wrangler secret put ORIGIN_SHARED_SECRET
   npx wrangler secret put PROXY_AUTH_TOKEN
   npx wrangler secret put WEBHOOK_HMAC_SECRET
   ```

4. Start local n8n + free `trycloudflare.com` Quick Tunnel and wire it to your Worker:
   ```powershell
   .\start-n8n-quick-tunnel.ps1 -WebhookUrl "https://n8n-webhook-proxy.<your-subdomain>.workers.dev/"
   ```

## Deploy n8n to Render Free Tier (0.1 CPU / 512 MB RAM)

Use [Dockerfile](Dockerfile) and [render.yaml](render.yaml) to deploy `docker.io/n8nio/n8n:next` on Render's Free plan with all n8n features kept enabled and CPU/RAM/concurrency/pruning tuned for 0.1 CPU and 512 MB RAM (the same limits are mirrored in [docker-compose.yml](docker-compose.yml) via `cpus: "0.1"` and `mem_limit: 512m` for local testing).

1. **External PostgreSQL (required for persistence on Render Free):** Render Free web services have an ephemeral filesystem (no persistent disk) and sleep after 15 minutes of inactivity. Point the `DB_POSTGRESDB_*` variables in Render to an external free PostgreSQL instance (e.g., Neon or Supabase) so workflows and credentials survive restarts.
2. **Public URLs:** Set `N8N_HOST` (e.g., `<your-service>.onrender.com`), `N8N_EDITOR_BASE_URL` (`https://<your-service>.onrender.com`), and `N8N_WEBHOOK_URL` (either your Render URL or your Cloudflare Worker `https://n8n-webhook-proxy.<your-subdomain>.workers.dev/` with `N8N_ORIGIN_URL` pointing at Render).
3. **Port binding:** [Dockerfile](Dockerfile) maps Render's dynamic `PORT` environment variable to `N8N_PORT` before invoking `/docker-entrypoint.sh`.

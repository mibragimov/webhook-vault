# Webhook Vault

Capture incoming webhooks, inspect them in a tiny dashboard, and replay them to your dev/staging endpoints.

Live URL: (set after deploy)

## Why

When integrating Stripe/GitHub/Slack/etc, debugging webhooks is painful:
- requests arrive while your laptop is asleep
- you need the *exact* headers/body for signature debugging
- you want to replay the same webhook 10x while iterating

Webhook Vault is a small self-hostable app that keeps a history of inbound webhooks and lets you replay any captured request.

## Features

- Capture webhooks via `POST /i/:token`
- Store **raw body** + **full headers** + metadata
- Dashboard list with quick search
- Capture detail page
- Replay a captured webhook to any URL
- Optional simple admin password (`ADMIN_PASSWORD`)

## Run locally

```bash
npm i
npm run dev
```

Open http://localhost:8080

## Environment

- `PORT` (default: `8080`)
- `DATABASE_PATH` (default: `./data/webhookvault.db`)
- `ADMIN_PASSWORD` (optional)
- `RETENTION_DAYS` (default: `30`)

## Capture example

```bash
curl -X POST http://localhost:8080/i/demo \
  -H 'Content-Type: application/json' \
  -H 'X-Signature: test' \
  -d '{"hello":"world"}'
```

## Deploy (Render)

This repo includes a `render.yaml` for a free Render deploy with a small persistent disk.

## License

MIT

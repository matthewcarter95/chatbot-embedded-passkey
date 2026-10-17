# AGENTS.md — dvly-chat

This repository is the **DVLY chat platform**. It contains **two frontends and one shared backend**, and it is easy to confuse them. Read this before editing anything.

## What lives where

| Path | What it is | Served at | Notes |
|------|-----------|-----------|-------|
| `api/` | **Shared backend** (AWS Lambda handler modules) for BOTH frontends | `talk-api.dvlysolutions.com` | Deployed to Lambda `dvly-chatbot-api` (see below). |
| `lambda.js` | Local dev server (wraps `api/`) | `http://localhost:3000` | Not deployed. |
| `public/` | The **"Talk" chat app** frontend | `talk.dvlysolutions.com` | Built by Amplify `dvly-chatbot`. **This is NOT the marketing site.** |
| `site/` | The **marketing site** (`dvly-site` git repo checked out here) | `dvlysolutions.com`, `www.dvlysolutions.com` | See `site/AGENTS.md`. Not part of this repo's build. |

## Deployment topology (all in AWS account `223778538359`, region `us-east-1`)

- **Backend API** — `talk-api.dvlysolutions.com`
  CloudFront `E21B653J5D6Q20` → API Gateway HTTP API `5edfq8kqh2` (`dvly-chatbot-api`) → Lambda **`dvly-chatbot-api`**.
  The Lambda code is deployed **manually via the AWS CLI** (download current package, overlay changed `api/*.js`, `update-function-code`). A push to `main` does NOT deploy the backend.
- **Talk app** — `talk.dvlysolutions.com`
  Amplify app **`dvly-chatbot`** (`dn7h5wnbajhbd`), repo `dvly-chat` branch `main`, publishes `public/` (per `amplify.yml`). A push to `main` auto-builds it.
- **Marketing site** — `dvlysolutions.com` / `www`
  Amplify app **`dvly-site`** (`dnq8n2hxzp4gz`), repo `dvly-site`. Lives in the `site/` checkout here.

## Current focus

**The marketing site flow: create + provision tenants, and report tenant usage data.**
Backend work for this lives in `api/` (shared) and frontend work lives in `site/` (dvly-site repo).

## Gotchas

- **`public/` ≠ marketing site.** `public/` is the standalone Talk app. The marketing site is `site/` (the `dvly-site` repo). Do not implement marketing-site features in `public/`.
- **`site/` is a nested git repo** (`dvly-site`), tracked in this repo as a gitlink (mode `160000`) **with no `.gitmodules`**. Commit changes *inside* `site/` and push to the `dvly-site` origin, then bump the gitlink here.
- **The backend is shared.** A change in `api/` affects both the Talk app and the marketing site.
- `talk.demo-connect.us` does not exist — it is not a deployment.

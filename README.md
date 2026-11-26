# DocStore

Minimal, defense-in-depth private document storage built with **Rust (`axum` + `sqlx`)**, **PostgreSQL**, **Logto (OIDC + PKCE + RBAC)**, and **Vanilla HTML/CSS/JS**.

## Running Locally

1. **Start isolated PostgreSQL & Logto containers:**
   ```bash
   docker compose up -d
   ```
   - Logto OIDC Core: `http://localhost:3001`
   - Logto Admin Console: `http://localhost:3002`
   - App PostgreSQL: `127.0.0.1:5433`

2. **Run the Rust backend + frontend (`http://localhost:3000`):**
   ```bash
   cargo run
   ```

3. **Run unit tests & live security penetration tests:**
   ```bash
   cargo test
   python3 scripts/security_audit.py
   ```

## Deploying to Render (with 500 MiB Storage Cap)

This repo includes a ready-to-deploy [render.yaml](render.yaml) Blueprint and hardened multi-stage [Dockerfile](Dockerfile):

1. **Set up your Logto Tenant (Free):**
   - Create a free tenant on **Logto Cloud** (`https://cloud.logto.io`)—free up to 50,000 MAU so you don't pay for an extra Render instance to run Logto!
   - Create the API Resource `https://api.docstore.local` with `docs:read` and `docs:write`, set up a default `standard_user` role with both permissions, and create a **Traditional Web** app (`DocStore`).
2. **Push to GitHub & Deploy Blueprint on Render:**
   - Push this repo to a private GitHub repository (`.gitignore` and `.dockerignore` ensure `.env` and local `/storage` are never committed).
   - In Render Dashboard, click **New +** → **Blueprint** → select your repository.
   - Paste `LOGTO_ENDPOINT`, `LOGTO_APP_ID`, and `LOGTO_APP_SECRET` when Render prompts you.
3. **Add Your Render URL in Logto:**
   - Once Render creates your `https://docstore-xxxx.onrender.com` URL:
     - `RENDER_EXTERNAL_URL` is detected automatically by `src/config.rs` (enabling `__Host-docstore_session; Secure` cookies and `Strict-Transport-Security` HSTS automatically!).
     - Add `https://docstore-xxxx.onrender.com/auth/callback` (Redirect URI) and `https://docstore-xxxx.onrender.com` (Post Sign-Out URI) to your Logto application.

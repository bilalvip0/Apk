# Bilal VIP Keyserver (source)

Node.js 18+ server, no npm dependencies.

## Files
- `server.js` — API + admin server (`/api/v1/check`, `/api/v1/status`, `/api/admin/*`)
- `public/admin.html` — Arabic RTL admin panel served at `/`
- `.env.example` — environment variables template

## Run
1. Copy `.env.example` to `.env` and set a strong `ADMIN_PASSWORD` (min 8 chars).
2. Set `DATA_DIR` to a persistent directory.
3. `node server.js`

On first start the server creates `data/signing.json` (RSA-2048 license-signing keypair) and `data/state.json`.
The APK embeds the production public key; a fresh signing.json will NOT match the existing app unless the
production `data/signing.json` is transferred securely from the current server by the owner.

## Environment
- `PORT` (default 8080)
- `DATA_DIR` (default `./data`)
- `ADMIN_PASSWORD` (required for panel login)
- `COOKIE_SECURE=1` behind HTTPS
- `TRUST_PROXY=1` behind reverse proxy

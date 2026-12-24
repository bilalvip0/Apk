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

## Unlock tool (strip lock screen & re-sign)

`POST /api/admin/unlock` (admin session + `X-CSRF-Token`), body = raw APK bytes
(`Content-Type: application/octet-stream`, max 120 MB). Returns the patched,
re-signed APK (`application/vnd.android.package-archive`), or 422 JSON with
the reason.

It only accepts APKs signed with a certificate from `UNLOCK_ALLOWED_CERTS`
(set it to the owner's signing certificate SHA-256; anything else is refused).
The template patch: `LockActivity.onCreate` -> `super.onCreate` + `unlock()`,
and the guard's `startWatchdog` / `onActivityResume` / `forceLock` -> no-op.

Requirements on the server: `node` 18+, `python3`, `java` (JRE 11+).
Jars are bundled in `tools/lib/` (apktool, smali, uber-apk-signer).
Keystore + passwords come from env (see `.env.example`).

Example (curl):
```
curl -s -c cj -H 'Content-Type: application/json' \
  -d '{"password":"ADMIN_PASSWORD"}' http://127.0.0.1:8080/api/admin/login
# -> {"ok":true,"csrf":"..."}
curl -s -b cj -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/octet-stream' \
  --data-binary @app.apk http://127.0.0.1:8080/api/admin/unlock -o unlocked.apk
```

## Deploy notes

- Server deps: `node` 18+, `python3`, `java` (JRE 11+), `curl`.
- Run `bash tools/get-libs.sh` once to fetch the jars into `tools/lib/`
  (apktool, smali, uber-apk-signer).
- Put the owner's keystore on the server (not in git) and set the `UNLOCK_*`
  env vars from `.env.example`.
- Keep `data/` and `.env` out of git (already in `.gitignore`).

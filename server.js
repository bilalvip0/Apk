'use strict';
/*
 * Bilal VIP — lightweight license & kill-switch server.
 * Zero dependencies. State in data/state.json, signing key in data/signing.json.
 * Env: PORT (default 8080), ADMIN_PASSWORD (required), COOKIE_SECURE=1 behind HTTPS,
 *      TRUST_PROXY=1 to use X-Forwarded-For / X-Forwarded-Proto.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = parseInt(process.env.PORT || '8080', 10);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const STATE_FILE = path.join(DATA_DIR, 'state.json');
const SIGN_FILE = path.join(DATA_DIR, 'signing.json');
const ADMIN_FILE = path.join(__dirname, 'public', 'admin.html');
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const COOKIE_SECURE = process.env.COOKIE_SECURE === '1';
const TRUST_PROXY = process.env.TRUST_PROXY === '1';

fs.mkdirSync(DATA_DIR, { recursive: true });

// Optional bootstrap from environment (for hosts without pre-populated data dir).
// Files already present in DATA_DIR are never overwritten.
function bootstrapFromEnv(envName, file) {
  const b64 = process.env[envName];
  if (!b64) return;
  try {
    if (!fs.existsSync(file)) fs.writeFileSync(file, Buffer.from(b64, 'base64'), { mode: 0o600 });
  } catch (e) { console.error('bootstrap ' + envName + ' failed: ' + e.message); }
}
bootstrapFromEnv('SIGNING_JSON_B64', SIGN_FILE);
bootstrapFromEnv('STATE_JSON_B64', STATE_FILE);
const KS_FILE = path.join(DATA_DIR, 'bilal-vip-release.jks');
bootstrapFromEnv('UNLOCK_KEYSTORE_B64', KS_FILE);
if (process.env.UNLOCK_KEYSTORE_B64 && (!process.env.UNLOCK_KEYSTORE || !fs.existsSync(process.env.UNLOCK_KEYSTORE))) {
  process.env.UNLOCK_KEYSTORE = KS_FILE;
}

if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 8) {
  console.error('ADMIN_PASSWORD env var is required (min 8 chars)');
  process.exit(1);
}

const PASSWORD_SALT = crypto.randomBytes(16);
const PASSWORD_HASH = crypto.scryptSync(ADMIN_PASSWORD, PASSWORD_SALT, 32);

let signing = loadJson(SIGN_FILE, null);
if (!signing || !signing.privateKey || !signing.publicKey) {
  const pair = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
  signing = { privateKey: pair.privateKey, publicKey: pair.publicKey, created_at: new Date().toISOString() };
  saveJson(SIGN_FILE, signing);
  fs.chmodSync(SIGN_FILE, 0o600);
}

let state = loadJson(STATE_FILE, null);
if (!state || typeof state !== 'object') {
  state = {
    enabled: true,
    app_name: 'Bilal VIP',
    updated_at: new Date().toISOString(),
    keys: []
  };
  saveJson(STATE_FILE, state);
}
if (!Array.isArray(state.keys)) state.keys = [];
if (!Array.isArray(state.deleted_hashes)) state.deleted_hashes = [];
if (typeof state.enabled !== 'boolean') state.enabled = true;

// Backfill fields for keys created by earlier versions.
state.keys.forEach(k => {
  if (!Array.isArray(k.hwids)) k.hwids = k.hwid ? [k.hwid] : [];
  if (typeof k.max_devices !== 'number') k.max_devices = k.bind_hwid ? 1 : 0;
  k.bind_hwid = k.max_devices > 0;
  if (!k.hwid) k.hwid = k.hwids[0] || null;
});

const sessions = new Map();
const loginAttempts = new Map();

function loadJson(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (_) {
    return fallback;
  }
}

function saveJson(file, obj) {
  const tmp = file + '.tmp-' + process.pid + '-' + Date.now();
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, file);
}

function nowIso() { return new Date().toISOString(); }

function normalizeKey(raw) {
  return String(raw || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

function hashKey(raw) {
  return crypto.createHash('sha256').update('bilal-vip-key:' + normalizeKey(raw)).digest('hex');
}

function formatKey(raw) {
  return String(raw).replace(/(.{4})/g, '$1-').replace(/-$/, '');
}

const KEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function randomKeyBody(len) {
  const bytes = crypto.randomBytes(len);
  let out = '';
  for (let i = 0; i < len; i++) out += KEY_ALPHABET[bytes[i] % KEY_ALPHABET.length];
  return out;
}

function makeKey() {
  // 20 chars = 100 bits of entropy
  return formatKey(randomKeyBody(20));
}

function signPayload(payloadObj) {
  const payload = JSON.stringify(payloadObj);
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(payload, 'utf8');
  signer.end();
  return { payload, sig: signer.sign(signing.privateKey, 'base64') };
}

function clientIp(req) {
  if (TRUST_PROXY) {
    const xf = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    if (xf) return xf;
  }
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}

function isSecure(req) {
  if (COOKIE_SECURE) return true;
  if (TRUST_PROXY) return String(req.headers['x-forwarded-proto'] || '').startsWith('https');
  return false;
}

function parseCookies(req) {
  const out = {};
  const header = req.headers.cookie || '';
  header.split(';').forEach(part => {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      try { out[k] = decodeURIComponent(v); } catch (_) { out[k] = v; }
    }
  });
  return out;
}

function getSession(req) {
  const cookies = parseCookies(req);
  const sid = cookies.bvip_sid;
  if (!sid) return null;
  const sess = sessions.get(sid);
  if (!sess) return null;
  if (sess.expires < Date.now()) {
    sessions.delete(sid);
    return null;
  }
  sess.expires = Date.now() + 12 * 3600 * 1000;
  return sess;
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > limit) {
        reject(new Error('too_large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res, code, obj, headers) {
  const body = JSON.stringify(obj);
  res.writeHead(code, Object.assign({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer'
  }, headers || {}));
  res.end(body);
}

function sendHtml(res, html) {
  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
  });
  res.end(html);
}

function publicKeyStats() {
  const keys = state.keys.map(k => ({
    id: k.id,
    label: k.label || '',
    masked: k.masked,
    created_at: k.created_at,
    expires_at: k.expires_at || null,
    revoked: !!k.revoked,
    revoked_at: k.revoked_at || null,
    bind_hwid: !!k.bind_hwid,
    max_devices: typeof k.max_devices === 'number' ? k.max_devices : (k.bind_hwid ? 1 : 0),
    hwid: k.hwid ? maskHwid(k.hwid) : null,
    hwids: (k.hwids || []).map(maskHwid),
    devices_count: (k.hwids || []).length,
    bound_at: k.bound_at || null,
    last_check_at: k.last_check_at || null,
    check_count: k.check_count || 0
  }));
  return keys;
}

function computeExpiresAt(body) {
  let seconds = null;
  if (body.expires_seconds !== undefined && body.expires_seconds !== null) {
    seconds = Number(body.expires_seconds);
  } else if (body.expires_value !== undefined && body.expires_value !== null) {
    const unit = String(body.expires_unit || 'hours').toLowerCase();
    const mult = { minutes: 60, hours: 3600, days: 86400, weeks: 604800, months: 2592000 }[unit];
    if (!mult) return { error: 'bad_unit' };
    seconds = Number(body.expires_value) * mult;
  } else if (body.expires_days !== undefined && body.expires_days !== null) {
    seconds = Number(body.expires_days) * 86400;
  } else {
    return { expires_at: null };
  }
  if (!isFinite(seconds) || seconds <= 0) return { expires_at: null };
  if (seconds < 60) seconds = 60;
  const maxSeconds = 10 * 365 * 86400;
  if (seconds > maxSeconds) seconds = maxSeconds;
  return { expires_at: new Date(Date.now() + seconds * 1000).toISOString() };
}

function computeStats() {
  const now = Date.now();
  let active = 0, revoked = 0, expired = 0, devices = 0, checks = 0, lastCheck = null;
  state.keys.forEach(k => {
    checks += k.check_count || 0;
    if (k.last_check_at && (!lastCheck || k.last_check_at > lastCheck)) lastCheck = k.last_check_at;
    if (k.revoked) { revoked++; return; }
    if (k.expires_at && Date.parse(k.expires_at) < now) { expired++; return; }
    active++;
    devices += (k.hwids || []).length;
  });
  return {
    total: state.keys.length,
    active,
    revoked,
    expired,
    devices,
    checks,
    last_check_at: lastCheck
  };
}

function maskHwid(h) {
  const s = String(h || '');
  if (s.length <= 8) return s;
  return s.slice(0, 4) + '…' + s.slice(-4);
}

function keyStatus(k) {
  if (k.revoked) return 'revoked';
  if (k.expires_at && Date.parse(k.expires_at) < Date.now()) return 'expired';
  return 'active';
}

function validateLicense(rawKey, hwid) {
  const h = hashKey(String(rawKey || ''));
  const key = state.keys.find(k => k.hash === h);
  if (!state.enabled) return { valid: false, reason: 'stopped', key: null };
  if (!key) {
    return { valid: false, reason: state.deleted_hashes.some(d => d && d.hash === h) ? 'deleted' : 'invalid', key: null };
  }
  if (key.revoked) return { valid: false, reason: 'revoked', key };
  if (key.expires_at && Date.parse(key.expires_at) < Date.now()) return { valid: false, reason: 'expired', key };
  const limit = typeof key.max_devices === 'number' ? key.max_devices : (key.bind_hwid ? 1 : 0);
  const hwids = Array.isArray(key.hwids) ? key.hwids : [];
  if (limit > 0 && !hwid) return { valid: false, reason: 'device_mismatch', key };
  if (limit > 0 && !hwids.includes(hwid) && hwids.length >= limit) {
    return { valid: false, reason: limit === 1 ? 'device_mismatch' : 'device_limit', key };
  }
  if (limit > 0 && hwid && !hwids.includes(hwid)) {
    if (!Array.isArray(key.hwids)) key.hwids = [];
    key.hwids.push(hwid);
    key.hwid = key.hwids[0];
    if (!key.bound_at) key.bound_at = nowIso();
  }
  key.last_check_at = nowIso();
  key.check_count = (key.check_count || 0) + 1;
  saveJson(STATE_FILE, state);
  return { valid: true, reason: 'ok', key };
}

let unlockBusy = false;

// In-app lock removal: license-authenticated (X-License-Key + X-Hwid headers).
// Body: raw APK bytes. The APK's signing certificate must be in UNLOCK_ALLOWED_CERTS.
async function handleUnlock(req, res) {
  const rawKey = String(req.headers['x-license-key'] || '');
  const hwid = String(req.headers['x-hwid'] || '').slice(0, 128);
  const chk = validateLicense(rawKey, hwid);
  if (!chk.valid) return sendJson(res, 403, { error: chk.reason });
  if (unlockBusy) return sendJson(res, 429, { error: 'busy' });
  unlockBusy = true;
  const os = require('os');
  const cp = require('child_process');
  const { Transform, pipeline } = require('stream');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bvip-unlock-'));
  const inFile = path.join(tmpDir, 'in.apk');
  const outFile = path.join(tmpDir, 'out.apk');
  const MAX = 120 * 1024 * 1024;
  try {
    await new Promise((resolve, reject) => {
      let size = 0;
      const limiter = new Transform({
        transform(chunk, _enc, cb) {
          size += chunk.length;
          if (size > MAX) return cb(new Error('too_large'));
          cb(null, chunk);
        }
      });
      pipeline(req, limiter, fs.createWriteStream(inFile), err => err ? reject(err) : resolve());
    });
    if (!fs.existsSync(inFile) || fs.statSync(inFile).size < 1024) {
      return sendJson(res, 400, { error: 'empty_body' });
    }
    const script = path.join(__dirname, 'tools', 'unlock.py');
    const result = await new Promise(resolve => {
      cp.execFile('python3', [script, '--in', inFile, '--out', outFile],
        { timeout: 300000, maxBuffer: 2 * 1024 * 1024 },
        (err, stdout, stderr) => resolve({ ok: !err && fs.existsSync(outFile), stderr: String(stderr || '') }));
    });
    if (!result.ok) {
      const detail = result.stderr.slice(-600);
      let code = 'unlock_failed';
      if (detail.includes('certificate_not_allowed')) code = 'certificate_not_allowed';
      else if (detail.includes('apk_not_signed_or_broken')) code = 'apk_not_signed';
      else if (detail.includes('lock_screen_not_recognized')) code = 'lock_screen_not_recognized';
      else if (detail.includes('guard_not_recognized')) code = 'guard_not_recognized';
      else if (detail.includes('sign_failed')) code = 'sign_failed';
      console.error('unlock failed: ' + detail);
      return sendJson(res, 422, { error: code });
    }
    const stat = fs.statSync(outFile);
    res.writeHead(200, {
      'Content-Type': 'application/vnd.android.package-archive',
      'Content-Disposition': 'attachment; filename="unlocked.apk"',
      'Content-Length': stat.size,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff'
    });
    await new Promise(resolve => {
      const rs = fs.createReadStream(outFile);
      rs.on('error', () => resolve());
      rs.on('end', resolve);
      rs.pipe(res);
    });
    return;
  } catch (err) {
    if (err && err.message === 'too_large') return sendJson(res, 413, { error: 'too_large' });
    return sendJson(res, 500, { error: 'unlock_error' });
  } finally {
    unlockBusy = false;
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
  }
}

async function handleApi(req, res, url) {
  const method = req.method || 'GET';
  const pathname = url.pathname;

  // Public app API
  if (method === 'POST' && (pathname === '/api/v1/check' || pathname === '/api/v1/status')) {
    let body;
    try {
      body = JSON.parse(await readBody(req, 16 * 1024) || '{}');
    } catch (_) {
      return sendJson(res, 400, { error: 'bad_request' });
    }
    const nonce = String(body.nonce || '').slice(0, 128);
    const hwid = String(body.hwid || '').slice(0, 128);

    if (pathname === '/api/v1/status') {
      const resp = signPayload({
        kind: 'status',
        nonce,
        enabled: state.enabled,
        server_time: nowIso(),
        version: 1
      });
      return sendJson(res, 200, resp);
    }

    // /api/v1/check
    const rawKey = String(body.key || '');
    const normalized = normalizeKey(rawKey);
    const h = hashKey(rawKey);
    const key = state.keys.find(k => k.hash === h);
    let valid = false;
    let reason = 'invalid';
    let keyId = null;
    let expiresAt = null;
    const limit = key && typeof key.max_devices === 'number' ? key.max_devices : (key && key.bind_hwid ? 1 : 0);
    const hwids = key && Array.isArray(key.hwids) ? key.hwids : [];

    if (!state.enabled) {
      reason = 'stopped';
      valid = false;
    } else if (!key) {
      reason = state.deleted_hashes.some(d => d && d.hash === h) ? 'deleted' : 'invalid';
    } else if (key.revoked) {
      reason = 'revoked';
      keyId = key.id;
    } else if (key.expires_at && Date.parse(key.expires_at) < Date.now()) {
      reason = 'expired';
      keyId = key.id;
    } else if (limit > 0 && !hwid) {
      reason = 'device_mismatch';
      keyId = key.id;
    } else if (limit > 0 && !hwids.includes(hwid) && hwids.length >= limit) {
      reason = limit === 1 ? 'device_mismatch' : 'device_limit';
      keyId = key.id;
    } else {
      valid = true;
      reason = 'ok';
      keyId = key.id;
      expiresAt = key.expires_at || null;
      if (limit > 0 && hwid && !hwids.includes(hwid)) {
        if (!Array.isArray(key.hwids)) key.hwids = [];
        key.hwids.push(hwid);
        key.hwid = key.hwids[0];
        if (!key.bound_at) key.bound_at = nowIso();
      }
      key.last_check_at = nowIso();
      key.check_count = (key.check_count || 0) + 1;
      saveJson(STATE_FILE, state);
    }
    if (key && !valid && keyId) {
      key.last_check_at = nowIso();
      saveJson(STATE_FILE, state);
    }

    const resp = signPayload({
      kind: 'check',
      nonce,
      enabled: state.enabled,
      valid,
      reason,
      key_id: keyId,
      expires_at: expiresAt,
      server_time: nowIso(),
      version: 1
    });
    return sendJson(res, 200, resp);
  }

  // In-app lock removal (license-authenticated)
  if (method === 'POST' && pathname === '/api/v1/unlock') {
    return handleUnlock(req, res);
  }

  // Admin auth
  if (method === 'POST' && pathname === '/api/admin/login') {
    const ip = clientIp(req);
    const attempt = loginAttempts.get(ip);
    if (attempt && attempt.until > Date.now()) {
      return sendJson(res, 429, { error: 'too_many_attempts' });
    }
    let body;
    try { body = JSON.parse(await readBody(req, 8 * 1024) || '{}'); } catch (_) {
      return sendJson(res, 400, { error: 'bad_request' });
    }
    const candidate = String(body.password || '');
    const candidateHash = crypto.scryptSync(candidate, PASSWORD_SALT, 32);
    const ok = candidateHash.length === PASSWORD_HASH.length &&
      crypto.timingSafeEqual(candidateHash, PASSWORD_HASH);
    if (!ok) {
      const prev = attempt && attempt.until <= Date.now() ? 0 : (attempt ? attempt.count : 0);
      const count = prev + 1;
      const until = count >= 8 ? Date.now() + 10 * 60 * 1000 : 0;
      loginAttempts.set(ip, { count: until ? 0 : count, until });
      return sendJson(res, 401, { error: 'invalid_password' });
    }
    loginAttempts.delete(ip);
    const sid = crypto.randomBytes(24).toString('hex');
    const csrf = crypto.randomBytes(24).toString('hex');
    sessions.set(sid, { csrf, expires: Date.now() + 12 * 3600 * 1000 });
    const cookie = 'bvip_sid=' + sid + '; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200' +
      (isSecure(req) ? '; Secure' : '');
    return sendJson(res, 200, { ok: true, csrf }, { 'Set-Cookie': cookie });
  }

  if (method === 'POST' && pathname === '/api/admin/logout') {
    const sid = parseCookies(req).bvip_sid;
    if (sid) sessions.delete(sid);
    const cookie = 'bvip_sid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0' + (isSecure(req) ? '; Secure' : '');
    return sendJson(res, 200, { ok: true }, { 'Set-Cookie': cookie });
  }

  // Everything below requires admin session + CSRF header for mutations
  const sess = getSession(req);
  if (!sess) {
    return sendJson(res, 401, { error: 'unauthorized' });
  }
  if (method !== 'GET' && req.headers['x-csrf-token'] !== sess.csrf) {
    return sendJson(res, 403, { error: 'csrf' });
  }

  // Strip the lock screen from a signed APK and return the re-signed APK.
  // Body: raw APK bytes (application/octet-stream). Admin session + CSRF required.
  if (method === 'POST' && pathname === '/api/admin/unlock') {
    const os = require('os');
    const cp = require('child_process');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bvip-unlock-'));
    const inFile = path.join(tmpDir, 'in.apk');
    const outFile = path.join(tmpDir, 'out.apk');
    const MAX = 120 * 1024 * 1024;
    try {
      await new Promise((resolve, reject) => {
        let size = 0;
        const chunks = [];
        req.on('data', chunk => {
          size += chunk.length;
          if (size > MAX) { reject(new Error('too_large')); req.destroy(); return; }
          chunks.push(chunk);
        });
        req.on('end', () => {
          try { fs.writeFileSync(inFile, Buffer.concat(chunks)); resolve(); }
          catch (e) { reject(e); }
        });
        req.on('error', reject);
      });
      const script = path.join(__dirname, 'tools', 'unlock.py');
      const result = await new Promise(resolve => {
        cp.execFile('python3', [script, '--in', inFile, '--out', outFile],
          { timeout: 300000, maxBuffer: 2 * 1024 * 1024 },
          (err, stdout, stderr) => resolve({ ok: !err && fs.existsSync(outFile), stderr: String(stderr || '') }));
      });
      if (!result.ok) {
        return sendJson(res, 422, { error: 'unlock_failed', detail: result.stderr.slice(-600) });
      }
      const buf = fs.readFileSync(outFile);
      res.writeHead(200, {
        'Content-Type': 'application/vnd.android.package-archive',
        'Content-Disposition': 'attachment; filename="unlocked.apk"',
        'Content-Length': buf.length,
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff'
      });
      return res.end(buf);
    } catch (err) {
      if (err && err.message === 'too_large') return sendJson(res, 413, { error: 'too_large' });
      return sendJson(res, 500, { error: 'unlock_error' });
    } finally {
      try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
    }
  }

  if (method === 'GET' && pathname === '/api/admin/state') {
    return sendJson(res, 200, {
      ok: true,
      enabled: state.enabled,
      app_name: state.app_name,
      updated_at: state.updated_at,
      keys: publicKeyStats(),
      stats: computeStats(),
      public_key_pem: signing.publicKey,
      csrf: sess.csrf
    });
  }

  if (method === 'POST' && pathname === '/api/admin/toggle') {
    let body;
    try { body = JSON.parse(await readBody(req, 8 * 1024) || '{}'); } catch (_) {
      return sendJson(res, 400, { error: 'bad_request' });
    }
    if (typeof body.enabled !== 'boolean') return sendJson(res, 400, { error: 'bad_request' });
    state.enabled = body.enabled;
    state.updated_at = nowIso();
    saveJson(STATE_FILE, state);
    return sendJson(res, 200, { ok: true, enabled: state.enabled, updated_at: state.updated_at });
  }

  if (method === 'POST' && pathname === '/api/admin/keys') {
    let body;
    try { body = JSON.parse(await readBody(req, 8 * 1024) || '{}'); } catch (_) {
      return sendJson(res, 400, { error: 'bad_request' });
    }
    const count = Math.max(1, Math.min(50, parseInt(body.count || 1, 10) || 1));
    const label = String(body.label || '').slice(0, 80);
    let maxDevices;
    if (body.max_devices !== undefined && body.max_devices !== null) {
      maxDevices = parseInt(body.max_devices, 10);
      if (isNaN(maxDevices) || maxDevices < 0) maxDevices = 0;
      if (maxDevices > 100) maxDevices = 100;
    } else {
      maxDevices = body.bind_hwid === false ? 0 : 1;
    }
    const expiry = computeExpiresAt(body);
    if (expiry.error) return sendJson(res, 400, { error: expiry.error });
    const expiresAt = expiry.expires_at;
    const created = [];
    for (let i = 0; i < count; i++) {
      const plain = makeKey();
      const key = {
        id: crypto.randomBytes(8).toString('hex'),
        hash: hashKey(plain),
        masked: '••••-••••-••••-' + normalizeKey(plain).slice(-4),
        label,
        created_at: nowIso(),
        expires_at: expiresAt,
        revoked: false,
        revoked_at: null,
        bind_hwid: maxDevices > 0,
        max_devices: maxDevices,
        hwid: null,
        hwids: [],
        bound_at: null,
        last_check_at: null,
        check_count: 0
      };
      state.keys.unshift(key);
      created.push({ id: key.id, key: plain, masked: key.masked, label, expires_at: expiresAt, max_devices: maxDevices });
    }
    state.updated_at = nowIso();
    saveJson(STATE_FILE, state);
    return sendJson(res, 200, { ok: true, keys: created });
  }

  const keyMatch = pathname.match(/^\/api\/admin\/keys\/([a-f0-9]{16})(?:\/(revoke|unbind|restore|extend))?$/);
  if (keyMatch) {
    const key = state.keys.find(k => k.id === keyMatch[1]);
    if (!key) return sendJson(res, 404, { error: 'not_found' });
    const action = keyMatch[2] || '';
    if (method === 'POST' && action === 'revoke') {
      key.revoked = true;
      key.revoked_at = nowIso();
      state.updated_at = nowIso();
      saveJson(STATE_FILE, state);
      return sendJson(res, 200, { ok: true });
    }
    if (method === 'POST' && action === 'unbind') {
      key.hwid = null;
      key.hwids = [];
      key.bound_at = null;
      state.updated_at = nowIso();
      saveJson(STATE_FILE, state);
      return sendJson(res, 200, { ok: true });
    }
    if (method === 'POST' && action === 'extend') {
      let body;
      try { body = JSON.parse(await readBody(req, 8 * 1024) || '{}'); } catch (_) {
        return sendJson(res, 400, { error: 'bad_request' });
      }
      let seconds = 0;
      if (body.seconds !== undefined) seconds = Number(body.seconds);
      else if (body.hours !== undefined) seconds = Number(body.hours) * 3600;
      else if (body.value !== undefined) {
        const mult = { minutes: 60, hours: 3600, days: 86400, weeks: 604800, months: 2592000 }[String(body.unit || 'hours').toLowerCase()] || 0;
        seconds = Number(body.value) * mult;
      }
      if (!isFinite(seconds) || seconds <= 0) return sendJson(res, 400, { error: 'bad_request' });
      if (seconds > 10 * 365 * 86400) seconds = 10 * 365 * 86400;
      const base = key.expires_at && Date.parse(key.expires_at) > Date.now() ? Date.parse(key.expires_at) : Date.now();
      key.expires_at = new Date(base + seconds * 1000).toISOString();
      state.updated_at = nowIso();
      saveJson(STATE_FILE, state);
      return sendJson(res, 200, { ok: true, expires_at: key.expires_at });
    }
    if (method === 'POST' && action === 'restore') {
      key.revoked = false;
      key.revoked_at = null;
      state.updated_at = nowIso();
      saveJson(STATE_FILE, state);
      return sendJson(res, 200, { ok: true });
    }
    if (method === 'DELETE' && !action) {
      if (key.hash) {
        state.deleted_hashes = state.deleted_hashes.filter(d => d && d.hash !== key.hash);
        state.deleted_hashes.unshift({ hash: key.hash, deleted_at: nowIso() });
        if (state.deleted_hashes.length > 2000) state.deleted_hashes.length = 2000;
      }
      state.keys = state.keys.filter(k => k.id !== key.id);
      state.updated_at = nowIso();
      saveJson(STATE_FILE, state);
      return sendJson(res, 200, { ok: true });
    }
  }

  return sendJson(res, 404, { error: 'not_found' });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname.startsWith('/api/')) {
      return await handleApi(req, res, url);
    }
    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/admin')) {
      let html;
      try { html = fs.readFileSync(ADMIN_FILE, 'utf8'); } catch (_) {
        return sendJson(res, 500, { error: 'admin_page_missing' });
      }
      return sendHtml(res, html);
    }
    if (req.method === 'GET' && url.pathname === '/healthz') {
      return sendJson(res, 200, { ok: true, enabled: state.enabled });
    }
    // Hide everything else
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not found');
  } catch (err) {
    console.error('request error:', err && err.message ? err.message : err);
    if (!res.headersSent) sendJson(res, 500, { error: 'server_error' });
  }
});

// Optional self keep-alive ping (keeps free hosts from sleeping when KEEPALIVE_URL is set).
const KEEPALIVE_URL = process.env.KEEPALIVE_URL || '';
if (KEEPALIVE_URL) {
  const ping = () => {
    try {
      const r = http.get(KEEPALIVE_URL, res => { res.resume(); });
      r.on('error', () => {});
      r.setTimeout(15000, () => r.destroy());
    } catch (_) {}
  };
  setInterval(ping, 4 * 60 * 1000);
}

server.listen(PORT, '0.0.0.0', () => {
  console.log('Bilal VIP keyserver listening on port ' + PORT);
  console.log('Admin page: /  (data dir: ' + DATA_DIR + ')');
});

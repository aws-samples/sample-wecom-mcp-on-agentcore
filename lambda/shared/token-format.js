'use strict';
/**
 * Token format and signing: pure functions with no AWS SDK dependency.
 * Shared by lambda/shared/tokens.js and scripts/mint-token.js so that both sign identical tokens.
 *
 * ---------- Root keyring ----------
 *
 * The SSM parameter value has two possible forms:
 *
 *   Legacy format (plain string)   "<root>"
 *                                  treated as a single key with kid = "1"
 *   New format (JSON)              {"active":"2","keys":{"1":"<root1>","2":"<root2>"}}
 *                                  active is used for signing; every key in keys can verify
 *
 * Each root key derives its own five domain-separated subkeys (see LABELS), so a signature made
 * for one purpose cannot be reused for another.
 *
 * ---------- Key version on tokens ----------
 *
 * Newly issued tokens carry a kid prefix, and verification picks the key by kid:
 *
 *   access / refresh token   <kid>.<base64url(payload:mac)>
 *   client_id / state        <kid>.<body>.<mac>
 *
 * Tokens without a kid prefix are legacy tokens issued before key rotation was introduced, and
 * are verified with kid "1". The base64url alphabet has no ".", so the prefix cannot be confused
 * with the body. The kid itself is not covered by the MAC: changing the kid only selects a
 * different key for verification, and the signature still fails to match.
 *
 * For the rotation procedure, see scripts/rotate-signing-key.js.
 */

const crypto = require('crypto');

const LABELS = {
  stateKey: 'oauth-state-v1',
  tokenKey: 'mcp-token-v1',
  refreshKey: 'mcp-refresh-v1',
  dcrKey: 'mcp-dcr-client-v1',
  sessKey: 'wecom-authsess-v1',
};

const LEGACY_KID = '1';
const KID_RE = /^[A-Za-z0-9]{1,16}$/;

const b64u = (b) => Buffer.from(b).toString('base64url');
const unb64u = (s) => Buffer.from(s, 'base64url');

function mac(key, msg) {
  return crypto.createHmac('sha256', key).update(msg).digest('base64url').slice(0, 43);
}

/** Constant-time comparison. Returns false on length mismatch (timingSafeEqual throws on unequal lengths) */
function safeEq(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

/** SSM parameter value → { active, keys: { kid: rootString } } */
function parseKeyring(raw) {
  const s = String(raw ?? '').trim();
  if (!s) throw new Error('Signing root key is empty');
  if (!s.startsWith('{')) return { active: LEGACY_KID, keys: { [LEGACY_KID]: s } };

  let j;
  try { j = JSON.parse(s); } catch { throw new Error('Signing root key is not valid JSON'); }
  if (!j || typeof j.keys !== 'object' || j.keys === null) {
    throw new Error('Invalid signing root key format: missing keys');
  }
  for (const [kid, v] of Object.entries(j.keys)) {
    if (!KID_RE.test(kid)) throw new Error(`Invalid signing root key format: kid "${kid}" is not valid`);
    if (typeof v !== 'string' || v.length < 32) {
      throw new Error(`Invalid signing root key format: key for kid "${kid}" is too short`);
    }
  }
  const active = String(j.active ?? '');
  if (!j.keys[active]) throw new Error('Invalid signing root key format: active must refer to an existing entry in keys');
  return { active, keys: { ...j.keys } };
}

function deriveSubkeys(root) {
  const r = Buffer.from(root, 'utf8');
  const out = {};
  for (const [name, label] of Object.entries(LABELS)) {
    out[name] = crypto.createHmac('sha256', r).update(label).digest();
  }
  return out;
}

/**
 * Build a set of synchronous sign / verify functions from a keyring.
 * @param {{active:string, keys:Record<string,string>}} ring  result of parseKeyring
 */
function makeCodec(ring) {
  const byKid = {};
  for (const [kid, root] of Object.entries(ring.keys)) byKid[kid] = deriveSubkeys(root);
  const active = ring.active;
  const signing = byKid[active];

  /** Split out the kid and the body. legacyParts is the number of "."-separated parts in the legacy format. */
  function open(token, legacyParts) {
    if (!token) return null;
    const parts = String(token).split('.');
    let kid; let rest;
    if (parts.length === legacyParts) {
      kid = LEGACY_KID; rest = parts;
    } else if (parts.length === legacyParts + 1 && KID_RE.test(parts[0])) {
      kid = parts[0]; rest = parts.slice(1);
    } else {
      return null;
    }
    const keys = byKid[kid];
    return keys ? { keys, rest } : null;      // retired or unknown kid → reject
  }

  // ---------- MCP access token ----------
  function signMcpToken(userId, ttlMs, now = Date.now()) {
    const payload = `${userId}:${now + ttlMs}`;
    return `${active}.${b64u(`${payload}:${mac(signing.tokenKey, payload)}`)}`;
  }

  function verifyMcpToken(token, now = Date.now()) {
    const o = open(token, 1);
    if (!o) return null;
    let raw;
    try { raw = unb64u(o.rest[0]).toString('utf8'); } catch { return null; }
    const i = raw.lastIndexOf(':');
    if (i < 0) return null;
    const payload = raw.slice(0, i);
    if (!safeEq(raw.slice(i + 1), mac(o.keys.tokenKey, payload))) return null;
    const j = payload.lastIndexOf(':');
    const userId = payload.slice(0, j);
    const exp = Number(payload.slice(j + 1));
    if (!userId || !Number.isFinite(exp) || now > exp) return null;
    return { userId, expiresAt: exp };
  }

  // ---------- refresh token ----------
  function signRefreshToken(userId, jti, ttlMs, now = Date.now()) {
    const payload = `${userId}:${jti}:${now + ttlMs}`;
    return `${active}.${b64u(`${payload}:${mac(signing.refreshKey, payload)}`)}`;
  }

  function verifyRefreshToken(token, now = Date.now()) {
    const o = open(token, 1);
    if (!o) return null;
    let raw;
    try { raw = unb64u(o.rest[0]).toString('utf8'); } catch { return null; }
    const i = raw.lastIndexOf(':');
    if (i < 0) return null;
    const payload = raw.slice(0, i);
    if (!safeEq(raw.slice(i + 1), mac(o.keys.refreshKey, payload))) return null;
    // payload = userId:jti:exp. userId itself may contain colons, so split from the right
    const parts = payload.split(':');
    if (parts.length < 3) return null;
    const exp = Number(parts.pop());
    const jti = parts.pop();
    const userId = parts.join(':');
    if (!userId || !jti || !Number.isFinite(exp) || now > exp) return null;
    return { userId, jti, expiresAt: exp };
  }

  // ---------- Signed objects with a body.sig structure (state, client_id) ----------
  function signObject(keyName, obj) {
    const body = b64u(JSON.stringify(obj));
    return `${active}.${body}.${mac(signing[keyName], body)}`;
  }

  function verifyObject(keyName, token) {
    const o = open(token, 2);
    if (!o) return null;
    const [body, sig] = o.rest;
    if (!body || !sig || !safeEq(sig, mac(o.keys[keyName], body))) return null;
    try { return JSON.parse(unb64u(body).toString('utf8')); } catch { return null; }
  }

  function signState(obj, ttlMs, now = Date.now()) {
    return signObject('stateKey', { ...obj, e: now + ttlMs });
  }

  function verifyState(state, now = Date.now()) {
    const obj = verifyObject('stateKey', state);
    return obj && now <= obj.e ? obj : null;
  }

  function signClientId(payload, now = Date.now()) {
    return signObject('dcrKey', { ...payload, iat: now });
  }

  function verifyClientId(clientId, now = Date.now()) {
    const obj = verifyObject('dcrKey', clientId);
    if (!obj) return null;
    // iat sanity check: reject anything issued in the future or more than a year ago
    if (!Number.isFinite(obj.iat) || obj.iat > now + 60000
        || now - obj.iat > 365 * 86400 * 1000) return null;
    return obj;
  }

  return {
    active,
    kids: Object.keys(byKid),
    signMcpToken, verifyMcpToken,
    signRefreshToken, verifyRefreshToken,
    signState, verifyState,
    signClientId, verifyClientId,
  };
}

module.exports = {
  parseKeyring, makeCodec, safeEq, b64u, unb64u, mac, LABELS, LEGACY_KID, KID_RE,
};

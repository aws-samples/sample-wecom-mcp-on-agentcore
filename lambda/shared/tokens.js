'use strict';
/**
 * Token signing utilities, shared by both Lambdas.
 *
 * SSM holds a **root keyring**. Each root key derives several domain-separated subkeys, so a
 * signature made for one purpose cannot be reused for another.
 * Format and signing details live in ./token-format.js (pure functions, also used by ops scripts).
 *
 * The five subkeys:
 *   stateKey   oauth-state-v1       signs the /authorize state
 *   tokenKey   mcp-token-v1         MCP access token issued to clients
 *   refreshKey mcp-refresh-v1       refresh token
 *   dcrKey     mcp-dcr-client-v1    client_id issued by DCR self-registration
 *   sessKey    wecom-authsess-v1    reserved
 *
 * The MCP access token is **stateless and self-verifying** and is not stored. The root keyring
 * can hold several keys at once, which makes rotation possible: the new key signs, old keys keep
 * verifying during a transition period, and once an old key is removed from the ring every token
 * it signed becomes invalid. See scripts/rotate-signing-key.js.
 *
 * Refresh tokens differ from access tokens: they **must be stored**, because they need rotation
 * and replay detection. See the notes on signRefreshToken below.
 */

const crypto = require('crypto');
const { SSMClient, GetParameterCommand } = require('@aws-sdk/client-ssm');
const F = require('./token-format');

const REGION = process.env.AWS_REGION || 'us-east-1';
const STATE_SECRET_PARAM = process.env.STATE_SECRET_PARAM;
const MCP_TOKEN_TTL_MS = Number(process.env.MCP_TOKEN_TTL_DAYS || 30) * 86400 * 1000;

const ssm = new SSMClient({ region: REGION });

// Cached for 5 minutes: after a rotation, all Lambda instances switch to the new active key
// within at most 5 minutes. The rotation script therefore requires the old and new keys to
// coexist for at least that long; see rotate-signing-key.js.
let codec = null;
let codecAt = 0;
const KEY_CACHE_MS = 5 * 60 * 1000;

async function loadCodec() {
  if (codec && Date.now() - codecAt < KEY_CACHE_MS) return codec;
  if (!STATE_SECRET_PARAM) throw new Error('STATE_SECRET_PARAM is not configured');
  const r = await ssm.send(new GetParameterCommand({
    Name: STATE_SECRET_PARAM, WithDecryption: true,
  }));
  codec = F.makeCodec(F.parseKeyring(r.Parameter.Value));
  codecAt = Date.now();
  return codec;
}

// ---------- MCP token ----------

async function signMcpToken(userId, ttlMs = MCP_TOKEN_TTL_MS) {
  return (await loadCodec()).signMcpToken(userId, ttlMs);
}

async function verifyMcpToken(token) {
  if (!token) return null;
  return (await loadCodec()).verifyMcpToken(token);
}

// ---------- /authorize state ----------

async function signState(obj, ttlMs = 300 * 1000) {
  return (await loadCodec()).signState(obj, ttlMs);
}

async function verifyState(state) {
  if (!state) return null;
  return (await loadCodec()).verifyState(state);
}

// ---------- DCR client_id ----------

/**
 * client_id is an opaque, HMAC self-verifying string and is **not stored**.
 * That is why /register can be open without authentication: a valid client_id cannot be forged.
 *
 * Rotation note: clients keep their client_id long term. After an old key is retired, a client
 * using an old client_id gets invalid_client at /authorize and must register again through DCR.
 * Refresh tokens already issued are not affected by client_id.
 */
async function signClientId(payload) {
  return (await loadCodec()).signClientId(payload);
}

async function verifyClientId(clientId) {
  if (!clientId) return null;
  return (await loadCodec()).verifyClientId(clientId);
}

// ---------- refresh token ----------

/**
 * refresh token = <kid>.base64url(userId:jti:expiresAt:hmac).
 *
 * The key difference from the access token: **the jti must be stored**.
 * DCR clients are public clients (token_endpoint_auth_method = none) with no client_secret,
 * so a leaked refresh token is a long-lived pass. OAuth 2.1 requires rotation in this case:
 * every refresh issues a new jti and overwrites the stored value, so
 *   - the old refresh token stops working immediately (jti mismatch)
 *   - presenting an old one is a replay, which means it leaked, so **the whole token family is
 *     revoked** instead of rejecting just that one request
 *
 * Only one record is kept per user (the table's primary key is userId), so "rotation" is a single
 * PutItem overwrite.
 * Trade-off: concurrent refreshes from several clients of the same user knock each other out.
 * This is fine for internal use; supporting several clients side by side would require storing
 * multiple records keyed by (userId, clientId) or by a family id.
 */
const REFRESH_TTL_MS = Number(process.env.REFRESH_TOKEN_TTL_DAYS || 90) * 86400 * 1000;

function newJti() {
  return crypto.randomBytes(16).toString('hex');
}

async function signRefreshToken(userId, jti, ttlMs = REFRESH_TTL_MS) {
  return (await loadCodec()).signRefreshToken(userId, jti, ttlMs);
}

async function verifyRefreshToken(token) {
  if (!token) return null;
  return (await loadCodec()).verifyRefreshToken(token);
}

// ---------- Our own userId ----------

/**
 * userId is **our own** opaque identifier, decoupled from the WeCom identity.
 *
 * WeCom authorization is a QR-code sign-in, and we need a key to store the credential under
 * **before** the QR-code sign-in starts, so the userId is generated randomly here.
 * After the QR-code sign-in completes, the OAuth Lambda uses the Identities table to collapse
 * repeated authorizations by the same person into the same slot
 * (see resolveIdentitySlot in lambda/oauth/index.js).
 */
function newUserId() {
  return 'u_' + crypto.randomBytes(16).toString('hex');
}

/** For tests: clear the cache so the next call reads SSM again */
function _resetCache() {
  codec = null;
  codecAt = 0;
}

module.exports = {
  loadCodec, signMcpToken, verifyMcpToken, signState, verifyState,
  signClientId, verifyClientId, newUserId,
  safeEq: F.safeEq, b64u: F.b64u, unb64u: F.unb64u,
  signRefreshToken, verifyRefreshToken, newJti,
  MCP_TOKEN_TTL_MS, REFRESH_TTL_MS, _resetCache,
};

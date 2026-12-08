'use strict';
/**
 * Unit tests for the keyring and token key versions. token-format.js is pure, so no stubs are needed.
 */

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const F = require('../shared/token-format');

const K1 = 'root-one-0123456789abcdefghijklmnopqrstuv';
const K2 = 'root-two-0123456789abcdefghijklmnopqrstuv';
const USER = 'u_deadbeefdeadbeefdeadbeefdeadbeef';
const DAY = 86400 * 1000;

const ring = (active, keys) => F.parseKeyring(JSON.stringify({ active, keys }));

/** Signing scheme used before key rotation was introduced, copied verbatim from the old tokens.js, to prove legacy tokens still verify */
function legacySign(root, label, payload) {
  const key = crypto.createHmac('sha256', Buffer.from(root, 'utf8')).update(label).digest();
  return F.mac(key, payload);
}
function legacyAccessToken(root, userId, exp) {
  const payload = `${userId}:${exp}`;
  return F.b64u(`${payload}:${legacySign(root, 'mcp-token-v1', payload)}`);
}
function legacyRefreshToken(root, userId, jti, exp) {
  const payload = `${userId}:${jti}:${exp}`;
  return F.b64u(`${payload}:${legacySign(root, 'mcp-refresh-v1', payload)}`);
}
function legacyClientId(root, obj) {
  const body = F.b64u(JSON.stringify(obj));
  return `${body}.${legacySign(root, 'mcp-dcr-client-v1', body)}`;
}

// ---------- parseKeyring ----------

test('legacy plain string → single key with kid 1', () => {
  assert.deepStrictEqual(F.parseKeyring(K1), { active: '1', keys: { 1: K1 } });
});

test('keyring JSON is parsed as is', () => {
  const r = ring('2', { 1: K1, 2: K2 });
  assert.strictEqual(r.active, '2');
  assert.deepStrictEqual(Object.keys(r.keys).sort(), ['1', '2']);
});

test('format errors always throw, never silently degrade', () => {
  for (const bad of [
    '',
    '{not json',
    JSON.stringify({ active: '1' }),
    JSON.stringify({ active: '3', keys: { 1: K1 } }),
    JSON.stringify({ active: '1', keys: { 1: 'short' } }),
    JSON.stringify({ active: 'a.b', keys: { 'a.b': K1 } }),
  ]) {
    assert.throws(() => F.parseKeyring(bad), undefined, `input ${bad}`);
  }
});

// ---------- Backward compatibility ----------

test('access tokens issued before key rotation still verify', () => {
  const c = F.makeCodec(F.parseKeyring(K1));
  const exp = Date.now() + DAY;
  const got = c.verifyMcpToken(legacyAccessToken(K1, USER, exp));
  assert.deepStrictEqual(got, { userId: USER, expiresAt: exp });
});

test('refresh tokens issued before key rotation still verify', () => {
  const c = F.makeCodec(F.parseKeyring(K1));
  const exp = Date.now() + DAY;
  const got = c.verifyRefreshToken(legacyRefreshToken(K1, USER, 'abc123', exp));
  assert.strictEqual(got.userId, USER);
  assert.strictEqual(got.jti, 'abc123');
});

test('client_ids issued before key rotation still verify', () => {
  const c = F.makeCodec(F.parseKeyring(K1));
  const id = legacyClientId(K1, { redirect_uris: ['https://x.example/cb'], iat: Date.now() });
  assert.deepStrictEqual(c.verifyClientId(id).redirect_uris, ['https://x.example/cb']);
});

test('after upgrading the legacy format to a keyring, legacy tokens stay valid under kid 1', () => {
  const exp = Date.now() + DAY;
  const old = legacyAccessToken(K1, USER, exp);
  const c = F.makeCodec(ring('2', { 1: K1, 2: K2 }));
  assert.strictEqual(c.verifyMcpToken(old).userId, USER);
});

// ---------- Key version ----------

test('new tokens carry the active kid prefix', () => {
  const c = F.makeCodec(ring('2', { 1: K1, 2: K2 }));
  assert.match(c.signMcpToken(USER, DAY), /^2\./);
  assert.match(c.signRefreshToken(USER, 'j', DAY), /^2\./);
  assert.match(c.signClientId({ redirect_uris: [] }), /^2\.[^.]+\.[^.]+$/);
});

// ---------- Full rotation flow ----------

test('rotation: verification results at each add → activate → retire stage', () => {
  const before = F.makeCodec(ring('1', { 1: K1 }));
  const t1 = before.signMcpToken(USER, DAY);

  // add: the new key joins the ring but is not active. Signing still uses kid 1 and old tokens stay valid
  const added = F.makeCodec(ring('1', { 1: K1, 2: K2 }));
  assert.match(added.signMcpToken(USER, DAY), /^1\./);
  assert.ok(added.verifyMcpToken(t1));

  // activate: signing switches to kid 2, and both kinds of token are valid
  const active = F.makeCodec(ring('2', { 1: K1, 2: K2 }));
  const t2 = active.signMcpToken(USER, DAY);
  assert.ok(active.verifyMcpToken(t1));
  assert.ok(active.verifyMcpToken(t2));

  // Key point: an instance at the add stage can already verify tokens signed after activate.
  // This is why add and activate must be separate steps, with a wait for the cache to expire in between.
  assert.ok(added.verifyMcpToken(t2));
  // Counterexample: an old instance that never saw add cannot verify it. If the wait is skipped, it rejects new tokens
  assert.strictEqual(before.verifyMcpToken(t2), null);

  // retire: kid 1 is retired, and tokens it signed become invalid
  const retired = F.makeCodec(ring('2', { 2: K2 }));
  assert.strictEqual(retired.verifyMcpToken(t1), null);
  assert.ok(retired.verifyMcpToken(t2));
});

// ---------- Tampering ----------

test('changing the kid to another version does not bypass the signature', () => {
  const c = F.makeCodec(ring('2', { 1: K1, 2: K2 }));
  const t = c.signMcpToken(USER, DAY);
  assert.strictEqual(c.verifyMcpToken('1' + t.slice(1)), null);
});

test('an unknown kid is rejected', () => {
  const c = F.makeCodec(ring('2', { 1: K1, 2: K2 }));
  const t = c.signMcpToken(USER, DAY);
  assert.strictEqual(c.verifyMcpToken('9' + t.slice(1)), null);
});

test('subkey domain separation still holds with a keyring', () => {
  const c = F.makeCodec(ring('2', { 1: K1, 2: K2 }));
  assert.strictEqual(c.verifyRefreshToken(c.signMcpToken(USER, DAY)), null);
  assert.strictEqual(c.verifyMcpToken(c.signRefreshToken(USER, 'j', DAY)), null);
  assert.strictEqual(c.verifyState(c.signClientId({ a: 1 })), null);
  assert.strictEqual(c.verifyClientId(c.signState({ a: 1 }, DAY)), null);
});

test('an expired access token is rejected', () => {
  const c = F.makeCodec(ring('1', { 1: K1 }));
  assert.strictEqual(c.verifyMcpToken(c.signMcpToken(USER, -1000)), null);
});

test('a client_id older than a year or issued in the future is rejected', () => {
  const c = F.makeCodec(ring('1', { 1: K1 }));
  const now = Date.now();
  assert.strictEqual(c.verifyClientId(c.signClientId({}, now - 366 * DAY), now), null);
  assert.strictEqual(c.verifyClientId(c.signClientId({}, now + 5 * 60000), now), null);
  assert.ok(c.verifyClientId(c.signClientId({}, now), now));
});

test('garbage input returns null without throwing', () => {
  const c = F.makeCodec(ring('1', { 1: K1 }));
  for (const bad of [null, undefined, '', '.', '..', '...', '1.', 'not-base64!!', 'YWJj', '1.2.3.4']) {
    assert.strictEqual(c.verifyMcpToken(bad), null, `access ${bad}`);
    assert.strictEqual(c.verifyRefreshToken(bad), null, `refresh ${bad}`);
    assert.strictEqual(c.verifyClientId(bad), null, `client_id ${bad}`);
  }
});

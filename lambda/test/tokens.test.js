'use strict';
/**
 * Unit tests for refresh token signing and verification.
 *
 * Uses a fake SSM stub: tokens.js only touches SSM inside loadCodec, so intercepting
 * GetParameter is enough to run offline.
 * Detailed keyring and rotation tests are in token-format.test.js.
 */

const test = require('node:test');
const assert = require('node:assert');
const Module = require('node:module');

// Intercept the SSM client before require('../shared/tokens')
const origResolve = Module._resolveFilename;
const FAKE_ROOT = 'unit-test-root-secret-0123456789';
const origLoad = Module._load;
Module._load = function (request, parent, isMain) {
  if (request === '@aws-sdk/client-ssm') {
    return {
      SSMClient: class { async send() { return { Parameter: { Value: FAKE_ROOT } }; } },
      GetParameterCommand: class { constructor(a) { this.a = a; } },
    };
  }
  return origLoad.apply(this, arguments);
};

process.env.STATE_SECRET_PARAM = '/unit-test/state-secret';
const T = require('../shared/tokens');
Module._load = origLoad;
Module._resolveFilename = origResolve;

const USER = 'u_deadbeefdeadbeefdeadbeefdeadbeef';

test('refresh token round trip: userId and jti are recovered', async () => {
  const jti = T.newJti();
  const tok = await T.signRefreshToken(USER, jti);
  const got = await T.verifyRefreshToken(tok);
  assert.ok(got, 'should verify');
  assert.strictEqual(got.userId, USER);
  assert.strictEqual(got.jti, jti);
  assert.ok(got.expiresAt > Date.now());
});

test('jti differs every time, otherwise rotation is meaningless', () => {
  assert.notStrictEqual(T.newJti(), T.newJti());
});

test('a tampered signature must be rejected', async () => {
  const tok = await T.signRefreshToken(USER, T.newJti());
  const raw = Buffer.from(tok, 'base64url').toString('utf8');
  const bad = Buffer.from(raw.slice(0, -1) + 'X').toString('base64url');
  assert.strictEqual(await T.verifyRefreshToken(bad), null);
});

test('an expired token must be rejected', async () => {
  const tok = await T.signRefreshToken(USER, T.newJti(), -1000);
  assert.strictEqual(await T.verifyRefreshToken(tok), null);
});

test('an access token signature cannot be used as a refresh token (domain separation)', async () => {
  const access = await T.signMcpToken(USER);
  assert.strictEqual(await T.verifyRefreshToken(access), null);
});

test('a refresh token cannot be used as an access token either', async () => {
  const refresh = await T.signRefreshToken(USER, T.newJti());
  assert.strictEqual(await T.verifyMcpToken(refresh), null);
});

test('a userId containing colons is still split correctly', async () => {
  // The payload is userId:jti:exp, so it must be split from the right. If the userId shape ever changes, this test fails first.
  const weird = 'u_with:colon:inside';
  const jti = T.newJti();
  const got = await T.verifyRefreshToken(await T.signRefreshToken(weird, jti));
  assert.strictEqual(got.userId, weird);
  assert.strictEqual(got.jti, jti);
});

test('empty and garbage input return null without throwing', async () => {
  for (const bad of [null, undefined, '', 'not-base64!!', 'YWJj']) {
    assert.strictEqual(await T.verifyRefreshToken(bad), null, `input ${bad}`);
  }
});

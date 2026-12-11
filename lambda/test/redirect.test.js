'use strict';
/**
 * redirect_uri validation. Covers the issue found in security review: loopback hosts used to skip
 * the scheme check, so javascript://localhost/... and data://localhost/... were accepted.
 */
const test = require('node:test');
const assert = require('node:assert');
const Module = require('node:module');

// lambda/oauth/index.js loads AWS SDK clients at import time; stub them so the test runs offline.
const origLoad = Module._load;
Module._load = function (request, ...rest) {
  if (request === '@aws-sdk/client-ssm') {
    return { SSMClient: class { async send() { return { Parameter: { Value: 'k'.repeat(40) } }; } }, GetParameterCommand: class {} };
  }
  if (request === '@aws-sdk/client-dynamodb') {
    return { DynamoDBClient: class { async send() { return {}; } }, PutItemCommand: class {}, DeleteItemCommand: class {}, GetItemCommand: class {} };
  }
  return origLoad.call(this, request, ...rest);
};
process.env.STATE_SECRET_PARAM = '/unit-test/state-secret';
process.env.ALLOWED_REDIRECT_HOSTS = 'us-east-1.quicksight.aws.amazon.com,quicksight.aws.amazon.com';
process.env.AUTHORIZE_BASE = 'https://example.cloudfront.net';
const oauth = require('../oauth/index.js');
Module._load = origLoad;

const { redirectAllowed } = oauth._test;

test('allows http on loopback hosts (native clients, RFC 8252)', () => {
  for (const u of ['http://localhost:33418/callback', 'http://127.0.0.1:9/cb', 'http://[::1]:8080/cb']) {
    assert.strictEqual(redirectAllowed(u), true, u);
  }
});

test('allows https on allowlisted hosts only', () => {
  assert.strictEqual(redirectAllowed('https://us-east-1.quicksight.aws.amazon.com/sn/oauthcallback'), true);
  assert.strictEqual(redirectAllowed('https://quicksight.aws.amazon.com/cb'), true);
  assert.strictEqual(redirectAllowed('https://evil.example/cb'), false);
  assert.strictEqual(redirectAllowed('https://quicksight.aws.amazon.com.evil.example/cb'), false);
});

test('rejects javascript: and data: URIs on loopback hosts', () => {
  for (const u of [
    'javascript://localhost/%0aalert(document.domain)',
    'javascript://127.0.0.1/%0aalert(1)',
    'javascript://[::1]/%0aalert(1)',
    'data://localhost/text/html,<script>alert(1)</script>',
    'data://127.0.0.1/x',
  ]) {
    assert.strictEqual(redirectAllowed(u), false, u);
  }
});

test('rejects other schemes on loopback and allowlisted hosts', () => {
  for (const u of [
    'https://localhost/cb',                      // loopback is http only
    'ftp://localhost/cb',
    'file://localhost/etc/passwd',
    'vbscript://localhost/x',
    'http://quicksight.aws.amazon.com/cb',       // allowlisted host still needs https
    'javascript://quicksight.aws.amazon.com/%0aalert(1)',
  ]) {
    assert.strictEqual(redirectAllowed(u), false, u);
  }
});

test('rejects malformed and empty values', () => {
  for (const u of ['', 'not a url', 'localhost/cb', null, undefined]) {
    assert.strictEqual(redirectAllowed(u), false, String(u));
  }
});

test('/register rejects a javascript: redirect on a loopback host', async () => {
  const r = await oauth.handler({
    rawPath: '/register',
    requestContext: { http: { method: 'POST' } },
    body: JSON.stringify({ redirect_uris: ['javascript://localhost/%0aalert(1)'] }),
  });
  assert.strictEqual(r.statusCode, 400);
  assert.strictEqual(JSON.parse(r.body).error, 'invalid_redirect_uri');
});

test('/authorize rejects a data: redirect on a loopback host before starting a sign-in', async () => {
  const r = await oauth.handler({
    rawPath: '/authorize',
    requestContext: { http: { method: 'GET' } },
    queryStringParameters: {
      client_id: 'x', redirect_uri: 'data://127.0.0.1/x', code_challenge: 'c', code_challenge_method: 'S256',
    },
  });
  assert.strictEqual(r.statusCode, 400);
  assert.strictEqual(JSON.parse(r.body).error, 'invalid_redirect_uri');
});

test('sign-in page: inline script parses and keeps the http(s) redirect guard', () => {
  const vm = require('node:vm');
  const html = oauth._test.scanPage('f'.repeat(32), 'https://work.weixin.qq.com/x', 'iVBORw0KGgo=', 'NONCE');
  const m = /<script nonce="NONCE">([\s\S]*?)<\/script>/.exec(html);
  assert.ok(m, 'script tag with nonce');
  assert.doesNotThrow(() => new vm.Script(m[1]), 'inline script must be valid JavaScript');
  assert.match(m[1], /\/\^https\?:\[\/\]\[\/\]\/i\.test\(d\.redirect\)/);
  assert.match(html, /<style nonce="NONCE">/);
});

test('sign-in page: fallback link only accepts an https WeCom URL', () => {
  const html = oauth._test.scanPage('f'.repeat(32), 'javascript:alert(1)', null, 'N');
  assert.ok(!html.includes('javascript:alert(1)'));
  assert.match(html, /href="#"/);
});

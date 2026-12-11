'use strict';
/**
 * Authorization flow tests. A fake CLI stub script simulates three branches, so no real wecom-cli
 * and no network are needed.
 *
 * Covers the 5 early defect fixes listed in lib/auth.js:
 *   1. startAuth is idempotent   2. lookup by userId   3. push-based persistence
 *   4. 893202 means expired      5. failure reasons parsed with extractCliError
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const os = require('os');

// Must be set before require('../lib/auth'): cli.js reads WECOM_CLI_BIN at load time
const STUB_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'wcstub-'));
const STUB = path.join(STUB_DIR, 'fake-wecom-cli');
process.env.WECOM_CLI_BIN = STUB;

const LINK = 'https://work.weixin.qq.com/ai/qc/gen?source=wecom_cli_external&scode=TESTSCODE';

/** mode=ok writes the credential and exits 0; mode=qrtimeout prints the 893202 JSON and exits 1 */
function writeStub(mode) {
  fs.writeFileSync(STUB, `#!/bin/sh
# Identity probe branch: before persisting, auth.js calls contact users search once to read the real-person identity.
# The real CLI puts the identity into extra_identity_context; this fakes it in the same format.
if [ "$1" = "contact" ]; then
  cat <<'IDJSON'
{
  "users": [],
  "extra_identity_context": "当前机器人身份：\\n  名字： 桩机器人\\n  ID： aibSTUB000\\n授权真人用户身份：\\n  名字： 桩用户\\n  ID： wo_STUB000\\n"
}
IDJSON
  exit 0
fi
echo "2026-08-27T00:00:00Z  INFO proc:cli.run: execute start"
echo "请打开二维码链接扫码: "
echo "${LINK}"
echo "2026-08-27T00:00:00Z DEBUG proc:cli.run: qr session created"
# The real CLI writes a PNG to cwd per --output-qrcode; the stub writes one too, otherwise readQrPng waits 2.4s for nothing.
# It must be >100 bytes: readQrPng has a length>100 threshold to avoid reading a half-written file.
# The real CLI refuses to write anywhere under its own config directory (PermissionError 893006).
case "$PWD/" in "$WECOM_CLI_CONFIG_DIR"/*)
  echo '{"error":{"type":"PermissionError","code":893006,"message":"path deny list"}}'; exit 1 ;;
esac
printf 'PNGFAKE0' > qr.png
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do printf '0123456789' >> qr.png; done
sleep 1
if [ "${mode}" = "ok" ]; then
  printf 'FAKECRED' > "$WECOM_CLI_CONFIG_DIR/credentials.enc"
  printf 'FAKEKEY'  > "$WECOM_CLI_CONFIG_DIR/.encryption_key"
  echo "credentials saved"
  exit 0
fi
cat <<'JSON'
{
  "error": {
    "type": "ValidationError",
    "code": 893202,
    "message": "QrTimeout: 扫码超时（5 分钟），请重试 [code=893202]"
  }
}
JSON
exit 1
`, { mode: 0o755 });
}

writeStub('ok');
const auth = require('../lib/auth');
const { extractCliError } = require('../lib/cli');

test('extractCliError extracts the error from output mixed with log lines', () => {
  const noisy = [
    '2026-08-27T09:00:00+08:00  INFO proc:cli.run: execute start',
    '2026-08-27T09:00:00+08:00 DEBUG proc:cli.run: connecting to 1.2.3.4:443',
    '{',
    '  "error": {',
    '    "type": "ValidationError",',
    '    "code": 893202,',
    '    "message": "QrTimeout: 扫码超时（5 分钟），请重试 [code=893202]"',
    '  }',
    '}',
  ].join('\n');
  const e = extractCliError(noisy);
  assert.strictEqual(e.code, 893202);
  assert.strictEqual(e.type, 'ValidationError');
  assert.match(e.message, /扫码超时/);
});

test('extractCliError fallback: extracts the code even when only [code=N] is present', () => {
  const e = extractCliError('some log\n"message": "boom [code=850016]"\n');
  assert.strictEqual(e.code, 850016);
});

test('push-based persistence: written as soon as the CLI exits successfully, no polling needed', async () => {
  writeStub('ok');
  const saved = [];
  auth.configure({ onAuthorized: async (uid, blob, who) => { saved.push({ uid, blob, who }); } });

  const r = await auth.startAuth('u-push');
  assert.strictEqual(r.status, 'pending');
  assert.strictEqual(r.authorizeUrl, LINK);
  // The QR code must be returned with the pending view so the page can show it in place without opening a new tab
  assert.ok(r.qrPngBase64, 'pending view should include qrPngBase64');
  assert.strictEqual(Buffer.from(r.qrPngBase64, 'base64').toString().slice(0, 8), 'PNGFAKE0');

  // Do not call getStatus at all; wait for the CLI to exit on its own
  await auth.sessions.get(r.sessionId).settled;

  assert.strictEqual(saved.length, 1, 'credential should be persisted without anyone polling');
  assert.strictEqual(saved[0].uid, 'u-push');
  assert.strictEqual(Buffer.from(saved[0].blob.credentials_enc, 'base64').toString(), 'FAKECRED');
  assert.strictEqual(Buffer.from(saved[0].blob.encryption_key, 'base64').toString(), 'FAKEKEY');

  // The real-person identity must be read **before** the session directory is cleaned up and passed
  // to the persistence callback. The Lambda side relies on it to deduplicate so that one person
  // occupies only one credential slot
  assert.ok(saved[0].who, 'third argument of onAuthorized should carry the real-person identity');
  assert.strictEqual(saved[0].who.userId, 'wo_STUB000');
  assert.strictEqual(saved[0].who.userName, '桩用户');
  assert.strictEqual(saved[0].who.botId, 'aibSTUB000');

  const st = await auth.getStatus(r.sessionId);
  assert.strictEqual(st.status, 'authorized');
  assert.strictEqual(st.wecomIdentity.userId, 'wo_STUB000', 'authorized view should include the identity');
});

test('startAuth is idempotent: repeated calls by the same user return the same session', async () => {
  writeStub('ok');
  auth.configure({ onAuthorized: async () => {} });
  const a = await auth.startAuth('u-idem');
  const b = await auth.startAuth('u-idem');
  assert.strictEqual(b.sessionId, a.sessionId);
  assert.strictEqual(b.reused, true);
  assert.strictEqual(b.authorizeUrl, a.authorizeUrl);
  await auth.sessions.get(a.sessionId).settled;
});

test('lookup by userId: status is available even if the sessionId is lost', async () => {
  writeStub('ok');
  auth.configure({ onAuthorized: async () => {} });
  const r = await auth.startAuth('u-lookup');
  const pending = await auth.getStatusByUser('u-lookup');
  assert.strictEqual(pending.status, 'pending');
  assert.strictEqual(pending.sessionId, r.sessionId);

  await auth.sessions.get(r.sessionId).settled;
  const done = await auth.getStatusByUser('u-lookup');
  assert.strictEqual(done.status, 'authorized', 'terminal state should also be found by userId');
});

test('893202 is treated as expired, and reason is parsed structured info, not JSON fragments', async () => {
  writeStub('qrtimeout');
  auth.configure({ onAuthorized: async () => { throw new Error('should not be called'); } });
  const r = await auth.startAuth('u-expire');
  await auth.sessions.get(r.sessionId).settled;

  const st = await auth.getStatus(r.sessionId);
  assert.strictEqual(st.status, 'expired');
  assert.match(st.reason, /ValidationError\(893202\)/);
  assert.match(st.reason, /扫码超时/);
  assert.ok(!st.reason.includes('|  } | }'), 'reason should not be glued-together JSON fragments');
});

test('persistence failure → marked failed, not authorized (the user must not think it succeeded)', async () => {
  writeStub('ok');
  auth.configure({ onAuthorized: async () => { throw new Error('secrets manager down'); } });
  const r = await auth.startAuth('u-fail');
  await auth.sessions.get(r.sessionId).settled;
  const st = await auth.getStatus(r.sessionId);
  assert.strictEqual(st.status, 'failed');
  assert.match(st.reason, /writeback_failed/);
});

test('temporary directory is cleaned up after the terminal state', async () => {
  writeStub('ok');
  auth.configure({ onAuthorized: async () => {} });
  const r = await auth.startAuth('u-clean');
  const dir = auth.sessions.get(r.sessionId).dir;
  await auth.sessions.get(r.sessionId).settled;
  assert.strictEqual(fs.existsSync(dir), false);
});

test('shutdown clears all sessions', async () => {
  writeStub('ok');
  auth.configure({ onAuthorized: async () => {} });
  await auth.startAuth('u-sd');
  await auth.shutdown();
  assert.strictEqual(auth.sessions.size, 0);
  assert.strictEqual(auth.byUser.size, 0);
});

test.after(() => fs.rmSync(STUB_DIR, { recursive: true, force: true }));

test('QR PNG is written outside the CLI config directory (real CLI rejects it there, 893006)', async () => {
  writeStub('ok');
  auth.configure({ onAuthorized: async () => {} });
  const r = await auth.startAuth('u-qr-dir');
  const sess = auth.sessions.get(r.sessionId);
  assert.ok(r.qrPngBase64, 'QR PNG should be available');
  assert.notStrictEqual(sess.workDir, sess.configDir);
  assert.ok(!sess.workDir.startsWith(sess.configDir + '/'));
  await sess.settled;
});

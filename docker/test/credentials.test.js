'use strict';
/**
 * Verifies credential materialization and the mtime-based write-back decision, the part most likely
 * to go wrong.
 *
 * Observed behavior: read-only calls do not touch credentials.enc (md5 and nanosecond mtime both
 * unchanged), so mtime is a reliable signal of whether the CLI refreshed the token.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs/promises');
const path = require('path');
const os = require('os');

process.env.WECOM_TMP_ROOT = path.join(os.tmpdir(), 'wc-test-' + process.pid);
const {
  materialize, collectIfChanged, cleanup, userDir, withUserLock, withCredentials,
} = require('../lib/credentials');

// Real byte sizes: measured to be the same on macOS and inside a linux container
const BLOB = {
  credentials_enc: Buffer.alloc(215, 7).toString('base64'),
  encryption_key: Buffer.alloc(44, 9).toString('base64'),
};

test('materializes 0600 files and a 0700 directory', async () => {
  const { dir } = await materialize('user-a', BLOB);
  const dst = await fs.stat(path.join(dir, 'credentials.enc'));
  const dst2 = await fs.stat(path.join(dir, '.encryption_key'));
  const dstDir = await fs.stat(dir);
  assert.strictEqual(dst.size, 215);
  assert.strictEqual(dst2.size, 44);
  assert.strictEqual(dst.mode & 0o777, 0o600);
  assert.strictEqual(dst2.mode & 0o777, 0o600);
  assert.strictEqual(dstDir.mode & 0o777, 0o700);
  await cleanup(dir);
});

test('userId is not used in the path (prevents path traversal)', () => {
  const d = userDir('../../etc/passwd');
  assert.ok(!d.includes('..'), `directory name should not contain ..: ${d}`);
  assert.match(path.basename(d), /^[0-9a-f]{16}$/);
});

test('different userIds get different directories (prerequisite for isolation)', () => {
  assert.notStrictEqual(userDir('u1'), userDir('u2'));
});

test('file unchanged → no write-back', async () => {
  const { dir, mtimeNs } = await materialize('user-b', BLOB);
  assert.strictEqual(await collectIfChanged(dir, mtimeNs), null);
  await cleanup(dir);
});

test('CLI rewrites the credential → change detected and new blob collected', async () => {
  const { dir, mtimeNs } = await materialize('user-c', BLOB);
  // Simulate the CLI rewriting after a token refresh (content and mtime both change)
  await new Promise((r) => setTimeout(r, 20));
  await fs.writeFile(path.join(dir, 'credentials.enc'), Buffer.alloc(215, 42), { mode: 0o600 });
  const got = await collectIfChanged(dir, mtimeNs);
  assert.ok(got, 'change should be detected');
  assert.strictEqual(Buffer.from(got.credentials_enc, 'base64')[0], 42);
  assert.strictEqual(Buffer.from(got.encryption_key, 'base64').length, 44);
  await cleanup(dir);
});

test('credential file gone → returns null and lets the caller decide', async () => {
  const { dir, mtimeNs } = await materialize('user-d', BLOB);
  await fs.rm(path.join(dir, 'credentials.enc'));
  assert.strictEqual(await collectIfChanged(dir, mtimeNs), null);
  await cleanup(dir);
});

test('concurrent calls for the same user are serialized', async () => {
  const order = [];
  const mk = (tag, ms) => () => new Promise((r) => setTimeout(() => { order.push(tag); r(tag); }, ms));
  // The first one is slow and the second is fast; without serialization, fast would finish first
  const p1 = withUserLock('same-user', mk('slow', 60));
  const p2 = withUserLock('same-user', mk('fast', 5));
  await Promise.all([p1, p2]);
  assert.deepStrictEqual(order, ['slow', 'fast']);
});

test('unauthorized user → throws wecom_not_authorized for the caller to turn into 403', async () => {
  const deps = { loadBlob: async () => null, saveBlob: async () => {} };
  await assert.rejects(
    withCredentials(deps, 'nobody', async () => 'unreachable'),
    (e) => e.code === 'wecom_not_authorized',
  );
});

test('a refreshed credential is written back even if the call throws (the token must not be lost)', async () => {
  let saved = null;
  const deps = {
    loadBlob: async () => BLOB,
    saveBlob: async (_u, b) => { saved = b; },
  };
  await assert.rejects(withCredentials(deps, 'user-e', async (dir) => {
    await new Promise((r) => setTimeout(r, 20));
    await fs.writeFile(path.join(dir, 'credentials.enc'), Buffer.alloc(215, 99), { mode: 0o600 });
    throw new Error('business call failed');
  }), /business call failed/);
  assert.ok(saved, 'the business call failed but the credential was refreshed, so it must be written back');
  assert.strictEqual(Buffer.from(saved.credentials_enc, 'base64')[0], 99);
});

test('temporary directory is cleaned up after the call', async () => {
  const deps = { loadBlob: async () => BLOB, saveBlob: async () => {} };
  let seen;
  await withCredentials(deps, 'user-f', async (dir) => { seen = dir; return 1; });
  await assert.rejects(fs.stat(seen), { code: 'ENOENT' });
});

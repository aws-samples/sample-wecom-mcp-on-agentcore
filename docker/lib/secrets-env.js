'use strict';
/**
 * Environment variable credential provider. **For local / CI end-to-end verification only. Do not enable in production.**
 *
 * Production must use secrets-aws.js: credentials encrypted in Secrets Manager, a dedicated KMS key,
 * isolation per user. This provider puts a single user's blob in an environment variable, purely to
 * verify on a machine without AWS credentials that the "materialize → call → decide write-back by
 * mtime" chain actually works.
 *
 *   WECOM_TEST_USER_ID    the userId to match
 *   WECOM_TEST_BLOB       JSON: {"credentials_enc":"<b64>","encryption_key":"<b64>"}
 *   WECOM_TEST_BLOB_FILE  same as above but read from a file (takes precedence), so the credential
 *                         does not appear in the process environment or on the command line
 *   WECOM_TEST_BLOB_OUT   optional: on write-back, write the new blob to this file path so refreshes can be observed
 */

const fs = require('fs');

const USER = process.env.WECOM_TEST_USER_ID || 'test-user';
let cached = null;

function parse() {
  if (cached !== null) return cached;
  let raw = null;
  const file = process.env.WECOM_TEST_BLOB_FILE;
  if (file) {
    try { raw = fs.readFileSync(file, 'utf8'); } catch { raw = null; }
  }
  if (!raw) raw = process.env.WECOM_TEST_BLOB;
  if (!raw) { cached = false; return cached; }
  try {
    const b = JSON.parse(raw);
    cached = (b.credentials_enc && b.encryption_key) ? b : false;
  } catch {
    cached = false;
  }
  return cached;
}

async function loadBlob(userId) {
  if (userId !== USER) return null;
  return parse() || null;
}

async function saveBlob(userId, blob) {
  cached = blob;                          // let later calls see the refreshed credential
  const out = process.env.WECOM_TEST_BLOB_OUT;
  if (out) {
    fs.writeFileSync(out, JSON.stringify({ userId, ...blob, saved_at: new Date().toISOString() }));
  }
  console.log(JSON.stringify({ level: 'INFO', event: 'blob_written_back', userId, provider: 'env' }));
  return true;
}

async function revoke() { cached = false; return true; }

module.exports = { loadBlob, saveBlob, revoke };

'use strict';
/**
 * Per-user credential materialization / write-back.
 *
 * wecom-cli has no environment variable that carries a token. It only has WECOM_CLI_CONFIG_DIR,
 * and the credential is two files in that directory:
 *
 *   .encryption_key   44 bytes   0600   (when no keyring is available the CLI falls back to a plain file; verified)
 *   credentials.enc  215 bytes   0600
 *   cache/                              (created by the CLI, disposable)
 *
 * So isolation is done per user CONFIG_DIR rather than per process environment:
 *   blob in Secrets Manager → tmpfs directory → execFile → decide write-back by mtime → cleanup
 *
 * Observed behavior:
 *   - auth show --status in three different CONFIG_DIRs do not affect each other; a real credential
 *     does not leak into other directories.
 *   - Read-only calls do not touch credentials.enc (md5 and nanosecond mtime both unchanged), so
 *     mtime is a reliable write-back signal.
 */

const fs = require('fs/promises');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const TMP_ROOT = process.env.WECOM_TMP_ROOT || path.join(os.tmpdir(), 'wc');
const CRED_FILE = 'credentials.enc';
const KEY_FILE = '.encryption_key';

/**
 * Concurrent calls for the same user must be serialized.
 *
 * The CLI has in-process single-flight (log literal "token already refreshed by a concurrent request,
 * reusing it"), but it does not work across processes. When two concurrent requests share the same
 * CONFIG_DIR, both may trigger a token refresh and each rewrite credentials.enc. The last writer wins
 * and the earlier refresh is lost.
 *
 * Note: this only solves races within a single container. AgentCore scales out to multiple
 * instances, so across instances the Secrets Manager write-back still needs a conditional write
 * (version CAS). The WeCom access_token is an enterprise-wide shared credential, so a race affects
 * every user, which is why this layer cannot be skipped.
 */
const userChains = new Map();

function withUserLock(userId, fn) {
  const prev = userChains.get(userId) || Promise.resolve();
  const next = prev.then(fn, fn);          // let the next one run even if the previous one failed
  // the chain tail cleans itself up so the Map does not grow without bound
  userChains.set(userId, next.then(() => {}, () => {}).finally(() => {
    if (userChains.get(userId) === next) userChains.delete(userId);
  }));
  return next;
}

function userDir(userId) {
  // do not use userId directly as a path, to prevent path traversal
  const h = crypto.createHash('sha256').update(userId).digest('hex').slice(0, 16);
  return path.join(TMP_ROOT, h);
}

/**
 * Expands a blob into a CONFIG_DIR.
 * The blob looks like { credentials_enc: <base64>, encryption_key: <base64> }
 */
async function materialize(userId, blob) {
  const dir = userDir(userId);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  await fs.chmod(dir, 0o700);            // mkdir's mode is affected by umask, so tighten it explicitly
  await Promise.all([
    fs.writeFile(path.join(dir, CRED_FILE), Buffer.from(blob.credentials_enc, 'base64'), { mode: 0o600 }),
    fs.writeFile(path.join(dir, KEY_FILE), Buffer.from(blob.encryption_key, 'base64'), { mode: 0o600 }),
  ]);
  // ⚠️ mtimeNs only exists on BigIntStats. The Stats returned by a plain fs.stat() has no such field.
  // Omitting { bigint: true } makes both sides undefined, so the comparison always says "unchanged"
  // and write-back never fires: every call starts from the old blob, refreshes are triggered again
  // and again, and every refresh result is lost. This fails silently and must be guarded against.
  const st = await fs.stat(path.join(dir, CRED_FILE), { bigint: true });
  return { dir, mtimeNs: st.mtimeNs };   // nanosecond precision: the CLI was observed to write timestamps to the nanosecond
}

/** After a call, determines whether the CLI refreshed the token; write-back is needed only if it changed */
async function collectIfChanged(dir, mtimeNs) {
  let st;
  try {
    st = await fs.stat(path.join(dir, CRED_FILE), { bigint: true });
  } catch {
    return null;                          // the file is gone (authorization revoked, etc.); let the caller decide
  }
  // Fallback: if mtimeNs is unavailable (should not happen), treat it as changed rather than silently losing the token
  if (typeof mtimeNs !== 'bigint' || typeof st.mtimeNs !== 'bigint') {
    console.error(JSON.stringify({ level: 'WARN', event: 'mtime_ns_unavailable', dir }));
  } else if (st.mtimeNs === mtimeNs) {
    return null;
  }
  const [cred, key] = await Promise.all([
    fs.readFile(path.join(dir, CRED_FILE)),
    fs.readFile(path.join(dir, KEY_FILE)),
  ]);
  return {
    credentials_enc: cred.toString('base64'),
    encryption_key: key.toString('base64'),
  };
}

async function cleanup(dir) {
  await fs.rm(dir, { recursive: true, force: true });
}

/**
 * Main entry point: prepares the credential directory for one (or a group of) CLI calls, then
 * writes back if needed and cleans up.
 *
 * @param {object}   deps            { loadBlob(userId), saveBlob(userId, blob) }, injected by the Secrets Manager layer
 * @param {string}   userId
 * @param {function} fn              (configDir) => Promise<any>
 */
async function withCredentials(deps, userId, fn) {
  return withUserLock(userId, async () => {
    const blob = await deps.loadBlob(userId);
    if (!blob) {
      const e = new Error('wecom_not_authorized');
      e.code = 'wecom_not_authorized';    // the caller uses this to return 403 + authorize_url
      throw e;
    }
    const { dir, mtimeNs } = await materialize(userId, blob);
    try {
      return await fn(dir);
    } finally {
      // Write-back happens in finally: a failed call may still have refreshed the token, and losing it would force the user to re-authorize
      try {
        const updated = await collectIfChanged(dir, mtimeNs);
        if (updated) await deps.saveBlob(userId, updated);
      } catch (err) {
        // A write-back failure must not be silent, so it is logged as CRITICAL
        console.error(JSON.stringify({
          level: 'CRITICAL', event: 'credential_writeback_failed',
          userId, error: String(err && err.message || err),
        }));
      }
      await cleanup(dir).catch(() => {});
    }
  });
}

module.exports = { withCredentials, withUserLock, userDir, materialize, collectIfChanged, cleanup };

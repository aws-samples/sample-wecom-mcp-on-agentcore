'use strict';
/**
 * QR-code sign-in sessions.
 *
 * Why this lives in the container and not in Lambda: `auth init` is a **blocking QR-scan poll**,
 * and the CLI process must stay alive while the user scans. The CLI's internal polling timeout is
 * hard-coded to 300 seconds (log: {"message":"polling qr scan status","timeout_secs":300}),
 * while API Gateway is capped at 29s and Lambda at 120s, which is not enough. AgentCore Runtime is a
 * long-lived container with a configurable idleRuntimeSessionTimeout, so it is the only suitable place.
 *
 * Observed behavior:
 *   - The authorization link is printed directly to stdout:
 *     https://work.weixin.qq.com/ai/qc/gen?source=wecom_cli_external&scode=…
 *     --output-qrcode is not needed to get the link (and that flag only accepts a path relative to the current directory).
 *   - The credential is written to CONFIG_DIR only after authorization succeeds, and **during
 *     authorization the user chooses between creating a new bot and binding an existing one**
 *     (early on the platform could only create new bots; the same person authorizing three times got
 *     three bot_ids. Binding an existing bot is now possible).
 *     Combined with "write access is granted only by bot ownership", a user who chooses a new bot
 *     loses write access to objects created earlier. The choice is in the user's hands and cannot be
 *     enforced from code, so the credential must still be stored reliably. We cannot rely on
 *     "if it is lost, the user scans again".
 *   - The QR-code timeout error code is 893202 (QrTimeout). The CLI times out and exits on its own first.
 *
 * Early defects fixed in this file:
 *   1. startAuth is idempotent: if the user already has a pending session, the existing session is
 *      returned instead of starting another process and issuing a new code.
 *   2. Status can be queried by userId: a lost sessionId no longer leaves the credential stranded.
 *   3. Persistence is **push-based**: the credential is persisted as soon as the CLI exits
 *      successfully, without relying on anyone polling.
 *   4. Expiry is detected by 893202, not by wall-clock time.
 *   5. Failure reasons are parsed with extractCliError, instead of gluing the last three stdout lines
 *      into JSON fragments.
 */

const { spawn } = require('child_process');
const fs = require('fs/promises');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const { CLI, extractCliError, ANSI_RE, invokeMethod } = require('./cli');

const POLL_TIMEOUT_MS = 300 * 1000;       // matches the CLI's internal timeout_secs=300; do not increase
const GRACE_MS = 20 * 1000;               // wall-clock fallback (the normal path is decided by 893202)
const TERMINAL_RETAIN_MS = 120 * 1000;    // how long terminal states are kept, so late polls still get the real result
const URL_WAIT_MS = 20 * 1000;
const QR_TIMEOUT_CODE = 893202;           // observed: QrTimeout, QR-code scan timed out (5 minutes)
const QR_FILE = 'qr.png';                 // --output-qrcode only accepts a path relative to the current directory

// Keyword for the identity probe: deliberately a string that matches nobody.
// The identity is attached to the response envelope (extra_identity_context) regardless of the
// number of hits, so it comes back even with zero results, and the payload is only a few dozen bytes
// (56 bytes measured). Do not change it to a word that matches, or it will pull a large chunk of the
// contact directory for nothing.
const IDENTITY_PROBE_KEYWORD = '__wecom_mcp_identity_probe__';

const URL_RE = /https:\/\/work\.weixin\.qq\.com\/ai\/qc\/gen\?\S+/;

/** sessionId → session */
const sessions = new Map();
/** userId → sessionId (only indexes sessions that have not reached a terminal state) */
const byUser = new Map();

/**
 * Credential persistence callback, injected by server.js.
 * This is the key to push-based persistence: the credential is persisted the moment the CLI exits
 * successfully, instead of waiting for /auth/status to be called.
 * The early design was purely pull-based, which led to "the user scanned the QR code and saw
 * authorization succeed, but the credential was never stored".
 */
let onAuthorized = async () => {
  throw new Error('auth.configure({ onAuthorized }) was not called');
};

function configure(opts) {
  if (typeof opts.onAuthorized === 'function') onAuthorized = opts.onAuthorized;
}

function newSessionId() {
  return crypto.randomBytes(16).toString('hex');
}

function isPending(s) {
  return s && (s.state === 'starting' || s.state === 'pending');
}

function publicView(s, sessionId) {
  if (isPending(s)) {
    return {
      status: 'pending',
      sessionId,
      authorizeUrl: s.url,
      qrPngBase64: s.qrPng || null,      // embedded in the page; if missing, the caller falls back to showing only the link
      expiresAt: s.startedAt + POLL_TIMEOUT_MS,
    };
  }
  if (s.state === 'authorized') {
    return {
      status: 'authorized',
      sessionId,
      userId: s.userId,
      // Real-person identity: the Lambda side uses it to deduplicate so that one person occupies only one credential slot
      wecomIdentity: s.identity || null,
    };
  }
  if (s.state === 'expired') return { status: 'expired', sessionId, reason: s.reason };
  return { status: 'failed', sessionId, reason: s.reason };
}

/**
 * Reads the stable WeCom identity of the real person who scanned the QR code.
 *
 * Why a business call is required:
 *   - `auth show` only returns `Bot ID`, and bot_id is **not guaranteed to be stable**: during
 *     authorization the user can choose to create a new bot, which yields a different value. It
 *     cannot be used as a stable key for the person.
 *   - The real-person identity only appears in extra_identity_context of business responses
 *     (cli.js parses it into a structured identity).
 *
 * The probe uses a keyword that **returns no results**: the identity is attached to the response
 * envelope regardless of the number of hits, so it comes back even with zero results, and the payload
 * is only a few dozen bytes (56 bytes measured).
 *
 * This must be called **before** s.dir is cleaned up, because the credential is still in that directory.
 * Failure does not block authorization: without the identity we only lose deduplication, and the
 * credential itself is already stored.
 */
async function readIdentity(dir) {
  try {
    const r = await invokeMethod('contact.users.search',
      { keyword: IDENTITY_PROBE_KEYWORD }, { configDir: dir });
    const id = r && r.identity;
    if (id && id.authorized_user_id) {
      return {
        userId: id.authorized_user_id,
        userName: id.authorized_user_name || null,
        botId: id.bot_id || null,
      };
    }
    log('WARN', 'identity_probe_empty', { ok: r && r.ok });
  } catch (e) {
    log('WARN', 'identity_probe_failed', { error: String(e && e.message || e) });
  }
  return null;
}

/**
 * Starts authorization. If the user already has a pending session, **the existing session is
 * returned** and no new process is started.
 */
async function startAuth(userId) {
  const existingId = byUser.get(userId);
  const existing = existingId && sessions.get(existingId);
  if (isPending(existing) && Date.now() - existing.startedAt < POLL_TIMEOUT_MS) {
    return { ...publicView(existing, existingId), reused: true };
  }

  // Session root with three subdirectories. The CLI refuses to write anywhere under its own
  // config directory (PermissionError 893006, "path deny list"), so the QR PNG must be written to a
  // separate working directory; logs get their own directory too.
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'wcauth-'));
  await fs.chmod(dir, 0o700);
  const configDir = path.join(dir, 'config');
  const workDir = path.join(dir, 'work');
  const logDir = path.join(dir, 'logs');
  for (const d of [configDir, workDir, logDir]) await fs.mkdir(d, { recursive: true, mode: 0o700 });

  const child = spawn(CLI, [
    'auth', 'init', '--noninteractive', '--no-browser',
    // Export a PNG so the page can embed it. **This flag only accepts a path relative to the current
    // directory**, so cwd is the session's work directory (not the config directory).
    // Why embed it: an early version only provided a link (target="_blank"). After clicking through to
    // the WeCom authorization page, users kept watching **that new tab**, while the page that changes
    // is the original tab. The result was that the scan succeeded but users thought it failed, and
    // polling had already consumed the one-time token. Anyone would use it that way, so this was a
    // design error, not a user error.
    '--output-qrcode', QR_FILE,
  ], {
    cwd: workDir,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      PATH: process.env.PATH,
      HOME: process.env.HOME,
      LANG: process.env.LANG || 'C.UTF-8',
      WECOM_CLI_CONFIG_DIR: configDir,
      WECOM_CLI_LOG_DIR: logDir,
      WECOM_CLI_LOG_LEVEL: 'debug',
    },
  });

  const sessionId = newSessionId();
  const s = {
    userId, child, dir, configDir, workDir, url: null,
    startedAt: Date.now(), state: 'starting',
    out: '', exitCode: null, reason: null, terminalAt: null,
  };
  sessions.set(sessionId, s);
  byUser.set(userId, sessionId);

  child.stdout.on('data', (b) => { s.out += b.toString(); });
  child.stderr.on('data', (b) => { s.out += b.toString(); });

  // Key point: settled persists the credential immediately on exit; getStatus only reads the result
  s.settled = new Promise((resolve) => {
    child.on('exit', async (code) => {
      s.exitCode = code;
      try {
        if (code === 0) {
          const blob = await readBlob(s.configDir);
          if (!blob) {
            s.state = 'failed';
            s.reason = 'credentials_missing_after_success';
          } else {
            // Read the identity before the directory is cleaned up; failing to get it does not block persistence
            const who = await readIdentity(s.configDir);
            s.identity = who;
            await onAuthorized(s.userId, blob, who);      // ← push-based persistence
            s.state = 'authorized';
            log('INFO', 'auth_completed', {
              userId: s.userId, sessionId,
              wecomUserId: who && who.userId, botId: who && who.botId,
            });
          }
        } else {
          const e = extractCliError(s.out);
          s.reason = e ? `${e.type}(${e.code}): ${e.message}` : tail(s.out);
          s.state = (e && e.code === QR_TIMEOUT_CODE) ? 'expired' : 'failed';
          log('INFO', 'auth_' + s.state, { userId: s.userId, sessionId, code: e && e.code });
        }
      } catch (err) {
        s.state = 'failed';
        s.reason = 'writeback_failed: ' + String(err && err.message || err);
        // A persistence failure must raise an explicit alert: the credential was produced but not
        // stored, and the user will believe authorization succeeded
        log('CRITICAL', 'auth_writeback_failed', { userId: s.userId, sessionId, error: s.reason });
      } finally {
        s.terminalAt = Date.now();
        if (byUser.get(s.userId) === sessionId) byUser.delete(s.userId);
        s.out = '';                                  // leave no log residue
        await fs.rm(s.dir, { recursive: true, force: true }).catch(() => {});
        resolve();
      }
    });
  });

  const url = await waitForUrl(s);
  if (!url) {
    await abort(sessionId);
    throw new Error('auth_start_failed: could not obtain the authorization link within 20s');
  }
  s.url = url;
  s.qrPng = await readQrPng(workDir);        // if unavailable, fall back to only the link; do not block the flow
  if (s.state === 'starting') s.state = 'pending';
  return publicView(s, sessionId);
}

/**
 * Reads the QR-code PNG and converts it to base64. The order in which the CLI writes the file and
 * prints the link is not guaranteed, so poll briefly a few times.
 */
async function readQrPng(dir) {
  const p = path.join(dir, QR_FILE);
  for (let i = 0; i < 12; i += 1) {
    try {
      const b = await fs.readFile(p);
      if (b.length > 100) return b.toString('base64');
    } catch { /* not written yet */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  log('WARN', 'qr_png_unavailable', { dir });
  return null;
}

function waitForUrl(s) {
  return new Promise((resolve) => {
    const deadline = Date.now() + URL_WAIT_MS;
    const tick = () => {
      const m = URL_RE.exec(s.out.replace(ANSI_RE, ''));
      if (m) return resolve(m[0]);
      if (s.exitCode !== null || Date.now() > deadline) return resolve(null);
      setTimeout(tick, 150);
    };
    tick();
  });
}

/** Queries status. The credential was already persisted on exit; this only reports status and no longer returns the blob. */
async function getStatus(sessionId) {
  gc();
  const s = sessions.get(sessionId);
  if (!s) return { status: 'unknown' };
  // Wall-clock fallback: the CLI should have exited but did not (it is stuck), so shut it down
  if (isPending(s) && Date.now() - s.startedAt > POLL_TIMEOUT_MS + GRACE_MS) {
    await abort(sessionId);
    return { status: 'expired', reason: 'wall_clock_timeout' };
  }
  return publicView(s, sessionId);
}

/** Queries by userId, so a lost sessionId does not leave the credential stranded. */
async function getStatusByUser(userId) {
  const sid = byUser.get(userId);
  if (sid) return getStatus(sid);
  // Terminal sessions have been removed from byUser, so search the ones still within the retention period
  gc();
  for (const [id, s] of sessions) {
    if (s.userId === userId) return publicView(s, id);
  }
  return { status: 'unknown' };
}

async function readBlob(dir) {
  try {
    const [cred, key] = await Promise.all([
      fs.readFile(path.join(dir, 'credentials.enc')),
      fs.readFile(path.join(dir, '.encryption_key')),
    ]);
    return {
      credentials_enc: cred.toString('base64'),
      encryption_key: key.toString('base64'),
    };
  } catch {
    return null;
  }
}

function tail(text) {
  return (text || '').replace(ANSI_RE, '').trim().split('\n').slice(-2).join(' | ').slice(0, 300);
}

function log(level, event, fields) {
  console[level === 'INFO' ? 'log' : 'error'](JSON.stringify({ level, event, ...fields }));
}

/** Reclaims terminal sessions whose retention period has passed */
function gc() {
  const now = Date.now();
  for (const [id, s] of sessions) {
    if (s.terminalAt && now - s.terminalAt > TERMINAL_RETAIN_MS) sessions.delete(id);
  }
}

async function abort(sessionId) {
  const s = sessions.get(sessionId);
  if (!s) return;
  if (s.exitCode === null) {
    try { s.child.kill('SIGTERM'); } catch { /* already exited */ }
    await s.settled.catch(() => {});     // wait for the exit handler to finish (including cleanup)
  }
  if (byUser.get(s.userId) === sessionId) byUser.delete(s.userId);
}

/** Graceful container shutdown: kill in-flight authorization processes and clean up tmpfs */
async function shutdown() {
  await Promise.all([...sessions.keys()].map(abort));
  sessions.clear();
  byUser.clear();
}

module.exports = {
  configure, startAuth, getStatus, getStatusByUser, abort, shutdown,
  POLL_TIMEOUT_MS, QR_TIMEOUT_CODE, sessions, byUser,
};

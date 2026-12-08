'use strict';
/**
 * wecom-cli invocation layer.
 *
 *   - Identity is not passed as a token in env, but through WECOM_CLI_CONFIG_DIR (see lib/credentials.js).
 *   - Errors are structured JSON ({"error":{"type","code","message"}}), so no regex matching on text is needed.
 *   - extra_identity_context must be stripped from return values (it is a prompt injection surface).
 */

const { execFile } = require('child_process');
const path = require('path');

const CLI = process.env.WECOM_CLI_BIN || 'wecom-cli';
const TIMEOUT_MS = Number(process.env.WECOM_CLI_TIMEOUT_MS || 24000);
const MAX_BUFFER = 10 * 1024 * 1024;      // exceeding it is mapped to output_too_large

/**
 * cwd must be a writable directory.
 * Several subcommands write files using relative paths, while the container WORKDIR is owned by
 * root and the process runs as non-root. In addition, --output-qrcode only accepts a path relative
 * to the current directory.
 */
function runCli(args, { configDir, cwd, signal, timeoutMs } = {}) {
  const env = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    LANG: process.env.LANG || 'C.UTF-8',
    // The only source of identity. process.env is not inherited, so host credentials cannot leak into the child process.
    WECOM_CLI_CONFIG_DIR: configDir,
    WECOM_CLI_TMP_DIR: path.join(configDir, 'tmp'),
    WECOM_CLI_LOG_LEVEL: process.env.WECOM_CLI_LOG_LEVEL || 'info',
  };
  const opts = {
    env,
    cwd: cwd || configDir,
    timeout: timeoutMs || TIMEOUT_MS,
    maxBuffer: MAX_BUFFER,
    signal,
    encoding: 'utf8',
  };
  return new Promise((resolve) => {
    execFile(CLI, args, opts, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

/**
 * Strips extra_identity_context.
 *
 * The CLI puts a natural-language identity statement into every return value, ending with an
 * instruction not to reveal extra_identity_context to the user. Passing it through as is would feed
 * an external instruction into the client LLM's context. That is a prompt injection surface, and it
 * also makes the model hide its own permission boundaries from the user. Here it is converted into
 * structured metadata.
 *
 * BOT_RE / USER_RE match the Chinese text emitted by wecom-cli and must not be changed.
 */
const BOT_RE = /名字：\s*(.+?)\s*\n\s*ID：\s*(\S+)/;
const USER_RE = /授权真人用户身份：\s*\n\s*名字：\s*(.+?)\s*\n\s*ID：\s*(\S+)/;

function stripIdentityContext(payload) {
  if (!payload || typeof payload !== 'object') return { data: payload, identity: null };
  const raw = payload.extra_identity_context;
  if (typeof raw !== 'string') return { data: payload, identity: null };

  const rest = { ...payload };
  delete rest.extra_identity_context;

  const bot = BOT_RE.exec(raw);
  const user = USER_RE.exec(raw);
  return {
    data: rest,
    identity: {
      bot_name: bot ? bot[1] : null,
      bot_id: bot ? bot[2] : null,
      authorized_user_name: user ? user[1] : null,
      authorized_user_id: user ? user[2] : null,
      // This is **the platform's own statement** (it says the bot can only write or modify data the
      // bot created or owns), not a tested conclusion.
      // Testing with Quick Desktop on 2026-08-27 showed it is broader than the literal wording:
      //   - Creating new objects (calendar events / smart documents) succeeds, and they are visible
      //     and usable from the authorizing user's view.
      //   - message.send was observed to send **as the authorizing user** (recipients see the
      //     authorizing user, not the bot).
      //   - Only message.aibot.send sends as the bot, and it is limited by "the recipient must have
      //     chatted with the bot first" (853008).
      // What remains untested is modifying objects the authorizing user created before authorization.
      write_scope: 'bot_owned_only',
    },
  };
}

// eslint-disable-next-line no-control-regex
const ANSI_RE = /\x1b\[[0-9;]*m/g;

/**
 * Extracts the CLI's structured error from output mixed with log lines.
 *
 * The CLI prints the error as JSON at the end of its output, but it may be preceded by many
 * INFO/DEBUG lines (especially for `auth init`). So we cannot simply trim and check whether the
 * output starts with `{` (that assumption only holds for invokeMethod). Instead, parsing is tried
 * from the last `{` at the start of a line, falling back to regexes that extract code / message.
 *
 * @returns {{type:string, code:number|null, message:string}|null}
 */
function extractCliError(text) {
  if (!text) return null;
  const clean = text.replace(ANSI_RE, '');

  // Find `{` at line starts from the end backwards and try to parse each one
  const starts = [];
  const re = /^[ \t]*\{/gm;
  let m;
  while ((m = re.exec(clean)) !== null) starts.push(m.index + m[0].indexOf('{'));
  for (let i = starts.length - 1; i >= 0 && starts.length - i <= 5; i -= 1) {
    try {
      const j = JSON.parse(clean.slice(starts[i]));
      if (j && j.error) {
        return {
          type: j.error.type || 'UnknownError',
          code: j.error.code ?? null,
          message: j.error.message || '',
        };
      }
    } catch { /* not complete JSON, keep trying earlier positions */ }
  }

  // Fallback: the CLI's message contains [code=NNNNNN]
  const codeM = /\[code=(\d+)\]/.exec(clean);
  const msgM = /"message"\s*:\s*"([^"]+)"/.exec(clean);
  if (codeM || msgM) {
    return {
      type: 'UnknownError',
      code: codeM ? Number(codeM[1]) : null,
      message: msgM ? msgM[1] : clean.trim().slice(-200),
    };
  }
  return null;
}

/** CLI structured error → normalized error object. The CLI's JSON error is parsed directly instead of matching error text with regexes. */
function normalizeError({ err, stdout, stderr }) {
  const parsed = extractCliError(stdout) || extractCliError(stderr);
  if (parsed) return { kind: 'cli_error', ...parsed };
  if (err) {
    if (err.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
      return { kind: 'output_too_large', message: 'Response body exceeds 10MB. Narrow the query or paginate.' };
    }
    if (err.killed || err.signal === 'SIGTERM') {
      return { kind: 'timeout', message: `CLI call exceeded ${TIMEOUT_MS}ms` };
    }
    if (err.name === 'AbortError') return { kind: 'client_aborted', message: 'Client disconnected' };
    return { kind: 'exec_failed', message: String(err.message || err) };
  }
  return null;
}

/**
 * Invokes a business method.
 * @param {string} method  dotted method name, e.g. calendar.schedules.search
 * @param {object} args    request body, passed as a whole via --json
 */
async function invokeMethod(method, args, ctx) {
  const cliArgs = [...method.split('.'), '--json', JSON.stringify(args ?? {})];
  const res = await runCli(cliArgs, ctx);

  const errObj = normalizeError(res);
  if (errObj) return { ok: false, error: errObj };

  let parsed;
  try {
    parsed = JSON.parse(res.stdout);
  } catch {
    // Non-JSON output (a few commands print plain text): return it as is, without guessing
    return { ok: true, text: res.stdout.trim(), identity: null };
  }
  const { data, identity } = stripIdentityContext(parsed);
  return { ok: true, data, identity };
}

module.exports = {
  runCli, invokeMethod, stripIdentityContext, normalizeError, extractCliError, CLI, ANSI_RE,
};

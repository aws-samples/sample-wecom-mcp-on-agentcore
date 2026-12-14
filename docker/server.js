'use strict';
/**
 * Main entry point of the WeCom MCP service container.
 *
 * Protocol layer: hand-written http + JSON-RPC 2.0, each POST is answered with a single SSE frame,
 * fully stateless with zero sessions, and GET /ping serves as the health check.
 * Identity comes 100% from per-request headers and is never written to process-wide shared state.
 *
 * Structural design points:
 *   1. The header carries a userId, not a token. The credential is fetched from Secrets Manager
 *      and materialized into a CONFIG_DIR (lib/credentials.js).
 *   2. There are two extra /auth/* endpoints. QR-code sign-in needs a long-lived process,
 *      which Lambda cannot provide (lib/auth.js).
 *   3. Tool results have extra_identity_context stripped from them (lib/cli.js).
 */

const http = require('http');
const fs = require('fs');
const path = require('path');

const { withCredentials } = require('./lib/credentials');
const { invokeMethod } = require('./lib/cli');
const { filterCatalog, readOnlyFromEnv } = require('./lib/read-only');
const authFlow = require('./lib/auth');
const secrets = require('./lib/secrets');          // { loadBlob, saveBlob }

// Push-based persistence: the credential is persisted the moment the CLI reports successful
// authorization, without relying on anyone polling /auth/status.
// An earlier version was purely pull-based, which led to "the user scanned the QR code and saw
// authorization succeed, but the credential was never stored".
authFlow.configure({
  onAuthorized: async (userId, blob, who) => {
    // who = { userId: 'wo_…', userName, botId }, the stable WeCom identity of the real person who scanned.
    // It is stored together with the credential: the Lambda side uses it to collapse multiple
    // authorizations by the same person into one slot, and it turns the credential list from a
    // "log of authorizations" into a real user roster.
    // If it is unavailable (the probe failed), the credential is persisted anyway. We lose
    // deduplication, but the credential must not be lost.
    await secrets.saveBlob(userId, blob, who || null);
  },
});

// ⚠️ AgentCore Runtime probes port **8000**, not 8080.
// Using the wrong port is very misleading: the container log shows only a single "listening" line,
// then AgentCore keeps launching new instances because the health check fails (dozens observed),
// no request ever reaches the handler, and the caller only sees a 30s Lambda timeout.
// The Dockerfile uses EXPOSE 8000 for this reason. The port is overridable via env so local tests
// can use a different one.
const PORT = Number(process.env.PORT || 8000);
const MAX_BODY = 1024 * 1024;
const MAX_CONCURRENT = Number(process.env.MAX_CONCURRENT || 10);
const MAX_QUEUE = Number(process.env.MAX_QUEUE_DEPTH || 20);
const SCHEMA_DIR = process.env.WECOM_SCHEMA_DIR || '/app/schemas';

// ---------- Tool catalog (generated at build time by tools/extract-schemas.py + tools/to_mcp_schema.py) ----------

// Read-only mode (WECOM_READ_ONLY=true, set by `deploy.sh --read-only`; 1 and yes also work) removes every method that
// sends, creates, changes or deletes, from tools/list, wecom_discover and wecom_invoke alike.
// See lib/read-only.js for why and how methods are classified.
const READ_ONLY = readOnlyFromEnv();
const allTools = filterCatalog(
  JSON.parse(fs.readFileSync(path.join(SCHEMA_DIR, 'mcp-tools.json'), 'utf8')),
  READ_ONLY,
);
const tier1Names = fs.readFileSync(path.join(SCHEMA_DIR, 'tier1.txt'), 'utf8')
  .split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));

const toolByName = new Map();                       // wecom_xxx → { method, def }
for (const [method, def] of Object.entries(allTools)) toolByName.set(def.name, { method, def });

// Tier1 tools are always registered: 35 tools, about 40 KB ≈ 10K tokens (measured at build time).
const tier1Defs = tier1Names.map((m) => allTools[m]).filter(Boolean);

const META_TOOLS = [
  {
    name: 'wecom_discover',
    description: 'Search the remaining WeCom methods by keyword. Returns method names with their full parameter schemas. Common methods are already registered as tools; use this tool to discover the rest.',
    inputSchema: {
      type: 'object',
      properties: { keyword: { type: 'string', description: 'Keyword or service name, e.g. smartsheet / 智能表格' } },
      required: ['keyword'], additionalProperties: false,
    },
  },
  {
    name: 'wecom_invoke',
    description: 'Execute a method found by wecom_discover.',
    inputSchema: {
      type: 'object',
      properties: {
        method: { type: 'string', description: 'Dotted method name, e.g. smartsheet.records.list' },
        args: { type: 'object', description: 'Request body' },
      },
      required: ['method'], additionalProperties: false,
    },
  },
  // TODO: add wecom_list_skills / wecom_get_skill (a skill engine).
  //       The official skills do not cover the chat / message domains; those need to be written by hand.
];

// ---------- Concurrency semaphore ----------

let inFlight = 0;
const queue = [];

function withSemaphore(signal, fn) {
  if (inFlight < MAX_CONCURRENT) {
    inFlight += 1;
    return fn().finally(release);
  }
  if (queue.length >= MAX_QUEUE) {
    return Promise.reject(Object.assign(new Error('server_busy'), { code: 'server_busy' }));
  }
  return new Promise((resolve, reject) => {
    const entry = { resolve, reject, fn };
    queue.push(entry);
    signal?.addEventListener('abort', () => {
      const i = queue.indexOf(entry);
      if (i >= 0) { queue.splice(i, 1); reject(Object.assign(new Error('client_aborted'), { code: 'client_aborted' })); }
    }, { once: true });
  }).then((f) => f().finally(release));
}

function release() {
  inFlight -= 1;
  const next = queue.shift();
  if (next) { inFlight += 1; next.resolve(next.fn); }
}

// ---------- Identity resolution ----------

/**
 * Identity has exactly one source: the X-Runtime-User-Id header.
 *
 * The middleware Lambda injects it after validating the MCP token and then calls AgentCore with
 * SigV4, so every request that reaches the container has already been authenticated. On the
 * AgentCore side this header must be in requestHeaderAllowlist, otherwise it is silently dropped.
 *
 * The container does not validate tokens itself: authentication happens only in the middleware,
 * and the container holds no signing key.
 */
function resolveUser(req) {
  return req.headers['x-runtime-user-id'] || null;
}

// ---------- JSON-RPC handling ----------

async function handleToolCall(name, args, userId, signal) {
  if (name === 'wecom_discover') {
    const kw = String(args?.keyword || '').toLowerCase();
    const hits = Object.entries(allTools)
      .filter(([m, d]) => m.toLowerCase().includes(kw) || (d.description || '').toLowerCase().includes(kw))
      .slice(0, 20)
      .map(([m, d]) => ({ method: m, description: d.description, inputSchema: d.inputSchema }));
    // Note: many methods share the same request schema (in the August snapshot, 94 methods have only
    // 74 unique schemas), and 9 groups are multiple entry points to the same underlying API.
    // TODO: deduplicate the results by schema fingerprint, otherwise the model sees 6 tools with identical parameters.
    return { content: [{ type: 'text', text: JSON.stringify({ matches: hits }, null, 2) }] };
  }

  let method; let callArgs;
  if (name === 'wecom_invoke') {
    method = String(args?.method || '');
    callArgs = args?.args ?? {};
    if (!allTools[method]) {
      const why = READ_ONLY ? ' (this deployment is read-only; write methods are not available)' : '';
      throw Object.assign(new Error(`Unknown method ${method}${why}`), { code: 'unknown_method' });
    }
  } else {
    const entry = toolByName.get(name);
    if (!entry) throw Object.assign(new Error(`Unknown tool ${name}`), { code: 'unknown_tool' });
    method = entry.method;
    callArgs = args ?? {};
  }

  const result = await withCredentials(secrets, userId, (configDir) =>
    invokeMethod(method, callArgs, { configDir, signal }));

  if (!result.ok) {
    return {
      isError: true,
      content: [{ type: 'text', text: JSON.stringify(result.error, null, 2) }],
    };
  }
  return {
    content: [{ type: 'text', text: result.text ?? JSON.stringify(result.data, null, 2) }],
    // identity is returned as structured metadata and is not mixed into the conversation text
    // (it would otherwise be a prompt injection surface).
    _meta: result.identity ? { wecom_identity: result.identity } : undefined,
  };
}

async function handleRpc(req, userId, signal) {
  switch (req.method) {
    case 'initialize':
      return {
        protocolVersion: '2024-11-05',
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'wecom-mcp', version: '0.1.0' },
      };
    case 'tools/list':
      return { tools: [...tier1Defs, ...META_TOOLS] };
    case 'tools/call':
      return withSemaphore(signal, () =>
        handleToolCall(req.params?.name, req.params?.arguments, userId, signal));

    // The authorization endpoints are also exposed as JSON-RPC methods.
    //
    // Why this is required: AgentCore Runtime has only a single /invocations entry point, so the
    // container's path-based /auth/start and /auth/status routes cannot be reached from Lambda.
    // The same handlers are therefore offered through two entry points: HTTP paths (for direct
    // local access / PoC) and JSON-RPC methods (called from the oauth Lambda through AgentCore).
    //
    // These two methods are not listed in tools/list: they are control plane operations and the
    // client model should not call them on its own.
    case 'wecom/auth.start': {
      if (await secrets.loadBlob(userId)) return { status: 'already_authorized' };
      return authFlow.startAuth(userId);
    }
    case 'wecom/auth.status': {
      const sid = req.params?.sessionId;
      return sid ? authFlow.getStatus(sid) : authFlow.getStatusByUser(userId);
    }

    default:
      throw Object.assign(new Error(`Method not found: ${req.method}`), { rpcCode: -32601 });
  }
}

// ---------- HTTP ----------

function sse(res, payload) {
  res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
  res.write(`event: message\ndata: ${JSON.stringify(payload)}\n\n`);
  res.end();
}

function json(res, status, payload) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(payload));
}

function readBody(req, res) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { res.writeHead(413).end(); req.destroy(); return reject(new Error('body_too_large')); }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  // AgentCore health check
  if (req.method === 'GET' && req.url.startsWith('/ping')) {
    return json(res, 200, { status: 'Healthy' });
  }

  // Identity: X-Runtime-User-Id, injected by the middleware after it validates the MCP token
  const userId = resolveUser(req);

  if (req.method === 'POST' && req.url.startsWith('/auth/start')) {
    if (!userId) return json(res, 401, { error: 'unauthenticated' });
    // The CLI does not reject repeated authorization, and re-authorizing makes the user choose
    // between "create a new bot" and "bind an existing bot". A new bot cannot edit objects created
    // by the old bot, so a wrong choice loses write access. If a credential already exists, do not
    // issue a QR code at all, which removes that choice at the source.

    if (await secrets.loadBlob(userId)) return json(res, 409, { error: 'already_authorized' });
    try {
      // startAuth is idempotent: if the user already has a pending session it is returned as is (with reused: true)
      return json(res, 200, await authFlow.startAuth(userId));
    } catch (e) {
      return json(res, 502, { error: 'auth_start_failed', message: String(e.message || e) });
    }
  }

  if (req.method === 'GET' && req.url.startsWith('/auth/status')) {
    if (!userId) return json(res, 401, { error: 'unauthenticated' });
    const q = new URL(req.url, 'http://localhost').searchParams;
    const sid = q.get('session');
    // The credential was already pushed and persisted when the CLI exited, so this only reports
    // status. If the sessionId is lost, the status can be looked up by userId.
    const st = sid ? await authFlow.getStatus(sid) : await authFlow.getStatusByUser(userId);
    return json(res, 200, st);
  }

  if (req.method !== 'POST') return res.writeHead(405).end();

  // The MCP data plane requires an identity. Without one we return 401 immediately, so a client
  // with a misconfigured token sees the problem right away instead of connecting and then failing
  // on every tools/call.
  if (!userId) {
    res.writeHead(401, {
      'Content-Type': 'application/json',
      'WWW-Authenticate': 'Bearer realm="wecom-mcp"',
    });
    return res.end(JSON.stringify({ error: 'unauthenticated' }));
  }

  let body;
  try { body = await readBody(req, res); } catch { return; }

  let rpc;
  try { rpc = JSON.parse(body); } catch {
    return sse(res, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
  }

  // Notifications without an id (notifications/initialized etc.) get no error frame
  if (rpc.id === undefined || rpc.id === null) return res.writeHead(202).end();

  const ac = new AbortController();
  res.on('close', () => { if (!res.writableFinished) ac.abort(); });

  try {
    const result = await handleRpc(rpc, userId, ac.signal);
    return sse(res, { jsonrpc: '2.0', id: rpc.id, result });
  } catch (e) {
    if (e.code === 'wecom_not_authorized') {
      // A valid MCP token but no SaaS credential: guide the user to authorize instead of returning 401
      return sse(res, {
        jsonrpc: '2.0', id: rpc.id,
        error: { code: -32001, message: 'wecom_not_authorized', data: { needs_authorization: true } },
      });
    }
    return sse(res, {
      jsonrpc: '2.0', id: rpc.id,
      error: { code: e.rpcCode || -32603, message: String(e.message || e) },
    });
  }
});

// ---------- Graceful shutdown ----------

let shuttingDown = false;
async function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  server.close();
  await authFlow.shutdown();               // kill in-flight QR-code sign-in processes and clean up tmpfs
  setTimeout(() => process.exit(0), 2000).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

// Bind 0.0.0.0 explicitly: inside a container, listening only on loopback means AgentCore cannot connect
server.listen(PORT, '0.0.0.0', () => {
  console.log(JSON.stringify({
    level: 'INFO', event: 'listening', port: PORT,
    tier1: tier1Defs.length, total: Object.keys(allTools).length, meta: META_TOOLS.length,
    readOnly: READ_ONLY,
  }));
});

module.exports = { server, handleRpc, handleToolCall };

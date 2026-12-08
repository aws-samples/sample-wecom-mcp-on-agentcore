'use strict';
/**
 * MCP data-plane middleware.
 *
 * It has exactly three jobs:
 *   1. Verify the MCP token (self-verifying HMAC, no database lookup).
 *   2. When the caller is not authorized, respond with one of two different semantics.
 *      This distinction is easy to get wrong; see below.
 *   3. Forward the request to AgentCore Runtime with a SigV4 signature, injecting the userId
 *      into the container through a header.
 *
 * ⚠️ On the AgentCore side, the injected header must be listed in requestHeaderAllowlist,
 *    otherwise it is **silently dropped**:
 *      X-Runtime-User-Id
 *    If it is missing, the container never receives an identity, always returns
 *    wecom_not_authorized, and nothing reports an error.
 *
 * The middleware does **not** fetch the WeCom credential. A WeCom credential is a directory
 * blob that only the container can materialize, so the middleware passes only the userId and
 * the container loads the credential itself (docker/lib/credentials.js).
 * As a result the middleware does not need KMS Decrypt permission, which keeps the attack
 * surface smaller.
 */

const { verifyMcpToken } = require('../shared/tokens');
const { SignatureV4 } = require('@smithy/signature-v4');
const { Sha256 } = require('@aws-crypto/sha256-js');
const { HttpRequest } = require('@smithy/protocol-http');

/**
 * Read credentials directly from environment variables instead of pulling in
 * @aws-sdk/credential-provider-node.
 *
 * The Lambda runtime always injects AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN,
 * so these three lines are enough inside Lambda. One less dependency means a smaller deployment
 * package (see the comment about asset size in infra).
 * Note: the runtime only exposes @aws-sdk/client-*, so `@smithy/*` must be bundled. Tested:
 * leaving it out fails with
 * Runtime.ImportModuleError: Cannot find module '@smithy/signature-v4'.
 */
const credentials = () => Promise.resolve({
  accessKeyId: process.env.AWS_ACCESS_KEY_ID,
  secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY,
  sessionToken: process.env.AWS_SESSION_TOKEN,
});

const REGION = process.env.DEPLOY_REGION || process.env.AWS_REGION || 'us-east-1';
const RUNTIME_ARN = process.env.RUNTIME_ARN;
const AUTHORIZE_BASE = process.env.AUTHORIZE_BASE;
const FETCH_BUDGET_MS = Number(process.env.FETCH_BUDGET_MS || 25000);

const signer = new SignatureV4({
  service: 'bedrock-agentcore',
  region: REGION,
  credentials,
  sha256: Sha256,
});

function reply(statusCode, body, headers = {}) {
  return {
    statusCode,
    headers: { 'Content-Type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  };
}

exports.handler = async (event) => {
  const headers = lower(event.headers || {});
  const bearer = /^Bearer\s+(\S+)$/i.exec(headers.authorization || '');

  // [Semantic 1] No MCP token at all: 401 plus an RFC 9728 pointer, which the client uses
  // to discover the authorization server.
  if (!bearer) {
    return reply(401, { error: 'unauthorized' }, {
      'WWW-Authenticate':
        `Bearer realm="wecom-mcp", resource_metadata="${AUTHORIZE_BASE}/.well-known/oauth-protected-resource"`,
    });
  }

  const claims = await verifyMcpToken(bearer[1]);
  if (!claims) {
    return reply(401, { error: 'invalid_token' }, {
      'WWW-Authenticate':
        `Bearer realm="wecom-mcp", error="invalid_token", resource_metadata="${AUTHORIZE_BASE}/.well-known/oauth-protected-resource"`,
    });
  }

  // [Semantic 2] The MCP token is valid but the WeCom credential is missing: the **container**
  // returns -32001 wecom_not_authorized. The middleware does not check this, because only the
  // container can read the credential.
  // On -32001 the client goes to /authorize and runs the QR-code sign-in.

  if (!RUNTIME_ARN) return reply(500, { error: 'runtime_not_configured' });

  // wecom/auth.* are control-plane methods that only the OAuth Lambda may call (it reaches the
  // runtime directly). A client must not be able to start or poll a QR sign-in through /mcp.
  // The container handles one JSON-RPC object per request; anything else is passed through and
  // rejected there.
  let rpcMethod = '';
  try { rpcMethod = String(JSON.parse(event.body || '{}').method || ''); } catch { /* container returns the parse error */ }
  if (rpcMethod.startsWith('wecom/auth.')) {
    return reply(403, { error: 'forbidden_method' });
  }

  const url = new URL(
    `https://bedrock-agentcore.${REGION}.amazonaws.com`
    + `/runtimes/${encodeURIComponent(RUNTIME_ARN)}/invocations`,
  );
  url.searchParams.set('qualifier', process.env.RUNTIME_QUALIFIER || 'ep');

  const req = new HttpRequest({
    method: 'POST',
    protocol: 'https:',
    hostname: url.hostname,
    path: url.pathname,
    query: Object.fromEntries(url.searchParams),
    headers: {
      host: url.hostname,
      'content-type': 'application/json',
      // With serverProtocol=MCP, AgentCore **enforces** the Accept header and rejects requests
      // without it:
      //   "MCP Accept header must contain: application/json, text/event-stream"
      // Do not just forward the client's Accept header: the client may send only application/json.
      accept: 'application/json, text/event-stream',
      // Identity injection. This header must also be in AgentCore's requestHeaderAllowlist.
      'X-Runtime-User-Id': claims.userId,
    },
    body: event.body || '{}',
  });

  const signed = await signer.sign(req);

  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), FETCH_BUDGET_MS);
  try {
    const r = await fetch(`${url.origin}${url.pathname}${url.search}`, {
      method: 'POST',
      headers: signed.headers,
      body: signed.body,
      signal: ac.signal,
    });
    const text = await r.text();
    if (r.status >= 500) {
      console.error(JSON.stringify({ level: 'ERROR', event: 'agentcore_5xx', status: r.status }));
    }
    return {
      statusCode: r.status,
      headers: { 'Content-Type': r.headers.get('content-type') || 'application/json' },
      body: text,
    };
  } catch (e) {
    const aborted = e.name === 'AbortError';
    console.error(JSON.stringify({
      level: 'ERROR', event: aborted ? 'agentcore_timeout' : 'agentcore_fetch_failed',
      error: String(e.message || e),
    }));
    return reply(aborted ? 504 : 502, { error: aborted ? 'upstream_timeout' : 'upstream_error' });
  } finally {
    clearTimeout(timer);
  }
};

function lower(h) {
  const o = {};
  for (const [k, v] of Object.entries(h)) o[k.toLowerCase()] = v;
  return o;
}

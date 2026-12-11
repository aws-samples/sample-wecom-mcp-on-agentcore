'use strict';
/**
 * OAuth authorization server for WeCom.
 *
 * There is **no /callback endpoint and no refresh cron job**. WeCom authorization is a
 * QR-code sign-in driven by wecom-cli inside the container, so there is no provider redirect
 * carrying a code back to this server:
 *
 *   /authorize → the container starts a QR-code sign-in session → this Lambda returns a page
 *              with the QR code (or a link) plus front-end polling
 *            → when the CLI exits successfully, the container stores the credential **itself**
 *              (push model, see docker/lib/auth.js)
 *            → this Lambda only translates "authorized" into the authorization_code the client expects
 *
 *   No refresh cron is needed: wecom-cli refreshes its access token during every real call,
 *   and the container detects that from the mtime of credentials.enc and writes it back
 *   (docker/lib/credentials.js).
 *   ⚠️ Open risk: it has not been verified whether the credential of a user who stays inactive
 *   for a long time expires. If it does, a scheduled job would need to make the container run a
 *   no-op call to keep it alive. That can only happen in the container (Lambda has no wecom-cli).
 *
 * Routes:
 *   GET  /.well-known/oauth-authorization-server   RFC 8414
 *   GET  /.well-known/oauth-protected-resource     RFC 9728
 *   POST /register                                 RFC 7591 DCR
 *   GET  /authorize                                start a QR-code sign-in session + return the polling page
 *   GET  /authorize/status                         polling; issues the authorization_code once authorized
 *   POST /token                                    code → MCP token
 */

const crypto = require('crypto');
const {
  DynamoDBClient, PutItemCommand, DeleteItemCommand, GetItemCommand,
} = require('@aws-sdk/client-dynamodb');
const { SignatureV4 } = require('@smithy/signature-v4');
const { Sha256 } = require('@aws-crypto/sha256-js');
const { HttpRequest } = require('@smithy/protocol-http');

// See the note in mcp-middleware/index.js: the Lambda runtime injects these three environment
// variables, and reading them directly saves a dependency on @aws-sdk/credential-provider-node.
const credentials = () => Promise.resolve({
  accessKeyId: process.env.AWS_ACCESS_KEY_ID,
  secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY,
  sessionToken: process.env.AWS_SESSION_TOKEN,
});

const T = require('../shared/tokens');

const REGION = process.env.DEPLOY_REGION || process.env.AWS_REGION || 'us-east-1';
const BASE = process.env.AUTHORIZE_BASE;
const CODES_TABLE = process.env.OAUTH_CODES_TABLE;
const FLOWS_TABLE = process.env.AUTH_FLOWS_TABLE;
const REFRESH_TABLE = process.env.REFRESH_TOKENS_TABLE;
// Real person identity → credential slot currently in use. If unset, resolveIdentitySlot falls back to no deduplication.
const IDENT_TABLE = process.env.IDENTITIES_TABLE;
const RUNTIME_ARN = process.env.RUNTIME_ARN;
const ALLOWED_HOSTS = (process.env.ALLOWED_REDIRECT_HOSTS || '')
  .split(',').map((s) => s.trim()).filter(Boolean);

/**
 * The only scope. The authorization granularity of this service is "access the authorizing
 * user's WeCom as that user", with no finer levels, so only one scope is declared. It must
 * appear in both metadata documents and be echoed in the /token response. See the comment at
 * oauth-protected-resource about Quick's default scopes.
 */
const SCOPE = 'wecom';

// The QR-code polling limit matches the CLI's internal limit (tested: hard-coded 300 s), so the flow TTL matches it
const FLOW_TTL_S = 300;
const CODE_TTL_S = 300;

const ddb = new DynamoDBClient({ region: REGION });
const signer = new SignatureV4({
  service: 'bedrock-agentcore', region: REGION,
  credentials, sha256: Sha256,
});

// ---------- Helpers ----------

const J = (code, obj, headers = {}) => ({
  statusCode: code,
  headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers },
  body: JSON.stringify(obj),
});
/**
 * HTML responses carry a strict Content-Security-Policy. The sign-in page has one inline <style>
 * and one inline <script>; both are allowed only through a per-response nonce, so injected markup
 * cannot run scripts. The page only needs to call /authorize/status on its own origin and show a
 * data: PNG, and it must never be framed.
 */
const HTML = (code, html, nonce) => ({
  statusCode: code,
  headers: {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': [
      "default-src 'none'",
      `script-src 'nonce-${nonce}'`,
      `style-src 'nonce-${nonce}'`,
      "img-src data:",
      "connect-src 'self'",
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
    ].join('; '),
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
  },
  body: html,
});

/**
 * redirect_uri validation: **exact host match**, no regular expressions
 * (prefix or regex matching is a classic source of open redirects).
 */
function redirectAllowed(uri) {
  let u;
  try { u = new URL(uri); } catch { return false; }
  // Node reports an IPv6 host with brackets ("[::1]").
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  // The scheme is checked for every host, loopback included. Native clients receive the code on
  // http://localhost:<port> (RFC 8252 §7.3); any other scheme on a loopback host, such as
  // javascript://localhost/ or data://localhost/, would turn the sign-in page's redirect into
  // script execution on this origin with the authorization code in the URL.
  if (loopback) return u.protocol === 'http:';
  return u.protocol === 'https:' && ALLOWED_HOSTS.includes(u.hostname);
}

/** Call the container's JSON-RPC through AgentCore (the container's /auth/* HTTP paths are not reachable this way, see the comment in server.js) */
async function callRuntime(method, params, userId) {
  const host = `bedrock-agentcore.${REGION}.amazonaws.com`;
  const path = `/runtimes/${encodeURIComponent(RUNTIME_ARN)}/invocations`;
  const query = { qualifier: process.env.RUNTIME_QUALIFIER || 'ep' };
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });

  const signed = await signer.sign(new HttpRequest({
    method: 'POST', protocol: 'https:', hostname: host, path, query,
    headers: {
      host,
      'content-type': 'application/json',
      // With serverProtocol=MCP, AgentCore **enforces** this header and fails without it:
      //   "MCP Accept header must contain: application/json, text/event-stream"
      // This is required by the MCP Streamable HTTP spec, and only shows up on a real deployment.
      accept: 'application/json, text/event-stream',
      'X-Runtime-User-Id': userId,
    },
    body,
  }));
  const qs = new URLSearchParams(query).toString();
  const r = await fetch(`https://${host}${path}?${qs}`, {
    method: 'POST', headers: signed.headers, body: signed.body,
  });
  const text = await r.text();
  // The container replies with a single-frame SSE
  const line = text.split('\n').find((l) => l.startsWith('data: '));
  const payload = JSON.parse(line ? line.slice(6) : text);
  if (payload.error) throw new Error(payload.error.message || 'runtime_error');
  return payload.result;
}

// ---------- Routes ----------

exports._test = { redirectAllowed, scanPage };

exports.handler = async (event) => {
  const path = event.rawPath || event.path || '';
  const method = (event.requestContext?.http?.method || event.httpMethod || 'GET').toUpperCase();
  const q = event.queryStringParameters || {};

  try {
    if (method === 'GET' && path.endsWith('/.well-known/oauth-authorization-server')) {
      return J(200, {
        issuer: BASE,
        authorization_endpoint: `${BASE}/authorize`,
        token_endpoint: `${BASE}/token`,
        registration_endpoint: `${BASE}/register`,
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        code_challenge_methods_supported: ['S256'],
        // offline_access is declared too: for connectors such as OneDrive / SharePoint, Quick uses
        // this scope to trigger refresh token issuance (quick/latest/userguide/sharepoint-kb-troubleshooting.html
        // → Token refresh with user-managed setup). The official docs do not say whether MCP
        // connectors check it as well. Declaring it costs nothing, and clients that do not ask for it are unaffected.
        scopes_supported: [SCOPE, 'offline_access'],
        // Only DCR public clients are supported (no client_secret, PKCE required)
        token_endpoint_auth_methods_supported: ['none'],
      });
    }

    if (method === 'GET' && path.endsWith('/.well-known/oauth-protected-resource')) {
      return J(200, {
        resource: `${BASE}/mcp`,
        authorization_servers: [BASE],
        // ⚠️ scopes_supported must be declared explicitly. Do not omit it.
        // The Quick documentation states two behaviors explicitly (quick/latest/userguide/mcp-integration.html
        // → Limitations → Scope handling):
        //   1. It does **not** read the scope from the 401 WWW-Authenticate header, only from this document.
        //   2. If this document has no scopes_supported, it **applies its own set of default scopes**
        //      instead of sending none, which "might cause authentication failures with servers
        //      that do not recognize the default scopes".
        // So the single scope is stated here, and the client requests exactly the scope we accept.
        scopes_supported: [SCOPE, 'offline_access'],
        bearer_methods_supported: ['header'],
      });
    }

    if (method === 'POST' && path.endsWith('/register')) return register(event);
    if (method === 'GET' && path.includes('/authorize/status')) return authorizeStatus(q);
    if (method === 'GET' && path.endsWith('/authorize')) return authorize(q);
    if (method === 'POST' && path.endsWith('/token')) return token(event);

    return J(404, { error: 'not_found' });
  } catch (e) {
    console.error(JSON.stringify({ level: 'ERROR', event: 'oauth_unhandled', path, error: String(e.message || e) }));
    return J(500, { error: 'server_error' });
  }
};

// ---------- RFC 7591 DCR ----------

async function register(event) {
  let body;
  try { body = JSON.parse(event.body || '{}'); } catch { return J(400, { error: 'invalid_request' }); }
  const uris = body.redirect_uris;
  if (!Array.isArray(uris) || uris.length === 0 || uris.length > 5) {
    return J(400, { error: 'invalid_redirect_uri' });
  }
  if (!uris.every(redirectAllowed)) return J(400, { error: 'invalid_redirect_uri' });

  const clientId = await T.signClientId({ redirect_uris: uris });
  return J(201, {
    client_id: clientId,
    redirect_uris: uris,
    token_endpoint_auth_method: 'none',
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
  });
}

// ---------- /authorize ----------

async function authorize(q) {
  const { client_id: clientId, redirect_uri: redirectUri, state, code_challenge: challenge } = q;
  if (q.code_challenge_method && q.code_challenge_method !== 'S256') {
    return J(400, { error: 'invalid_request', error_description: 'only S256' });
  }
  if (!challenge) return J(400, { error: 'invalid_request', error_description: 'PKCE required' });
  if (!redirectUri || !redirectAllowed(redirectUri)) return J(400, { error: 'invalid_redirect_uri' });

  // Only accept client_ids issued by this service's DCR (Quick / Kiro / Claude Code / Codex all use DCR)
  const client = clientId ? await T.verifyClientId(clientId) : null;
  if (!client) return J(400, { error: 'invalid_client' });
  if (client && !client.redirect_uris.includes(redirectUri)) {
    return J(400, { error: 'invalid_redirect_uri', error_description: 'not registered for this client' });
  }

  // The userId must exist before the QR-code sign-in (WeCom has no callback that carries an identity)
  const userId = T.newUserId();
  let started;
  try {
    started = await callRuntime('wecom/auth.start', {}, userId);
  } catch (e) {
    return J(502, { error: 'auth_start_failed', error_description: String(e.message || e) });
  }
  if (!started.authorizeUrl) return J(502, { error: 'auth_start_failed' });

  const flowId = crypto.randomBytes(16).toString('hex');
  await ddb.send(new PutItemCommand({
    TableName: FLOWS_TABLE,
    Item: {
      flowId: { S: flowId },
      userId: { S: userId },
      redirectUri: { S: redirectUri },
      clientState: { S: state || '' },
      codeChallenge: { S: challenge },
      containerSession: { S: started.sessionId || '' },
      ttl: { N: String(Math.floor(Date.now() / 1000) + FLOW_TTL_S) },
    },
  }));

  const nonce = crypto.randomBytes(16).toString('base64');
  return HTML(200, scanPage(flowId, started.authorizeUrl, started.qrPngBase64, nonce), nonce);
}

/**
 * QR-code sign-in page (the /authorize landing page of the OAuth authorization code flow,
 * used by Quick).
 * Polls /authorize/status and returns to the client once it gets a redirect.
 *
 * The QR code is shown in place, **without opening a new tab**. An earlier version only offered
 * a target="_blank" button: users watched the new tab while the redirect happened in the
 * original tab, so the sign-in had succeeded but looked stuck.
 *
 * The visible text is Chinese because the end users are Chinese-speaking WeCom users.
 */
function scanPage(flowId, wecomUrl, qrBase64, nonce) {
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  // The fallback link points at WeCom's authorization page; refuse anything that is not https.
  if (!qrBase64 && !/^https:\/\//i.test(String(wecomUrl))) wecomUrl = '#';
  const qrBlock = qrBase64
    ? `<img id="qr" alt="企业微信授权二维码" width="240" height="240"
         src="data:image/png;base64,${qrBase64}">`
    : `<p><a class="btn" href="${esc(wecomUrl)}" target="_blank" rel="noopener">打开企业微信授权页</a></p>
       <p class="hint">二维码未能生成，改为跳转。<strong>扫码完成后请回到本页</strong>，本页会自动跳回客户端。</p>`;

  return `<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>企业微信授权</title>
<style nonce="${nonce}">
body{font:16px/1.7 system-ui,-apple-system,sans-serif;max-width:36rem;margin:5vh auto;padding:0 1.5rem;color:#1a1a1a}
h2{margin-bottom:.3rem}
#qr{border:1px solid #e8e8e8;border-radius:8px;padding:10px;background:#fff;display:block}
a.btn{display:inline-block;background:#07c160;color:#fff;padding:.7rem 1.4rem;border-radius:6px;text-decoration:none;font-weight:600}
.warn{background:#fff7e6;border-left:4px solid #fa8c16;padding:.8rem 1rem;margin:1.2rem 0;font-size:.94rem}
.hint{color:#666;font-size:.92rem}
#s{margin-top:1.2rem;color:#666}
</style>
<h2>用企业微信扫码授权</h2>
<p class="hint">授权后，该 MCP 客户端将以<strong>你本人的企业微信身份</strong>访问日程、文档、通讯录等。</p>

<div class="warn">
<strong>安全提醒</strong>：只扫<strong>你自己发起的这个页面</strong>上的二维码。
如果这个链接是别人发给你的，扫了对方就能以你的身份操作企业微信 —— 不要扫。
</div>

${qrBlock}
<p id="s">等待扫码…（5 分钟内有效）</p>
<p class="hint">扫码后企业微信会问你：<strong>新建一个「机器人」</strong>，还是<strong>绑定已有的</strong>。
第一次授权只能新建。<strong>如果你以前授权过，请选「绑定已有机器人」并选中原来那个</strong> ——
选新建会让你失去对旧机器人所建文档、表格、日程的编辑权限，且无法恢复。</p>
<script nonce="${nonce}">
const f=${JSON.stringify(flowId)};
let n=0;
async function tick(){
  n++;
  try{
    const r=await fetch('authorize/status?flow='+encodeURIComponent(f),{cache:'no-store'});
    const d=await r.json();
    // Defense in depth: the server already restricts redirect_uri schemes; navigate only to http(s).
    if(d.redirect){if(/^https?:[/][/]/i.test(d.redirect))location.href=d.redirect;return}
    if(d.status==='expired'||d.status==='failed'){
      document.getElementById('s').textContent='授权未完成：'+(d.reason||d.status)+'，请重新发起。';return}
  }catch(e){}
  if(n>110){document.getElementById('s').textContent='超时，请重新发起授权。';return}
  setTimeout(tick,3000);
}
tick();
</script></html>`;
}

/**
 * Probe the state of a credential slot, and also find out which real person it belongs to.
 *
 * Why Secrets Manager must be the source of truth (not container memory): the container keeps
 * the sign-in session in process memory, while AgentCore spreads requests across **multiple
 * instances**. This was hit in testing:
 *   /authorize        → lands on instance A; A starts the CLI, the QR-code sign-in succeeds,
 *                       and A writes the credential to Secrets Manager
 *   /authorize/status → lands on instance B; B has no such session in memory and returns
 *                       { status: 'unknown' }
 * The Lambda passed unknown through unchanged, and the page only recognizes
 * redirect / expired / failed, so it **stayed on "waiting for scan" forever**, even though the
 * sign-in had long succeeded and the credential was already stored.
 *
 * Using "does the secret exist" as the completion signal is safe: every authorization flow gets
 * a brand-new random userId from T.newUserId(), so no secret with that name can exist
 * beforehand. If it exists, this flow has completed.
 *
 * The identity is read from a **tag**, not from the SecretString: DescribeSecret returns Tags
 * **without decrypting**, so this Lambda never needs GetSecretValue (IAM deliberately does not
 * grant it). The container puts the wo_… id into the WecomUserId tag when writing the
 * credential precisely so that this function can identify the person without decryption.
 */
async function describeCredential(userId) {
  const { SecretsManagerClient, DescribeSecretCommand } = require('@aws-sdk/client-secrets-manager');
  const sm = new SecretsManagerClient({ region: REGION });
  const prefix = process.env.SECRET_PREFIX || 'wecom-mcp-on-agentcore/users';
  try {
    const r = await sm.send(new DescribeSecretCommand({ SecretId: `${prefix}/${userId}` }));
    // A secret scheduled for deletion still answers DescribeSecret. Treat it as gone, so that
    // deleting a user's secret also stops their refresh tokens.
    if (r.DeletedDate) return { landed: false, wecomUserId: null };
    const tag = (r.Tags || []).find((t) => t.Key === 'WecomUserId');
    return { landed: true, wecomUserId: tag ? tag.Value : null };
  } catch (e) {
    if (e.name === 'ResourceNotFoundException') return { landed: false, wecomUserId: null };
    // Other errors (permissions / throttling) are logged and treated as not completed; they are not
    // reported as "not authorized", which would leave the user waiting for nothing
    console.error(JSON.stringify({
      level: 'WARN', event: 'credential_probe_failed', userId, error: String(e.name || e),
    }));
    return { landed: false, wecomUserId: null };
  }
}

/** For existing call sites: only cares whether the credential has been stored */
async function credentialLanded(userId) {
  return (await describeCredential(userId)).landed;
}

/**
 * Is an old credential slot still usable? The only way to know is to make a real WeCom call.
 *
 * "Does the secret exist" is not a substitute: the secret and the bot are separate things. After
 * a user **deletes the bot** in WeCom, the secret is still there, but calls return
 * errcode 853005 cli token invalid (tested 2026-08-27: 5 old credentials were all invalid
 * because their bots had been deleted, while 2 credentials of the same person whose bots were
 * not deleted were still valid).
 *
 * The probe uses a keyword that matches nothing, so the payload is a few dozen bytes.
 */
async function probeSlotAlive(userId) {
  try {
    const r = await callRuntime('tools/call', {
      name: 'wecom_contact_users_search',
      arguments: { keyword: '__wecom_mcp_identity_probe__' },
    }, userId);
    return !(r && r.isError);
  } catch (e) {
    console.error(JSON.stringify({
      level: 'WARN', event: 'slot_probe_failed', userId, error: String(e.message || e),
    }));
    return false;
  }
}

/**
 * Collapse "this authorization" into "this person's single slot".
 *
 * Each time the same person goes through the authorization flow, they get a brand-new random
 * userId (there is no way to know who they are before the QR-code sign-in; this chicken-and-egg
 * problem cannot be avoided). Without this step credentials pile up, revoking one person means
 * hunting for all their slots, and **a new bot does not own objects created by the old bot**,
 * so write access breaks.
 *
 * What happens here: if the user is recognized and the old slot is still alive, keep using the
 * old slot. Re-authorization therefore becomes idempotent, and edit access to old documents is no
 * longer lost. Only when the old slot is dead (bot deleted) does it switch to the new one.
 *
 * Returns the userId that tokens should actually be issued for.
 */
async function resolveIdentitySlot(flowUserId, containerIdentity) {
  if (!IDENT_TABLE) return flowUserId;

  let wecomUserId = containerIdentity && containerIdentity.userId;
  if (!wecomUserId) wecomUserId = (await describeCredential(flowUserId)).wecomUserId;
  // If the identity probe fails, fall back to the basic behavior: one slot per authorization,
  // no deduplication, but no error either
  if (!wecomUserId) return flowUserId;

  const prev = await ddb.send(new GetItemCommand({
    TableName: IDENT_TABLE, Key: { wecomUserId: { S: wecomUserId } }, ConsistentRead: true,
  }));
  const prevSlot = prev.Item && prev.Item.userId.S;

  if (prevSlot && prevSlot !== flowUserId && await probeSlotAlive(prevSlot)) {
    console.log(JSON.stringify({
      level: 'INFO', event: 'identity_slot_reused', wecomUserId,
      reusedSlot: prevSlot, discardedSlot: flowUserId,
      note: 'same person re-authorized; reusing the old slot to keep write access to objects created by the old bot',
    }));
    return prevSlot;
  }

  await ddb.send(new PutItemCommand({
    TableName: IDENT_TABLE,
    Item: {
      wecomUserId: { S: wecomUserId },
      userId: { S: flowUserId },
      userName: { S: (containerIdentity && containerIdentity.userName) || '' },
      updatedAt: { S: new Date().toISOString() },
    },
  }));
  console.log(JSON.stringify({
    level: 'INFO', event: prevSlot ? 'identity_slot_replaced' : 'identity_slot_registered',
    wecomUserId, slot: flowUserId, deadSlot: prevSlot || undefined,
  }));
  return flowUserId;
}

async function authorizeStatus(q) {
  const flowId = q.flow;
  if (!flowId) return J(400, { error: 'invalid_request' });

  const got = await ddb.send(new GetItemCommand({
    TableName: FLOWS_TABLE, Key: { flowId: { S: flowId } }, ConsistentRead: true,
  }));
  if (!got.Item) return J(200, { status: 'expired', reason: 'flow_not_found' });
  // DynamoDB removes expired items lazily, so an expired flow can still be read. Enforce the TTL here.
  if (Number(got.Item.ttl.N) * 1000 < Date.now()) {
    return J(200, { status: 'expired', reason: 'flow_expired' });
  }

  const userId = got.Item.userId.S;
  const st = await callRuntime('wecom/auth.status',
    { sessionId: got.Item.containerSession.S || undefined }, userId);

  let ok = st.status === 'authorized' || st.status === 'already_authorized';
  if (!ok && await credentialLanded(userId)) {
    ok = true;
    console.log(JSON.stringify({
      level: 'INFO', event: 'auth_confirmed_via_secret', userId,
      containerStatus: st.status, note: 'container status came from another instance; using the stored secret as the source of truth',
    }));
  }
  if (!ok) return J(200, { status: st.status, reason: st.reason });

  // Single use: claim the flow atomically before issuing a code. With concurrent polls only one
  // DeleteItem returns the item, so only one authorization code is ever issued per flow.
  const claimed = await ddb.send(new DeleteItemCommand({
    TableName: FLOWS_TABLE, Key: { flowId: { S: flowId } }, ReturnValues: 'ALL_OLD',
  }));
  if (!claimed.Attributes) return J(200, { status: 'expired', reason: 'flow_already_used' });

  // Repeated authorizations by the same person collapse into one slot (see resolveIdentitySlot)
  const slot = await resolveIdentitySlot(userId, st.wecomIdentity);

  // Authorized: the container has already stored the credential. Only issue the authorization_code the client needs.
  const code = crypto.randomBytes(32).toString('hex');
  await ddb.send(new PutItemCommand({
    TableName: CODES_TABLE,
    Item: {
      code: { S: code },
      userId: { S: slot },
      codeChallenge: { S: got.Item.codeChallenge.S },
      redirectUri: { S: got.Item.redirectUri.S },
      ttl: { N: String(Math.floor(Date.now() / 1000) + CODE_TTL_S) },
    },
  }));
  const u = new URL(got.Item.redirectUri.S);
  u.searchParams.set('code', code);
  if (got.Item.clientState.S) u.searchParams.set('state', got.Item.clientState.S);
  return J(200, { status: 'authorized', redirect: u.toString() });
}

// ---------- /token ----------

/**
 * Lifetime of access tokens issued through OAuth. Default: 30 days.
 *
 * Why 30 days rather than 1 hour:
 * Testing on 2026-08-27 confirmed that Quick does use refresh tokens, but it **renews
 * reactively**: it does not refresh proactively at expiry, and only exchanges the refresh token
 * after the next call hits a 401. The measured delay was 4.2 minutes (token expired at 20:53 →
 * refresh_grant_used only at 20:57:14), and calls during that window fail.
 * This window occurs once per access token lifetime, so the shorter the lifetime, the more often
 * users see failures: 1 hour = once an hour, 30 days = once every 30 days.
 *
 * The security cost is a longer exposure window if a token leaks. This is accepted here: the
 * service is an internal PoC, and the token grants only one capability, "access the
 * authorizing user's WeCom as that user".
 * To tighten it, lower this value and accept more frequent failure windows.
 *
 * The refresh token still uses a 90-day sliding window (REFRESH_TOKEN_TTL_DAYS) that resets on
 * each rotation, so as long as the client uses it once within 90 days, the chain keeps renewing
 * without another QR-code sign-in.
 */
const ACCESS_TTL_MS = Number(process.env.ACCESS_TOKEN_TTL_MINUTES || 43200) * 60 * 1000;

/**
 * Rotate and issue a new token pair. Both the authorization_code and refresh_token paths end here.
 * Write to the database before signing: if the write fails, it is better to make the client retry
 * than to issue a jti that is not in the database.
 */
async function issueTokenPair(userId) {
  const jti = T.newJti();
  await ddb.send(new PutItemCommand({
    TableName: REFRESH_TABLE,
    Item: {
      userId: { S: userId },
      jti: { S: jti },
      ttl: { N: String(Math.floor((Date.now() + T.REFRESH_TTL_MS) / 1000)) },
    },
  }));
  return {
    access_token: await T.signMcpToken(userId, ACCESS_TTL_MS),
    token_type: 'Bearer',
    expires_in: Math.floor(ACCESS_TTL_MS / 1000),
    refresh_token: await T.signRefreshToken(userId, jti),
    scope: SCOPE,
  };
}

/**
 * refresh_token grant type.
 *
 * This is the main mitigation for "every QR-code sign-in creates a new WeCom bot": when the
 * access token expires, the client renews it with the refresh token **without going through
 * the authorization flow again**, so no new bot is created.
 * Rotation is a sliding window: as long as the client uses it once within the refresh TTL, it
 * can keep renewing.
 */
async function refreshGrant(form) {
  const presented = await T.verifyRefreshToken(form.get('refresh_token'));
  if (!presented) return J(400, { error: 'invalid_grant' });

  const got = await ddb.send(new GetItemCommand({
    TableName: REFRESH_TABLE, Key: { userId: { S: presented.userId } }, ConsistentRead: true,
  }));
  if (!got.Item) return J(400, { error: 'invalid_grant', error_description: 'revoked' });

  if (!T.safeEq(got.Item.jti.S, presented.jti)) {
    // Valid signature but not the current jti = an already rotated old token = replay / leak.
    // Per OAuth 2.1 guidance, revoke the whole token family instead of rejecting just this request.
    await ddb.send(new DeleteItemCommand({
      TableName: REFRESH_TABLE, Key: { userId: { S: presented.userId } },
    }));
    console.error(JSON.stringify({
      level: 'CRITICAL', event: 'refresh_token_reuse_detected',
      userId: presented.userId, note: 'revoked all refresh tokens for this user; re-authorization required',
    }));
    return J(400, { error: 'invalid_grant', error_description: 'token_reuse_detected' });
  }

  // Is the credential still there? If the user's credential was cleaned up, do not keep renewing
  if (!await credentialLanded(presented.userId)) {
    return J(400, { error: 'invalid_grant', error_description: 'credential_gone' });
  }

  // This log line is the only evidence of whether clients actually use refresh tokens. Do not remove it.
  console.log(JSON.stringify({
    level: 'INFO', event: 'refresh_grant_used', userId: presented.userId,
  }));
  return J(200, await issueTokenPair(presented.userId));
}

async function token(event) {
  const form = new URLSearchParams(event.isBase64Encoded
    ? Buffer.from(event.body || '', 'base64').toString('utf8')
    : (event.body || ''));

  const grant = form.get('grant_type');
  if (grant === 'refresh_token') return refreshGrant(form);
  if (grant !== 'authorization_code') {
    return J(400, { error: 'unsupported_grant_type' });
  }

  const clientId = form.get('client_id');
  const verifier = form.get('code_verifier');

  // DCR public clients only: the client_id must be issued by this service, client_secret is forbidden, PKCE is required
  const dcrClient = clientId ? await T.verifyClientId(clientId) : null;
  if (!dcrClient || form.get('client_secret')) return J(401, { error: 'invalid_client' });
  if (!verifier) return J(400, { error: 'invalid_request', error_description: 'code_verifier required' });

  const code = form.get('code');
  if (!code) return J(400, { error: 'invalid_request' });

  // Single use: DeleteItem + ReturnValues=ALL_OLD claims it atomically; under a race only one caller gets Attributes
  const claimed = await ddb.send(new DeleteItemCommand({
    TableName: CODES_TABLE, Key: { code: { S: code } }, ReturnValues: 'ALL_OLD',
  }));
  if (!claimed.Attributes) return J(400, { error: 'invalid_grant' });

  const rec = claimed.Attributes;
  if (Number(rec.ttl.N) * 1000 < Date.now()) return J(400, { error: 'invalid_grant', error_description: 'expired' });

  const redirectUri = form.get('redirect_uri');
  if (redirectUri && redirectUri !== rec.redirectUri.S) return J(400, { error: 'invalid_grant' });

  const calc = crypto.createHash('sha256').update(verifier).digest('base64url');
  if (!T.safeEq(calc, rec.codeChallenge.S)) return J(400, { error: 'invalid_grant', error_description: 'PKCE mismatch' });

  return J(200, await issueTokenPair(rec.userId.S));
}

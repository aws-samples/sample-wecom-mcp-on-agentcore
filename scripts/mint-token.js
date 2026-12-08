#!/usr/bin/env node
'use strict';
/**
 * Issue an MCP token for an already authorized user (operations tool).
 *
 * When to use it: when debugging or testing tool calls, you need an MCP token for an authorized
 * user but do not want to go through the client OAuth flow. Do not use it to hand long-lived
 * tokens to end users: the access token is a stateless HMAC and cannot be revoked individually;
 * it only stops working when it expires or the root key is rotated.
 *
 * The signing logic reuses lambda/shared/token-format.js directly, so the token format matches
 * what the Lambda issues. It signs with the currently active root key.
 *
 * Usage:
 *   node scripts/mint-token.js --user u_xxx --region us-east-1 [--out /path/token.txt]
 *   node scripts/mint-token.js --list --region us-east-1     # list authorized users
 *
 * By default the token is written to a file instead of printed, so it does not end up in
 * terminal history or session logs.
 */

const fs = require('fs');
const { SSMClient, GetParameterCommand } = require('@aws-sdk/client-ssm');
const { SecretsManagerClient, ListSecretsCommand } = require('@aws-sdk/client-secrets-manager');
const F = require('../lambda/shared/token-format');

function arg(name, dflt) {
  const i = process.argv.indexOf('--' + name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : dflt;
}
const has = (name) => process.argv.includes('--' + name);

const REGION = arg('region', process.env.AWS_REGION || 'us-east-1');
const PREFIX = arg('prefix', 'wecom-mcp-on-agentcore');
const TTL_DAYS = Number(arg('days', 30));

async function listUsers() {
  const c = new SecretsManagerClient({ region: REGION });
  const r = await c.send(new ListSecretsCommand({
    Filters: [{ Key: 'name', Values: [`${PREFIX}/users`] }],
  }));
  const rows = (r.SecretList || []).map((s) => ({
    userId: s.Name.split('/').pop(),
    created: s.CreatedDate,
    changed: s.LastChangedDate,
  }));
  if (!rows.length) return console.log('No authorized users');
  console.log('Authorized users:');
  for (const x of rows) {
    console.log(`  ${x.userId}  created ${x.created?.toISOString?.() || x.created}`
      + `  last updated ${x.changed?.toISOString?.() || x.changed}`);
  }
}

async function mint(userId) {
  const ssm = new SSMClient({ region: REGION });
  const p = await ssm.send(new GetParameterCommand({
    Name: `/${PREFIX}/state-secret`, WithDecryption: true,
  }));
  const codec = F.makeCodec(F.parseKeyring(p.Parameter.Value));
  return codec.signMcpToken(userId, TTL_DAYS * 86400 * 1000);
}

(async () => {
  if (has('list')) return listUsers();

  const userId = arg('user');
  if (!userId) {
    console.error('Usage: node scripts/mint-token.js --user <userId> [--out <file>] [--days 30]');
    console.error('      node scripts/mint-token.js --list');
    process.exit(1);
  }

  const token = await mint(userId);
  const out = arg('out');
  if (out) {
    fs.writeFileSync(out, `Bearer ${token}`, { mode: 0o600 });
    console.log(`Written to ${out} (includes the Bearer prefix, permissions 0600). Valid for ${TTL_DAYS} days.`);
    console.log('Paste the whole line from the file into the client Authorization header. Delete the file when done.');
  } else {
    // Even by default the full token is not printed, so it does not end up in session logs
    console.log(`Token generated (length ${token.length}). Add --out <file> to write it to a file, then read it from there.`);
  }
})().catch((e) => {
  console.error('Failed:', e.name, String(e.message || e).slice(0, 200));
  process.exit(1);
});

#!/usr/bin/env node
'use strict';
/**
 * Rotate the token signing root key (SSM parameter /<prefix>/state-secret).
 *
 * Three steps. Between steps you must wait at least 5.5 minutes (the 5-minute Lambda key cache plus
 * 30 seconds of margin); otherwise instances that still cache the old keyring reject newly issued
 * tokens:
 *
 *   1. --add             Generate a new key and add it to the keyring, but **do not activate it**.
 *                        All instances learn to verify it first.
 *   2. --activate <kid>  Start signing with the new key. The old key stays in the keyring, so old
 *                        tokens remain valid.
 *   3. --retire <kid>    Remove the old key from the keyring. Every access token, refresh token and
 *                        DCR client_id it signed becomes invalid.
 *
 * When to do step 3:
 *   - Routine rotation: wait for the full refresh token lifetime (90 days by default). During that
 *     time active users' tokens are reissued with the new key as they renew, so existing users keep
 *     working. Every DCR client_id issued by the retired key stops working, so delete and recreate
 *     Amazon Quick connectors after retiring, and expect other clients to register again.
 *   - Key compromise: run every step immediately with --force. The cost is that every user must
 *     reauthorize (remind them to choose "bind existing bot" (「绑定已有机器人」)), and Quick
 *     connectors must be deleted and recreated.
 *
 * A DCR client_id is also accepted only for 365 days after it was issued, so recreate Amazon Quick
 * connectors at least once a year.
 *
 * Usage:
 *   node scripts/rotate-signing-key.js --status            --region <r> [--prefix <p>]
 *   node scripts/rotate-signing-key.js --add               --region <r> [--force]
 *   node scripts/rotate-signing-key.js --activate <kid>    --region <r> [--force]
 *   node scripts/rotate-signing-key.js --retire <kid>      --region <r> [--force]
 *
 * --force skips the "at least 5.5 minutes since the last change" check. Use it only after a key
 * compromise, when brief failures are acceptable.
 * For an instance deployed with --app <slug>, pass --prefix wecom-mcp-on-agentcore/<slug>.
 * The script never prints key material.
 */

const crypto = require('crypto');
const {
  SSMClient, GetParameterCommand, PutParameterCommand,
} = require('@aws-sdk/client-ssm');
const F = require('../lambda/shared/token-format');

function arg(name, dflt) {
  const i = process.argv.indexOf('--' + name);
  return i >= 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith('--')
    ? process.argv[i + 1] : dflt;
}
const has = (name) => process.argv.includes('--' + name);

const REGION = arg('region', process.env.AWS_REGION);
const PREFIX = arg('prefix', 'wecom-mcp-on-agentcore');
const PARAM = `/${PREFIX}/state-secret`;
const CACHE_WAIT_MS = 5 * 60 * 1000 + 30 * 1000;   // Lambda caches for 5 minutes, plus 30 seconds of margin

const ssm = new SSMClient({ region: REGION });

async function load() {
  const r = await ssm.send(new GetParameterCommand({ Name: PARAM, WithDecryption: true }));
  return {
    ring: F.parseKeyring(r.Parameter.Value),
    legacy: !String(r.Parameter.Value).trim().startsWith('{'),
    modified: r.Parameter.LastModifiedDate,
  };
}

async function save(ring) {
  F.makeCodec(ring);          // Self-check before writing: a bad format throws here instead of corrupting SSM
  await ssm.send(new PutParameterCommand({
    Name: PARAM, Type: 'SecureString', Overwrite: true,
    Value: JSON.stringify({ active: ring.active, keys: ring.keys }),
  }));
}

function requireSettled(modified) {
  if (has('force')) return;
  const age = Date.now() - new Date(modified).getTime();
  if (age < CACHE_WAIT_MS) {
    const wait = Math.ceil((CACHE_WAIT_MS - age) / 1000);
    throw new Error(`The keyring was changed only ${Math.floor(age / 1000)} seconds ago; the Lambda cache may still be stale. `
      + `Try again in ${wait} seconds (or add --force).`);
  }
}

function printStatus(ring, legacy, modified) {
  console.log(`Parameter    ${PARAM} (region ${REGION})`);
  console.log(`Format       ${legacy ? 'legacy (single key, treated as kid 1)' : 'keyring'}`);
  console.log(`Signing      kid ${ring.active}`);
  console.log(`Verifiable   ${Object.keys(ring.keys).map((k) => `kid ${k}`).join(', ')}`);
  console.log(`Last changed ${new Date(modified).toISOString()}`);
}

(async () => {
  if (!REGION) throw new Error('Missing --region');
  const { ring, legacy, modified } = await load();

  if (has('status')) return printStatus(ring, legacy, modified);

  if (has('add')) {
    requireSettled(modified);
    const next = String(Math.max(0, ...Object.keys(ring.keys).map(Number).filter(Number.isFinite)) + 1);
    ring.keys[next] = crypto.randomBytes(48).toString('base64url');
    await save(ring);
    console.log(`Added kid ${next}, not active yet. Signing still uses kid ${ring.active}.`);
    console.log(`Next step: after at least 5 minutes, run --activate ${next}`);
    return;
  }

  const toActivate = arg('activate');
  if (toActivate) {
    if (!ring.keys[toActivate]) throw new Error(`kid ${toActivate} is not in the keyring`);
    if (ring.active === toActivate) return console.log(`kid ${toActivate} is already the signing key, nothing to do`);
    requireSettled(modified);
    const prev = ring.active;
    ring.active = toActivate;
    await save(ring);
    console.log(`Signing switched to kid ${toActivate}. kid ${prev} can still verify, so old tokens remain valid.`);
    console.log(`Next step: for routine rotation, run --retire ${prev} after the full refresh token lifetime (90 days by default); `
      + 'after a key compromise, retire it as soon as at least 5 minutes have passed.');
    return;
  }

  const toRetire = arg('retire');
  if (toRetire) {
    if (!ring.keys[toRetire]) throw new Error(`kid ${toRetire} is not in the keyring`);
    if (ring.active === toRetire) throw new Error(`kid ${toRetire} is currently used for signing; --activate another key first`);
    requireSettled(modified);
    delete ring.keys[toRetire];
    await save(ring);
    console.log(`kid ${toRetire} retired. Every access token, refresh token and client_id it issued is now invalid.`);
    return;
  }

  console.error('See the header comment for usage: --status | --add | --activate <kid> | --retire <kid>');
  process.exit(1);
})().catch((e) => {
  console.error('Failed:', String(e.message || e).slice(0, 300));
  process.exit(1);
});

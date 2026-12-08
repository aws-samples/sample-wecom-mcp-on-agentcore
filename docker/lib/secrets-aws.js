'use strict';
/**
 * Production credential provider: AWS Secrets Manager.
 *
 * One secret per user, `${SECRET_PREFIX}/${userId}`, and one CMK per application. The container
 * role only needs GetSecretValue / PutSecretValue (+ CreateSecret the first time) and the matching
 * KMS permissions.
 *
 * ⚠ A layer that is still needed: **cross-instance conditional writes**.
 * The WeCom access_token is an **enterprise-wide shared credential**, so a race affects every user.
 * withUserLock in lib/credentials.js only covers a single container; once AgentCore scales out to
 * multiple instances, writes can still collide.
 *
 * TODO (not implemented): VersionId optimistic concurrency. Currently we only "cache VersionId on
 * read + check after write whether another writer got in first". Real CAS needs PutSecretValue to
 * support conditional updates (the SDK has no native condition parameter). Possible approaches:
 * store the blob in DynamoDB (native conditional writes), or keep a monotonically increasing seq in
 * the secret and check it ourselves.
 */

const {
  SecretsManagerClient, GetSecretValueCommand, PutSecretValueCommand,
  CreateSecretCommand, DeleteSecretCommand, TagResourceCommand,
} = require('@aws-sdk/client-secrets-manager');

const REGION = process.env.AWS_REGION || 'us-east-1';
const PREFIX = process.env.SECRET_PREFIX || 'wecom-mcp-on-agentcore/users';
const KMS_KEY = process.env.USER_SECRET_KMS_KEY_ARN;

const client = new SecretsManagerClient({ region: REGION });
const versionCache = new Map();           // userId → last VersionId read

const secretId = (userId) => `${PREFIX}/${userId}`;

async function loadBlob(userId) {
  try {
    const r = await client.send(new GetSecretValueCommand({ SecretId: secretId(userId) }));
    versionCache.set(userId, r.VersionId);
    const blob = JSON.parse(r.SecretString);
    return (blob.credentials_enc && blob.encryption_key) ? blob : null;
  } catch (e) {
    if (e.name === 'ResourceNotFoundException') return null;
    // A secret scheduled for deletion fails with InvalidRequestException ("marked for deletion").
    // Treat it as not authorized, so the client gets wecom_not_authorized instead of a generic error.
    if (e.name === 'InvalidRequestException' && /marked for deletion/i.test(String(e.message))) return null;
    throw e;
  }
}

/**
 * Writes the credential. `who` is the stable WeCom identity of the real person who scanned (may be null).
 *
 * The identity is stored in two places, each with its own purpose:
 *   - wecom_identity in SecretString: read by Lambda to deduplicate the same person.
 *   - A tag on the secret: lets list-secrets filter by person directly, without calling
 *     GetSecretValue on each one (GetSecretValue decrypts, and listing the roster for operations
 *     should not pull out every credential along the way).
 * Tag values do not accept arbitrary characters, so only the ASCII id starting with wo_ goes here,
 * not the person's Chinese name.
 */
/**
 * Adds tags; on failure it only warns and does not throw.
 *
 * Tags are purely an operational convenience (letting list-secrets filter by person without
 * decrypting each secret with GetSecretValue), so they must **never** affect whether the credential
 * is stored. But they must not be silently swallowed with `.catch(() => {})` as before either: that
 * would make problems like missing permissions invisible. A missing permission is logged as WARN,
 * so it is easy to spot.
 */
async function tagQuietly(secretId, tags) {
  if (!tags) return;
  try {
    await client.send(new TagResourceCommand({ SecretId: secretId, Tags: tags }));
  } catch (e) {
    console.error(JSON.stringify({
      level: 'WARN', event: 'secret_tag_failed', secretId,
      error: String(e.name || e),
      note: 'The credential is stored; only the per-person filter tag is missing. If this is a permission issue, grant secretsmanager:TagResource to the execution role.',
    }));
  }
}

async function saveBlob(userId, blob, who = null) {
  const seenVersion = versionCache.get(userId);
  const SecretString = JSON.stringify({
    ...blob,
    updated_at: new Date().toISOString(),
    wecom_identity: who || null,
  });
  const id = secretId(userId);
  const tags = who && /^[\w.:/=+@-]{1,256}$/.test(who.userId || '')
    ? [{ Key: 'WecomUserId', Value: who.userId }]
    : null;
  try {
    const r = await client.send(new PutSecretValueCommand({ SecretId: id, SecretString }));
    versionCache.set(userId, r.VersionId);
    await tagQuietly(id, tags);
    return true;
  } catch (e) {
    if (e.name !== 'ResourceNotFoundException') throw e;
    // ⚠ Tags are deliberately **not inlined into CreateSecret**.
    // CreateSecret with Tags requires the secretsmanager:TagResource permission; without it the whole
    // call fails, so a minor operational tag blocks credential persistence entirely.
    // This actually happened on 2026-08-31: after identity deduplication went live, every first-time
    // authorization by a new user failed with
    // CRITICAL auth_writeback_failed = TagResource is not authorized.
    // Users scanned the QR code several times, each time creating a new bot, and not a single
    // credential was stored.
    // Now the secret is created without tags first (the credential is persisted first), then tagged
    // separately, and a tagging failure only warns.
    const r = await client.send(new CreateSecretCommand({
      Name: id, SecretString, KmsKeyId: KMS_KEY,
    }));
    versionCache.set(userId, r.VersionId);
    await tagQuietly(id, tags);
    return true;
  } finally {
    // Detect whether another instance wrote in between. Warn only, do not block: real serialization of this layer needs the TODO above.
    if (seenVersion) {
      client.send(new GetSecretValueCommand({ SecretId: id }))
        .then((cur) => {
          if (cur.VersionId !== versionCache.get(userId)) {
            console.error(JSON.stringify({
              level: 'WARN', event: 'concurrent_blob_write_detected', userId,
            }));
          }
        })
        .catch(() => {});
    }
  }
}

/** On revocation, delete the credential so the next call is guided to re-authorize. 7-day recovery window, no ForceDelete. */
async function revoke(userId) {
  await client.send(new DeleteSecretCommand({
    SecretId: secretId(userId), RecoveryWindowInDays: 7,
  }));
  versionCache.delete(userId);
  return true;
}

module.exports = { loadBlob, saveBlob, revoke, secretId };

'use strict';
/**
 * Credential provider dispatch.
 *
 *   WECOM_SECRETS_PROVIDER=aws  (default) Secrets Manager, for production
 *   WECOM_SECRETS_PROVIDER=env  single-user environment variable injection, **for local/CI end-to-end verification only**
 *
 * Why they are split: the AWS implementation loads @aws-sdk at require time, and running e2e locally
 * should not force installing the SDK or configuring credentials. The concrete implementation is
 * loaded lazily on first call.
 */

const PROVIDER = process.env.WECOM_SECRETS_PROVIDER || 'aws';

let impl = null;
function get() {
  if (impl) return impl;
  if (PROVIDER === 'env') {
    impl = require('./secrets-env');
  } else {
    impl = require('./secrets-aws');
  }
  return impl;
}

module.exports = {
  loadBlob: (userId) => get().loadBlob(userId),
  saveBlob: (userId, blob, who) => get().saveBlob(userId, blob, who),
  revoke: (userId) => get().revoke(userId),
  provider: PROVIDER,
};

'use strict';
/**
 * Read-only mode: decides which WeCom methods may be exposed when WECOM_READ_ONLY is 1, true or yes.
 *
 * Why it exists: in the default mode the same agent can read content written by other people
 * (mail, chat messages, documents) and also send messages or mail and modify objects. Text in
 * that content can instruct the model to send or change something ("read then send" prompt
 * injection). Read-only mode removes every method that sends, creates, changes or deletes, so
 * that path does not exist.
 *
 * The decision is an allowlist on the last segment of the dotted method name. Anything not on
 * the list is treated as a write, so a method that WeCom adds later is hidden in read-only mode
 * until someone reviews it (fail closed).
 *
 *   get, list, search, query   read data
 *   download                   reads a file the user can already access; nothing changes in WeCom
 */
const READ_VERBS = new Set(['get', 'list', 'search', 'query', 'download']);

function isReadMethod(method) {
  const verb = String(method || '').split('.').pop();
  return READ_VERBS.has(verb);
}

/** Keep only the read methods of a catalog object { method: toolDef }. */
function filterCatalog(allTools, readOnly) {
  if (!readOnly) return allTools;
  return Object.fromEntries(Object.entries(allTools).filter(([m]) => isReadMethod(m)));
}

/** Accepts 1/true/yes (case-insensitive), the same values as scripts/deploy.sh. */
function readOnlyFromEnv(env = process.env) {
  return ['1', 'true', 'yes'].includes(String(env.WECOM_READ_ONLY || '').trim().toLowerCase());
}

module.exports = { READ_VERBS, isReadMethod, filterCatalog, readOnlyFromEnv };

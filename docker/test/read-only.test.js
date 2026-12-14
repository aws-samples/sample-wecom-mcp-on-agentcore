'use strict';
/**
 * Read-only mode classification. The method names below are the real catalog at build time
 * (98 methods, 2026-12); every method must be classified on purpose.
 */
const test = require('node:test');
const assert = require('node:assert');
const { isReadMethod, filterCatalog, readOnlyFromEnv } = require('../lib/read-only');

const READS = [
  'calendar.schedules.get', 'calendar.schedules.list', 'calendar.schedules.free.list',
  'calendar.schedules.search', 'chat.groups.list', 'chat.messages.list', 'contact.users.search',
  'disk.files.download', 'disk.files.get', 'disk.files.list', 'disk.files.search',
  'doc.contents.get', 'doc.search', 'mail.get', 'mail.search', 'media.download', 'meeting.get',
  'meeting.list', 'meeting.rooms.search', 'message.files.get', 'smartsheet.records.query',
  'smartsheet.records.list', 'todo.get', 'todo.list',
];
const WRITES = [
  'message.send', 'message.aibot.send', 'mail.send', 'calendar.schedules.create',
  'calendar.schedules.update', 'calendar.schedules.cancel', 'meeting.create', 'meeting.cancel',
  'doc.create', 'doc.contents.append', 'doc.contents.overwrite', 'doc.members.update',
  'doc.import', 'disk.files.upload', 'disk.files.rename', 'disk.folders.create', 'media.upload',
  'sheet.cells.batchset', 'sheet.rows.append', 'smartsheet.records.add',
  'smartsheet.records.delete', 'todo.create', 'todo.finish', 'todo.delete',
];

test('read methods are allowed', () => {
  for (const m of READS) assert.ok(isReadMethod(m), m);
});

test('send, create, change and delete methods are blocked', () => {
  for (const m of WRITES) assert.ok(!isReadMethod(m), m);
});

test('unknown verbs fail closed', () => {
  for (const m of ['calendar.schedules.share', 'todo.archive', 'x', '', null]) {
    assert.ok(!isReadMethod(m), String(m));
  }
});

test('filterCatalog keeps everything when read-only is off', () => {
  const cat = { 'message.send': {}, 'todo.list': {} };
  assert.deepStrictEqual(Object.keys(filterCatalog(cat, false)), ['message.send', 'todo.list']);
});

test('filterCatalog keeps only read methods when read-only is on', () => {
  const cat = { 'message.send': {}, 'todo.list': {}, 'mail.send': {}, 'mail.get': {} };
  assert.deepStrictEqual(Object.keys(filterCatalog(cat, true)), ['todo.list', 'mail.get']);
});

test('WECOM_READ_ONLY accepts 1, true or yes (case-insensitive), like deploy.sh', () => {
  for (const v of ['true', 'TRUE', '1', 'yes', 'Yes', ' true ']) {
    assert.strictEqual(readOnlyFromEnv({ WECOM_READ_ONLY: v }), true, v);
  }
  for (const v of [undefined, '', 'false', '0', 'no', 'on']) {
    assert.strictEqual(readOnlyFromEnv({ WECOM_READ_ONLY: v }), false, String(v));
  }
});

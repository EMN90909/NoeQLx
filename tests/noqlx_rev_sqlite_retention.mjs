import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'noqlx-rev-sqlite-'));
const dbPath = path.join(tmpDir, 'rev_prod.sqlite');
const schemaSql = fs.readFileSync(new URL('../schema/rev_journal.sql', import.meta.url), 'utf8');

const db = new DatabaseSync(dbPath);
db.exec(schemaSql);

// Insert two traces: one expired (retention_until_ms = 1000), one active (retention_until_ms = 9999999999999)
const insertTrace = db.prepare(`
  INSERT INTO rev_traces (trace_id, execution_id, compiler_hash, runtime_hash, package_hash, root_hash, retention_until_ms, redacted, created_at_ms)
  VALUES (?, ?, 'comp-0.1.6', 'rt-0.1.6', 'local', ?, ?, 0, ?)
`);
insertTrace.run('trace-expired', 'exec-1', 'root-1', 1000, 500);
insertTrace.run('trace-active', 'exec-2', 'root-2', 9999999999999, 500);

const insertEvent = db.prepare(`
  INSERT INTO rev_events (trace_id, sequence, parent_event_id, effect_id, call_site_id, input_schema, input_hash, input_payload, result_schema, result_payload, result_hash, clock_ms, policy_decision, status, event_hash)
  VALUES (?, ?, ?, ?, 'site:1', '()', 'ih', 'ip', '()', 'rp', 'rh', 1000, 'allow', 'committed', 'eh')
`);
insertEvent.run('trace-expired', 1, 0, 'Clock.clockMillis');
insertEvent.run('trace-active', 1, 0, 'Clock.clockMillis');
insertEvent.run('trace-active', 2, 1, 'Database.query');

// Causal query
const children = db.prepare('SELECT COUNT(*) AS c FROM rev_events WHERE trace_id = ? AND parent_event_id = ?').get('trace-active', 1);
assert.equal(children.c, 1);

// Retention eviction at nowMs = 2000
const nowMs = 2000;
db.prepare('DELETE FROM rev_events WHERE trace_id IN (SELECT trace_id FROM rev_traces WHERE retention_until_ms <= ?)').run(nowMs);
db.prepare('DELETE FROM rev_traces WHERE retention_until_ms <= ?').run(nowMs);

const remainingTraces = db.prepare('SELECT trace_id FROM rev_traces').all();
assert.deepEqual(remainingTraces.map((r) => r.trace_id), ['trace-active']);

db.close();
fs.rmSync(tmpDir, { recursive: true, force: true });
console.log('PASS: noqlx_rev_sqlite_retention (real SQLite schema, causal query, TTL retention & deletion)');

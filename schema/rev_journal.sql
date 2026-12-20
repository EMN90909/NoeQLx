-- NoeQLx REV Journal & Snapshot Schema
CREATE TABLE IF NOT EXISTS rev_traces (
    trace_id TEXT PRIMARY KEY,
    execution_id TEXT NOT NULL,
    parent_trace_id TEXT,
    forked_at_sequence INTEGER DEFAULT 0,
    compiler_hash TEXT NOT NULL,
    runtime_hash TEXT NOT NULL,
    package_hash TEXT NOT NULL,
    root_hash TEXT NOT NULL,
    retention_until_ms INTEGER NOT NULL,
    redacted INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rev_events (
    trace_id TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    parent_event_id INTEGER NOT NULL DEFAULT 0,
    effect_id TEXT NOT NULL,
    call_site_id TEXT NOT NULL,
    input_schema TEXT NOT NULL,
    input_hash TEXT NOT NULL,
    input_payload TEXT NOT NULL,
    result_schema TEXT NOT NULL,
    result_payload TEXT NOT NULL,
    result_hash TEXT NOT NULL,
    clock_ms INTEGER NOT NULL,
    policy_decision TEXT NOT NULL,
    status TEXT NOT NULL,
    event_hash TEXT NOT NULL,
    PRIMARY KEY (trace_id, sequence)
);

CREATE INDEX IF NOT EXISTS idx_rev_events_causal
    ON rev_events(trace_id, parent_event_id, sequence);

CREATE TABLE IF NOT EXISTS rev_snapshots (
    trace_id TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    state_hash TEXT NOT NULL,
    state_payload TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (trace_id, sequence)
);

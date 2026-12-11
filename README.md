# NoeQLx (`noqlx`) — Unified Async PostgreSQL & SQLite Connector for Noqeri

**License:** MIT  
**Stash Package:** `noqeri/noqlx`  
**Target Backends:** Noqeri LLVM AOT (`-O3 --thinlto`) + Portable C11 (`--backend=c`)

NoeQLx is Noqeri's unified, zero-GC, type-safe database connector and connection pool for **PostgreSQL** (`postgres://...`) and **SQLite** (`sqlite://...`) behind one consistent API.

## Architecture & Module Layout

- `src/noqlx.noqeri` — Public API (`Pool`, `PoolOptions`, `PoolConn`, `Tx`, `Query`, `QueryAs<T>`, `Row`, `DbValue`, `DbError`, `pool_connect`, `pool_acquire`, `pool_acquire_readonly`, `pool_begin`, `query`, `query_execute`, `query_fetch_one`, `query_fetch_optional`, `query_fetch_all`, `query_fetch_stream_nqonl`).
- `src/pool.noqeri` — Bounded async pool (`acquire_timeout`, `statement_timeout`, `idle_timeout`, health check ping, read-only SQLite WAL reader separation).
- `src/tx.noqeri` — Scoped transaction & savepoint guards (`tx_begin`, `tx_commit`, `tx_rollback`, `tx_savepoint`, `tx_rollback_to`, `tx_guard_drop` auto-rollback on early exit).
- `src/row.noqeri` — Zero-copy column accessors, `Etch<T>` monomorphized `QueryAs<T>`, structured `DbError` HTTP status mapping (`409` Conflict, `400` Bad Request, `404` Not Found, `504` Gateway Timeout), and native JSON / NQON / NQONL / NQSV exporters.
- `src/sqlite_driver.noqeri` — SQLite WAL pool driver (`journal_mode=WAL`, `foreign_keys=ON`, prepared statement LRU cache, `$1` -> `?1` rewriter, `sqlite3_interrupt`, `sqlite_pragma` escape hatch).
- `src/pg_driver.noqeri` — Non-blocking PostgreSQL v3 wire driver (MD5 + SCRAM-SHA-256 auth, extended query pipeline with prepared statement cache, `SQLSTATE` classification, out-of-band `CancelRequest`, `LISTEN`/`NOTIFY`).
- `src/schema_check.noqeri` — Static `.noeql` schema table/column/placeholder validator and SQL interpolation blocker (`${...}`).
- `native/` — C11 pool & wire engine (`noqlx_core.c`), `#![no_std]` Rust SWAR parser/SHA-256/HMAC-SHA-256/PBKDF2/MD5 crate (`noqlx_rs.rs`), and Zig/C11 monotonic clock & deadline helpers (`noqlx_zig.zig` / `noqlx_zig_compat.c`).

## Verification & Observed Benchmarks

- `noqeri run tests/noqlx_test.noqeri`, `--backend=c -O3`, and `--backend=llvm -O3 --thinlto`: `NOQLX_UNIT_PASS`.
- `node tests/e2e_bench_test.mjs`:
  - **PostgreSQL v3 Wire E2E**: MD5 auth, SCRAM-SHA-256 auth, statement cache reuse (`Parse` skipped on cache hits), SQLSTATE `23505` -> HTTP `409`, transactions, `LISTEN`/`NOTIFY`, and TCP `CancelRequest` all verified (`PG_WIRE_E2E_PASS`).
  - **50-Connection HTTP + SQLite WAL (`GET /users/1`, 2s keep-alive)**:
    - **Scurry + NoeQLx (LLVM AOT)**: `32,156 req/s`, `p50 1.347 ms`, `p99 5.922 ms`, `4.48 MB` peak RSS (`2,959 KB` binary with statically linked SQLite).
    - **Rust `std` + `libsqlite3`**: `25,460 req/s`, `2.43 MB` RSS (`4,446 KB` binary).
    - **Node `http` + `node:sqlite`**: `9,002 req/s`, `p50 4.441 ms`, `p99 16.474 ms`, `51.64 MB` peak RSS.

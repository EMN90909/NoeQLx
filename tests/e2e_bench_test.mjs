// SPDX-License-Identifier: MIT
import fs from "node:fs";
import path from "node:path";
import net from "node:net";
import crypto from "node:crypto";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const SCURRY_ROOT = path.resolve(ROOT, "../Tern/scurry");
const NOQERI = process.env.NOQERI_COMPILER || "/home/antigravity/EMN90909/Noqeri/build/noqeri";
const TMP = fs.mkdtempSync("/tmp/noqlx-e2e-");

function readProcRssKb(pid) {
  try {
    const s = fs.readFileSync(`/proc/${pid}/status`, "utf8");
    const m = s.match(/VmRSS:\s+(\d+)\s+kB/);
    return m ? Number(m[1]) : 0;
  } catch {
    return 0;
  }
}

function rawHttp(port, rawReq) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: "127.0.0.1", port }, () => sock.write(rawReq));
    const chunks = [];
    sock.on("data", (d) => chunks.push(d));
    sock.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    sock.on("error", reject);
  });
}

async function waitPort(port, proc) {
  const t0 = performance.now();
  for (let i = 0; i < 300; i++) {
    try {
      await new Promise((res, rej) => {
        const s = net.createConnection({ host: "127.0.0.1", port }, () => { s.end(); res(); });
        s.on("error", rej);
      });
      return performance.now() - t0;
    } catch {
      if (proc.exitCode !== null) throw new Error(`Server exited early with ${proc.exitCode}`);
      await new Promise((r) => setTimeout(r, 5));
    }
  }
  throw new Error(`Timed out waiting for port ${port}`);
}

async function benchKeepAlive(port, pid, pathStr, connections = 50, durationMs = 2000) {
  const reqBuf = Buffer.from(`GET ${pathStr} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n`);
  const latencies = [];
  let totalOk = 0;
  let peakRssKb = readProcRssKb(pid);
  const stopAt = performance.now() + durationMs;
  const rssTimer = setInterval(() => {
    const k = readProcRssKb(pid);
    if (k > peakRssKb) peakRssKb = k;
  }, 40);

  async function worker() {
    return new Promise((resolve) => {
      const sock = net.createConnection({ host: "127.0.0.1", port });
      sock.setNoDelay(true);
      let buf = "";
      let reqStart = 0;
      const sendNext = () => {
        if (performance.now() >= stopAt) { sock.end(); return; }
        reqStart = performance.now();
        sock.write(reqBuf);
      };
      sock.on("connect", sendNext);
      sock.on("data", (chunk) => {
        buf += chunk.toString("latin1");
        for (;;) {
          const hdrEnd = buf.indexOf("\r\n\r\n");
          if (hdrEnd === -1) break;
          const clMatch = buf.slice(0, hdrEnd).match(/Content-Length:\s*(\d+)/i);
          const bodyLen = clMatch ? Number(clMatch[1]) : 0;
          const totalLen = hdrEnd + 4 + bodyLen;
          if (buf.length < totalLen) break;
          buf = buf.slice(totalLen);
          latencies.push(performance.now() - reqStart);
          totalOk++;
          sendNext();
        }
      });
      sock.on("close", resolve);
      sock.on("error", resolve);
    });
  }

  const t0 = performance.now();
  await Promise.all(Array.from({ length: connections }, () => worker()));
  clearInterval(rssTimer);
  const elapsedSec = (performance.now() - t0) / 1000;
  latencies.sort((a, b) => a - b);
  return {
    rps: Math.round(totalOk / elapsedSec),
    total_ok: totalOk,
    p50_ms: Number((latencies[Math.floor(latencies.length * 0.5)] || 0).toFixed(3)),
    p99_ms: Number((latencies[Math.floor(latencies.length * 0.99)] || 0).toFixed(3)),
    peak_rss_mb: Number((peakRssKb / 1024).toFixed(2)),
  };
}

// ---------- Embedded PostgreSQL v3 Wire Protocol Mock Server (MD5 + SCRAM-SHA-256 + Extended Query + Cancel + Notify) ----------
function pgMsg(typeChar, payloadBuf) {
  const b = Buffer.alloc(5 + payloadBuf.length);
  b.writeUInt8(typeChar.charCodeAt(0), 0);
  b.writeInt32BE(4 + payloadBuf.length, 1);
  payloadBuf.copy(b, 5);
  return b;
}

function startPgMockServer(authMode = "md5") {
  const metrics = { parses: 0, binds: 0, executes: 0, cancels: 0, scramOk: false, md5Ok: false };
  const users = [{ id: 1, email: "pg@noqeri.dev", score: "99.5" }];

  const server = net.createServer((sock) => {
    let rx = Buffer.alloc(0);
    let authed = false;
    let scramState = {};
    let txStatus = "I";
    const stmts = new Map();
    const md5Salt = Buffer.from([0x11, 0x22, 0x33, 0x44]);

    const sendReady = () => sock.write(pgMsg("Z", Buffer.from(txStatus)));

    sock.on("data", (chunk) => {
      rx = Buffer.concat([rx, chunk]);
      while (rx.length >= 4) {
        if (!authed && scramState.step === undefined) {
          const len = rx.readInt32BE(0);
          if (rx.length < len) break;
          const body = rx.subarray(0, len);
          rx = rx.subarray(len);
          const code = body.readInt32BE(4);
          if (code === 80877102) {
            const pid = body.readInt32BE(8);
            const sec = body.readInt32BE(12);
            if (pid === 9001 && sec === 0x1337beef) metrics.cancels++;
            sock.end();
            return;
          }
          if (authMode === "md5") {
            const p = Buffer.alloc(8);
            p.writeInt32BE(5, 0);
            md5Salt.copy(p, 4);
            sock.write(pgMsg("R", p));
            scramState.step = "await_md5";
          } else {
            const mech = Buffer.from("SCRAM-SHA-256\0\0", "utf8");
            const p = Buffer.alloc(4 + mech.length);
            p.writeInt32BE(10, 0);
            mech.copy(p, 4);
            sock.write(pgMsg("R", p));
            scramState.step = "await_sasl_init";
          }
          continue;
        }

        if (rx.length < 5) break;
        const mtype = String.fromCharCode(rx[0]);
        const mlen = rx.readInt32BE(1);
        if (rx.length < 1 + mlen) break;
        const payload = rx.subarray(5, 1 + mlen);
        rx = rx.subarray(1 + mlen);

        if (!authed && mtype === "p") {
          if (scramState.step === "await_md5") {
            const got = payload.toString("utf8").replace(/\0+$/, "");
            const inner = crypto.createHash("md5").update("s3cr3tdemo").digest("hex");
            const expected = "md5" + crypto.createHash("md5").update(Buffer.concat([Buffer.from(inner), md5Salt])).digest("hex");
            assert.equal(got, expected, "PG MD5 digest mismatch");
            metrics.md5Ok = true;
            authed = true;
            const okPkt = Buffer.alloc(4); okPkt.writeInt32BE(0, 0);
            const bk = Buffer.alloc(8); bk.writeInt32BE(9001, 0); bk.writeInt32BE(0x1337beef, 4);
            sock.write(Buffer.concat([pgMsg("R", okPkt), pgMsg("K", bk)]));
            sendReady();
          } else if (scramState.step === "await_sasl_init") {
            const nul = payload.indexOf(0);
            const initLen = payload.readInt32BE(nul + 1);
            const cf = payload.subarray(nul + 5, nul + 5 + initLen).toString("utf8");
            scramState.clientFirstBare = cf.replace(/^n,,/, "");
            const clientNonce = scramState.clientFirstBare.match(/r=([^,]+)/)[1];
            scramState.srvNonce = clientNonce + "SrvNoQLx";
            scramState.salt = Buffer.from("saltsaltsalt1234");
            scramState.srvFirst = `r=${scramState.srvNonce},s=${scramState.salt.toString("base64")},i=16`;
            const sfBuf = Buffer.from(scramState.srvFirst);
            const p = Buffer.alloc(4 + sfBuf.length);
            p.writeInt32BE(11, 0);
            sfBuf.copy(p, 4);
            sock.write(pgMsg("R", p));
            scramState.step = "await_sasl_final";
          } else if (scramState.step === "await_sasl_final") {
            const cfFinal = payload.toString("utf8");
            const proofB64 = cfFinal.match(/,p=(.+)$/)[1];
            const salted = crypto.pbkdf2Sync("s3cr3t", scramState.salt, 16, 32, "sha256");
            const clientKey = crypto.createHmac("sha256", salted).update("Client Key").digest();
            const storedKey = crypto.createHash("sha256").update(clientKey).digest();
            const cfNoProof = cfFinal.replace(/,p=.+$/, "");
            const authMsg = `${scramState.clientFirstBare},${scramState.srvFirst},${cfNoProof}`;
            const clientSig = crypto.createHmac("sha256", storedKey).update(authMsg).digest();
            const expectedProof = Buffer.alloc(32);
            for (let i = 0; i < 32; i++) expectedProof[i] = clientKey[i] ^ clientSig[i];
            assert.equal(proofB64, expectedProof.toString("base64"), "SCRAM proof mismatch");
            metrics.scramOk = true;
            authed = true;
            const okPkt = Buffer.alloc(4); okPkt.writeInt32BE(0, 0);
            const bk = Buffer.alloc(8); bk.writeInt32BE(9001, 0); bk.writeInt32BE(0x1337beef, 4);
            sock.write(Buffer.concat([pgMsg("R", okPkt), pgMsg("K", bk)]));
            sendReady();
          }
          continue;
        }

        if (mtype === "P") {
          metrics.parses++;
          const z1 = payload.indexOf(0);
          const name = payload.subarray(0, z1).toString("utf8");
          const z2 = payload.indexOf(0, z1 + 1);
          const sql = payload.subarray(z1 + 1, z2).toString("utf8");
          stmts.set(name, sql);
          sock.write(pgMsg("1", Buffer.alloc(0)));
        } else if (mtype === "B") {
          metrics.binds++;
          const z1 = payload.indexOf(0);
          const z2 = payload.indexOf(0, z1 + 1);
          const sname = payload.subarray(z1 + 1, z2).toString("utf8");
          let off = z2 + 1;
          const nfmt = payload.readInt16BE(off); off += 2 + nfmt * 2;
          const nprm = payload.readInt16BE(off); off += 2;
          const vals = [];
          for (let i = 0; i < nprm; i++) {
            const fl = payload.readInt32BE(off); off += 4;
            if (fl < 0) vals.push(null);
            else { vals.push(payload.subarray(off, off + fl).toString("utf8")); off += fl; }
          }
          scramState.lastSql = stmts.get(sname) || "";
          scramState.lastParams = vals;
          sock.write(pgMsg("2", Buffer.alloc(0)));
        } else if (mtype === "D") {
          const sql = scramState.lastSql || "";
          if (sql.toUpperCase().startsWith("SELECT") && !sql.includes("pg_notify")) {
            const cols = ["id", "email", "score"];
            const parts = [Buffer.alloc(2)];
            parts[0].writeInt16BE(cols.length, 0);
            for (const col of cols) {
              const cn = Buffer.from(col + "\0");
              const meta = Buffer.alloc(18);
              meta.writeInt32BE(col === "id" ? 23 : 25, 6);
              meta.writeInt16BE(col === "id" ? 4 : -1, 10);
              parts.push(cn, meta);
            }
            sock.write(pgMsg("T", Buffer.concat(parts)));
          } else if (sql.includes("pg_notify")) {
            sock.write(pgMsg("T", Buffer.from([0, 1, 0x6f, 0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0])));
          } else {
            sock.write(pgMsg("n", Buffer.alloc(0)));
          }
        } else if (mtype === "E") {
          metrics.executes++;
          const sql = (scramState.lastSql || "").trim();
          const up = sql.toUpperCase();
          if (up === "BEGIN") {
            txStatus = "T";
            sock.write(pgMsg("C", Buffer.from("BEGIN\0")));
          } else if (up === "COMMIT") {
            txStatus = "I";
            sock.write(pgMsg("C", Buffer.from("COMMIT\0")));
          } else if (up === "ROLLBACK") {
            txStatus = "I";
            sock.write(pgMsg("C", Buffer.from("ROLLBACK\0")));
          } else if (sql.includes("pg_notify")) {
            const chan = scramState.lastParams[0] || "events";
            const pay = scramState.lastParams[1] || "ok";
            const np = Buffer.alloc(4 + chan.length + 1 + pay.length + 1);
            np.writeInt32BE(9001, 0);
            Buffer.from(chan + "\0" + pay + "\0").copy(np, 4);
            sock.write(pgMsg("A", np));
            sock.write(pgMsg("C", Buffer.from("SELECT 1\0")));
          } else if (up.startsWith("INSERT")) {
            const email = scramState.lastParams[0];
            if (users.some((u) => u.email === email)) {
              sock.write(pgMsg("E", Buffer.from("SERROR\0C23505\0Mduplicate key value violates unique constraint\0\0")));
            } else {
              users.push({ id: users.length + 1, email, score: scramState.lastParams[1] || "10" });
              sock.write(pgMsg("C", Buffer.from("INSERT 0 1\0")));
            }
          } else if (up.startsWith("SELECT")) {
            const idTarget = scramState.lastParams.length ? Number(scramState.lastParams[0]) : 1;
            const found = users.filter((u) => u.id === idTarget);
            for (const row of found) {
              const flds = [String(row.id), row.email, row.score];
              const parts = [Buffer.alloc(2)];
              parts[0].writeInt16BE(flds.length, 0);
              for (const fv of flds) {
                const fb = Buffer.from(fv);
                const lb = Buffer.alloc(4);
                lb.writeInt32BE(fb.length, 0);
                parts.push(lb, fb);
              }
              sock.write(pgMsg("D", Buffer.concat(parts)));
            }
            sock.write(pgMsg("C", Buffer.from(`SELECT ${found.length}\0`)));
          } else {
            sock.write(pgMsg("C", Buffer.from("OK\0")));
          }
        } else if (mtype === "S") {
          sendReady();
        } else if (mtype === "X") {
          sock.end();
          return;
        }
      }
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({ server, port: server.address().port, metrics });
    });
  });
}

async function run() {
  // 1. Phase 2: PostgreSQL Wire E2E Test (both MD5 and SCRAM-SHA-256 auth + Cached Extended Query + SQLSTATE 23505 + NOTIFY + CancelRequest)
  const pgMd5 = await startPgMockServer("md5");
  const pgScram = await startPgMockServer("scram");

  const pgTestSrc = path.join(TMP, "pg_e2e.noqeri");
  const pgTestBin = path.join(TMP, "pg_e2e");
  fs.writeFileSync(pgTestSrc, `// SPDX-License-Identifier: MIT
import "${path.join(ROOT, "src", "noqlx.noqeri")}"
function test_pg(uri: string): int {
    let opts: PoolOptions
    pool_options_default(&opts)
    opts.min_connections = 1 as u32
    opts.max_connections = 4 as u32
    let p: Pool
    if !pool_connect(uri, &opts, &p) { print(p.last_err.message); return 1 }
    if p.driver != pg_driver_id() { pool_close(&p); return 2 }
    if !pool_health_check(&p) { pool_close(&p); return 3 }

    let c: PoolConn
    if !pool_acquire(&p, &c) { pool_close(&p); return 4 }

    // Parameterized SELECT + statement cache repeat
    let i: int = 0
    while i < 3 {
        let q: Query
        if !query(&c, "SELECT id, email, score FROM users WHERE id = $1", &q) { pool_release(&c); pool_close(&p); return 5 }
        query_bind_i64(&q, 1 as i64)
        let rs: ResultSet
        if !query_fetch_one(&q, &rs) { pool_release(&c); pool_close(&p); return 6 }
        let r0: Row
        result_row(&rs, 0 as i32, &r0)
        if !noqlx_str_eq(row_get_text(&r0, 1 as i32), "pg@noqeri.dev") { result_free(&rs); pool_release(&c); pool_close(&p); return 7 }
        result_free(&rs)
        i = i + 1
    }

    // Unique SQLSTATE 23505 -> UniqueViolation (HTTP 409)
    let qdup: Query
    query(&c, "INSERT INTO users (email, score) VALUES ($1, $2)", &qdup)
    query_bind_text(&qdup, "pg@noqeri.dev")
    query_bind_f64(&qdup, 11.0)
    if query_execute(&qdup) != -1 as i32 { pool_release(&c); pool_close(&p); return 8 }
    if qdup.last_err.kind != err_unique_violation() || qdup.last_err.http_status != 409 as i32 {
        pool_release(&c); pool_close(&p); return 9
    }

    // Transaction commit & rollback
    let tx: Tx
    if !conn_begin(&c, &tx) { pool_release(&c); pool_close(&p); return 10 }
    if !tx_commit(&tx) { pool_release(&c); pool_close(&p); return 11 }

    // LISTEN / NOTIFY
    if !pg_notify(c.handle, "jobs", "done") { pool_release(&c); pool_close(&p); return 12 }
    if !noqlx_str_eq(pg_poll_notify(c.handle, 50 as i32), "jobs:done") { pool_release(&c); pool_close(&p); return 13 }

    // CancelRequest TCP packet
    if !pg_cancel_query(c.handle) { pool_release(&c); pool_close(&p); return 14 }

    pool_release(&c)

    // Pipelined PG batch exec (single TCP send/flush of P+B+E... + S)
    if pool_batch_exec(&p, "BEGIN; SELECT id, email, score FROM users WHERE id = 1; COMMIT") < 0 as i64 {
        pool_close(&p); return 15
    }

    pool_close(&p)
    return 0
}
function main(): int {
    let rc1: int = test_pg("postgres://demo:s3cr3t@127.0.0.1:${pgMd5.port}/prod")
    if rc1 != 0 { print("PG_MD5_ERR"); print(rc1); return rc1 }
    let rc2: int = test_pg("postgres://demo:s3cr3t@127.0.0.1:${pgScram.port}/prod")
    if rc2 != 0 { print("PG_SCRAM_ERR"); print(rc2); return 100 + rc2 }
    print("PG_WIRE_E2E_PASS")
    return 0
}
let _rc: int = main()
`);
  execFileSync(NOQERI, [
    "build-exe", pgTestSrc, pgTestBin, "--backend=llvm", "-O3", "--thinlto",
  ], { cwd: ROOT, stdio: "inherit" });
  const pgOut = await new Promise((resolve, reject) => {
    const p = spawn(pgTestBin, [], { stdio: ["ignore", "pipe", "pipe"] });
    let out = "", err = "";
    p.stdout.on("data", (d) => (out += d.toString()));
    p.stderr.on("data", (d) => (err += d.toString()));
    p.on("close", (code) => {
      if (code === 0) resolve(out);
      else reject(new Error(`pg_e2e exit=${code}\n${out}\n${err}`));
    });
  });
  assert(pgOut.includes("PG_WIRE_E2E_PASS"), `PG E2E output: ${pgOut}`);
  assert(pgMd5.metrics.md5Ok && pgMd5.metrics.cancels === 1 && pgMd5.metrics.parses < pgMd5.metrics.executes, JSON.stringify(pgMd5.metrics));
  assert(pgScram.metrics.scramOk && pgScram.metrics.cancels === 1 && pgScram.metrics.parses < pgScram.metrics.executes, JSON.stringify(pgScram.metrics));
  pgMd5.server.close();
  pgScram.server.close();

  if (!fs.existsSync(SCURRY_ROOT)) {
    console.log(JSON.stringify({
      pg_v3_wire_e2e: {
        md5_auth_passed: pgMd5.metrics.md5Ok,
        scram_sha256_auth_passed: pgScram.metrics.scramOk,
        stmt_cache_hits_saved_parse: (pgMd5.metrics.executes > pgMd5.metrics.parses) && (pgScram.metrics.executes > pgScram.metrics.parses),
        cancel_requests_received: pgMd5.metrics.cancels + pgScram.metrics.cancels,
      },
      scurry_plus_noqlx_parity: "skipped (../Tern/scurry not present)",
    }, null, 2));
    fs.rmSync(TMP, { recursive: true, force: true });
    return;
  }

  // 2. Phase 3 & 4: Build Scurry + NoeQLx + Rill Concurrent HTTP CRUD Binary
  const srvSrc = path.join(TMP, "scurry_noqlx_srv.noqeri");
  const srvBin = path.join(TMP, "scurry_noqlx_srv");
  const dbFile = path.join(TMP, "bench_wal.db");
  const HTTP_PORT = 18095;
  fs.writeFileSync(srvSrc, `// SPDX-License-Identifier: MIT
import "${path.join(ROOT, "examples", "crud_server.noqeri")}"
let _rc: int = run_crud_server("sqlite://${dbFile}", "127.0.0.1", ${HTTP_PORT} as u16, 4 as u32)
`);

  // Link NoeQLx + Scurry native polyglot objects cleanly into one static LLVM AOT binary
  execFileSync(NOQERI, [
    "build-exe", srvSrc, srvBin, "--backend=llvm", "-O3", "--thinlto",
    "--link", path.join(ROOT, "examples", "scurry_noqlx_bridge.c"),
    "--link", path.join(SCURRY_ROOT, "native", "scurry_core.c"),
    "--link", path.join(SCURRY_ROOT, "native", "scurry_zig_compat.c"),
    "--link", path.join(SCURRY_ROOT, "native", "scurry_rs", "src", "lib.rs"),
  ], { cwd: ROOT, stdio: "inherit" });

  const srvSizeKb = Math.round(fs.statSync(srvBin).size / 1024);
  const procScurry = spawn(srvBin, [], { stdio: "ignore" });
  const coldStartScurry = await waitPort(HTTP_PORT, procScurry);
  const idleRssScurry = Number((readProcRssKb(procScurry.pid) / 1024).toFixed(2));
  let scurryBench;
  try {
    const h = await rawHttp(HTTP_PORT, "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert(h.includes("200 OK") && h.includes("noqlx+scurry"), h);

    const g1 = await rawHttp(HTTP_PORT, "GET /users/1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert(g1.includes("200 OK") && g1.includes("ada@noqeri.dev"), g1);

    const gMiss = await rawHttp(HTTP_PORT, "GET /users/999 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert(gMiss.includes("404 Not Found"), gMiss);

    const postBody = "{\"email\":\"grace@noqeri.dev\"}";
    const pNew = await rawHttp(HTTP_PORT, `POST /users HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(postBody)}\r\nConnection: close\r\n\r\n${postBody}`);
    assert(pNew.includes("201 Created") && pNew.includes("grace@noqeri.dev"), pNew);

    const pDup = await rawHttp(HTTP_PORT, `POST /users HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(postBody)}\r\nConnection: close\r\n\r\n${postBody}`);
    assert(pDup.includes("409 Conflict") && pDup.includes("duplicate email"), pDup);

    const gNqonl = await rawHttp(HTTP_PORT, "GET /users HTTP/1.1\r\nHost: x\r\nAccept: application/nqonl\r\nConnection: close\r\n\r\n");
    assert(gNqonl.includes("Content-Type: application/nqonl") && gNqonl.includes("email=\"grace@noqeri.dev\""), gNqonl);

    scurryBench = await benchKeepAlive(HTTP_PORT, procScurry.pid, "/users/1", 50, 2000);
  } finally {
    procScurry.kill("SIGTERM");
    await new Promise((r) => procScurry.on("close", r));
  }

  // 3. Benchmark Comparator A: Node.js HTTP + node:sqlite (DatabaseSync WAL + prepared stmt)
  const nodeJsSrv = path.join(TMP, "node_sqlite_srv.mjs");
  const NODE_PORT = 18096;
  fs.writeFileSync(nodeJsSrv, `
import http from "node:http";
import { DatabaseSync } from "node:sqlite";
const db = new DatabaseSync("${TMP}/node_wal.db");
db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE, score REAL, active INTEGER); INSERT OR IGNORE INTO users VALUES (1, 'ada@noqeri.dev', 99.5, 1);");
const stmt = db.prepare("SELECT id, email, score FROM users WHERE id = ?");
const srv = http.createServer((req, res) => {
  if (req.url === "/users/1") {
    const row = stmt.get(1);
    const body = JSON.stringify([row]);
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) });
    res.end(body);
  } else {
    res.writeHead(404); res.end("{}");
  }
});
srv.listen(${NODE_PORT}, "127.0.0.1");
`);
  const procNode = spawn("node", [nodeJsSrv], { stdio: "ignore" });
  const coldStartNode = await waitPort(NODE_PORT, procNode);
  const idleRssNode = Number((readProcRssKb(procNode.pid) / 1024).toFixed(2));
  let nodeBench;
  try {
    nodeBench = await benchKeepAlive(NODE_PORT, procNode.pid, "/users/1", 50, 2000);
  } finally {
    procNode.kill("SIGTERM");
    await new Promise((r) => procNode.on("close", r));
  }

  // 4. Benchmark Comparator B: Rust Native (TcpListener thread pool + raw libsqlite3 WAL prepared FFI)
  const rustSrc = path.join(TMP, "rust_sqlx_style.rs");
  const rustBin = path.join(TMP, "rust_sqlx_style");
  const RUST_PORT = 18097;
  fs.writeFileSync(rustSrc, `
use std::ffi::{CStr, CString};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::raw::{c_char, c_int, c_void};
use std::sync::{Arc, Mutex};
use std::thread;

#[repr(C)] struct sqlite3(u8);
#[repr(C)] struct sqlite3_stmt(u8);
extern "C" {
    fn sqlite3_open_v2(fn_: *const c_char, db: *mut *mut sqlite3, flags: c_int, vfs: *const c_char) -> c_int;
    fn sqlite3_exec(db: *mut sqlite3, sql: *const c_char, cb: *const c_void, arg: *mut c_void, errmsg: *mut *mut c_char) -> c_int;
    fn sqlite3_prepare_v2(db: *mut sqlite3, sql: *const c_char, nbyte: c_int, stmt: *mut *mut sqlite3_stmt, tail: *mut *const c_char) -> c_int;
    fn sqlite3_bind_int64(stmt: *mut sqlite3_stmt, idx: c_int, val: i64) -> c_int;
    fn sqlite3_step(stmt: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_column_text(stmt: *mut sqlite3_stmt, col: c_int) -> *const u8;
    fn sqlite3_reset(stmt: *mut sqlite3_stmt) -> c_int;
}
fn main() {
    let mut db: *mut sqlite3 = std::ptr::null_mut();
    let path = CString::new("${TMP}/rust_wal.db").unwrap();
    unsafe {
        sqlite3_open_v2(path.as_ptr(), &mut db, 6, std::ptr::null());
        let init = CString::new("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, score REAL); INSERT OR IGNORE INTO users VALUES (1,'ada@noqeri.dev',99.5);").unwrap();
        sqlite3_exec(db, init.as_ptr(), std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut());
    }
    let listener = TcpListener::bind("127.0.0.1:${RUST_PORT}").unwrap();
    let l = Arc::new(listener);
    for _ in 0..4 {
        let lc = Arc::clone(&l);
        let db_addr = db as usize;
        let _mu = Arc::new(Mutex::new(()));
        thread::spawn(move || {
            let dbp = db_addr as *mut sqlite3;
            let mut stmt: *mut sqlite3_stmt = std::ptr::null_mut();
            let q = CString::new("SELECT email FROM users WHERE id=?1").unwrap();
            unsafe { sqlite3_prepare_v2(dbp, q.as_ptr(), -1, &mut stmt, std::ptr::null_mut()); }
            for stream in lc.incoming() {
                if let Ok(mut s) = stream {
                    let _ = s.set_nodelay(true);
                    let mut buf = [0u8; 2048];
                    loop {
                        match s.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                let email = unsafe {
                                    sqlite3_reset(stmt);
                                    sqlite3_bind_int64(stmt, 1, 1);
                                    let _ = sqlite3_step(stmt);
                                    let p = sqlite3_column_text(stmt, 0);
                                    CStr::from_ptr(p as *const c_char).to_str().unwrap_or("x")
                                };
                                let body = format!("[{{\\"id\\":1,\\"email\\":\\"{}\\",\\"score\\":99.5}}]", email);
                                let resp = format!("HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\nContent-Length: {}\\r\\nConnection: keep-alive\\r\\n\\r\\n{}", body.len(), body);
                                if s.write_all(resp.as_bytes()).is_err() { break; }
                            }
                        }
                    }
                }
            }
        });
    }
    loop { thread::sleep(std::time::Duration::from_secs(10)); }
}
`);
  execFileSync("rustc", ["--edition", "2021", "-C", "opt-level=3", rustSrc, "-lsqlite3", "-o", rustBin], { stdio: "inherit" });
  const rustSizeKb = Math.round(fs.statSync(rustBin).size / 1024);
  const procRust = spawn(rustBin, [], { stdio: "ignore" });
  const coldStartRust = await waitPort(RUST_PORT, procRust);
  const idleRssRust = Number((readProcRssKb(procRust.pid) / 1024).toFixed(2));
  let rustBench;
  try {
    rustBench = await benchKeepAlive(RUST_PORT, procRust.pid, "/users/1", 50, 2000);
  } finally {
    procRust.kill("SIGTERM");
    await new Promise((r) => procRust.on("close", r));
  }

  console.log(JSON.stringify({
    pg_v3_wire_e2e: {
      md5_auth_passed: pgMd5.metrics.md5Ok,
      scram_sha256_auth_passed: pgScram.metrics.scramOk,
      stmt_cache_hits_saved_parse: (pgMd5.metrics.executes > pgMd5.metrics.parses) && (pgScram.metrics.executes > pgScram.metrics.parses),
      cancel_requests_received: pgMd5.metrics.cancels + pgScram.metrics.cancels,
    },
    scurry_plus_noqlx_parity: true,
    benchmarks_50conn_http_sqlite_wal: {
      scurry_noqlx_llvm: {
        binary_kb: srvSizeKb,
        cold_start_ms: Number(coldStartScurry.toFixed(2)),
        idle_rss_mb: idleRssScurry,
        peak_rss_mb: scurryBench.peak_rss_mb,
        rps: scurryBench.rps,
        p50_ms: scurryBench.p50_ms,
        p99_ms: scurryBench.p99_ms,
      },
      rust_std_sqlite_baseline: {
        binary_kb: rustSizeKb,
        cold_start_ms: Number(coldStartRust.toFixed(2)),
        idle_rss_mb: idleRssRust,
        peak_rss_mb: rustBench.peak_rss_mb,
        rps: rustBench.rps,
        p50_ms: rustBench.p50_ms,
        p99_ms: rustBench.p99_ms,
      },
      node_http_sqlite: {
        cold_start_ms: Number(coldStartNode.toFixed(2)),
        idle_rss_mb: idleRssNode,
        peak_rss_mb: nodeBench.peak_rss_mb,
        rps: nodeBench.rps,
        p50_ms: nodeBench.p50_ms,
        p99_ms: nodeBench.p99_ms,
      },
    },
  }, null, 2));

  fs.rmSync(TMP, { recursive: true, force: true });
}

run().catch((err) => {
  console.error(err);
  fs.rmSync(TMP, { recursive: true, force: true });
  process.exit(1);
});

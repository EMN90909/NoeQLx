/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "noqlx_core.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Weak personality symbol so GCC noqeri run links no_std Rust staticlib cleanly
   without colliding with Scurry's scurry_rs when both are linked together. */
__attribute__((weak)) void rust_eh_personality(void) {}

#define NOQLX_MAX_POOL_CONNS 32
#define NOQLX_STMT_CACHE_SZ 64
#define NOQLX_MAX_PARAMS 32
#define NOQLX_MAX_PG_STMTS 64
#define NOQLX_NOTIFY_SLOTS 16

/* -------------------- Thread-local Error State -------------------- */

static _Thread_local int32_t tls_err_kind = NOQLX_OK;
static _Thread_local int32_t tls_err_code = 0;
static _Thread_local char tls_err_state[8] = "00000";
static _Thread_local char tls_err_msg[256] = "";

static void set_err(int32_t kind, int32_t code, const char *sqlstate, const char *msg) {
    tls_err_kind = kind;
    tls_err_code = code;
    if (sqlstate && sqlstate[0]) {
        snprintf(tls_err_state, sizeof(tls_err_state), "%.5s", sqlstate);
    } else {
        strcpy(tls_err_state, "00000");
    }
    if (msg) {
        snprintf(tls_err_msg, sizeof(tls_err_msg), "%s", msg);
    } else {
        tls_err_msg[0] = '\0';
    }
}

static void clear_err(void) {
    tls_err_kind = NOQLX_OK;
    tls_err_code = 0;
    strcpy(tls_err_state, "00000");
    tls_err_msg[0] = '\0';
}

int32_t noqlx_nat_last_err_kind(void) { return tls_err_kind; }
int32_t noqlx_nat_last_err_code(void) { return tls_err_code; }
const char *noqlx_nat_last_err_sqlstate(void) { return tls_err_state; }
const char *noqlx_nat_last_err_msg(void) { return tls_err_msg; }

/* -------------------- Internal Structs -------------------- */

typedef struct {
    uint64_t hash;
    char *sql;
    sqlite3_stmt *stmt;
    uint64_t last_used;
} SqliteCachedStmt;

typedef struct {
    uint64_t hash;
    char name[24];
    char *sql;
} PgCachedStmt;

typedef struct {
    char channel[64];
    char payload[256];
} PgNotifyMsg;

struct NoqlxPool;

typedef struct NoqlxConn {
    struct NoqlxPool *pool;
    int32_t driver;
    bool busy;
    bool read_only;
    bool in_tx;
    volatile int cancel_flag;
    uint64_t deadline_ms;
    uint64_t created_ms;
    uint64_t last_used_ms;
    uint64_t seq;
    pthread_mutex_t mu;

    /* SQLite state */
    sqlite3 *sq_db;
    uint64_t sq_write_ops;
    SqliteCachedStmt sq_cache[NOQLX_STMT_CACHE_SZ];

    /* PostgreSQL wire state */
    int pg_fd;
    char pg_host[128];
    uint16_t pg_port;
    char pg_user[64];
    char pg_pass[64];
    char pg_db[64];
    int32_t pg_backend_pid;
    int32_t pg_backend_secret;
    char pg_tx_status;
    PgCachedStmt pg_stmts[NOQLX_MAX_PG_STMTS];
    size_t pg_stmt_count;
    PgNotifyMsg pg_notifies[NOQLX_NOTIFY_SLOTS];
    size_t pg_notify_head;
    size_t pg_notify_tail;
    char notify_scratch[340];
} NoqlxConn;

typedef struct NoqlxPool {
    int32_t driver;
    char uri[512];
    char sqlite_path[384];
    char pg_host[128];
    uint16_t pg_port;
    char pg_user[64];
    char pg_pass[64];
    char pg_db[64];
    uint32_t min_conns;
    uint32_t max_conns;
    uint32_t acquire_timeout_ms;
    uint32_t stmt_timeout_ms;
    uint32_t idle_timeout_ms;
    uint32_t idle_check_threshold_ms;
    uint32_t max_lifetime_ms;
    bool wal_mode;
    bool foreign_keys;
    bool is_mem;
    bool closed;
    volatile int cancel_all;

    pthread_mutex_t mu;
    pthread_cond_t cv;
    NoqlxConn *conns[NOQLX_MAX_POOL_CONNS];
    uint32_t conn_count;
    uint64_t total_queries;
    uint64_t wal_checkpoints;
} NoqlxPool;

typedef struct {
    int32_t kind;
    int64_t i64_val;
    double f64_val;
    int32_t b_val;
    char *text_val;
    size_t text_len;
} NoqlxParam;

typedef struct {
    NoqlxConn *conn;
    char *sql;
    size_t sql_len;
    NoqlxParam params[NOQLX_MAX_PARAMS];
    int32_t max_param_idx;
} NoqlxQuery;

typedef struct {
    int32_t kind;
    int64_t i64_val;
    double f64_val;
    int32_t b_val;
    uint32_t text_off;
    uint32_t text_len;
} NoqlxCell;

typedef struct {
    int32_t col_count;
    int32_t row_count;
    int32_t row_cap;
    int64_t rows_affected;
    char **col_names;
    NoqlxCell *cells;
    char *text_arena;
    size_t text_used;
    size_t text_cap;
    char *export_buf;
    size_t export_cap;
} NoqlxResult;

/* -------------------- Base64 helpers for SCRAM-SHA-256 -------------------- */

static const char B64_TBL[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static size_t b64_encode(const uint8_t *in, size_t len, char *out, size_t cap) {
    size_t w = 0;
    for (size_t i = 0; i < len; i += 3) {
        if (w + 5 >= cap) break;
        uint32_t v = ((uint32_t)in[i]) << 16;
        if (i + 1 < len) v |= ((uint32_t)in[i + 1]) << 8;
        if (i + 2 < len) v |= (uint32_t)in[i + 2];
        out[w++] = B64_TBL[(v >> 18) & 63];
        out[w++] = B64_TBL[(v >> 12) & 63];
        out[w++] = (i + 1 < len) ? B64_TBL[(v >> 6) & 63] : '=';
        out[w++] = (i + 2 < len) ? B64_TBL[v & 63] : '=';
    }
    out[w] = '\0';
    return w;
}

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static size_t b64_decode(const char *in, size_t len, uint8_t *out, size_t cap) {
    size_t w = 0;
    uint32_t acc = 0;
    int bits = -8;
    for (size_t i = 0; i < len; i++) {
        if (in[i] == '=') break;
        int d = b64_val((unsigned char)in[i]);
        if (d < 0) continue;
        acc = (acc << 6) | (uint32_t)d;
        bits += 6;
        if (bits >= 0) {
            if (w >= cap) break;
            out[w++] = (uint8_t)((acc >> bits) & 0xFF);
            bits -= 8;
        }
    }
    return w;
}

/* -------------------- SQLite Error & Interrupt Helpers -------------------- */

static int32_t classify_sqlite_err(sqlite3 *db) {
    if (!db) return NOQLX_ERR_PROTOCOL;
    int ext = sqlite3_extended_errcode(db);
    int pri = ext & 0xFF;
    if (ext == SQLITE_CONSTRAINT_UNIQUE || ext == SQLITE_CONSTRAINT_PRIMARYKEY) return NOQLX_ERR_UNIQUE_VIOLATION;
    if (ext == SQLITE_CONSTRAINT_FOREIGNKEY) return NOQLX_ERR_FK_VIOLATION;
    if (pri == SQLITE_CONSTRAINT) return NOQLX_ERR_CONSTRAINT;
    if (pri == SQLITE_INTERRUPT) return NOQLX_ERR_CANCELLED;
    if (pri == SQLITE_BUSY || pri == SQLITE_LOCKED) return NOQLX_ERR_TIMEOUT;
    if (pri == SQLITE_ERROR) return NOQLX_ERR_SYNTAX;
    return NOQLX_ERR_PROTOCOL;
}

static int sqlite_progress_cb(void *arg) {
    NoqlxConn *c = (NoqlxConn *)arg;
    if (!c) return 0;
    if (c->cancel_flag || (c->pool && c->pool->cancel_all)) return 1;
    if (c->deadline_ms > 0 && noqlx_zig_now_ms() >= c->deadline_ms) {
        c->cancel_flag = 2; /* timeout */
        return 1;
    }
    return 0;
}

static int sqlite_exec_raw(sqlite3 *db, const char *sql) {
    char *errmsg = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &errmsg);
    if (rc != SQLITE_OK) {
        set_err(classify_sqlite_err(db), sqlite3_extended_errcode(db), "HY000", errmsg ? errmsg : sqlite3_errmsg(db));
        if (errmsg) sqlite3_free(errmsg);
        return -1;
    }
    return 0;
}

static sqlite3_stmt *sqlite_get_or_prepare(NoqlxConn *c, const char *sql, size_t sql_len) {
    if (!c || !c->sq_db || !sql) return NULL;
    char rewritten[8192];
    intptr_t rw_len = noqlx_rs_rewrite_pg_to_sqlite((const uint8_t *)sql, sql_len, (uint8_t *)rewritten, sizeof(rewritten));
    const char *use_sql = (rw_len >= 0) ? rewritten : sql;
    size_t use_len = (rw_len >= 0) ? (size_t)rw_len : sql_len;
    uint64_t h = noqlx_rs_fnv1a64((const uint8_t *)use_sql, use_len);

    int oldest_idx = 0;
    uint64_t oldest_seq = UINT64_MAX;
    for (int i = 0; i < NOQLX_STMT_CACHE_SZ; i++) {
        SqliteCachedStmt *slot = &c->sq_cache[i];
        if (slot->stmt && slot->hash == h && slot->sql && strcmp(slot->sql, use_sql) == 0) {
            sqlite3_reset(slot->stmt);
            sqlite3_clear_bindings(slot->stmt);
            slot->last_used = ++c->seq;
            return slot->stmt;
        }
        if (!slot->stmt) {
            oldest_idx = i;
            oldest_seq = 0;
        } else if (slot->last_used < oldest_seq) {
            oldest_seq = slot->last_used;
            oldest_idx = i;
        }
    }

    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(c->sq_db, use_sql, (int)use_len, &stmt, NULL);
    if (rc != SQLITE_OK || !stmt) {
        set_err(classify_sqlite_err(c->sq_db), sqlite3_extended_errcode(c->sq_db), "42601", sqlite3_errmsg(c->sq_db));
        return NULL;
    }

    SqliteCachedStmt *dst = &c->sq_cache[oldest_idx];
    if (dst->stmt) { sqlite3_finalize(dst->stmt); dst->stmt = NULL; }
    free(dst->sql);
    dst->sql = strdup(use_sql);
    dst->hash = h;
    dst->stmt = stmt;
    dst->last_used = ++c->seq;
    return stmt;
}

/* -------------------- URI Parsers -------------------- */

static void parse_pg_uri(const char *uri, char *host, size_t host_cap, uint16_t *port,
                         char *user, size_t user_cap, char *pass, size_t pass_cap,
                         char *db, size_t db_cap) {
    snprintf(host, host_cap, "127.0.0.1");
    *port = 5432;
    snprintf(user, user_cap, "postgres");
    pass[0] = '\0';
    snprintf(db, db_cap, "postgres");

    const char *p = strstr(uri, "://");
    p = p ? p + 3 : uri;
    const char *at = strchr(p, '@');
    if (at) {
        size_t cred_len = (size_t)(at - p);
        char cred[128];
        if (cred_len >= sizeof(cred)) cred_len = sizeof(cred) - 1;
        memcpy(cred, p, cred_len);
        cred[cred_len] = '\0';
        char *colon = strchr(cred, ':');
        if (colon) {
            *colon = '\0';
            strncpy(user, cred, user_cap - 1); user[user_cap - 1] = '\0';
            strncpy(pass, colon + 1, pass_cap - 1); pass[pass_cap - 1] = '\0';
        } else {
            strncpy(user, cred, user_cap - 1); user[user_cap - 1] = '\0';
        }
        p = at + 1;
    }
    const char *slash = strchr(p, '/');
    const char *qmark = strchr(p, '?');
    const char *host_end = slash ? slash : (qmark ? qmark : p + strlen(p));
    size_t hp_len = (size_t)(host_end - p);
    char hp[160];
    if (hp_len >= sizeof(hp)) hp_len = sizeof(hp) - 1;
    memcpy(hp, p, hp_len);
    hp[hp_len] = '\0';
    char *colon = strchr(hp, ':');
    if (colon) {
        *colon = '\0';
        int pv = atoi(colon + 1);
        if (pv > 0 && pv <= 65535) *port = (uint16_t)pv;
    }
    if (hp[0]) {
        strncpy(host, hp, host_cap - 1);
        host[host_cap - 1] = '\0';
    }
    if (slash) {
        const char *ds = slash + 1;
        const char *de = qmark ? qmark : ds + strlen(ds);
        size_t dl = (size_t)(de - ds);
        if (dl > 0) {
            if (dl >= db_cap) dl = db_cap - 1;
            memcpy(db, ds, dl);
            db[dl] = '\0';
        }
    }
}

/* -------------------- Non-blocking TCP + PostgreSQL v3 Wire Engine -------------------- */

static int tcp_connect_timeout(const char *host, uint16_t port, uint32_t timeout_ms) {
    struct sockaddr_storage ss;
    socklen_t sslen = 0;
    int fam = AF_INET;
    memset(&ss, 0, sizeof(ss));
    const char *eff_host = (strcmp(host, "localhost") == 0) ? "127.0.0.1" : host;
    struct sockaddr_in sin4;
    memset(&sin4, 0, sizeof(sin4));
    sin4.sin_family = AF_INET;
    sin4.sin_port = htons(port);
    if (inet_pton(AF_INET, eff_host, &sin4.sin_addr) == 1) {
        memcpy(&ss, &sin4, sizeof(sin4));
        sslen = sizeof(sin4);
        fam = AF_INET;
    } else {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        char port_s[16];
        snprintf(port_s, sizeof(port_s), "%u", (unsigned)port);
        if (getaddrinfo(host, port_s, &hints, &res) != 0 || !res) {
            set_err(NOQLX_ERR_CONNECTION_CLOSED, errno, "08001", "DNS lookup failed");
            return -1;
        }
        memcpy(&ss, res->ai_addr, res->ai_addrlen);
        sslen = res->ai_addrlen;
        fam = res->ai_family;
        freeaddrinfo(res);
    }

    int fd = socket(fam, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        set_err(NOQLX_ERR_CONNECTION_CLOSED, errno, "08001", "socket failed");
        return -1;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));

    int rc = connect(fd, (const struct sockaddr *)&ss, sslen);
    if (rc < 0 && errno != EINPROGRESS) {
        set_err(NOQLX_ERR_CONNECTION_CLOSED, errno, "08001", strerror(errno));
        close(fd);
        return -1;
    }
    if (rc < 0) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int pr = poll(&pfd, 1, timeout_ms > 0 ? (int)timeout_ms : 5000);
        if (pr <= 0) {
            set_err(pr == 0 ? NOQLX_ERR_TIMEOUT : NOQLX_ERR_CONNECTION_CLOSED, errno, "08001", "connect timeout");
            close(fd);
            return -1;
        }
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 || err != 0) {
            set_err(NOQLX_ERR_CONNECTION_CLOSED, err, "08001", strerror(err ? err : ECONNREFUSED));
            close(fd);
            return -1;
        }
    }
    return fd;
}

static int net_send_all(int fd, const uint8_t *buf, size_t len, uint32_t timeout_ms) {
    size_t sent = 0;
    uint64_t t0 = noqlx_zig_now_ms();
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            uint64_t now = noqlx_zig_now_ms();
            if (timeout_ms > 0 && now >= t0 + timeout_ms) {
                set_err(NOQLX_ERR_TIMEOUT, ETIMEDOUT, "57014", "write timeout");
                return -1;
            }
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            int rem = timeout_ms > 0 ? (int)((t0 + timeout_ms) - now) : 5000;
            if (poll(&pfd, 1, rem > 0 ? rem : 1) <= 0) {
                set_err(NOQLX_ERR_TIMEOUT, ETIMEDOUT, "57014", "poll write timeout");
                return -1;
            }
            continue;
        }
        set_err(NOQLX_ERR_CONNECTION_CLOSED, errno, "08006", "connection closed on write");
        return -1;
    }
    return 0;
}

static int net_recv_exact(int fd, uint8_t *buf, size_t len, uint32_t timeout_ms, NoqlxConn *conn) {
    size_t got = 0;
    uint64_t t0 = noqlx_zig_now_ms();
    while (got < len) {
        if (conn && (conn->cancel_flag || (conn->pool && conn->pool->cancel_all))) {
            set_err(NOQLX_ERR_CANCELLED, 0, "57014", "query cancelled");
            return -1;
        }
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n == 0) {
            set_err(NOQLX_ERR_CONNECTION_CLOSED, 0, "08006", "server closed connection");
            return -1;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            uint64_t now = noqlx_zig_now_ms();
            if (timeout_ms > 0 && now >= t0 + timeout_ms) {
                set_err(NOQLX_ERR_TIMEOUT, ETIMEDOUT, "57014", "statement read timeout");
                return -1;
            }
            struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
            int rem = timeout_ms > 0 ? (int)((t0 + timeout_ms) - now) : 5000;
            if (rem > 50) rem = 50; /* check cancellation periodically */
            int pr = poll(&pfd, 1, rem > 0 ? rem : 1);
            if (pr < 0 && errno != EINTR) {
                set_err(NOQLX_ERR_CONNECTION_CLOSED, errno, "08006", "poll error");
                return -1;
            }
            continue;
        }
        set_err(NOQLX_ERR_CONNECTION_CLOSED, errno, "08006", strerror(errno));
        return -1;
    }
    return 0;
}

static int pg_read_msg(NoqlxConn *c, uint8_t *type_out, uint8_t *buf, size_t buf_cap, uint32_t *payload_len, uint32_t timeout_ms) {
    uint8_t hdr[5];
    if (net_recv_exact(c->pg_fd, hdr, 5, timeout_ms, c) < 0) return -1;
    *type_out = hdr[0];
    uint32_t mlen = noqlx_rs_be32_read(hdr + 1);
    if (mlen < 4) {
        set_err(NOQLX_ERR_PROTOCOL, 0, "08P01", "invalid PG frame length");
        return -1;
    }
    uint32_t plen = mlen - 4;
    if (plen > buf_cap) {
        /* Drain oversized payload gracefully? fail with protocol err */
        set_err(NOQLX_ERR_PROTOCOL, 0, "08P01", "PG message exceeds buffer");
        return -1;
    }
    if (plen > 0 && net_recv_exact(c->pg_fd, buf, plen, timeout_ms, c) < 0) return -1;
    *payload_len = plen;
    return 0;
}

static void pg_handle_error_payload(const uint8_t *p, uint32_t len) {
    char code[8] = "XX000";
    char msg[240] = "postgres error";
    uint32_t off = 0;
    while (off < len) {
        uint8_t tag = p[off++];
        if (tag == 0) break;
        const char *val = (const char *)(p + off);
        size_t slen = strnlen(val, len - off);
        if (tag == 'C' && slen >= 5) snprintf(code, sizeof(code), "%.5s", val);
        else if (tag == 'M') snprintf(msg, sizeof(msg), "%s", val);
        off += (uint32_t)slen + 1;
    }
    set_err(noqlx_rs_classify_sqlstate((const uint8_t *)code), 0, code, msg);
}

static void pg_record_notify(NoqlxConn *c, const uint8_t *p, uint32_t len) {
    if (len < 5) return;
    const char *chan = (const char *)(p + 4);
    size_t clen = strnlen(chan, len - 4);
    const char *pay = (clen + 5 <= len) ? (const char *)(p + 4 + clen + 1) : "";
    size_t slot = c->pg_notify_tail % NOQLX_NOTIFY_SLOTS;
    snprintf(c->pg_notifies[slot].channel, sizeof(c->pg_notifies[slot].channel), "%s", chan);
    snprintf(c->pg_notifies[slot].payload, sizeof(c->pg_notifies[slot].payload), "%s", pay);
    c->pg_notify_tail++;
    if (c->pg_notify_tail - c->pg_notify_head > NOQLX_NOTIFY_SLOTS) {
        c->pg_notify_head = c->pg_notify_tail - NOQLX_NOTIFY_SLOTS;
    }
}

static int pg_send_password_pkt(int fd, char tag, const uint8_t *payload, size_t plen, uint32_t timeout_ms) {
    uint8_t pkt[1024];
    if (plen + 5 > sizeof(pkt)) return -1;
    pkt[0] = (uint8_t)tag;
    noqlx_rs_be32_write(pkt + 1, (uint32_t)(plen + 4));
    if (plen > 0) memcpy(pkt + 5, payload, plen);
    return net_send_all(fd, pkt, plen + 5, timeout_ms);
}

static int pg_handshake(NoqlxConn *c, uint32_t timeout_ms) {
    uint8_t start[256];
    size_t pos = 4;
    noqlx_rs_be32_write(start + pos, 196608); /* protocol 3.0 */
    pos += 4;
    pos += (size_t)snprintf((char *)start + pos, sizeof(start) - pos, "user") + 1;
    pos += (size_t)snprintf((char *)start + pos, sizeof(start) - pos, "%s", c->pg_user) + 1;
    pos += (size_t)snprintf((char *)start + pos, sizeof(start) - pos, "database") + 1;
    pos += (size_t)snprintf((char *)start + pos, sizeof(start) - pos, "%s", c->pg_db) + 1;
    pos += (size_t)snprintf((char *)start + pos, sizeof(start) - pos, "client_encoding") + 1;
    pos += (size_t)snprintf((char *)start + pos, sizeof(start) - pos, "UTF8") + 1;
    start[pos++] = 0;
    noqlx_rs_be32_write(start, (uint32_t)pos);

    if (net_send_all(c->pg_fd, start, pos, timeout_ms) < 0) return -1;

    uint8_t rx[8192];
    char client_nonce[32] = "rOPrNoQLx2026nonce";
    char client_first_bare[128];
    snprintf(client_first_bare, sizeof(client_first_bare), "n=%s,r=%s", c->pg_user, client_nonce);
    uint8_t salted_pw[32];
    bool have_scram = false;

    for (;;) {
        uint8_t mtype = 0;
        uint32_t plen = 0;
        if (pg_read_msg(c, &mtype, rx, sizeof(rx), &plen, timeout_ms) < 0) return -1;

        if (mtype == 'R' && plen >= 4) {
            uint32_t auth = noqlx_rs_be32_read(rx);
            if (auth == 0) {
                continue;
            } else if (auth == 3) {
                if (pg_send_password_pkt(c->pg_fd, 'p', (const uint8_t *)c->pg_pass, strlen(c->pg_pass) + 1, timeout_ms) < 0) return -1;
            } else if (auth == 5 && plen >= 8) {
                uint8_t md5buf[40];
                if (noqlx_rs_pg_md5((const uint8_t *)c->pg_pass, strlen(c->pg_pass),
                                    (const uint8_t *)c->pg_user, strlen(c->pg_user),
                                    rx + 4, md5buf) < 0) return -1;
                if (pg_send_password_pkt(c->pg_fd, 'p', md5buf, 36, timeout_ms) < 0) return -1;
            } else if (auth == 10) {
                /* AuthenticationSASL: choose SCRAM-SHA-256 */
                const char mech[] = "SCRAM-SHA-256";
                uint8_t init_msg[160];
                size_t mp = 0;
                memcpy(init_msg, mech, sizeof(mech)); mp += sizeof(mech);
                char cf[128];
                int cflen = snprintf(cf, sizeof(cf), "n,,%s", client_first_bare);
                noqlx_rs_be32_write(init_msg + mp, (uint32_t)cflen); mp += 4;
                memcpy(init_msg + mp, cf, (size_t)cflen); mp += (size_t)cflen;
                if (pg_send_password_pkt(c->pg_fd, 'p', init_msg, mp, timeout_ms) < 0) return -1;
            } else if (auth == 11) {
                /* SASLContinue: server-first-message r=...,s=...,i=... */
                char srv_first[512];
                size_t sf_len = plen - 4;
                if (sf_len >= sizeof(srv_first)) sf_len = sizeof(srv_first) - 1;
                memcpy(srv_first, rx + 4, sf_len);
                srv_first[sf_len] = '\0';

                char srv_nonce[128] = "";
                char salt_b64[96] = "";
                uint32_t iters = 4096;
                char *r_ptr = strstr(srv_first, "r=");
                char *s_ptr = strstr(srv_first, ",s=");
                char *i_ptr = strstr(srv_first, ",i=");
                if (r_ptr && s_ptr && i_ptr) {
                    size_t rn_len = (size_t)(s_ptr - (r_ptr + 2));
                    if (rn_len >= sizeof(srv_nonce)) rn_len = sizeof(srv_nonce) - 1;
                    memcpy(srv_nonce, r_ptr + 2, rn_len); srv_nonce[rn_len] = '\0';
                    size_t sb_len = (size_t)(i_ptr - (s_ptr + 3));
                    if (sb_len >= sizeof(salt_b64)) sb_len = sizeof(salt_b64) - 1;
                    memcpy(salt_b64, s_ptr + 3, sb_len); salt_b64[sb_len] = '\0';
                    iters = (uint32_t)atoi(i_ptr + 3);
                }
                uint8_t salt_raw[64];
                size_t salt_len = b64_decode(salt_b64, strlen(salt_b64), salt_raw, sizeof(salt_raw));
                noqlx_rs_pbkdf2_sha256((const uint8_t *)c->pg_pass, strlen(c->pg_pass), salt_raw, salt_len, iters ? iters : 4096, salted_pw);
                have_scram = true;

                uint8_t client_key[32], stored_key[32], client_sig[32], proof[32];
                noqlx_rs_hmac_sha256(salted_pw, 32, (const uint8_t *)"Client Key", 10, client_key);
                noqlx_rs_sha256(client_key, 32, stored_key);

                char cf_no_proof[256];
                snprintf(cf_no_proof, sizeof(cf_no_proof), "c=biws,r=%s", srv_nonce);
                char auth_msg[768];
                int amlen = snprintf(auth_msg, sizeof(auth_msg), "%s,%s,%s", client_first_bare, srv_first, cf_no_proof);
                noqlx_rs_hmac_sha256(stored_key, 32, (const uint8_t *)auth_msg, (size_t)amlen, client_sig);
                for (int k = 0; k < 32; k++) proof[k] = client_key[k] ^ client_sig[k];
                char proof_b64[64];
                b64_encode(proof, 32, proof_b64, sizeof(proof_b64));
                char final_msg[384];
                int fmlen = snprintf(final_msg, sizeof(final_msg), "%s,p=%s", cf_no_proof, proof_b64);
                if (pg_send_password_pkt(c->pg_fd, 'p', (const uint8_t *)final_msg, (size_t)fmlen, timeout_ms) < 0) return -1;
            } else if (auth == 12) {
                (void)have_scram;
                continue;
            } else {
                set_err(NOQLX_ERR_PROTOCOL, (int32_t)auth, "28000", "unsupported PG auth mode");
                return -1;
            }
        } else if (mtype == 'K' && plen >= 8) {
            c->pg_backend_pid = (int32_t)noqlx_rs_be32_read(rx);
            c->pg_backend_secret = (int32_t)noqlx_rs_be32_read(rx + 4);
        } else if (mtype == 'S' || mtype == 'N') {
            continue;
        } else if (mtype == 'Z' && plen >= 1) {
            c->pg_tx_status = (char)rx[0];
            return 0;
        } else if (mtype == 'E') {
            pg_handle_error_payload(rx, plen);
            return -1;
        } else {
            continue;
        }
    }
}

/* -------------------- Result Arena Helpers -------------------- */

static NoqlxResult *result_alloc(void) {
    NoqlxResult *r = (NoqlxResult *)calloc(1, sizeof(NoqlxResult));
    if (!r) return NULL;
    r->text_cap = 4096;
    r->text_arena = (char *)malloc(r->text_cap);
    if (!r->text_arena) { free(r); return NULL; }
    r->text_used = 0;
    return r;
}

static uint32_t result_intern_text(NoqlxResult *r, const char *s, size_t len) {
    if (!s) s = "";
    size_t need = r->text_used + len + 1;
    if (need > r->text_cap) {
        size_t ncap = r->text_cap * 2;
        while (ncap < need) ncap *= 2;
        char *nb = (char *)realloc(r->text_arena, ncap);
        if (!nb) return 0;
        r->text_arena = nb;
        r->text_cap = ncap;
    }
    uint32_t off = (uint32_t)r->text_used;
    if (len > 0) memcpy(r->text_arena + off, s, len);
    r->text_arena[off + len] = '\0';
    r->text_used += len + 1;
    return off;
}

static NoqlxCell *result_push_row_slots(NoqlxResult *r, int32_t cols) {
    if (r->col_count == 0) r->col_count = cols;
    if (r->row_count >= r->row_cap) {
        int32_t ncap = r->row_cap == 0 ? 16 : r->row_cap * 2;
        NoqlxCell *nc = (NoqlxCell *)realloc(r->cells, (size_t)ncap * (size_t)cols * sizeof(NoqlxCell));
        if (!nc) return NULL;
        r->cells = nc;
        r->row_cap = ncap;
    }
    NoqlxCell *slot = r->cells + (size_t)r->row_count * (size_t)cols;
    memset(slot, 0, (size_t)cols * sizeof(NoqlxCell));
    r->row_count++;
    return slot;
}

/* -------------------- Pool Implementation -------------------- */

static NoqlxResult *pg_exec_extended(NoqlxConn *c, const char *sql, size_t sql_len, NoqlxParam *params, int32_t nparams, bool want_rows);

static void sqlite_maybe_checkpoint_passive(NoqlxConn *c) {
    if (!c || c->driver != NOQLX_DRV_SQLITE || c->read_only || !c->sq_db) return;
    if (!c->pool || c->pool->is_mem || !c->pool->wal_mode || c->in_tx) return;
    if (c->sq_write_ops >= 1000) {
        c->sq_write_ops = 0;
        if (sqlite_exec_raw(c->sq_db, "PRAGMA wal_checkpoint(PASSIVE);") == 0) {
            __sync_fetch_and_add(&c->pool->wal_checkpoints, 1);
        }
    }
}

size_t noqlx_nat_pool_connect(const char *uri, uint32_t min_conns, uint32_t max_conns,
                              uint32_t acquire_timeout_ms, uint32_t stmt_timeout_ms,
                              uint32_t idle_timeout_ms, int32_t wal_mode, int32_t foreign_keys) {
    clear_err();
    if (!uri || !uri[0]) {
        set_err(NOQLX_ERR_PROTOCOL, 0, "08001", "empty database URI");
        return 0;
    }
    NoqlxPool *pool = (NoqlxPool *)calloc(1, sizeof(NoqlxPool));
    if (!pool) return 0;

    snprintf(pool->uri, sizeof(pool->uri), "%s", uri);
    pool->driver = noqlx_zig_uri_driver(uri);
    pool->min_conns = min_conns == 0 ? 1 : min_conns;
    pool->max_conns = max_conns == 0 ? 8 : (max_conns > NOQLX_MAX_POOL_CONNS ? NOQLX_MAX_POOL_CONNS : max_conns);
    if (pool->min_conns > pool->max_conns) pool->min_conns = pool->max_conns;
    pool->acquire_timeout_ms = acquire_timeout_ms ? acquire_timeout_ms : 5000;
    pool->stmt_timeout_ms = stmt_timeout_ms ? stmt_timeout_ms : 30000;
    pool->idle_timeout_ms = idle_timeout_ms ? idle_timeout_ms : 60000;
    pool->idle_check_threshold_ms = 5000;
    pool->max_lifetime_ms = 1800000;
    pool->wal_mode = wal_mode != 0;
    pool->foreign_keys = foreign_keys != 0;
    pthread_mutex_init(&pool->mu, NULL);
    pthread_cond_init(&pool->cv, NULL);

    if (pool->driver == NOQLX_DRV_SQLITE) {
        const char *path = uri;
        if (strncmp(uri, "sqlite://", 9) == 0) path = uri + 9;
        snprintf(pool->sqlite_path, sizeof(pool->sqlite_path), "%s", path);
        bool is_mem = (strcmp(path, ":memory:") == 0 || strstr(path, "mode=memory") != NULL);
        pool->is_mem = is_mem;

        /* Primary writer / shared memory connection */
        NoqlxConn *w = (NoqlxConn *)calloc(1, sizeof(NoqlxConn));
        w->pool = pool;
        w->driver = NOQLX_DRV_SQLITE;
        w->read_only = false;
        w->created_ms = noqlx_zig_now_ms();
        w->last_used_ms = w->created_ms;
        pthread_mutex_init(&w->mu, NULL);

        int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI | SQLITE_OPEN_FULLMUTEX;
        if (sqlite3_open_v2(path, &w->sq_db, flags, NULL) != SQLITE_OK) {
            set_err(classify_sqlite_err(w->sq_db), sqlite3_extended_errcode(w->sq_db), "08001",
                    w->sq_db ? sqlite3_errmsg(w->sq_db) : "sqlite open failed");
            if (w->sq_db) sqlite3_close(w->sq_db);
            free(w);
            free(pool);
            return 0;
        }
        sqlite3_busy_timeout(w->sq_db, (int)(pool->stmt_timeout_ms < 5000 ? pool->stmt_timeout_ms : 5000));
        if (!is_mem && pool->wal_mode) sqlite_exec_raw(w->sq_db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;");
        if (pool->foreign_keys) sqlite_exec_raw(w->sq_db, "PRAGMA foreign_keys=ON;");
        sqlite_exec_raw(w->sq_db, "PRAGMA temp_store=MEMORY; PRAGMA trusted_schema=OFF; PRAGMA mmap_size=67108864; PRAGMA cache_size=-16384; PRAGMA optimize=0x10002;");
        sqlite3_progress_handler(w->sq_db, 256, sqlite_progress_cb, w);
        pool->conns[pool->conn_count++] = w;

        /* Pre-warm read-only pool connections for file-backed WAL databases */
        if (!is_mem) {
            uint32_t target = pool->min_conns;
            if (target < 2 && pool->max_conns >= 2) target = 2;
            for (uint32_t i = 1; i < target; i++) {
                NoqlxConn *r = (NoqlxConn *)calloc(1, sizeof(NoqlxConn));
                r->pool = pool;
                r->driver = NOQLX_DRV_SQLITE;
                r->read_only = true;
                r->created_ms = noqlx_zig_now_ms();
                r->last_used_ms = r->created_ms;
                pthread_mutex_init(&r->mu, NULL);
                if (sqlite3_open_v2(path, &r->sq_db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI | SQLITE_OPEN_FULLMUTEX, NULL) == SQLITE_OK) {
                    sqlite3_busy_timeout(r->sq_db, 5000);
                    sqlite_exec_raw(r->sq_db, "PRAGMA query_only=ON; PRAGMA temp_store=MEMORY; PRAGMA mmap_size=67108864; PRAGMA cache_size=-16384;");
                    sqlite3_progress_handler(r->sq_db, 256, sqlite_progress_cb, r);
                    pool->conns[pool->conn_count++] = r;
                } else {
                    if (r->sq_db) sqlite3_close(r->sq_db);
                    free(r);
                    break;
                }
            }
        }
    } else {
        parse_pg_uri(uri, pool->pg_host, sizeof(pool->pg_host), &pool->pg_port,
                     pool->pg_user, sizeof(pool->pg_user), pool->pg_pass, sizeof(pool->pg_pass),
                     pool->pg_db, sizeof(pool->pg_db));
        for (uint32_t i = 0; i < pool->min_conns; i++) {
            NoqlxConn *c = (NoqlxConn *)calloc(1, sizeof(NoqlxConn));
            c->pool = pool;
            c->driver = NOQLX_DRV_POSTGRES;
            snprintf(c->pg_host, sizeof(c->pg_host), "%s", pool->pg_host);
            c->pg_port = pool->pg_port;
            snprintf(c->pg_user, sizeof(c->pg_user), "%s", pool->pg_user);
            snprintf(c->pg_pass, sizeof(c->pg_pass), "%s", pool->pg_pass);
            snprintf(c->pg_db, sizeof(c->pg_db), "%s", pool->pg_db);
            c->pg_tx_status = 'I';
            c->created_ms = noqlx_zig_now_ms();
            c->last_used_ms = c->created_ms;
            pthread_mutex_init(&c->mu, NULL);
            c->pg_fd = tcp_connect_timeout(c->pg_host, c->pg_port, pool->acquire_timeout_ms);
            if (c->pg_fd < 0 || pg_handshake(c, pool->acquire_timeout_ms) < 0) {
                if (c->pg_fd >= 0) close(c->pg_fd);
                free(c);
                noqlx_nat_pool_close((size_t)pool);
                return 0;
            }
            pool->conns[pool->conn_count++] = c;
        }
    }
    return (size_t)pool;
}

static void free_conn(NoqlxConn *c) {
    if (!c) return;
    if (c->driver == NOQLX_DRV_SQLITE && c->sq_db) {
        for (int i = 0; i < NOQLX_STMT_CACHE_SZ; i++) {
            if (c->sq_cache[i].stmt) sqlite3_finalize(c->sq_cache[i].stmt);
            free(c->sq_cache[i].sql);
        }
        sqlite3_close(c->sq_db);
    } else if (c->driver == NOQLX_DRV_POSTGRES) {
        for (size_t i = 0; i < c->pg_stmt_count; i++) free(c->pg_stmts[i].sql);
        if (c->pg_fd >= 0) {
            uint8_t term[5] = { 'X', 0, 0, 0, 4 };
            send(c->pg_fd, term, 5, MSG_NOSIGNAL);
            close(c->pg_fd);
        }
    }
    pthread_mutex_destroy(&c->mu);
    free(c);
}

void noqlx_nat_pool_close(size_t pool_h) {
    NoqlxPool *pool = (NoqlxPool *)pool_h;
    if (!pool) return;
    pthread_mutex_lock(&pool->mu);
    pool->closed = true;
    pool->cancel_all = 1;
    pthread_cond_broadcast(&pool->cv);

    if (pool->driver == NOQLX_DRV_SQLITE && !pool->is_mem) {
        /* Close read-only connections first so TRUNCATE checkpoint can reclaim the WAL */
        for (uint32_t i = 0; i < pool->conn_count; i++) {
            if (pool->conns[i] && pool->conns[i]->read_only) {
                free_conn(pool->conns[i]);
                pool->conns[i] = NULL;
            }
        }
        for (uint32_t i = 0; i < pool->conn_count; i++) {
            NoqlxConn *w = pool->conns[i];
            if (w && !w->read_only && w->sq_db) {
                if (pool->wal_mode) {
                    if (sqlite_exec_raw(w->sq_db, "PRAGMA wal_checkpoint(TRUNCATE);") == 0) {
                        __sync_fetch_and_add(&pool->wal_checkpoints, 1);
                    }
                }
                sqlite_exec_raw(w->sq_db, "PRAGMA optimize;");
                break;
            }
        }
    }

    for (uint32_t i = 0; i < pool->conn_count; i++) {
        free_conn(pool->conns[i]);
        pool->conns[i] = NULL;
    }
    pool->conn_count = 0;
    pthread_mutex_unlock(&pool->mu);
    pthread_cond_destroy(&pool->cv);
    pthread_mutex_destroy(&pool->mu);
    free(pool);
}

void noqlx_nat_pool_set_lifecycle(size_t pool_h, uint32_t idle_check_threshold_ms, uint32_t max_lifetime_ms) {
    NoqlxPool *pool = (NoqlxPool *)pool_h;
    if (!pool) return;
    pthread_mutex_lock(&pool->mu);
    pool->idle_check_threshold_ms = idle_check_threshold_ms;
    pool->max_lifetime_ms = max_lifetime_ms;
    pthread_mutex_unlock(&pool->mu);
}

uint64_t noqlx_nat_pool_wal_checkpoints(size_t pool_h) {
    NoqlxPool *p = (NoqlxPool *)pool_h;
    return p ? p->wal_checkpoints : 0;
}

int32_t noqlx_nat_pool_driver(size_t pool_h) {
    NoqlxPool *p = (NoqlxPool *)pool_h;
    return p ? p->driver : 0;
}

int32_t noqlx_nat_pool_active_conns(size_t pool_h) {
    NoqlxPool *p = (NoqlxPool *)pool_h;
    if (!p) return 0;
    pthread_mutex_lock(&p->mu);
    int32_t n = 0;
    for (uint32_t i = 0; i < p->conn_count; i++) if (p->conns[i] && p->conns[i]->busy) n++;
    pthread_mutex_unlock(&p->mu);
    return n;
}

int32_t noqlx_nat_pool_idle_conns(size_t pool_h) {
    NoqlxPool *p = (NoqlxPool *)pool_h;
    if (!p) return 0;
    pthread_mutex_lock(&p->mu);
    int32_t n = 0;
    for (uint32_t i = 0; i < p->conn_count; i++) if (p->conns[i] && !p->conns[i]->busy) n++;
    pthread_mutex_unlock(&p->mu);
    return n;
}

uint64_t noqlx_nat_pool_total_queries(size_t pool_h) {
    NoqlxPool *p = (NoqlxPool *)pool_h;
    return p ? p->total_queries : 0;
}

void noqlx_nat_pool_cancel_all(size_t pool_h) {
    NoqlxPool *p = (NoqlxPool *)pool_h;
    if (!p) return;
    p->cancel_all = 1;
    pthread_mutex_lock(&p->mu);
    for (uint32_t i = 0; i < p->conn_count; i++) {
        if (p->conns[i]) {
            p->conns[i]->cancel_flag = 1;
            if (p->conns[i]->driver == NOQLX_DRV_SQLITE && p->conns[i]->sq_db) {
                sqlite3_interrupt(p->conns[i]->sq_db);
            }
        }
    }
    pthread_mutex_unlock(&p->mu);
}

static NoqlxConn *pg_validate_or_recycle(NoqlxPool *pool, NoqlxConn *c) {
    if (!c || c->driver != NOQLX_DRV_POSTGRES) return c;
    uint64_t now = noqlx_zig_now_ms();
    bool expired = (c->pg_fd < 0) ||
                   (pool->max_lifetime_ms > 0 && noqlx_zig_deadline_expired(c->created_ms, now, pool->max_lifetime_ms) != 0);
    bool need_ping = (!expired && (pool->idle_check_threshold_ms == 0 ||
                                   (now >= c->last_used_ms && (now - c->last_used_ms) >= (uint64_t)pool->idle_check_threshold_ms)));
    if (need_ping) {
        NoqlxResult *ping_res = pg_exec_extended(c, "SELECT 1", 8, NULL, 0, false);
        if (ping_res) {
            noqlx_nat_result_free((size_t)ping_res);
            c->last_used_ms = noqlx_zig_now_ms();
        } else {
            expired = true;
        }
    }
    if (expired) {
        for (size_t si = 0; si < c->pg_stmt_count; si++) {
            free(c->pg_stmts[si].sql);
            c->pg_stmts[si].sql = NULL;
        }
        c->pg_stmt_count = 0;
        if (c->pg_fd >= 0) {
            uint8_t term[5] = { 'X', 0, 0, 0, 4 };
            send(c->pg_fd, term, 5, MSG_NOSIGNAL);
            close(c->pg_fd);
            c->pg_fd = -1;
        }
        c->pg_tx_status = 'I';
        c->in_tx = false;
        c->pg_fd = tcp_connect_timeout(c->pg_host, c->pg_port, pool->acquire_timeout_ms);
        if (c->pg_fd < 0 || pg_handshake(c, pool->acquire_timeout_ms) < 0) {
            if (c->pg_fd >= 0) { close(c->pg_fd); c->pg_fd = -1; }
            noqlx_nat_conn_release((size_t)c);
            return NULL;
        }
        uint64_t rnow = noqlx_zig_now_ms();
        c->created_ms = rnow;
        c->last_used_ms = rnow;
    }
    return c;
}

static NoqlxConn *acquire_internal(NoqlxPool *pool, bool prefer_writer) {
    if (!pool || pool->closed) {
        set_err(NOQLX_ERR_CONNECTION_CLOSED, 0, "08003", "pool closed");
        return NULL;
    }
    struct timespec abs_dl;
    clock_gettime(CLOCK_REALTIME, &abs_dl);
    abs_dl.tv_sec += pool->acquire_timeout_ms / 1000;
    abs_dl.tv_nsec += (long)(pool->acquire_timeout_ms % 1000) * 1000000L;
    if (abs_dl.tv_nsec >= 1000000000L) {
        abs_dl.tv_sec++;
        abs_dl.tv_nsec -= 1000000000L;
    }

    pthread_mutex_lock(&pool->mu);
    for (;;) {
        if (pool->closed) {
            pthread_mutex_unlock(&pool->mu);
            set_err(NOQLX_ERR_CONNECTION_CLOSED, 0, "08003", "pool closed");
            return NULL;
        }
        /* Find idle connection matching reader/writer preference */
        if (!prefer_writer) {
            for (uint32_t i = 0; i < pool->conn_count; i++) {
                NoqlxConn *c = pool->conns[i];
                if (c && !c->busy && c->read_only) {
                    c->busy = true;
                    c->cancel_flag = 0;
                    pthread_mutex_unlock(&pool->mu);
                    return pg_validate_or_recycle(pool, c);
                }
            }
        }
        for (uint32_t i = 0; i < pool->conn_count; i++) {
            NoqlxConn *c = pool->conns[i];
            if (!c || c->busy) continue;
            if (prefer_writer && c->read_only) continue;
            c->busy = true;
            c->cancel_flag = 0;
            pthread_mutex_unlock(&pool->mu);
            return pg_validate_or_recycle(pool, c);
        }
        /* Dynamically scale PostgreSQL connections up to max_conns */
        if (pool->conn_count < pool->max_conns && pool->driver == NOQLX_DRV_POSTGRES) {
            NoqlxConn *c = (NoqlxConn *)calloc(1, sizeof(NoqlxConn));
            c->pool = pool;
            c->driver = NOQLX_DRV_POSTGRES;
            snprintf(c->pg_host, sizeof(c->pg_host), "%s", pool->pg_host);
            c->pg_port = pool->pg_port;
            snprintf(c->pg_user, sizeof(c->pg_user), "%s", pool->pg_user);
            snprintf(c->pg_pass, sizeof(c->pg_pass), "%s", pool->pg_pass);
            snprintf(c->pg_db, sizeof(c->pg_db), "%s", pool->pg_db);
            c->pg_tx_status = 'I';
            c->created_ms = noqlx_zig_now_ms();
            c->last_used_ms = c->created_ms;
            c->busy = true;
            pthread_mutex_init(&c->mu, NULL);
            pool->conns[pool->conn_count++] = c;
            pthread_mutex_unlock(&pool->mu);

            c->pg_fd = tcp_connect_timeout(c->pg_host, c->pg_port, pool->acquire_timeout_ms);
            if (c->pg_fd < 0 || pg_handshake(c, pool->acquire_timeout_ms) < 0) {
                if (c->pg_fd >= 0) { close(c->pg_fd); c->pg_fd = -1; }
                noqlx_nat_conn_release((size_t)c);
                return NULL;
            }
            c->created_ms = noqlx_zig_now_ms();
            c->last_used_ms = c->created_ms;
            return c;
        }
        int wrc = pthread_cond_timedwait(&pool->cv, &pool->mu, &abs_dl);
        if (wrc == ETIMEDOUT) {
            pthread_mutex_unlock(&pool->mu);
            set_err(NOQLX_ERR_POOL_EXHAUSTED, ETIMEDOUT, "53300", "pool acquire_timeout exceeded");
            return NULL;
        }
    }
}

size_t noqlx_nat_pool_acquire(size_t pool_h) {
    clear_err();
    return (size_t)acquire_internal((NoqlxPool *)pool_h, true);
}

size_t noqlx_nat_pool_acquire_ro(size_t pool_h) {
    clear_err();
    return (size_t)acquire_internal((NoqlxPool *)pool_h, false);
}

void noqlx_nat_conn_release(size_t conn_h) {
    NoqlxConn *c = (NoqlxConn *)conn_h;
    if (!c) return;
    if (c->in_tx) {
        noqlx_nat_tx_rollback(conn_h);
    }
    NoqlxPool *pool = c->pool;
    c->last_used_ms = noqlx_zig_now_ms();
    if (pool) {
        pthread_mutex_lock(&pool->mu);
        c->busy = false;
        pthread_cond_signal(&pool->cv);
        pthread_mutex_unlock(&pool->mu);
    }
}

int32_t noqlx_nat_conn_driver(size_t conn_h) {
    NoqlxConn *c = (NoqlxConn *)conn_h;
    return c ? c->driver : 0;
}

int32_t noqlx_nat_conn_in_tx(size_t conn_h) {
    NoqlxConn *c = (NoqlxConn *)conn_h;
    return (c && c->in_tx) ? 1 : 0;
}

size_t noqlx_nat_conn_raw_handle(size_t conn_h) {
    NoqlxConn *c = (NoqlxConn *)conn_h;
    if (!c) return 0;
    return c->driver == NOQLX_DRV_SQLITE ? (size_t)c->sq_db : (size_t)(intptr_t)c->pg_fd;
}

uint64_t noqlx_nat_conn_created_ms(size_t conn_h) {
    NoqlxConn *c = (NoqlxConn *)conn_h;
    return c ? c->created_ms : 0;
}

int32_t noqlx_nat_conn_cancel(size_t conn_h) {
    NoqlxConn *c = (NoqlxConn *)conn_h;
    if (!c) return 0;
    c->cancel_flag = 1;
    if (c->driver == NOQLX_DRV_SQLITE && c->sq_db) {
        sqlite3_interrupt(c->sq_db);
        return 1;
    }
    if (c->driver == NOQLX_DRV_POSTGRES && c->pg_backend_pid != 0) {
        int cfd = tcp_connect_timeout(c->pg_host, c->pg_port, 1000);
        if (cfd >= 0) {
            uint8_t pkt[16];
            noqlx_rs_be32_write(pkt + 0, 16);
            noqlx_rs_be32_write(pkt + 4, 80877102); /* CancelRequest code */
            noqlx_rs_be32_write(pkt + 8, (uint32_t)c->pg_backend_pid);
            noqlx_rs_be32_write(pkt + 12, (uint32_t)c->pg_backend_secret);
            net_send_all(cfd, pkt, 16, 1000);
            close(cfd);
            return 1;
        }
    }
    return 0;
}

int32_t noqlx_nat_pool_health_check(size_t pool_h) {
    size_t ch = noqlx_nat_pool_acquire(pool_h);
    if (!ch) return 0;
    int32_t ok = noqlx_nat_conn_exec_simple(ch, "SELECT 1");
    noqlx_nat_conn_release(ch);
    return ok ? 1 : 0;
}

int32_t noqlx_nat_pool_ckpt_wal(size_t pool_h) {
    clear_err();
    NoqlxPool *pool = (NoqlxPool *)pool_h;
    if (!pool || pool->closed) return 0;
    if (pool->driver != NOQLX_DRV_SQLITE || pool->is_mem || !pool->wal_mode) return 1;
    NoqlxConn *w = acquire_internal(pool, true);
    if (!w) return 0;
    int32_t ok = 0;
    if (w->sq_db && sqlite_exec_raw(w->sq_db, "PRAGMA wal_checkpoint(TRUNCATE);") == 0) {
        w->sq_write_ops = 0;
        __sync_fetch_and_add(&pool->wal_checkpoints, 1);
        ok = 1;
    }
    noqlx_nat_conn_release((size_t)w);
    return ok;
}

/* -------------------- PostgreSQL Extended Query Execution -------------------- */

static NoqlxResult *pg_exec_extended(NoqlxConn *c, const char *sql, size_t sql_len, NoqlxParam *params, int32_t nparams, bool want_rows) {
    uint64_t h = noqlx_rs_fnv1a64((const uint8_t *)sql, sql_len);
    char stmt_name[24] = "";
    bool need_parse = true;
    for (size_t i = 0; i < c->pg_stmt_count; i++) {
        if (c->pg_stmts[i].hash == h && strcmp(c->pg_stmts[i].sql, sql) == 0) {
            snprintf(stmt_name, sizeof(stmt_name), "%s", c->pg_stmts[i].name);
            need_parse = false;
            break;
        }
    }
    if (need_parse) {
        snprintf(stmt_name, sizeof(stmt_name), "s%llx", (unsigned long long)(h & 0xffffffffULL));
        if (c->pg_stmt_count < NOQLX_MAX_PG_STMTS) {
            PgCachedStmt *ps = &c->pg_stmts[c->pg_stmt_count++];
            ps->hash = h;
            snprintf(ps->name, sizeof(ps->name), "%s", stmt_name);
            ps->sql = strdup(sql);
        }
    }

    uint8_t out[32768];
    size_t wp = 0;
    size_t sname_len = strlen(stmt_name);

    if (need_parse) {
        /* Parse: 'P' + len + stmtName\0 + sql\0 + int16 numParamTypes(0) */
        size_t plen = 4 + (sname_len + 1) + (sql_len + 1) + 2;
        if (wp + 1 + plen >= sizeof(out)) { set_err(NOQLX_ERR_PROTOCOL, 0, "08P01", "query too large"); return NULL; }
        out[wp++] = 'P';
        noqlx_rs_be32_write(out + wp, (uint32_t)plen); wp += 4;
        memcpy(out + wp, stmt_name, sname_len + 1); wp += sname_len + 1;
        memcpy(out + wp, sql, sql_len + 1); wp += sql_len + 1;
        out[wp++] = 0; out[wp++] = 0;
    }

    /* Bind: 'B' + len + portal("") + stmtName\0 + nFmt(0) + nParams + paramVals + nResFmt(0=text) */
    size_t bind_start = wp;
    out[wp++] = 'B';
    wp += 4; /* len placeholder */
    out[wp++] = 0; /* unnamed portal */
    memcpy(out + wp, stmt_name, sname_len + 1); wp += sname_len + 1;
    out[wp++] = 0; out[wp++] = 0; /* all params text format */
    out[wp++] = (uint8_t)((nparams >> 8) & 0xFF);
    out[wp++] = (uint8_t)(nparams & 0xFF);

    char num_tmp[64];
    for (int32_t i = 0; i < nparams; i++) {
        NoqlxParam *prm = &params[i];
        if (prm->kind == NOQLX_VAL_NULL) {
            noqlx_rs_be32_write(out + wp, 0xFFFFFFFFU); wp += 4;
        } else {
            const char *txt = NULL;
            size_t tlen = 0;
            if (prm->kind == NOQLX_VAL_BOOL) {
                txt = prm->b_val ? "true" : "false";
                tlen = prm->b_val ? 4 : 5;
            } else if (prm->kind == NOQLX_VAL_INT) {
                tlen = (size_t)snprintf(num_tmp, sizeof(num_tmp), "%lld", (long long)prm->i64_val);
                txt = num_tmp;
            } else if (prm->kind == NOQLX_VAL_FLOAT) {
                tlen = (size_t)snprintf(num_tmp, sizeof(num_tmp), "%.15g", prm->f64_val);
                txt = num_tmp;
            } else {
                txt = prm->text_val ? prm->text_val : "";
                tlen = prm->text_len;
            }
            if (wp + 4 + tlen + 32 >= sizeof(out)) { set_err(NOQLX_ERR_PROTOCOL, 0, "08P01", "bind overflow"); return NULL; }
            noqlx_rs_be32_write(out + wp, (uint32_t)tlen); wp += 4;
            if (tlen > 0) { memcpy(out + wp, txt, tlen); wp += tlen; }
        }
    }
    out[wp++] = 0; out[wp++] = 0; /* result format: all text */
    noqlx_rs_be32_write(out + bind_start + 1, (uint32_t)(wp - bind_start - 1));

    if (want_rows) {
        /* Describe portal 'D' 'P' "" */
        out[wp++] = 'D';
        noqlx_rs_be32_write(out + wp, 6); wp += 4;
        out[wp++] = 'P'; out[wp++] = 0;
    }

    /* Execute portal 'E' "" 0 */
    out[wp++] = 'E';
    noqlx_rs_be32_write(out + wp, 9); wp += 4;
    out[wp++] = 0;
    noqlx_rs_be32_write(out + wp, 0); wp += 4;

    /* Sync 'S' */
    out[wp++] = 'S';
    noqlx_rs_be32_write(out + wp, 4); wp += 4;

    uint32_t tout = c->pool ? c->pool->stmt_timeout_ms : 30000;
    if (net_send_all(c->pg_fd, out, wp, tout) < 0) return NULL;

    NoqlxResult *res = result_alloc();
    if (!res) return NULL;
    bool had_error = false;
    uint8_t rx[32768];

    for (;;) {
        uint8_t mtype = 0;
        uint32_t plen = 0;
        if (pg_read_msg(c, &mtype, rx, sizeof(rx), &plen, tout) < 0) {
            noqlx_nat_result_free((size_t)res);
            return NULL;
        }
        if (mtype == '1' || mtype == '2' || mtype == 'n' || mtype == 'S' || mtype == 'N') {
            continue;
        } else if (mtype == 'A') {
            pg_record_notify(c, rx, plen);
        } else if (mtype == 'T' && plen >= 2) {
            /* RowDescription */
            int32_t ncols = (int32_t)(((uint16_t)rx[0] << 8) | rx[1]);
            res->col_count = ncols;
            res->col_names = (char **)calloc((size_t)(ncols > 0 ? ncols : 1), sizeof(char *));
            uint32_t ro = 2;
            for (int32_t ci = 0; ci < ncols && ro < plen; ci++) {
                const char *cname = (const char *)(rx + ro);
                res->col_names[ci] = strdup(cname);
                ro += (uint32_t)strlen(cname) + 1 + 18;
            }
        } else if (mtype == 'D' && plen >= 2) {
            /* DataRow */
            int32_t ncols = (int32_t)(((uint16_t)rx[0] << 8) | rx[1]);
            NoqlxCell *row = result_push_row_slots(res, ncols);
            if (!row) { had_error = true; continue; }
            uint32_t ro = 2;
            for (int32_t ci = 0; ci < ncols && ro + 4 <= plen; ci++) {
                int32_t flen = (int32_t)noqlx_rs_be32_read(rx + ro); ro += 4;
                if (flen < 0) {
                    row[ci].kind = NOQLX_VAL_NULL;
                } else {
                    if (ro + (uint32_t)flen > plen) flen = (int32_t)(plen - ro);
                    const char *val = (const char *)(rx + ro);
                    char tmp[64];
                    size_t clen = (size_t)flen;
                    row[ci].kind = NOQLX_VAL_TEXT;
                    row[ci].text_off = result_intern_text(res, val, clen);
                    row[ci].text_len = (uint32_t)clen;
                    if (clen > 0 && clen < sizeof(tmp)) {
                        memcpy(tmp, val, clen);
                        tmp[clen] = '\0';
                        char *ep = NULL;
                        long long iv = strtoll(tmp, &ep, 10);
                        if (ep && *ep == '\0') {
                            row[ci].i64_val = (int64_t)iv;
                            row[ci].f64_val = (double)iv;
                        } else {
                            row[ci].f64_val = strtod(tmp, NULL);
                        }
                        if (tmp[0] == 't' || tmp[0] == '1') row[ci].b_val = 1;
                    }
                    ro += (uint32_t)flen;
                }
            }
        } else if (mtype == 'C') {
            /* CommandComplete tag e.g. "INSERT 0 1", "UPDATE 3" */
            rx[plen < sizeof(rx) ? plen : sizeof(rx) - 1] = '\0';
            const char *tag = (const char *)rx;
            const char *last_sp = strrchr(tag, ' ');
            if (last_sp) res->rows_affected += strtoll(last_sp + 1, NULL, 10);
        } else if (mtype == 'E') {
            pg_handle_error_payload(rx, plen);
            had_error = true;
        } else if (mtype == 'Z' && plen >= 1) {
            c->pg_tx_status = (char)rx[0];
            break;
        }
    }
    if (had_error) {
        noqlx_nat_result_free((size_t)res);
        return NULL;
    }
    if (c->pool) __sync_fetch_and_add(&c->pool->total_queries, 1);
    return res;
}

/* -------------------- SQLite Query Execution -------------------- */

static NoqlxResult *sqlite_exec_query(NoqlxConn *c, const char *sql, size_t sql_len, NoqlxParam *params, int32_t nparams, bool single_row) {
    sqlite3_stmt *stmt = sqlite_get_or_prepare(c, sql, sql_len);
    if (!stmt) return NULL;

    for (int32_t i = 0; i < nparams; i++) {
        NoqlxParam *p = &params[i];
        int p_idx = i + 1;
        if (p->kind == NOQLX_VAL_NULL) sqlite3_bind_null(stmt, p_idx);
        else if (p->kind == NOQLX_VAL_BOOL) sqlite3_bind_int(stmt, p_idx, p->b_val ? 1 : 0);
        else if (p->kind == NOQLX_VAL_INT) sqlite3_bind_int64(stmt, p_idx, (sqlite3_int64)p->i64_val);
        else if (p->kind == NOQLX_VAL_FLOAT) sqlite3_bind_double(stmt, p_idx, p->f64_val);
        else sqlite3_bind_text(stmt, p_idx, p->text_val ? p->text_val : "", (int)p->text_len, SQLITE_TRANSIENT);
    }

    NoqlxResult *res = result_alloc();
    if (!res) return NULL;

    uint32_t tout = c->pool ? c->pool->stmt_timeout_ms : 30000;
    c->cancel_flag = 0;
    c->deadline_ms = tout > 0 ? (noqlx_zig_now_ms() + tout) : 0;

    int ncols = sqlite3_column_count(stmt);
    if (ncols > 0) {
        res->col_count = ncols;
        res->col_names = (char **)calloc((size_t)ncols, sizeof(char *));
        for (int ci = 0; ci < ncols; ci++) {
            const char *cn = sqlite3_column_name(stmt, ci);
            res->col_names[ci] = strdup(cn ? cn : "");
        }
    }

    for (;;) {
        int rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            NoqlxCell *row = result_push_row_slots(res, ncols);
            if (!row) { noqlx_nat_result_free((size_t)res); c->deadline_ms = 0; return NULL; }
            for (int ci = 0; ci < ncols; ci++) {
                int st = sqlite3_column_type(stmt, ci);
                if (st == SQLITE_NULL) {
                    row[ci].kind = NOQLX_VAL_NULL;
                } else if (st == SQLITE_INTEGER) {
                    int64_t iv = (int64_t)sqlite3_column_int64(stmt, ci);
                    row[ci].kind = NOQLX_VAL_INT;
                    row[ci].i64_val = iv;
                    row[ci].f64_val = (double)iv;
                    row[ci].b_val = iv != 0 ? 1 : 0;
                    char num[32];
                    int nl = snprintf(num, sizeof(num), "%lld", (long long)iv);
                    row[ci].text_off = result_intern_text(res, num, (size_t)nl);
                    row[ci].text_len = (uint32_t)nl;
                } else if (st == SQLITE_FLOAT) {
                    double fv = sqlite3_column_double(stmt, ci);
                    row[ci].kind = NOQLX_VAL_FLOAT;
                    row[ci].f64_val = fv;
                    row[ci].i64_val = (int64_t)fv;
                    char num[48];
                    int nl = snprintf(num, sizeof(num), "%.15g", fv);
                    row[ci].text_off = result_intern_text(res, num, (size_t)nl);
                    row[ci].text_len = (uint32_t)nl;
                } else {
                    const char *txt = (const char *)sqlite3_column_text(stmt, ci);
                    int tbytes = sqlite3_column_bytes(stmt, ci);
                    row[ci].kind = NOQLX_VAL_TEXT;
                    row[ci].text_off = result_intern_text(res, txt ? txt : "", (size_t)tbytes);
                    row[ci].text_len = (uint32_t)tbytes;
                }
            }
            if (single_row) break;
        } else if (rc == SQLITE_DONE) {
            res->rows_affected = (int64_t)sqlite3_changes(c->sq_db);
            break;
        } else {
            if (c->cancel_flag == 2) {
                set_err(NOQLX_ERR_TIMEOUT, SQLITE_INTERRUPT, "57014", "statement_timeout exceeded");
            } else {
                set_err(classify_sqlite_err(c->sq_db), sqlite3_extended_errcode(c->sq_db), "HY000", sqlite3_errmsg(c->sq_db));
            }
            sqlite3_reset(stmt);
            c->deadline_ms = 0;
            noqlx_nat_result_free((size_t)res);
            return NULL;
        }
    }

    bool is_ro = (sqlite3_stmt_readonly(stmt) != 0);
    c->deadline_ms = 0;
    sqlite3_reset(stmt);
    if (c->pool) __sync_fetch_and_add(&c->pool->total_queries, 1);
    if (!is_ro && !c->read_only) {
        c->sq_write_ops++;
        sqlite_maybe_checkpoint_passive(c);
    }
    return res;
}

/* -------------------- Batch Execution & Pipelining -------------------- */

static bool next_sql_stmt(const char **cursor, const char *end, const char **stmt_out, size_t *len_out) {
    const char *p = *cursor;
    while (p < end) {
        for (;;) {
            while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ';')) p++;
            if (p + 1 < end && p[0] == '-' && p[1] == '-') {
                p += 2;
                while (p < end && *p != '\n') p++;
                continue;
            }
            if (p + 1 < end && p[0] == '/' && p[1] == '*') {
                p += 2;
                while (p + 1 < end && !(p[0] == '*' && p[1] == '/')) p++;
                p = (p + 1 < end) ? (p + 2) : end;
                continue;
            }
            break;
        }
        if (p >= end) {
            *cursor = end;
            return false;
        }
        const char *start = p;
        bool in_sq = false, in_dq = false, in_line = false, in_blk = false;
        const char *stmt_end = end;
        while (p < end) {
            char c = *p;
            if (in_line) {
                if (c == '\n') in_line = false;
                p++;
                continue;
            }
            if (in_blk) {
                if (c == '*' && p + 1 < end && p[1] == '/') {
                    in_blk = false;
                    p += 2;
                    continue;
                }
                p++;
                continue;
            }
            if (in_sq) {
                if (c == '\'') {
                    if (p + 1 < end && p[1] == '\'') { p += 2; continue; }
                    in_sq = false;
                }
                p++;
                continue;
            }
            if (in_dq) {
                if (c == '"') {
                    if (p + 1 < end && p[1] == '"') { p += 2; continue; }
                    in_dq = false;
                }
                p++;
                continue;
            }
            if (c == '\'') { in_sq = true; p++; }
            else if (c == '"') { in_dq = true; p++; }
            else if (c == '-' && p + 1 < end && p[1] == '-') { in_line = true; p += 2; }
            else if (c == '/' && p + 1 < end && p[1] == '*') { in_blk = true; p += 2; }
            else if (c == ';') {
                stmt_end = p;
                p++;
                break;
            } else {
                p++;
            }
        }
        *cursor = p;
        while (stmt_end > start && (stmt_end[-1] == ' ' || stmt_end[-1] == '\t' || stmt_end[-1] == '\r' || stmt_end[-1] == '\n')) {
            stmt_end--;
        }
        if (stmt_end > start) {
            *stmt_out = start;
            *len_out = (size_t)(stmt_end - start);
            return true;
        }
    }
    *cursor = end;
    return false;
}

static int ensure_pipe_cap(uint8_t **buf, size_t *cap, bool *is_heap, size_t need) {
    if (need <= *cap) return 0;
    size_t ncap = *cap * 2;
    while (ncap < need) ncap *= 2;
    uint8_t *nb = NULL;
    if (*is_heap) {
        nb = (uint8_t *)realloc(*buf, ncap);
    } else {
        nb = (uint8_t *)malloc(ncap);
        if (nb) memcpy(nb, *buf, *cap);
    }
    if (!nb) return -1;
    *buf = nb;
    *cap = ncap;
    *is_heap = true;
    return 0;
}

int64_t noqlx_nat_pool_batch_exec(size_t pool_h, const char *sql) {
    clear_err();
    NoqlxPool *pool = (NoqlxPool *)pool_h;
    if (!pool || !sql) return -1;
    size_t slen = strlen(sql);
    if (noqlx_rs_count_params((const uint8_t *)sql, slen) == -2) {
        set_err(NOQLX_ERR_UNSAFE_QUERY, 0, "42601", "unsafe string interpolation in SQL");
        return -1;
    }

    const char *cur = sql;
    const char *end = sql + slen;
    const char *sp = NULL;
    size_t stmt_len = 0;
    if (!next_sql_stmt(&cur, end, &sp, &stmt_len)) {
        return 0;
    }

    NoqlxConn *c = acquire_internal(pool, true);
    if (!c) return -1;

    /* Reset cursor to start of SQL */
    cur = sql;
    uint32_t tout = pool->stmt_timeout_ms;

    if (c->driver == NOQLX_DRV_SQLITE) {
        bool started_tx = false;
        if (!c->in_tx) {
            if (sqlite_exec_raw(c->sq_db, "BEGIN IMMEDIATE") < 0) {
                noqlx_nat_conn_release((size_t)c);
                return -1;
            }
            started_tx = true;
        }
        c->cancel_flag = 0;
        c->deadline_ms = tout > 0 ? (noqlx_zig_now_ms() + tout) : 0;
        int64_t changes_before = (int64_t)sqlite3_total_changes(c->sq_db);
        uint64_t stmt_count = 0;

        char stack_sql[4096];
        while (next_sql_stmt(&cur, end, &sp, &stmt_len)) {
            char *heap_sql = NULL;
            const char *use_sql = stack_sql;
            if (stmt_len < sizeof(stack_sql)) {
                memcpy(stack_sql, sp, stmt_len);
                stack_sql[stmt_len] = '\0';
            } else {
                heap_sql = (char *)malloc(stmt_len + 1);
                if (!heap_sql) {
                    c->deadline_ms = 0;
                    if (started_tx) sqlite_exec_raw(c->sq_db, "ROLLBACK");
                    noqlx_nat_conn_release((size_t)c);
                    return -1;
                }
                memcpy(heap_sql, sp, stmt_len);
                heap_sql[stmt_len] = '\0';
                use_sql = heap_sql;
            }

            sqlite3_stmt *stmt = sqlite_get_or_prepare(c, use_sql, stmt_len);
            free(heap_sql);
            if (!stmt) {
                c->deadline_ms = 0;
                if (started_tx) sqlite_exec_raw(c->sq_db, "ROLLBACK");
                noqlx_nat_conn_release((size_t)c);
                return -1;
            }

            int rc;
            while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {}
            if (rc != SQLITE_DONE) {
                if (c->cancel_flag == 2) {
                    set_err(NOQLX_ERR_TIMEOUT, SQLITE_INTERRUPT, "57014", "statement_timeout exceeded");
                } else {
                    set_err(classify_sqlite_err(c->sq_db), sqlite3_extended_errcode(c->sq_db), "HY000", sqlite3_errmsg(c->sq_db));
                }
                sqlite3_reset(stmt);
                c->deadline_ms = 0;
                if (started_tx) sqlite_exec_raw(c->sq_db, "ROLLBACK");
                noqlx_nat_conn_release((size_t)c);
                return -1;
            }
            bool is_ro = (sqlite3_stmt_readonly(stmt) != 0);
            sqlite3_reset(stmt);
            if (!is_ro && !c->read_only) c->sq_write_ops++;
            stmt_count++;
        }

        c->deadline_ms = 0;
        if (started_tx) {
            if (sqlite_exec_raw(c->sq_db, "COMMIT") < 0) {
                sqlite_exec_raw(c->sq_db, "ROLLBACK");
                noqlx_nat_conn_release((size_t)c);
                return -1;
            }
        }
        int64_t total_affected = (int64_t)sqlite3_total_changes(c->sq_db) - changes_before;
        if (stmt_count > 0) __sync_fetch_and_add(&pool->total_queries, stmt_count);
        sqlite_maybe_checkpoint_passive(c);
        noqlx_nat_conn_release((size_t)c);
        return total_affected;
    }

    /* PostgreSQL: coalesce all statements into a single pipelined TCP send/flush */
    uint8_t stack_out[32768];
    uint8_t *out = stack_out;
    size_t out_cap = sizeof(stack_out);
    bool is_heap = false;
    size_t wp = 0;
    uint64_t stmt_count = 0;
    char stack_sql[4096];

    while (next_sql_stmt(&cur, end, &sp, &stmt_len)) {
        char *heap_sql = NULL;
        const char *use_sql = stack_sql;
        if (stmt_len < sizeof(stack_sql)) {
            memcpy(stack_sql, sp, stmt_len);
            stack_sql[stmt_len] = '\0';
        } else {
            heap_sql = (char *)malloc(stmt_len + 1);
            if (!heap_sql) {
                if (is_heap) free(out);
                noqlx_nat_conn_release((size_t)c);
                return -1;
            }
            memcpy(heap_sql, sp, stmt_len);
            heap_sql[stmt_len] = '\0';
            use_sql = heap_sql;
        }

        uint64_t h = noqlx_rs_fnv1a64((const uint8_t *)use_sql, stmt_len);
        char stmt_name[24] = "";
        bool need_parse = true;
        for (size_t i = 0; i < c->pg_stmt_count; i++) {
            if (c->pg_stmts[i].hash == h && strcmp(c->pg_stmts[i].sql, use_sql) == 0) {
                snprintf(stmt_name, sizeof(stmt_name), "%s", c->pg_stmts[i].name);
                need_parse = false;
                break;
            }
        }
        if (need_parse) {
            snprintf(stmt_name, sizeof(stmt_name), "s%llx", (unsigned long long)(h & 0xffffffffULL));
            if (c->pg_stmt_count < NOQLX_MAX_PG_STMTS) {
                PgCachedStmt *ps = &c->pg_stmts[c->pg_stmt_count++];
                ps->hash = h;
                snprintf(ps->name, sizeof(ps->name), "%s", stmt_name);
                ps->sql = strdup(use_sql);
            }
        }

        size_t sname_len = strlen(stmt_name);
        size_t parse_sz = need_parse ? (1 + 4 + (sname_len + 1) + (stmt_len + 1) + 2) : 0;
        size_t bind_sz = 1 + 4 + 1 + (sname_len + 1) + 2 + 2 + 2;
        size_t exec_sz = 1 + 9;
        if (ensure_pipe_cap(&out, &out_cap, &is_heap, wp + parse_sz + bind_sz + exec_sz + 8) < 0) {
            free(heap_sql);
            if (is_heap) free(out);
            set_err(NOQLX_ERR_PROTOCOL, 0, "53200", "PG pipeline OOM");
            noqlx_nat_conn_release((size_t)c);
            return -1;
        }

        if (need_parse) {
            uint32_t plen = (uint32_t)(4 + (sname_len + 1) + (stmt_len + 1) + 2);
            out[wp++] = 'P';
            noqlx_rs_be32_write(out + wp, plen); wp += 4;
            memcpy(out + wp, stmt_name, sname_len + 1); wp += sname_len + 1;
            memcpy(out + wp, use_sql, stmt_len + 1); wp += stmt_len + 1;
            out[wp++] = 0; out[wp++] = 0;
        }
        free(heap_sql);

        /* Bind unnamed portal */
        uint32_t blen = (uint32_t)(4 + 1 + (sname_len + 1) + 2 + 2 + 2);
        out[wp++] = 'B';
        noqlx_rs_be32_write(out + wp, blen); wp += 4;
        out[wp++] = 0; /* portal "" */
        memcpy(out + wp, stmt_name, sname_len + 1); wp += sname_len + 1;
        out[wp++] = 0; out[wp++] = 0; /* 0 param formats */
        out[wp++] = 0; out[wp++] = 0; /* 0 params */
        out[wp++] = 0; out[wp++] = 0; /* 0 result formats */

        /* Execute unnamed portal */
        out[wp++] = 'E';
        noqlx_rs_be32_write(out + wp, 9); wp += 4;
        out[wp++] = 0;
        noqlx_rs_be32_write(out + wp, 0); wp += 4;

        stmt_count++;
    }

    if (ensure_pipe_cap(&out, &out_cap, &is_heap, wp + 5) < 0) {
        if (is_heap) free(out);
        set_err(NOQLX_ERR_PROTOCOL, 0, "53200", "PG pipeline OOM");
        noqlx_nat_conn_release((size_t)c);
        return -1;
    }
    /* Single Sync at end of pipelined batch */
    out[wp++] = 'S';
    noqlx_rs_be32_write(out + wp, 4); wp += 4;

    int send_rc = net_send_all(c->pg_fd, out, wp, tout);
    if (is_heap) free(out);
    if (send_rc < 0) {
        noqlx_nat_conn_release((size_t)c);
        return -1;
    }

    int64_t total_affected = 0;
    bool had_error = false;
    uint8_t rx[32768];
    for (;;) {
        uint8_t mtype = 0;
        uint32_t plen = 0;
        if (pg_read_msg(c, &mtype, rx, sizeof(rx), &plen, tout) < 0) {
            noqlx_nat_conn_release((size_t)c);
            return -1;
        }
        if (mtype == '1' || mtype == '2' || mtype == 'n' || mtype == 'S' || mtype == 'N' || mtype == 'T' || mtype == 'D' || mtype == 'I') {
            continue;
        } else if (mtype == 'A') {
            pg_record_notify(c, rx, plen);
        } else if (mtype == 'C') {
            rx[plen < sizeof(rx) ? plen : sizeof(rx) - 1] = '\0';
            const char *tag = (const char *)rx;
            const char *last_sp = strrchr(tag, ' ');
            if (last_sp) total_affected += strtoll(last_sp + 1, NULL, 10);
        } else if (mtype == 'E') {
            pg_handle_error_payload(rx, plen);
            had_error = true;
        } else if (mtype == 'Z' && plen >= 1) {
            c->pg_tx_status = (char)rx[0];
            break;
        }
    }

    if (had_error) {
        noqlx_nat_conn_release((size_t)c);
        return -1;
    }
    if (stmt_count > 0) __sync_fetch_and_add(&pool->total_queries, stmt_count);
    noqlx_nat_conn_release((size_t)c);
    return total_affected;
}

/* -------------------- Public Query, Tx & Result API -------------------- */

int32_t noqlx_nat_conn_exec_simple(size_t conn_h, const char *sql) {
    clear_err();
    NoqlxConn *c = (NoqlxConn *)conn_h;
    if (!c || !sql) return 0;
    size_t slen = strlen(sql);
    if (noqlx_rs_count_params((const uint8_t *)sql, slen) == -2) {
        set_err(NOQLX_ERR_UNSAFE_QUERY, 0, "42601", "unsafe string interpolation in SQL");
        return 0;
    }
    NoqlxResult *r = (c->driver == NOQLX_DRV_SQLITE)
        ? sqlite_exec_query(c, sql, slen, NULL, 0, false)
        : pg_exec_extended(c, sql, slen, NULL, 0, false);
    if (!r) return 0;
    noqlx_nat_result_free((size_t)r);
    return 1;
}

int64_t noqlx_nat_pool_exec_simple(size_t pool_h, const char *sql) {
    clear_err();
    NoqlxPool *pool = (NoqlxPool *)pool_h;
    if (!pool || !sql) return -1;
    bool is_read = (noqlx_zig_is_read_sql(sql) != 0);
    NoqlxConn *c = acquire_internal(pool, !is_read);
    if (!c) return -1;
    size_t slen = strlen(sql);
    NoqlxResult *r = (c->driver == NOQLX_DRV_SQLITE)
        ? sqlite_exec_query(c, sql, slen, NULL, 0, false)
        : pg_exec_extended(c, sql, slen, NULL, 0, false);
    int64_t aff = r ? r->rows_affected : -1;
    if (r) noqlx_nat_result_free((size_t)r);
    noqlx_nat_conn_release((size_t)c);
    return aff;
}

int32_t noqlx_nat_tx_begin(size_t conn_h) {
    NoqlxConn *c = (NoqlxConn *)conn_h;
    if (!c) return 0;
    if (c->in_tx) return 1;
    const char *stmt = (c->driver == NOQLX_DRV_SQLITE) ? "BEGIN IMMEDIATE" : "BEGIN";
    if (!noqlx_nat_conn_exec_simple(conn_h, stmt)) return 0;
    c->in_tx = true;
    return 1;
}

int32_t noqlx_nat_tx_commit(size_t conn_h) {
    NoqlxConn *c = (NoqlxConn *)conn_h;
    if (!c || !c->in_tx) return 0;
    int32_t ok = noqlx_nat_conn_exec_simple(conn_h, "COMMIT");
    c->in_tx = false;
    if (ok && c->driver == NOQLX_DRV_SQLITE) {
        sqlite_maybe_checkpoint_passive(c);
    }
    return ok;
}

int32_t noqlx_nat_tx_rollback(size_t conn_h) {
    NoqlxConn *c = (NoqlxConn *)conn_h;
    if (!c || !c->in_tx) return 0;
    int32_t ok = noqlx_nat_conn_exec_simple(conn_h, "ROLLBACK");
    c->in_tx = false;
    return ok;
}

static int valid_ident(const char *s) {
    if (!s || !s[0] || strlen(s) > 48) return 0;
    for (const char *p = s; *p; p++) {
        char ch = *p;
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_')) return 0;
    }
    return 1;
}

int32_t noqlx_nat_tx_savepoint(size_t conn_h, const char *name) {
    if (!valid_ident(name)) return 0;
    char buf[80];
    snprintf(buf, sizeof(buf), "SAVEPOINT %s", name);
    return noqlx_nat_conn_exec_simple(conn_h, buf);
}

int32_t noqlx_nat_tx_rollback_to(size_t conn_h, const char *name) {
    if (!valid_ident(name)) return 0;
    char buf[96];
    snprintf(buf, sizeof(buf), "ROLLBACK TO SAVEPOINT %s", name);
    return noqlx_nat_conn_exec_simple(conn_h, buf);
}

size_t noqlx_nat_query_new(size_t conn_h, const char *sql) {
    clear_err();
    NoqlxConn *c = (NoqlxConn *)conn_h;
    if (!c || !sql) return 0;
    size_t slen = strlen(sql);
    if (noqlx_rs_count_params((const uint8_t *)sql, slen) == -2) {
        set_err(NOQLX_ERR_UNSAFE_QUERY, 0, "42601", "interpolated SQL rejected");
        return 0;
    }
    NoqlxQuery *q = (NoqlxQuery *)calloc(1, sizeof(NoqlxQuery));
    if (!q) return 0;
    q->conn = c;
    q->sql = strdup(sql);
    q->sql_len = slen;
    return (size_t)q;
}

int32_t noqlx_nat_query_bind_null(size_t q_h, int32_t idx) {
    NoqlxQuery *q = (NoqlxQuery *)q_h;
    if (!q || idx < 1 || idx > NOQLX_MAX_PARAMS) return 0;
    NoqlxParam *p = &q->params[idx - 1];
    free(p->text_val); p->text_val = NULL;
    p->kind = NOQLX_VAL_NULL;
    if (idx > q->max_param_idx) q->max_param_idx = idx;
    return 1;
}

int32_t noqlx_nat_query_bind_bool(size_t q_h, int32_t idx, int32_t val) {
    NoqlxQuery *q = (NoqlxQuery *)q_h;
    if (!q || idx < 1 || idx > NOQLX_MAX_PARAMS) return 0;
    NoqlxParam *p = &q->params[idx - 1];
    free(p->text_val); p->text_val = NULL;
    p->kind = NOQLX_VAL_BOOL;
    p->b_val = val ? 1 : 0;
    if (idx > q->max_param_idx) q->max_param_idx = idx;
    return 1;
}

int32_t noqlx_nat_query_bind_i64(size_t q_h, int32_t idx, int64_t val) {
    NoqlxQuery *q = (NoqlxQuery *)q_h;
    if (!q || idx < 1 || idx > NOQLX_MAX_PARAMS) return 0;
    NoqlxParam *p = &q->params[idx - 1];
    free(p->text_val); p->text_val = NULL;
    p->kind = NOQLX_VAL_INT;
    p->i64_val = val;
    if (idx > q->max_param_idx) q->max_param_idx = idx;
    return 1;
}

int32_t noqlx_nat_query_bind_f64(size_t q_h, int32_t idx, double val) {
    NoqlxQuery *q = (NoqlxQuery *)q_h;
    if (!q || idx < 1 || idx > NOQLX_MAX_PARAMS) return 0;
    NoqlxParam *p = &q->params[idx - 1];
    free(p->text_val); p->text_val = NULL;
    p->kind = NOQLX_VAL_FLOAT;
    p->f64_val = val;
    if (idx > q->max_param_idx) q->max_param_idx = idx;
    return 1;
}

int32_t noqlx_nat_query_bind_text(size_t q_h, int32_t idx, const char *val) {
    NoqlxQuery *q = (NoqlxQuery *)q_h;
    if (!q || idx < 1 || idx > NOQLX_MAX_PARAMS) return 0;
    NoqlxParam *p = &q->params[idx - 1];
    free(p->text_val);
    const char *s = val ? val : "";
    p->kind = NOQLX_VAL_TEXT;
    p->text_val = strdup(s);
    p->text_len = strlen(s);
    if (idx > q->max_param_idx) q->max_param_idx = idx;
    return 1;
}

int32_t noqlx_nat_query_execute(size_t q_h) {
    NoqlxQuery *q = (NoqlxQuery *)q_h;
    if (!q || !q->conn) return -1;
    clear_err();
    NoqlxResult *r = (q->conn->driver == NOQLX_DRV_SQLITE)
        ? sqlite_exec_query(q->conn, q->sql, q->sql_len, q->params, q->max_param_idx, false)
        : pg_exec_extended(q->conn, q->sql, q->sql_len, q->params, q->max_param_idx, false);
    if (!r) return -1;
    int32_t aff = (int32_t)r->rows_affected;
    noqlx_nat_result_free((size_t)r);
    return aff;
}

size_t noqlx_nat_query_fetch_all(size_t q_h) {
    NoqlxQuery *q = (NoqlxQuery *)q_h;
    if (!q || !q->conn) return 0;
    clear_err();
    return (size_t)((q->conn->driver == NOQLX_DRV_SQLITE)
        ? sqlite_exec_query(q->conn, q->sql, q->sql_len, q->params, q->max_param_idx, false)
        : pg_exec_extended(q->conn, q->sql, q->sql_len, q->params, q->max_param_idx, true));
}

size_t noqlx_nat_query_fetch_one(size_t q_h) {
    NoqlxQuery *q = (NoqlxQuery *)q_h;
    if (!q || !q->conn) return 0;
    clear_err();
    NoqlxResult *r = (q->conn->driver == NOQLX_DRV_SQLITE)
        ? sqlite_exec_query(q->conn, q->sql, q->sql_len, q->params, q->max_param_idx, true)
        : pg_exec_extended(q->conn, q->sql, q->sql_len, q->params, q->max_param_idx, true);
    if (!r) return 0;
    if (r->row_count == 0) {
        set_err(NOQLX_ERR_NOT_FOUND, 0, "02000", "fetch_one returned zero rows");
        noqlx_nat_result_free((size_t)r);
        return 0;
    }
    return (size_t)r;
}

void noqlx_nat_query_free(size_t q_h) {
    NoqlxQuery *q = (NoqlxQuery *)q_h;
    if (!q) return;
    for (int i = 0; i < NOQLX_MAX_PARAMS; i++) free(q->params[i].text_val);
    free(q->sql);
    free(q);
}

/* -------------------- PG LISTEN / NOTIFY -------------------- */

int32_t noqlx_nat_pg_notify(size_t conn_h, const char *channel, const char *payload) {
    NoqlxConn *c = (NoqlxConn *)conn_h;
    if (!c || c->driver != NOQLX_DRV_POSTGRES || !valid_ident(channel)) return 0;
    size_t qh = noqlx_nat_query_new(conn_h, "SELECT pg_notify($1, $2)");
    if (!qh) return 0;
    noqlx_nat_query_bind_text(qh, 1, channel);
    noqlx_nat_query_bind_text(qh, 2, payload ? payload : "");
    size_t rh = noqlx_nat_query_fetch_all(qh);
    noqlx_nat_query_free(qh);
    if (!rh) return 0;
    noqlx_nat_result_free(rh);
    return 1;
}

const char *noqlx_nat_pg_poll_notify(size_t conn_h, int32_t timeout_ms) {
    NoqlxConn *c = (NoqlxConn *)conn_h;
    if (!c || c->driver != NOQLX_DRV_POSTGRES) return "";
    if (c->pg_notify_head == c->pg_notify_tail && c->pg_fd >= 0) {
        struct pollfd pfd = { .fd = c->pg_fd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, timeout_ms > 0 ? timeout_ms : 0) > 0) {
            uint8_t rx[2048];
            uint8_t mtype = 0;
            uint32_t plen = 0;
            if (pg_read_msg(c, &mtype, rx, sizeof(rx), &plen, (uint32_t)(timeout_ms + 50)) == 0 && mtype == 'A') {
                pg_record_notify(c, rx, plen);
            }
        }
    }
    if (c->pg_notify_head < c->pg_notify_tail) {
        size_t slot = c->pg_notify_head % NOQLX_NOTIFY_SLOTS;
        c->pg_notify_head++;
        snprintf(c->notify_scratch, sizeof(c->notify_scratch), "%s:%s",
                 c->pg_notifies[slot].channel, c->pg_notifies[slot].payload);
        return c->notify_scratch;
    }
    return "";
}

/* -------------------- Result / Row Accessors & Format Exporters -------------------- */

int32_t noqlx_nat_result_row_count(size_t res_h) {
    NoqlxResult *r = (NoqlxResult *)res_h;
    return r ? r->row_count : 0;
}

int32_t noqlx_nat_result_col_count(size_t res_h) {
    NoqlxResult *r = (NoqlxResult *)res_h;
    return r ? r->col_count : 0;
}

const char *noqlx_nat_result_col_name(size_t res_h, int32_t col) {
    NoqlxResult *r = (NoqlxResult *)res_h;
    if (!r || col < 0 || col >= r->col_count || !r->col_names[col]) return "";
    return r->col_names[col];
}

static const NoqlxCell *get_cell(NoqlxResult *r, int32_t row, int32_t col) {
    if (!r || row < 0 || row >= r->row_count || col < 0 || col >= r->col_count) return NULL;
    return &r->cells[(size_t)row * (size_t)r->col_count + (size_t)col];
}

int32_t noqlx_nat_result_is_null(size_t res_h, int32_t row, int32_t col) {
    const NoqlxCell *c = get_cell((NoqlxResult *)res_h, row, col);
    return (!c || c->kind == NOQLX_VAL_NULL) ? 1 : 0;
}

int64_t noqlx_nat_result_get_i64(size_t res_h, int32_t row, int32_t col) {
    const NoqlxCell *c = get_cell((NoqlxResult *)res_h, row, col);
    return c ? c->i64_val : 0;
}

double noqlx_nat_result_get_f64(size_t res_h, int32_t row, int32_t col) {
    const NoqlxCell *c = get_cell((NoqlxResult *)res_h, row, col);
    return c ? c->f64_val : 0.0;
}

int32_t noqlx_nat_result_get_bool(size_t res_h, int32_t row, int32_t col) {
    const NoqlxCell *c = get_cell((NoqlxResult *)res_h, row, col);
    if (!c) return 0;
    return (c->b_val || c->i64_val != 0) ? 1 : 0;
}

const char *noqlx_nat_result_get_text(size_t res_h, int32_t row, int32_t col) {
    NoqlxResult *r = (NoqlxResult *)res_h;
    const NoqlxCell *c = get_cell(r, row, col);
    if (!c || c->kind == NOQLX_VAL_NULL || !r->text_arena) return "";
    return r->text_arena + c->text_off;
}

int64_t noqlx_nat_result_rows_affected(size_t res_h) {
    NoqlxResult *r = (NoqlxResult *)res_h;
    return r ? r->rows_affected : 0;
}

void noqlx_nat_result_free(size_t res_h) {
    NoqlxResult *r = (NoqlxResult *)res_h;
    if (!r) return;
    if (r->col_names) {
        for (int32_t i = 0; i < r->col_count; i++) free(r->col_names[i]);
        free(r->col_names);
    }
    free(r->cells);
    free(r->text_arena);
    free(r->export_buf);
    free(r);
}

static void sb_append(char **buf, size_t *cap, size_t *used, const char *s, size_t len) {
    if (*used + len + 1 > *cap) {
        size_t ncap = (*cap == 0) ? 4096 : (*cap * 2);
        while (ncap < *used + len + 1) ncap *= 2;
        char *nb = (char *)realloc(*buf, ncap);
        if (!nb) return;
        *buf = nb;
        *cap = ncap;
    }
    memcpy(*buf + *used, s, len);
    *used += len;
    (*buf)[*used] = '\0';
}

/* Format: 0 = JSON, 1 = NQON, 2 = NQONL, 3 = NQSV */
const char *noqlx_nat_result_export(size_t res_h, int32_t format_kind) {
    NoqlxResult *r = (NoqlxResult *)res_h;
    if (!r) return "";
    size_t used = 0;
    char esc[2048];
    char num[64];

    if (format_kind == 3) {
        /* NQSV header row + delimited records */
        for (int32_t ci = 0; ci < r->col_count; ci++) {
            const char *cn = r->col_names[ci] ? r->col_names[ci] : "";
            sb_append(&r->export_buf, &r->export_cap, &used, cn, strlen(cn));
            if (ci + 1 < r->col_count) sb_append(&r->export_buf, &r->export_cap, &used, "|", 1);
        }
        sb_append(&r->export_buf, &r->export_cap, &used, "\n", 1);
        for (int32_t ri = 0; ri < r->row_count; ri++) {
            for (int32_t ci = 0; ci < r->col_count; ci++) {
                const NoqlxCell *c = get_cell(r, ri, ci);
                if (!c || c->kind == NOQLX_VAL_NULL) {
                    sb_append(&r->export_buf, &r->export_cap, &used, "null", 4);
                } else {
                    const char *t = r->text_arena + c->text_off;
                    sb_append(&r->export_buf, &r->export_cap, &used, t, c->text_len);
                }
                if (ci + 1 < r->col_count) sb_append(&r->export_buf, &r->export_cap, &used, "|", 1);
            }
            sb_append(&r->export_buf, &r->export_cap, &used, "\n", 1);
        }
        return r->export_buf ? r->export_buf : "";
    }

    if (format_kind == 0) sb_append(&r->export_buf, &r->export_cap, &used, "[", 1);
    else if (format_kind == 1) sb_append(&r->export_buf, &r->export_cap, &used, "rows = [\n", 9);

    for (int32_t ri = 0; ri < r->row_count; ri++) {
        sb_append(&r->export_buf, &r->export_cap, &used, "{", 1);
        for (int32_t ci = 0; ci < r->col_count; ci++) {
            const char *cn = r->col_names[ci] ? r->col_names[ci] : "c";
            if (format_kind == 0) {
                sb_append(&r->export_buf, &r->export_cap, &used, "\"", 1);
                sb_append(&r->export_buf, &r->export_cap, &used, cn, strlen(cn));
                sb_append(&r->export_buf, &r->export_cap, &used, "\":", 2);
            } else {
                sb_append(&r->export_buf, &r->export_cap, &used, cn, strlen(cn));
                sb_append(&r->export_buf, &r->export_cap, &used, "=", 1);
            }
            const NoqlxCell *c = get_cell(r, ri, ci);
            if (!c || c->kind == NOQLX_VAL_NULL) {
                sb_append(&r->export_buf, &r->export_cap, &used, "null", 4);
            } else if (c->kind == NOQLX_VAL_INT) {
                int nl = snprintf(num, sizeof(num), "%lld", (long long)c->i64_val);
                sb_append(&r->export_buf, &r->export_cap, &used, num, (size_t)nl);
            } else if (c->kind == NOQLX_VAL_FLOAT) {
                int nl = snprintf(num, sizeof(num), "%.15g", c->f64_val);
                sb_append(&r->export_buf, &r->export_cap, &used, num, (size_t)nl);
            } else {
                const char *t = r->text_arena + c->text_off;
                intptr_t el = noqlx_rs_json_escape((const uint8_t *)t, c->text_len, (uint8_t *)esc, sizeof(esc));
                sb_append(&r->export_buf, &r->export_cap, &used, "\"", 1);
                if (el > 0) sb_append(&r->export_buf, &r->export_cap, &used, esc, (size_t)el);
                sb_append(&r->export_buf, &r->export_cap, &used, "\"", 1);
            }
            if (ci + 1 < r->col_count) sb_append(&r->export_buf, &r->export_cap, &used, ",", 1);
        }
        sb_append(&r->export_buf, &r->export_cap, &used, "}", 1);
        if (format_kind == 2) sb_append(&r->export_buf, &r->export_cap, &used, "\n", 1);
        else if (ri + 1 < r->row_count) sb_append(&r->export_buf, &r->export_cap, &used, ",", 1);
    }

    if (format_kind == 0) sb_append(&r->export_buf, &r->export_cap, &used, "]", 1);
    else if (format_kind == 1) sb_append(&r->export_buf, &r->export_cap, &used, "\n]\n", 3);
    return r->export_buf ? r->export_buf : "";
}

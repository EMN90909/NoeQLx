/* SPDX-License-Identifier: MIT */
#ifndef NOQLX_CORE_H
#define NOQLX_CORE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    NOQLX_DRV_UNKNOWN = 0,
    NOQLX_DRV_SQLITE  = 1,
    NOQLX_DRV_POSTGRES = 2
} NoqlxDriverKind;

typedef enum {
    NOQLX_OK = 0,
    NOQLX_ERR_UNIQUE_VIOLATION = 1,
    NOQLX_ERR_FK_VIOLATION = 2,
    NOQLX_ERR_CONNECTION_CLOSED = 3,
    NOQLX_ERR_SYNTAX = 4,
    NOQLX_ERR_CANCELLED = 5,
    NOQLX_ERR_CONSTRAINT = 6,
    NOQLX_ERR_TIMEOUT = 7,
    NOQLX_ERR_POOL_EXHAUSTED = 8,
    NOQLX_ERR_PROTOCOL = 9,
    NOQLX_ERR_SERIALIZATION = 10,
    NOQLX_ERR_NOT_FOUND = 11,
    NOQLX_ERR_TYPE_MISMATCH = 12,
    NOQLX_ERR_UNSAFE_QUERY = 13
} NoqlxErrKind;

typedef enum {
    NOQLX_VAL_NULL  = 0,
    NOQLX_VAL_BOOL  = 1,
    NOQLX_VAL_INT   = 2,
    NOQLX_VAL_FLOAT = 3,
    NOQLX_VAL_TEXT  = 4,
    NOQLX_VAL_BYTES = 5
} NoqlxValKind;

/* Pool lifecycle */
size_t   noqlx_nat_pool_connect(const char *uri, uint32_t min_conns, uint32_t max_conns,
                                uint32_t acquire_timeout_ms, uint32_t stmt_timeout_ms,
                                uint32_t idle_timeout_ms, int32_t wal_mode, int32_t foreign_keys);
void     noqlx_nat_pool_close(size_t pool_h);
int32_t  noqlx_nat_pool_driver(size_t pool_h);
int32_t  noqlx_nat_pool_active_conns(size_t pool_h);
int32_t  noqlx_nat_pool_idle_conns(size_t pool_h);
uint64_t noqlx_nat_pool_total_queries(size_t pool_h);
void     noqlx_nat_pool_cancel_all(size_t pool_h);
int32_t  noqlx_nat_pool_health_check(size_t pool_h);
void     noqlx_nat_pool_set_lifecycle(size_t pool_h, uint32_t idle_check_threshold_ms, uint32_t max_lifetime_ms);
int32_t  noqlx_nat_pool_ckpt_wal(size_t pool_h);
uint64_t noqlx_nat_pool_wal_checkpoints(size_t pool_h);

/* Connection acquire/release */
size_t   noqlx_nat_pool_acquire(size_t pool_h);
size_t   noqlx_nat_pool_acquire_ro(size_t pool_h);
void     noqlx_nat_conn_release(size_t conn_h);
int32_t  noqlx_nat_conn_driver(size_t conn_h);
int32_t  noqlx_nat_conn_in_tx(size_t conn_h);
int32_t  noqlx_nat_conn_cancel(size_t conn_h);
size_t   noqlx_nat_conn_raw_handle(size_t conn_h);
uint64_t noqlx_nat_conn_created_ms(size_t conn_h);

/* Transaction & Savepoints */
int32_t  noqlx_nat_tx_begin(size_t conn_h);
int32_t  noqlx_nat_tx_commit(size_t conn_h);
int32_t  noqlx_nat_tx_rollback(size_t conn_h);
int32_t  noqlx_nat_tx_savepoint(size_t conn_h, const char *name);
int32_t  noqlx_nat_tx_rollback_to(size_t conn_h, const char *name);

/* Query builder / parameter binding */
size_t   noqlx_nat_query_new(size_t conn_h, const char *sql);
int32_t  noqlx_nat_query_bind_null(size_t q_h, int32_t idx);
int32_t  noqlx_nat_query_bind_bool(size_t q_h, int32_t idx, int32_t val);
int32_t  noqlx_nat_query_bind_i64(size_t q_h, int32_t idx, int64_t val);
int32_t  noqlx_nat_query_bind_f64(size_t q_h, int32_t idx, double val);
int32_t  noqlx_nat_query_bind_text(size_t q_h, int32_t idx, const char *val);
int32_t  noqlx_nat_query_execute(size_t q_h);
size_t   noqlx_nat_query_fetch_all(size_t q_h);
size_t   noqlx_nat_query_fetch_one(size_t q_h);
void     noqlx_nat_query_free(size_t q_h);

/* Convenience pooled one-shot (acquires conn -> binds/execs -> releases) */
int64_t  noqlx_nat_pool_exec_simple(size_t pool_h, const char *sql);
int64_t  noqlx_nat_pool_batch_exec(size_t pool_h, const char *sql);
int32_t  noqlx_nat_conn_exec_simple(size_t conn_h, const char *sql);

/* PostgreSQL LISTEN / NOTIFY */
int32_t  noqlx_nat_pg_notify(size_t conn_h, const char *channel, const char *payload);
const char *noqlx_nat_pg_poll_notify(size_t conn_h, int32_t timeout_ms);

/* Row / Result Cursor Inspection (zero-copy pointers scoped to result handle) */
int32_t  noqlx_nat_result_row_count(size_t res_h);
int32_t  noqlx_nat_result_col_count(size_t res_h);
const char *noqlx_nat_result_col_name(size_t res_h, int32_t col);
int32_t  noqlx_nat_result_is_null(size_t res_h, int32_t row, int32_t col);
int64_t  noqlx_nat_result_get_i64(size_t res_h, int32_t row, int32_t col);
double   noqlx_nat_result_get_f64(size_t res_h, int32_t row, int32_t col);
int32_t  noqlx_nat_result_get_bool(size_t res_h, int32_t row, int32_t col);
const char *noqlx_nat_result_get_text(size_t res_h, int32_t row, int32_t col);
int64_t  noqlx_nat_result_rows_affected(size_t res_h);
void     noqlx_nat_result_free(size_t res_h);

/* Native Noqeri Data Formats (0=JSON, 1=NQON, 2=NQONL, 3=NQSV) */
const char *noqlx_nat_result_export(size_t res_h, int32_t format_kind);

/* Last Error Inspection */
int32_t  noqlx_nat_last_err_kind(void);
int32_t  noqlx_nat_last_err_code(void);
const char *noqlx_nat_last_err_sqlstate(void);
const char *noqlx_nat_last_err_msg(void);

/* Rust / Zig FFI helpers */
uint64_t noqlx_rs_fnv1a64(const uint8_t *ptr, size_t len);
intptr_t noqlx_rs_rewrite_pg_to_sqlite(const uint8_t *sql, size_t sql_len, uint8_t *out, size_t out_cap);
int32_t  noqlx_rs_count_params(const uint8_t *sql, size_t sql_len);
int32_t  noqlx_rs_classify_sqlstate(const uint8_t *state);
void     noqlx_rs_be32_write(uint8_t *out, uint32_t val);
uint32_t noqlx_rs_be32_read(const uint8_t *src);
int64_t  noqlx_rs_be64_read(const uint8_t *src);
void     noqlx_rs_sha256(const uint8_t *data, size_t len, uint8_t *out32);
void     noqlx_rs_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t *out32);
void     noqlx_rs_pbkdf2_sha256(const uint8_t *pass, size_t pass_len, const uint8_t *salt, size_t salt_len, uint32_t iterations, uint8_t *out32);
int32_t  noqlx_rs_pg_md5(const uint8_t *pass, size_t pass_len, const uint8_t *user, size_t user_len, const uint8_t *salt4, uint8_t *out36);
intptr_t noqlx_rs_json_escape(const uint8_t *src, size_t src_len, uint8_t *out, size_t out_cap);

uint64_t noqlx_zig_now_ms(void);
uint64_t noqlx_zig_now_us(void);
int32_t  noqlx_zig_deadline_expired(uint64_t start_ms, uint64_t now_ms, uint32_t timeout_ms);
int32_t  noqlx_zig_uri_driver(const char *uri);
int32_t  noqlx_zig_is_read_sql(const char *sql);

#ifdef __cplusplus
}
#endif

#endif

/* SPDX-License-Identifier: MIT */
#include "../native/noqlx_core.h"
#include "../../Tern/scurry/native/scurry_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int32_t handle_health(ScurryRequestCtx *ctx, void *user_data) {
    size_t pool_h = (size_t)user_data;
    int32_t ok = noqlx_nat_pool_health_check(pool_h);
    const char *body = ok ? "{\"ok\":true,\"engine\":\"noqlx+scurry\"}" : "{\"ok\":false}";
    return scurry_nat_ctx_set_response(ctx, ok ? 200 : 503, "application/json", body, strlen(body));
}

static int32_t handle_get_user(ScurryRequestCtx *ctx, void *user_data) {
    size_t pool_h = (size_t)user_data;
    int64_t id = 1;
    if (ctx->param_count >= 1 && ctx->param_lens[0] > 0 && ctx->param_lens[0] < 24) {
        char idbuf[24];
        memcpy(idbuf, ctx->path + ctx->param_starts[0], ctx->param_lens[0]);
        idbuf[ctx->param_lens[0]] = '\0';
        id = strtoll(idbuf, NULL, 10);
    }

    size_t ch = noqlx_nat_pool_acquire_ro(pool_h);
    if (!ch) {
        const char *eb = "{\"error\":\"pool exhausted\"}";
        return scurry_nat_ctx_set_response(ctx, 503, "application/json", eb, strlen(eb));
    }

    size_t qh = noqlx_nat_query_new(ch, "SELECT id, email, score FROM users WHERE id = $1");
    if (!qh) {
        noqlx_nat_conn_release(ch);
        const char *eb = "{\"error\":\"query prepare failed\"}";
        return scurry_nat_ctx_set_response(ctx, 400, "application/json", eb, strlen(eb));
    }
    noqlx_nat_query_bind_i64(qh, 1, id);
    size_t rh = noqlx_nat_query_fetch_one(qh);
    int32_t ek = noqlx_nat_last_err_kind();
    noqlx_nat_query_free(qh);
    noqlx_nat_conn_release(ch);

    if (!rh) {
        if (ek == NOQLX_ERR_NOT_FOUND) {
            const char *nb = "{\"error\":\"user not found\"}";
            return scurry_nat_ctx_set_response(ctx, 404, "application/json", nb, strlen(nb));
        }
        const char *eb = "{\"error\":\"database error\"}";
        return scurry_nat_ctx_set_response(ctx, 500, "application/json", eb, strlen(eb));
    }

    const char *json = noqlx_nat_result_export(rh, 0);
    size_t jlen = strlen(json);
    if (jlen >= ctx->arena_cap) jlen = ctx->arena_cap - 1;
    memcpy(ctx->arena, json, jlen);
    ctx->arena[jlen] = '\0';
    noqlx_nat_result_free(rh);
    return scurry_nat_ctx_set_response(ctx, 200, "application/json", ctx->arena, jlen);
}

static int32_t handle_list_users_nqonl(ScurryRequestCtx *ctx, void *user_data) {
    size_t pool_h = (size_t)user_data;
    size_t ch = noqlx_nat_pool_acquire_ro(pool_h);
    if (!ch) return scurry_nat_ctx_set_response(ctx, 503, "application/json", "{\"error\":\"busy\"}", 16);
    size_t qh = noqlx_nat_query_new(ch, "SELECT id, email, score FROM users ORDER BY id ASC LIMIT 50");
    size_t rh = qh ? noqlx_nat_query_fetch_all(qh) : 0;
    if (qh) noqlx_nat_query_free(qh);
    noqlx_nat_conn_release(ch);
    if (!rh) return scurry_nat_ctx_set_response(ctx, 500, "application/json", "{\"error\":\"query\"}", 17);

    int32_t use_nqonl = (ctx->accept && strstr(ctx->accept, "application/nqonl") != NULL);
    const char *out_str = noqlx_nat_result_export(rh, use_nqonl ? 2 : 0);
    size_t olen = strlen(out_str);
    if (olen >= ctx->arena_cap) olen = ctx->arena_cap - 1;
    memcpy(ctx->arena, out_str, olen);
    ctx->arena[olen] = '\0';
    noqlx_nat_result_free(rh);
    return scurry_nat_ctx_set_response(ctx, 200, use_nqonl ? "application/nqonl" : "application/json", ctx->arena, olen);
}

static int32_t handle_create_user(ScurryRequestCtx *ctx, void *user_data) {
    size_t pool_h = (size_t)user_data;
    /* Extract "email":"..." without extra JSON heap allocation */
    char email[128] = "";
    if (ctx->body && ctx->body_len > 0) {
        const char *em = strstr(ctx->body, "\"email\"");
        if (em) {
            const char *q1 = strchr(em + 7, '"');
            if (q1) {
                const char *q2 = strchr(q1 + 1, '"');
                if (q2 && (size_t)(q2 - (q1 + 1)) < sizeof(email)) {
                    size_t el = (size_t)(q2 - (q1 + 1));
                    memcpy(email, q1 + 1, el);
                    email[el] = '\0';
                }
            }
        }
    }
    if (!email[0]) {
        const char *bad = "{\"error\":\"missing email\"}";
        return scurry_nat_ctx_set_response(ctx, 400, "application/json", bad, strlen(bad));
    }

    size_t ch = noqlx_nat_pool_acquire(pool_h);
    if (!ch) return scurry_nat_ctx_set_response(ctx, 503, "application/json", "{\"error\":\"busy\"}", 16);
    size_t qh = noqlx_nat_query_new(ch, "INSERT INTO users (email, score, active) VALUES ($1, $2, $3)");
    if (!qh) {
        noqlx_nat_conn_release(ch);
        return scurry_nat_ctx_set_response(ctx, 400, "application/json", "{\"error\":\"prepare\"}", 19);
    }
    noqlx_nat_query_bind_text(qh, 1, email);
    noqlx_nat_query_bind_f64(qh, 2, 100.0);
    noqlx_nat_query_bind_bool(qh, 3, 1);
    int32_t aff = noqlx_nat_query_execute(qh);
    int32_t ek = noqlx_nat_last_err_kind();
    noqlx_nat_query_free(qh);
    noqlx_nat_conn_release(ch);

    if (aff < 0) {
        if (ek == NOQLX_ERR_UNIQUE_VIOLATION) {
            const char *dup = "{\"error\":\"duplicate email\"}";
            return scurry_nat_ctx_set_response(ctx, 409, "application/json", dup, strlen(dup));
        }
        return scurry_nat_ctx_set_response(ctx, 500, "application/json", "{\"error\":\"insert failed\"}", 25);
    }

    int len = snprintf(ctx->arena, ctx->arena_cap, "{\"created\":true,\"email\":\"%s\"}", email);
    return scurry_nat_ctx_set_response(ctx, 201, "application/json", ctx->arena, (size_t)len);
}

int32_t noqlx_scurry_mount_crud(size_t app_handle, size_t pool_handle) {
    if (!app_handle || !pool_handle) return 0;
    scurry_nat_route_add((uintptr_t)app_handle, "GET", "/health", 1, 200, "application/json", NULL, handle_health, (void *)pool_handle);
    scurry_nat_route_add((uintptr_t)app_handle, "GET", "/users", 2, 200, "application/json", NULL, handle_list_users_nqonl, (void *)pool_handle);
    scurry_nat_route_add((uintptr_t)app_handle, "GET", "/users/:id", 3, 200, "application/json", NULL, handle_get_user, (void *)pool_handle);
    scurry_nat_route_add((uintptr_t)app_handle, "POST", "/users", 4, 201, "application/json", NULL, handle_create_user, (void *)pool_handle);
    return 1;
}

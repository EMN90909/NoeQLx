/* SPDX-License-Identifier: MIT */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <string.h>
#include <time.h>

uint64_t noqlx_zig_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

uint64_t noqlx_zig_now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000ULL);
}

int32_t noqlx_zig_deadline_expired(uint64_t start_ms, uint64_t now_ms, uint32_t timeout_ms) {
    if (timeout_ms == 0) return 0;
    if (now_ms > start_ms && (now_ms - start_ms) >= (uint64_t)timeout_ms) return 1;
    return 0;
}

uint32_t noqlx_zig_pow2_ceil(uint32_t v) {
    if (v <= 1) return 1;
    uint32_t p = 1;
    while (p < v && p < 0x80000000U) p <<= 1;
    return p;
}

int32_t noqlx_zig_uri_driver(const char *uri) {
    if (!uri) return 0;
    if (strncmp(uri, "postgres://", 11) == 0 || strncmp(uri, "postgresql://", 13) == 0) return 2;
    if (strncmp(uri, "sqlite://", 9) == 0 || strncmp(uri, ":memory:", 8) == 0) return 1;
    return 1;
}

int32_t noqlx_zig_is_read_sql(const char *sql) {
    if (!sql) return 0;
    while (*sql == ' ' || *sql == '\t' || *sql == '\r' || *sql == '\n') sql++;
    if ((sql[0] == 'S' || sql[0] == 's') && (sql[1] == 'E' || sql[1] == 'e') &&
        (sql[2] == 'L' || sql[2] == 'l') && (sql[3] == 'E' || sql[3] == 'e') &&
        (sql[4] == 'C' || sql[4] == 'c') && (sql[5] == 'T' || sql[5] == 't')) {
        return 1;
    }
    if ((sql[0] == 'W' || sql[0] == 'w') && (sql[1] == 'I' || sql[1] == 'i') &&
        (sql[2] == 'T' || sql[2] == 't') && (sql[3] == 'H' || sql[3] == 'h')) {
        return 1;
    }
    return 0;
}

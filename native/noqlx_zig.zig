// SPDX-License-Identifier: MIT
const std = @import("std");

export fn noqlx_zig_now_ms() u64 {
    const ns = std.time.nanoTimestamp();
    if (ns <= 0) return 0;
    return @intCast(@divTrunc(ns, 1_000_000));
}

export fn noqlx_zig_deadline_expired(start_ms: u64, now_ms: u64, timeout_ms: u32) i32 {
    if (timeout_ms == 0) return 0;
    if (now_ms > start_ms and (now_ms - start_ms) >= @as(u64, timeout_ms)) return 1;
    return 0;
}

export fn noqlx_zig_pow2_ceil(v: u32) u32 {
    if (v <= 1) return 1;
    var p: u32 = 1;
    while (p < v and p < 0x8000_0000) {
        p <<= 1;
    }
    return p;
}

export fn noqlx_zig_uri_driver(uri_ptr: ?[*:0]const u8) i32 {
    const ptr = uri_ptr orelse return 0;
    const slice = std.mem.span(ptr);
    if (std.mem.startsWith(u8, slice, "sqlite://")) return 1;
    if (std.mem.startsWith(u8, slice, ":memory:")) return 1;
    if (std.mem.startsWith(u8, slice, "postgres://") or std.mem.startsWith(u8, slice, "postgresql://")) return 2;
    return 1;
}

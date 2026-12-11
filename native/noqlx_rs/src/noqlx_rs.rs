// SPDX-License-Identifier: MIT
#![no_std]

use core::panic::PanicInfo;
use core::slice;

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[no_mangle]
pub unsafe extern "C" fn noqlx_rs_fnv1a64(ptr: *const u8, len: usize) -> u64 {
    if ptr.is_null() || len == 0 {
        return 0xcbf2_9ce4_8422_2325;
    }
    let bytes = slice::from_raw_parts(ptr, len);
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < len {
        h ^= *bytes.get_unchecked(i) as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
        i += 1;
    }
    h
}

/// Rewrites PostgreSQL-style `$1`, `$2`, ... positional placeholders into SQLite `?1`, `?2`, ...
/// while ignoring `'...'` string literals, `"..."` identifiers, `--` line comments, and `/*...*/` comments.
/// Returns written length, or -1 if out_cap is insufficient or NUL byte encountered.
#[no_mangle]
pub unsafe extern "C" fn noqlx_rs_rewrite_pg_to_sqlite(
    sql: *const u8,
    sql_len: usize,
    out: *mut u8,
    out_cap: usize,
) -> isize {
    if sql.is_null() || out.is_null() || out_cap == 0 {
        return -1;
    }
    let src = slice::from_raw_parts(sql, sql_len);
    let dst = slice::from_raw_parts_mut(out, out_cap);
    let mut i = 0usize;
    let mut w = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut in_line_cmt = false;
    let mut in_blk_cmt = false;

    while i < sql_len {
        let c = *src.get_unchecked(i);
        if c == 0 {
            return -1;
        }
        if in_line_cmt {
            if w + 1 >= out_cap { return -1; }
            *dst.get_unchecked_mut(w) = c;
            w += 1;
            if c == b'\n' {
                in_line_cmt = false;
            }
            i += 1;
            continue;
        }
        if in_blk_cmt {
            if w + 1 >= out_cap { return -1; }
            *dst.get_unchecked_mut(w) = c;
            w += 1;
            if c == b'*' && i + 1 < sql_len && *src.get_unchecked(i + 1) == b'/' {
                if w + 1 >= out_cap { return -1; }
                *dst.get_unchecked_mut(w) = b'/';
                w += 1;
                i += 2;
                in_blk_cmt = false;
                continue;
            }
            i += 1;
            continue;
        }
        if in_sq {
            if w + 1 >= out_cap { return -1; }
            *dst.get_unchecked_mut(w) = c;
            w += 1;
            if c == b'\'' {
                if i + 1 < sql_len && *src.get_unchecked(i + 1) == b'\'' {
                    if w + 1 >= out_cap { return -1; }
                    *dst.get_unchecked_mut(w) = b'\'';
                    w += 1;
                    i += 2;
                    continue;
                }
                in_sq = false;
            }
            i += 1;
            continue;
        }
        if in_dq {
            if w + 1 >= out_cap { return -1; }
            *dst.get_unchecked_mut(w) = c;
            w += 1;
            if c == b'"' {
                if i + 1 < sql_len && *src.get_unchecked(i + 1) == b'"' {
                    if w + 1 >= out_cap { return -1; }
                    *dst.get_unchecked_mut(w) = b'"';
                    w += 1;
                    i += 2;
                    continue;
                }
                in_dq = false;
            }
            i += 1;
            continue;
        }

        if c == b'\'' {
            in_sq = true;
            if w + 1 >= out_cap { return -1; }
            *dst.get_unchecked_mut(w) = c;
            w += 1;
            i += 1;
        } else if c == b'"' {
            in_dq = true;
            if w + 1 >= out_cap { return -1; }
            *dst.get_unchecked_mut(w) = c;
            w += 1;
            i += 1;
        } else if c == b'-' && i + 1 < sql_len && *src.get_unchecked(i + 1) == b'-' {
            in_line_cmt = true;
            if w + 2 >= out_cap { return -1; }
            *dst.get_unchecked_mut(w) = b'-';
            *dst.get_unchecked_mut(w + 1) = b'-';
            w += 2;
            i += 2;
        } else if c == b'/' && i + 1 < sql_len && *src.get_unchecked(i + 1) == b'*' {
            in_blk_cmt = true;
            if w + 2 >= out_cap { return -1; }
            *dst.get_unchecked_mut(w) = b'/';
            *dst.get_unchecked_mut(w + 1) = b'*';
            w += 2;
            i += 2;
        } else if c == b'$' && i + 1 < sql_len && (*src.get_unchecked(i + 1)).is_ascii_digit() {
            if w + 1 >= out_cap { return -1; }
            *dst.get_unchecked_mut(w) = b'?';
            w += 1;
            i += 1;
            while i < sql_len && (*src.get_unchecked(i)).is_ascii_digit() {
                if w + 1 >= out_cap { return -1; }
                *dst.get_unchecked_mut(w) = *src.get_unchecked(i);
                w += 1;
                i += 1;
            }
        } else {
            if w + 1 >= out_cap { return -1; }
            *dst.get_unchecked_mut(w) = c;
            w += 1;
            i += 1;
        }
    }

    *dst.get_unchecked_mut(w) = 0;
    w as isize
}

/// Counts highest placeholder index ($N or ?N or ?), returns -1 on NUL or unsafe interpolation `${`.
#[no_mangle]
pub unsafe extern "C" fn noqlx_rs_count_params(sql: *const u8, sql_len: usize) -> i32 {
    if sql.is_null() {
        return -1;
    }
    let src = slice::from_raw_parts(sql, sql_len);
    let mut i = 0usize;
    let mut max_idx = 0i32;
    let mut seq = 0i32;
    let mut in_sq = false;

    while i < sql_len {
        let c = *src.get_unchecked(i);
        if c == 0 {
            return -1;
        }
        if c == b'$' && i + 1 < sql_len && *src.get_unchecked(i + 1) == b'{' {
            return -2;
        }
        if c == b'\'' {
            if in_sq && i + 1 < sql_len && *src.get_unchecked(i + 1) == b'\'' {
                i += 2;
                continue;
            }
            in_sq = !in_sq;
            i += 1;
            continue;
        }
        if in_sq {
            i += 1;
            continue;
        }
        if c == b'$' && i + 1 < sql_len {
            let next = *src.get_unchecked(i + 1);
            if next == b'{' {
                return -2;
            }
            if next.is_ascii_digit() {
                let mut val = 0i32;
                let mut j = i + 1;
                while j < sql_len && (*src.get_unchecked(j)).is_ascii_digit() {
                    val = val.saturating_mul(10).saturating_add((*src.get_unchecked(j) - b'0') as i32);
                    j += 1;
                }
                if val > max_idx {
                    max_idx = val;
                }
                i = j;
                continue;
            }
        } else if c == b'?' {
            if i + 1 < sql_len && (*src.get_unchecked(i + 1)).is_ascii_digit() {
                let mut val = 0i32;
                let mut j = i + 1;
                while j < sql_len && (*src.get_unchecked(j)).is_ascii_digit() {
                    val = val.saturating_mul(10).saturating_add((*src.get_unchecked(j) - b'0') as i32);
                    j += 1;
                }
                if val > max_idx {
                    max_idx = val;
                }
                i = j;
                continue;
            } else {
                seq += 1;
                if seq > max_idx {
                    max_idx = seq;
                }
            }
        }
        i += 1;
    }
    max_idx
}

/// Maps 5-byte PostgreSQL SQLSTATE code to NoqlxErrKind:
/// 1=UniqueViolation, 2=ForeignKeyViolation, 3=ConnectionClosed, 4=SyntaxError,
/// 5=Cancelled, 6=ConstraintViolation, 7=Timeout, 9=ProtocolError, 10=SerializationFailure.
#[no_mangle]
pub unsafe extern "C" fn noqlx_rs_classify_sqlstate(state: *const u8) -> i32 {
    if state.is_null() {
        return 9;
    }
    let s = slice::from_raw_parts(state, 5);
    match s {
        b"23505" => 1,
        b"23503" => 2,
        b"23502" | b"23514" => 6,
        b"57014" => 5,
        b"42601" => 4,
        b"40001" | b"40P01" => 10,
        _ => {
            if s[0] == b'0' && s[1] == b'8' {
                3
            } else if s[0] == b'2' && s[1] == b'3' {
                6
            } else if s[0] == b'4' && s[1] == b'2' {
                4
            } else {
                9
            }
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn noqlx_rs_be32_write(out: *mut u8, val: u32) {
    if out.is_null() { return; }
    let b = val.to_be_bytes();
    *out.add(0) = b[0];
    *out.add(1) = b[1];
    *out.add(2) = b[2];
    *out.add(3) = b[3];
}

#[no_mangle]
pub unsafe extern "C" fn noqlx_rs_be32_read(src: *const u8) -> u32 {
    if src.is_null() { return 0; }
    u32::from_be_bytes([*src.add(0), *src.add(1), *src.add(2), *src.add(3)])
}

#[no_mangle]
pub unsafe extern "C" fn noqlx_rs_be64_read(src: *const u8) -> i64 {
    if src.is_null() { return 0; }
    i64::from_be_bytes([
        *src.add(0), *src.add(1), *src.add(2), *src.add(3),
        *src.add(4), *src.add(5), *src.add(6), *src.add(7),
    ])
}

// ---------- Pure no_std SHA-256 + HMAC-SHA-256 + PBKDF2 for PostgreSQL SCRAM-SHA-256 ----------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut off = 0usize;
    let mut blk = [0u8; 64];
    while off + 64 <= data.len() {
        blk.copy_from_slice(&data[off..off + 64]);
        sha256_compress(&mut state, &blk);
        off += 64;
    }
    let rem = data.len() - off;
    blk = [0u8; 64];
    blk[..rem].copy_from_slice(&data[off..]);
    blk[rem] = 0x80;
    if rem >= 56 {
        sha256_compress(&mut state, &blk);
        blk = [0u8; 64];
    }
    let bits = (data.len() as u64) * 8;
    blk[56..64].copy_from_slice(&bits.to_be_bytes());
    sha256_compress(&mut state, &blk);

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_be_bytes());
    }
    out
}

fn hmac_sha256_bytes(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256_bytes(key);
        k_pad[..32].copy_from_slice(&kh);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut i_key = [0x36u8; 64];
    let mut o_key = [0x5cu8; 64];
    for i in 0..64 {
        i_key[i] ^= k_pad[i];
        o_key[i] ^= k_pad[i];
    }

    // Inner hash: sha256(i_key || msg) without alloc
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    sha256_compress(&mut state, &i_key);
    let mut off = 0usize;
    let mut blk = [0u8; 64];
    while off + 64 <= msg.len() {
        blk.copy_from_slice(&msg[off..off + 64]);
        sha256_compress(&mut state, &blk);
        off += 64;
    }
    let rem = msg.len() - off;
    blk = [0u8; 64];
    blk[..rem].copy_from_slice(&msg[off..]);
    blk[rem] = 0x80;
    if rem >= 56 {
        sha256_compress(&mut state, &blk);
        blk = [0u8; 64];
    }
    let bits = ((64 + msg.len()) as u64) * 8;
    blk[56..64].copy_from_slice(&bits.to_be_bytes());
    sha256_compress(&mut state, &blk);

    let mut inner_out = [0u8; 32];
    for i in 0..8 {
        inner_out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_be_bytes());
    }

    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&o_key);
    outer[64..96].copy_from_slice(&inner_out);
    sha256_bytes(&outer)
}

#[no_mangle]
pub unsafe extern "C" fn noqlx_rs_sha256(data: *const u8, len: usize, out32: *mut u8) {
    if out32.is_null() { return; }
    let s = if data.is_null() { &[] } else { slice::from_raw_parts(data, len) };
    let digest = sha256_bytes(s);
    slice::from_raw_parts_mut(out32, 32).copy_from_slice(&digest);
}

#[no_mangle]
pub unsafe extern "C" fn noqlx_rs_hmac_sha256(
    key: *const u8,
    key_len: usize,
    msg: *const u8,
    msg_len: usize,
    out32: *mut u8,
) {
    if out32.is_null() { return; }
    let k = if key.is_null() { &[] } else { slice::from_raw_parts(key, key_len) };
    let m = if msg.is_null() { &[] } else { slice::from_raw_parts(msg, msg_len) };
    let mac = hmac_sha256_bytes(k, m);
    slice::from_raw_parts_mut(out32, 32).copy_from_slice(&mac);
}

#[no_mangle]
pub unsafe extern "C" fn noqlx_rs_pbkdf2_sha256(
    pass: *const u8,
    pass_len: usize,
    salt: *const u8,
    salt_len: usize,
    iterations: u32,
    out32: *mut u8,
) {
    if out32.is_null() || salt_len > 120 || iterations == 0 {
        return;
    }
    let p = if pass.is_null() { &[] } else { slice::from_raw_parts(pass, pass_len) };
    let s = if salt.is_null() { &[] } else { slice::from_raw_parts(salt, salt_len) };
    let mut init_buf = [0u8; 128];
    init_buf[..salt_len].copy_from_slice(s);
    init_buf[salt_len..salt_len + 4].copy_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256_bytes(p, &init_buf[..salt_len + 4]);
    let mut acc = u;
    let mut iter = 1u32;
    while iter < iterations {
        u = hmac_sha256_bytes(p, &u);
        for i in 0..32 {
            acc[i] ^= u[i];
        }
        iter += 1;
    }
    slice::from_raw_parts_mut(out32, 32).copy_from_slice(&acc);
}

// ---------- Pure no_std MD5 for PostgreSQL MD5 Authentication ("md5" + hex(md5(hex(md5(pw+user))+salt4))) ----------

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

fn md5_hex(data: &[u8]) -> [u8; 32] {
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let total_blocks = ((data.len() + 8) / 64) + 1;
    for bidx in 0..total_blocks {
        let mut blk = [0u8; 64];
        let start = bidx * 64;
        for j in 0..64 {
            let pos = start + j;
            if pos < data.len() {
                blk[j] = data[pos];
            } else if pos == data.len() {
                blk[j] = 0x80;
            }
        }
        if bidx + 1 == total_blocks {
            let bit_len = (data.len() as u64).wrapping_mul(8);
            blk[56..64].copy_from_slice(&bit_len.to_le_bytes());
        }
        let mut m = [0u32; 16];
        for j in 0..16 {
            m[j] = u32::from_le_bytes([blk[j * 4], blk[j * 4 + 1], blk[j * 4 + 2], blk[j * 4 + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = if i < 16 {
                ((b & c) | ((!b) & d), i)
            } else if i < 32 {
                ((d & b) | ((!d) & c), (5 * i + 1) % 16)
            } else if i < 48 {
                (b ^ c ^ d, (3 * i + 5) % 16)
            } else {
                (c ^ (b | (!d)), (7 * i) % 16)
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(MD5_S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let raw = [a0.to_le_bytes(), b0.to_le_bytes(), c0.to_le_bytes(), d0.to_le_bytes()];
    let mut hex = [0u8; 32];
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut idx = 0;
    for w in raw.iter() {
        for &byte in w.iter() {
            hex[idx] = HEX[(byte >> 4) as usize];
            hex[idx + 1] = HEX[(byte & 0x0f) as usize];
            idx += 2;
        }
    }
    hex
}

#[no_mangle]
pub unsafe extern "C" fn noqlx_rs_pg_md5(
    pass: *const u8,
    pass_len: usize,
    user: *const u8,
    user_len: usize,
    salt4: *const u8,
    out36: *mut u8,
) -> i32 {
    if out36.is_null() || salt4.is_null() || pass_len + user_len > 256 {
        return -1;
    }
    let p = if pass.is_null() { &[] } else { slice::from_raw_parts(pass, pass_len) };
    let u = if user.is_null() { &[] } else { slice::from_raw_parts(user, user_len) };
    let s = slice::from_raw_parts(salt4, 4);

    let mut stage1 = [0u8; 256];
    stage1[..pass_len].copy_from_slice(p);
    stage1[pass_len..pass_len + user_len].copy_from_slice(u);
    let inner = md5_hex(&stage1[..pass_len + user_len]);

    let mut stage2 = [0u8; 36];
    stage2[..32].copy_from_slice(&inner);
    stage2[32..36].copy_from_slice(s);
    let final_hex = md5_hex(&stage2);

    let dst = slice::from_raw_parts_mut(out36, 36);
    dst[0] = b'm';
    dst[1] = b'd';
    dst[2] = b'5';
    dst[3..35].copy_from_slice(&final_hex);
    dst[35] = 0;
    0
}

#[no_mangle]
pub unsafe extern "C" fn noqlx_rs_json_escape(
    src: *const u8,
    src_len: usize,
    out: *mut u8,
    out_cap: usize,
) -> isize {
    if out.is_null() || out_cap == 0 { return -1; }
    let s = if src.is_null() { &[] } else { slice::from_raw_parts(src, src_len) };
    let d = slice::from_raw_parts_mut(out, out_cap);
    let mut w = 0usize;
    for &b in s {
        match b {
            b'"' | b'\\' => {
                if w + 2 >= out_cap { return -1; }
                *d.get_unchecked_mut(w) = b'\\';
                *d.get_unchecked_mut(w + 1) = b;
                w += 2;
            }
            b'\n' => {
                if w + 2 >= out_cap { return -1; }
                *d.get_unchecked_mut(w) = b'\\';
                *d.get_unchecked_mut(w + 1) = b'n';
                w += 2;
            }
            b'\r' => {
                if w + 2 >= out_cap { return -1; }
                *d.get_unchecked_mut(w) = b'\\';
                *d.get_unchecked_mut(w + 1) = b'r';
                w += 2;
            }
            b'\t' => {
                if w + 2 >= out_cap { return -1; }
                *d.get_unchecked_mut(w) = b'\\';
                *d.get_unchecked_mut(w + 1) = b't';
                w += 2;
            }
            _ => {
                if w + 1 >= out_cap { return -1; }
                *d.get_unchecked_mut(w) = b;
                w += 1;
            }
        }
    }
    *d.get_unchecked_mut(w) = 0;
    w as isize
}

const std = @import("std");
const app_runtime = @import("../core/runtime.zig");

pub const Algorithm = enum {
    sha1,
    sha256,
    sha512,
};

pub const TotpConfig = struct {
    secret: []u8,
    digits: u8 = 6,
    period: u32 = 30,
    algorithm: Algorithm = .sha1,

    pub fn deinit(self: *TotpConfig, allocator: std.mem.Allocator) void {
        @memset(self.secret, 0);
        allocator.free(self.secret);
        self.* = undefined;
    }
};

pub const TotpCode = struct {
    buf: [8]u8 = .{ '0', '0', '0', '0', '0', '0', '0', '0' },
    digits: u8 = 6,
    period: u32 = 30,
    remaining_secs: u32 = 30,
    counter: u64 = 0,

    pub fn slice(self: *const TotpCode) []const u8 {
        return self.buf[0..self.digits];
    }
};

fn percentDecodeAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer {
        std.crypto.secureZero(u8, out.items);
        out.deinit(allocator);
    }
    var i: usize = 0;
    while (i < input.len) : (i += 1) {
        if (input[i] == '%' and i + 2 < input.len) {
            const hi = std.fmt.charToDigit(input[i + 1], 16) catch null;
            const lo = std.fmt.charToDigit(input[i + 2], 16) catch null;
            if (hi != null and lo != null) {
                try out.append(allocator, (@as(u8, hi.?) << 4) | @as(u8, lo.?));
                i += 2;
                continue;
            }
        }
        try out.append(allocator, input[i]);
    }
    return try out.toOwnedSlice(allocator);
}

/// Parse either a raw Base32 secret (e.g. `JBSW Y3DP EHPK 3PXP`) or an
/// `otpauth://totp/...?...` URI into decoded secret bytes and TOTP parameters.
pub fn parseSecretOrUriAlloc(allocator: std.mem.Allocator, raw_input: []const u8) !TotpConfig {
    const trimmed = std.mem.trim(u8, raw_input, &std.ascii.whitespace);
    if (trimmed.len == 0) return error.InvalidTotpSecret;

    if (std.ascii.startsWithIgnoreCase(trimmed, "otpauth://")) {
        if (!std.ascii.startsWithIgnoreCase(trimmed, "otpauth://totp/")) {
            return error.InvalidTotpSecret;
        }
        const without_frag = if (std.mem.findScalar(u8, trimmed, '#')) |hash| trimmed[0..hash] else trimmed;
        const q_idx = std.mem.findScalar(u8, without_frag, '?') orelse return error.InvalidTotpSecret;
        const query = without_frag[q_idx + 1 ..];

        var secret_b32: ?[]u8 = null;
        defer if (secret_b32) |v| {
            std.crypto.secureZero(u8, v);
            allocator.free(v);
        };
        var digits: u8 = 6;
        var period: u32 = 30;
        var algorithm: Algorithm = .sha1;

        var it = std.mem.splitScalar(u8, query, '&');
        while (it.next()) |pair| {
            const eq = std.mem.findScalar(u8, pair, '=') orelse continue;
            const key = pair[0..eq];
            const raw_val = pair[eq + 1 ..];
            const val = try percentDecodeAlloc(allocator, raw_val);
            defer {
                std.crypto.secureZero(u8, val);
                allocator.free(val);
            }
            if (std.ascii.eqlIgnoreCase(key, "secret")) {
                const dup = try allocator.dupe(u8, val);
                if (secret_b32) |old| {
                    std.crypto.secureZero(u8, old);
                    allocator.free(old);
                }
                secret_b32 = dup;
            } else if (std.ascii.eqlIgnoreCase(key, "digits")) {
                const parsed = std.fmt.parseInt(u8, val, 10) catch return error.InvalidTotpSecret;
                if (parsed < 6 or parsed > 8) return error.InvalidTotpSecret;
                digits = parsed;
            } else if (std.ascii.eqlIgnoreCase(key, "period")) {
                const parsed = std.fmt.parseInt(u32, val, 10) catch return error.InvalidTotpSecret;
                if (parsed == 0 or parsed > 3600) return error.InvalidTotpSecret;
                period = parsed;
            } else if (std.ascii.eqlIgnoreCase(key, "algorithm")) {
                if (std.ascii.eqlIgnoreCase(val, "sha1")) {
                    algorithm = .sha1;
                } else if (std.ascii.eqlIgnoreCase(val, "sha256")) {
                    algorithm = .sha256;
                } else if (std.ascii.eqlIgnoreCase(val, "sha512")) {
                    algorithm = .sha512;
                } else {
                    return error.InvalidTotpSecret;
                }
            }
        }

        const b32 = secret_b32 orelse return error.InvalidTotpSecret;
        const secret = try decodeBase32Alloc(allocator, b32);
        return .{
            .secret = secret,
            .digits = digits,
            .period = period,
            .algorithm = algorithm,
        };
    }

    const secret = try decodeBase32Alloc(allocator, trimmed);
    return .{
        .secret = secret,
        .digits = 6,
        .period = 30,
        .algorithm = .sha1,
    };
}

/// RFC 4648 Base32 decoder (case-insensitive, ignores spaces, hyphens, and '=' padding).
pub fn decodeBase32Alloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer {
        std.crypto.secureZero(u8, out.items);
        out.deinit(allocator);
    }

    var bit_buf: u32 = 0;
    var bit_count: u5 = 0;
    var saw_any = false;

    for (input) |c| {
        if (c == ' ' or c == '\t' or c == '\r' or c == '\n' or c == '-' or c == '=') continue;
        const val: u5 = switch (c) {
            'A'...'Z' => @intCast(c - 'A'),
            'a'...'z' => @intCast(c - 'a'),
            '2'...'7' => @intCast(c - '2' + 26),
            else => return error.InvalidTotpSecret,
        };
        saw_any = true;
        bit_buf = (bit_buf << 5) | val;
        bit_count += 5;
        if (bit_count >= 8) {
            bit_count -= 8;
            const byte: u8 = @intCast((bit_buf >> bit_count) & 0xff);
            try out.append(allocator, byte);
        }
    }

    if (!saw_any or out.items.len == 0) return error.InvalidTotpSecret;
    return try out.toOwnedSlice(allocator);
}

/// Compute an RFC 6238 TOTP code for a given Unix timestamp (seconds).
pub fn generateCodeAt(config: *const TotpConfig, unix_seconds: i64) TotpCode {
    const safe_sec: u64 = if (unix_seconds > 0) @intCast(unix_seconds) else 0;
    const period: u64 = if (config.period > 0) config.period else 30;
    const counter: u64 = safe_sec / period;
    const elapsed: u32 = @intCast(safe_sec % period);
    const remaining: u32 = @as(u32, @intCast(period)) - elapsed;

    var counter_be: [8]u8 = undefined;
    std.mem.writeInt(u64, &counter_be, counter, .big);

    var digest_buf: [64]u8 = undefined;
    var digest_len: usize = 20;

    switch (config.algorithm) {
        .sha1 => {
            var mac: [20]u8 = undefined;
            std.crypto.auth.hmac.HmacSha1.create(&mac, &counter_be, config.secret);
            @memcpy(digest_buf[0..20], &mac);
            digest_len = 20;
        },
        .sha256 => {
            var mac: [32]u8 = undefined;
            std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, &counter_be, config.secret);
            @memcpy(digest_buf[0..32], &mac);
            digest_len = 32;
        },
        .sha512 => {
            var mac: [64]u8 = undefined;
            std.crypto.auth.hmac.sha2.HmacSha512.create(&mac, &counter_be, config.secret);
            @memcpy(digest_buf[0..64], &mac);
            digest_len = 64;
        },
    }

    const offset: usize = @intCast(digest_buf[digest_len - 1] & 0x0f);
    const bin_code: u32 =
        (@as(u32, digest_buf[offset] & 0x7f) << 24) |
        (@as(u32, digest_buf[offset + 1]) << 16) |
        (@as(u32, digest_buf[offset + 2]) << 8) |
        @as(u32, digest_buf[offset + 3]);

    const digits: u8 = if (config.digits >= 6 and config.digits <= 8) config.digits else 6;
    const modulus: u32 = switch (digits) {
        6 => 1_000_000,
        7 => 10_000_000,
        8 => 100_000_000,
        else => 1_000_000,
    };
    var value = bin_code % modulus;

    var result: TotpCode = .{
        .digits = digits,
        .period = @intCast(period),
        .remaining_secs = remaining,
        .counter = counter,
    };
    var idx: usize = digits;
    while (idx > 0) {
        idx -= 1;
        result.buf[idx] = @intCast('0' + (value % 10));
        value /= 10;
    }
    return result;
}

/// Convenience helper: compute current TOTP code from a Base32 secret or `otpauth://` URI.
pub fn generateCurrentCode(allocator: std.mem.Allocator, secret_or_uri: []const u8) !TotpCode {
    var cfg = try parseSecretOrUriAlloc(allocator, secret_or_uri);
    defer cfg.deinit(allocator);
    const now_sec = std.Io.Timestamp.now(app_runtime.io(), .real).toSeconds();
    return generateCodeAt(&cfg, now_sec);
}

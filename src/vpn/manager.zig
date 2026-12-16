const std = @import("std");
const app_runtime = @import("../core/runtime.zig");
const registry = @import("../registry/root.zig");
const store_mod = @import("store.zig");
const probe_mod = @import("probe.zig");
const pull_mod = @import("pull.zig");
const tunnel_mod = @import("tunnel.zig");
const gateway_mod = @import("gateway.zig");
const totp_mod = @import("totp.zig");

pub const login_reservation_ttl_secs: i64 = 15 * 60;

pub const SyncOptions = struct {
    source: pull_mod.PullSource = .auto,
    source_path_or_url: ?[]const u8 = null,
    config_path: ?[]const u8 = null,
    limit: usize = 8,
    double_check_static: bool = true,
    avoid_default_ip: bool = true,
};

pub const SyncSummary = struct {
    store_path: []u8,
    source_label: []u8,
    total_candidates: usize = 0,
    probed: usize = 0,
    added: usize = 0,
    updated: usize = 0,
    failed: usize = 0,
    skipped_duplicate_ip: usize = 0,
    skipped_default_ip: usize = 0,
    ip_drift_rejected: usize = 0,
    total_healthy_profiles: usize = 0,

    pub fn deinit(self: *SyncSummary, allocator: std.mem.Allocator) void {
        allocator.free(self.store_path);
        allocator.free(self.source_label);
        self.* = undefined;
    }
};

pub const CheckItem = struct {
    account_key: []u8,
    profile_id: []u8,
    pinned_ip: []u8,
    ok: bool,
    ip_changed: bool = false,
    latency_ms: ?u64 = null,
    error_name: ?[]const u8 = null,

    pub fn deinit(self: *CheckItem, allocator: std.mem.Allocator) void {
        allocator.free(self.account_key);
        allocator.free(self.profile_id);
        allocator.free(self.pinned_ip);
        self.* = undefined;
    }
};

pub const FailoverItem = struct {
    account_key: []u8,
    old_profile_id: []u8,
    old_ip: []u8,
    new_profile_id: []u8,
    new_ip: []u8,
    new_remark: []u8,

    pub fn deinit(self: *FailoverItem, allocator: std.mem.Allocator) void {
        allocator.free(self.account_key);
        allocator.free(self.old_profile_id);
        allocator.free(self.old_ip);
        allocator.free(self.new_profile_id);
        allocator.free(self.new_ip);
        allocator.free(self.new_remark);
        self.* = undefined;
    }
};

pub const ActiveRouteInfo = struct {
    account_key: []u8,
    profile_id: []u8,
    remark: []u8,
    pinned_egress_ip: []u8,
    local_http_port: u16,
    gateway_port: u16,
    failover_triggered: bool = false,
    account_email: ?[]u8 = null,
    account_password: ?[]u8 = null,
    totp_secret: ?[]u8 = null,

    pub fn deinit(self: *ActiveRouteInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.account_key);
        allocator.free(self.profile_id);
        allocator.free(self.remark);
        allocator.free(self.pinned_egress_ip);
        if (self.account_email) |v| allocator.free(v);
        if (self.account_password) |v| {
            @memset(v, 0);
            allocator.free(v);
        }
        if (self.totp_secret) |v| {
            @memset(v, 0);
            allocator.free(v);
        }
        self.* = undefined;
    }
};

pub const AccountCredentialInput = struct {
    email: []u8,
    password: []u8,
    totp_secret: []u8,

    pub fn deinit(self: *AccountCredentialInput, allocator: std.mem.Allocator) void {
        allocator.free(self.email);
        @memset(self.password, 0);
        allocator.free(self.password);
        @memset(self.totp_secret, 0);
        allocator.free(self.totp_secret);
        self.* = undefined;
    }
};

pub const AssignedAccountProfile = struct {
    profile_id: []u8,
    email: []u8,
    pinned_egress_ip: []u8,
    remark: []u8,
    updated_existing: bool = false,

    pub fn deinit(self: *AssignedAccountProfile, allocator: std.mem.Allocator) void {
        allocator.free(self.profile_id);
        allocator.free(self.email);
        allocator.free(self.pinned_egress_ip);
        allocator.free(self.remark);
        self.* = undefined;
    }
};

/// Parse a batch of account credentials from either:
/// - JSON array: `[{"email":"...","password":"...","totp_secret":"..."}]` (also accepts `secret`/`totp`/`2fa`/`key`)
/// - Delimited text lines: `email:password:secret`, `email|password|secret`, `email;password|secret`,
///   `email\tpassword\tsecret`, or CSV `email,password,secret` (safe for `otpauth://...` URIs containing `:`).
pub fn parseBatchCredentialsAlloc(
    allocator: std.mem.Allocator,
    raw_text: []const u8,
) !std.ArrayList(AccountCredentialInput) {
    var list: std.ArrayList(AccountCredentialInput) = .empty;
    errdefer {
        for (list.items) |*item| item.deinit(allocator);
        list.deinit(allocator);
    }

    const trimmed = std.mem.trim(u8, raw_text, &std.ascii.whitespace);
    if (trimmed.len == 0) return list;

    if (trimmed[0] == '[' or trimmed[0] == '{') {
        var parsed = try std.json.parseFromSlice(std.json.Value, allocator, trimmed, .{});
        defer parsed.deinit();
        const items: []const std.json.Value = switch (parsed.value) {
            .array => |arr| arr.items,
            .object => |obj| blk: {
                if (obj.get("accounts")) |v| {
                    if (v == .array) break :blk v.array.items;
                }
                break :blk &.{parsed.value};
            },
            else => return error.InvalidBatchCredentialsFormat,
        };
        for (items) |entry| {
            if (entry != .object) continue;
            const obj = entry.object;
            const email = jsonNonEmptyStr(obj, "email") orelse jsonNonEmptyStr(obj, "account_email") orelse return error.InvalidBatchCredentialsFormat;
            const password = jsonNonEmptyStr(obj, "password") orelse jsonNonEmptyStr(obj, "account_password") orelse jsonNonEmptyStr(obj, "pass") orelse "";
            const secret = jsonNonEmptyStr(obj, "totp_secret") orelse
                jsonNonEmptyStr(obj, "totp") orelse
                jsonNonEmptyStr(obj, "secret") orelse
                jsonNonEmptyStr(obj, "2fa") orelse
                jsonNonEmptyStr(obj, "key") orelse "";
            try appendValidatedCredential(allocator, &list, email, password, secret);
        }
        return list;
    }

    var lines = std.mem.splitScalar(u8, raw_text, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;

        const sep: u8 = detectLineDelimiter(line) orelse return error.InvalidBatchCredentialsFormat;
        const first_sep = std.mem.findScalar(u8, line, sep) orelse return error.InvalidBatchCredentialsFormat;
        const email = std.mem.trim(u8, line[0..first_sep], " \t\"'");
        const rest = line[first_sep + 1 ..];

        // Support `email:password:otpauth://...` or `email:password:BASE32` by splitting on the NEXT delimiter only.
        var password: []const u8 = "";
        var secret: []const u8 = "";
        if (std.mem.findScalar(u8, rest, sep)) |second_sep| {
            password = std.mem.trim(u8, rest[0..second_sep], " \t\"'");
            secret = std.mem.trim(u8, rest[second_sep + 1 ..], " \t\"'");
        } else {
            password = std.mem.trim(u8, rest, " \t\"'");
        }

        // Skip CSV header rows like `email,password,totp_secret`.
        if (std.ascii.eqlIgnoreCase(email, "email") and std.ascii.eqlIgnoreCase(password, "password")) continue;
        try appendValidatedCredential(allocator, &list, email, password, secret);
    }

    return list;
}

fn detectLineDelimiter(line: []const u8) ?u8 {
    if (std.mem.findScalar(u8, line, '\t') != null) return '\t';
    if (std.mem.findScalar(u8, line, '|') != null) return '|';
    if (std.mem.findScalar(u8, line, ';') != null) return ';';
    if (std.mem.findScalar(u8, line, ',') != null) return ',';
    if (std.mem.findScalar(u8, line, ':') != null) return ':';
    return null;
}

fn jsonNonEmptyStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const val = obj.get(key) orelse return null;
    return switch (val) {
        .string => |s| if (s.len > 0) s else null,
        else => null,
    };
}

fn appendValidatedCredential(
    allocator: std.mem.Allocator,
    list: *std.ArrayList(AccountCredentialInput),
    email: []const u8,
    password: []const u8,
    totp_secret: []const u8,
) !void {
    if (email.len == 0 or std.mem.findScalar(u8, email, '@') == null) return error.InvalidBatchCredentialsFormat;
    if (totp_secret.len > 0) {
        var cfg = try totp_mod.parseSecretOrUriAlloc(allocator, totp_secret);
        cfg.deinit(allocator);
    }
    const email_dup = try allocator.dupe(u8, email);
    errdefer allocator.free(email_dup);
    const pass_dup = try allocator.dupe(u8, password);
    errdefer allocator.free(pass_dup);
    const secret_dup = try allocator.dupe(u8, totp_secret);
    errdefer allocator.free(secret_dup);
    try list.append(allocator, .{
        .email = email_dup,
        .password = pass_dup,
        .totp_secret = secret_dup,
    });
}

/// Add or update a batch of account credentials (`email`, `password`, `totp_secret`),
/// binding each 1-to-1 to its own verified static-IP VPN profile in `vpn-configs.local.json`.
/// Automatically pulls & verifies more static VPN configs from the local Happ/Hiddify client
/// if the reserve pool doesn't have enough free profiles.
pub fn upsertAccountCredentialsBatch(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    inputs: []const AccountCredentialInput,
    explicit_profile_id: ?[]const u8,
) !std.ArrayList(AssignedAccountProfile) {
    var lock = try store_mod.StoreLock.acquire(allocator, codex_home);
    defer lock.release();

    const store_path = try store_mod.resolveStorePathAlloc(allocator, codex_home, null, true);
    defer allocator.free(store_path);

    var store = (try store_mod.loadStoreIfExists(allocator, store_path)) orelse store_mod.VpnStore.initEmpty();
    defer store.deinit(allocator);

    var assigned: std.ArrayList(AssignedAccountProfile) = .empty;
    errdefer {
        for (assigned.items) |*a| a.deinit(allocator);
        assigned.deinit(allocator);
    }

    var replenished = false;
    for (inputs) |*inp| {
        if (inp.totp_secret.len > 0) {
            var cfg = try totp_mod.parseSecretOrUriAlloc(allocator, inp.totp_secret);
            cfg.deinit(allocator);
        }

        // 1. Update existing profile if this email is already assigned to a profile.
        if (store.findProfileByEmail(inp.email)) |existing| {
            const pid = try allocator.dupe(u8, existing.id);
            defer allocator.free(pid);
            try store.setProfileCredentials(allocator, pid, inp.email, inp.password, inp.totp_secret);
            const prof = store.findProfileByIdConst(pid).?;
            try assigned.append(allocator, .{
                .profile_id = try allocator.dupe(u8, prof.id),
                .email = try allocator.dupe(u8, inp.email),
                .pinned_egress_ip = try allocator.dupe(u8, prof.pinned_egress_ip),
                .remark = try allocator.dupe(u8, prof.remark),
                .updated_existing = true,
            });
            continue;
        }

        // 2. If explicit profile ID was requested (single `accounts add --profile <id>`), validate and use it.
        if (explicit_profile_id) |pid| {
            const prof = store.findProfileByIdConst(pid) orelse return error.VpnProfileNotFound;
            if (prof.status != .healthy) return error.VpnProfileUnhealthy;
            if (prof.account_email != null and !std.ascii.eqlIgnoreCase(prof.account_email.?, inp.email)) {
                return error.VpnProfileAlreadyBound;
            }
            if (store.isProfileBoundToOther(pid, null)) return error.VpnProfileAlreadyBound;
            try store.setProfileCredentials(allocator, pid, inp.email, inp.password, inp.totp_secret);
            const updated = store.findProfileByIdConst(pid).?;
            try assigned.append(allocator, .{
                .profile_id = try allocator.dupe(u8, updated.id),
                .email = try allocator.dupe(u8, inp.email),
                .pinned_egress_ip = try allocator.dupe(u8, updated.pinned_egress_ip),
                .remark = try allocator.dupe(u8, updated.remark),
                .updated_existing = false,
            });
            continue;
        }

        // 3. Pick an unassigned healthy static-IP profile; auto-sync from local Happ/Hiddify if needed!
        var chosen_idx = store.findBestAvailableProfileIndex(null, null);
        if (chosen_idx == null and !replenished) {
            replenished = true;
            const needed = inputs.len - assigned.items.len;
            tryReplenishReservePoolCount(allocator, codex_home, &store, @max(needed, 4));
            chosen_idx = store.findBestAvailableProfileIndex(null, null);
        }
        const idx = chosen_idx orelse {
            try store_mod.saveStore(allocator, store_path, &store);
            return error.VpnNoAvailableProfile;
        };

        const pid = try allocator.dupe(u8, store.profiles.items[idx].id);
        defer allocator.free(pid);
        try store.setProfileCredentials(allocator, pid, inp.email, inp.password, inp.totp_secret);
        const prof = store.findProfileByIdConst(pid).?;
        try assigned.append(allocator, .{
            .profile_id = try allocator.dupe(u8, prof.id),
            .email = try allocator.dupe(u8, inp.email),
            .pinned_egress_ip = try allocator.dupe(u8, prof.pinned_egress_ip),
            .remark = try allocator.dupe(u8, prof.remark),
            .updated_existing = false,
        });
    }

    try store_mod.saveStore(allocator, store_path, &store);
    try store_mod.persistStorePathPointer(allocator, codex_home, store_path);
    return assigned;
}

fn loginReservationPathAlloc(allocator: std.mem.Allocator, codex_home: []const u8, profile_id: []const u8) ![]u8 {
    const dir = try store_mod.runtimeDirAlloc(allocator, codex_home);
    defer allocator.free(dir);
    const filename = try allocator.print("login-res-{s}.lock", .{profile_id});
    defer allocator.free(filename);
    return std.Io.Dir.path.join(allocator, &.{ dir, filename });
}

fn isProfileReservedForLogin(allocator: std.mem.Allocator, codex_home: []const u8, profile_id: []const u8, now_sec: i64) bool {
    const path = loginReservationPathAlloc(allocator, codex_home, profile_id) catch return false;
    defer allocator.free(path);
    var file = std.Io.Dir.cwd().openFile(app_runtime.io(), path, .{}) catch return false;
    defer file.close(app_runtime.io());
    const data = registry.readFileAlloc(file, allocator, 128) catch return false;
    defer allocator.free(data);
    const trimmed = std.mem.trim(u8, data, &std.ascii.whitespace);
    const exp = std.fmt.parseInt(i64, trimmed, 10) catch return false;
    if (exp > now_sec) return true;
    std.Io.Dir.cwd().deleteFile(app_runtime.io(), path) catch {};
    return false;
}

fn writeLoginReservation(allocator: std.mem.Allocator, codex_home: []const u8, profile_id: []const u8, now_sec: i64) !void {
    const path = try loginReservationPathAlloc(allocator, codex_home, profile_id);
    defer allocator.free(path);
    const payload = try allocator.print("{d}\n", .{now_sec + login_reservation_ttl_secs});
    defer allocator.free(payload);
    try store_mod.writePrivateAtomicFile(allocator, path, payload);
}

pub fn releaseLoginProfileReservation(allocator: std.mem.Allocator, codex_home: []const u8, profile_id: []const u8) void {
    const path = loginReservationPathAlloc(allocator, codex_home, profile_id) catch return;
    defer allocator.free(path);
    std.Io.Dir.cwd().deleteFile(app_runtime.io(), path) catch {};
}

fn collectActiveLoginReservationsAlloc(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    store: *const store_mod.VpnStore,
    now_sec: i64,
) !std.ArrayList([]const u8) {
    var reserved: std.ArrayList([]const u8) = .empty;
    errdefer reserved.deinit(allocator);
    for (store.profiles.items) |*p| {
        if (isProfileReservedForLogin(allocator, codex_home, p.id, now_sec)) {
            try reserved.append(allocator, p.id);
        }
    }
    return reserved;
}

/// Pull static-IP VPN configs from the local Mac VPN client (Happ/Hiddify/file/url),
/// live-verify each candidate via isolated Xray before saving, and persist to the
/// local gitignored VPN config file.
pub fn syncConfigs(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    opts: SyncOptions,
) !SyncSummary {
    var lock = try store_mod.StoreLock.acquire(allocator, codex_home);
    defer lock.release();

    const store_path = try store_mod.resolveStorePathAlloc(allocator, codex_home, opts.config_path, true);
    errdefer allocator.free(store_path);

    var pulled = try pull_mod.pullCandidates(allocator, opts.source, opts.source_path_or_url);
    defer pulled.deinit(allocator);

    const xray_bin = try pull_mod.resolveXrayExecutableAlloc(allocator);
    defer allocator.free(xray_bin);

    var store = (try store_mod.loadStoreIfExists(allocator, store_path)) orelse store_mod.VpnStore.initEmpty();
    defer store.deinit(allocator);

    const default_ip = if (opts.avoid_default_ip) probe_mod.probeCurrentDefaultIpAlloc(allocator) else null;
    defer if (default_ip) |ip| allocator.free(ip);

    var summary: SyncSummary = .{
        .store_path = store_path,
        .source_label = try allocator.dupe(u8, pulled.source_label),
        .total_candidates = pulled.candidates.items.len,
    };
    errdefer summary.deinit(allocator);

    const now_sec = std.Io.Timestamp.now(app_runtime.io(), .real).toSeconds();
    const target_new = opts.limit;

    for (pulled.candidates.items) |*cand| {
        if (target_new > 0 and (summary.added + summary.updated) >= target_new) break;

        if (store.findProfileByIdConst(cand.id)) |existing| {
            if (existing.status == .ip_changed) {
                summary.ip_drift_rejected += 1;
                continue;
            }
            if (existing.status == .healthy and (now_sec - existing.last_checked_at) < 300) {
                summary.updated += 1;
                continue;
            }
        }

        summary.probed += 1;
        var res = try probe_mod.probeOutboundCandidate(
            allocator,
            xray_bin,
            codex_home,
            cand.outbound_json,
            opts.double_check_static,
        );
        defer res.deinit(allocator);

        if (!res.ok or res.egress_ip == null) {
            summary.failed += 1;
            continue;
        }

        const egress_ip = res.egress_ip.?;
        if (default_ip) |host_ip| {
            if (std.mem.eql(u8, egress_ip, host_ip)) {
                summary.skipped_default_ip += 1;
                continue;
            }
        }

        const profile: store_mod.VpnProfile = .{
            .id = try allocator.dupe(u8, cand.id),
            .remark = try allocator.dupe(u8, cand.remark),
            .protocol = try allocator.dupe(u8, cand.protocol),
            .server_host = try allocator.dupe(u8, cand.server_host),
            .server_port = cand.server_port,
            .pinned_egress_ip = try allocator.dupe(u8, egress_ip),
            .country = try allocator.dupe(u8, res.country orelse ""),
            .local_http_port = 0,
            .local_socks_port = 0,
            .status = .healthy,
            .latency_ms = res.latency_ms,
            .verified_at = now_sec,
            .last_checked_at = now_sec,
            .failure_count = 0,
            .outbound_json = try allocator.dupe(u8, cand.outbound_json),
        };

        switch (try store.upsertVerifiedProfile(allocator, profile)) {
            .inserted => summary.added += 1,
            .updated => summary.updated += 1,
            .duplicate_ip_skipped => summary.skipped_duplicate_ip += 1,
            .ip_drift_detected => summary.ip_drift_rejected += 1,
        }
    }

    try store.setSource(allocator, pulled.source_label, now_sec);
    try store_mod.saveStore(allocator, store_path, &store);
    try store_mod.persistStorePathPointer(allocator, codex_home, store_path);

    for (store.profiles.items) |*p| {
        if (p.status == .healthy) summary.total_healthy_profiles += 1;
    }

    return summary;
}

/// Resolve and start the hermetically bound local proxy URL (`http://127.0.0.1:<port>`)
/// for a specific `account_key`.
///
/// Returns `null` ONLY when VPN isolation is not configured or explicitly disabled.
/// When VPN isolation IS enabled, this function is strictly fail-closed:
/// - Ensures the account is bound exclusively to one static-IP profile.
/// - Starts its isolated Xray tunnel and verifies `live_ip == pinned_egress_ip`.
/// - If the profile stopped responding or drifted IP and `auto_failover` is enabled,
///   automatically swaps to a verified spare profile before returning.
/// - Never falls back to direct internet or system proxy!
pub fn ensureIsolatedProxyUrlForAccountAlloc(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    account_key: []const u8,
    force_verify_ip: bool,
) !?[]u8 {
    var lock = try store_mod.StoreLock.acquire(allocator, codex_home);
    defer lock.release();

    var loaded = (try store_mod.loadStoreForCodexHome(allocator, codex_home)) orelse return null;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    if (!loaded.store.enabled) return null;

    var route = try ensureBoundRouteOnStore(
        allocator,
        codex_home,
        loaded.path,
        &loaded.store,
        account_key,
        force_verify_ip,
    );
    defer route.deinit(allocator);

    return try allocator.print("http://127.0.0.1:{d}", .{route.local_http_port});
}

/// Resolve a verified isolated VPN proxy URL (`http://127.0.0.1:<port>`) for an
/// OpenAI API key before `/v1/me` is called.
/// - Returns `null` ONLY when VPN isolation is not configured or disabled.
/// - Reuses the existing bound profile if this API key is already bound.
/// - Otherwise picks and verifies an unbound healthy profile (fail-closed: never falls back to direct!).
pub fn ensureIsolatedProxyUrlForApiKeyAlloc(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    api_key: []const u8,
) !?struct {
    proxy_url: []u8,
    profile_id: []u8,

    pub fn deinit(self: *@This(), alloc: std.mem.Allocator) void {
        alloc.free(self.proxy_url);
        alloc.free(self.profile_id);
        self.* = undefined;
    }
} {
    var lock = try store_mod.StoreLock.acquire(allocator, codex_home);
    defer lock.release();

    var loaded = (try store_mod.loadStoreForCodexHome(allocator, codex_home)) orelse return null;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);
    if (!loaded.store.enabled) return null;

    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(api_key, &digest, .{});
    const hex_chars = "0123456789abcdef";
    var hash_hex: [64]u8 = undefined;
    for (digest, 0..) |b, i| {
        hash_hex[i * 2] = hex_chars[b >> 4];
        hash_hex[i * 2 + 1] = hex_chars[b & 0x0f];
    }
    const suffix = try allocator.print("::{s}", .{hash_hex[0..]});
    defer allocator.free(suffix);

    // 1. Reuse existing binding for this API key if present.
    for (loaded.store.bindings.items) |*b| {
        if (std.mem.startsWith(u8, b.account_key, "apikey::") and std.mem.endsWith(u8, b.account_key, suffix)) {
            var route = try ensureBoundRouteOnStore(
                allocator,
                codex_home,
                loaded.path,
                &loaded.store,
                b.account_key,
                false,
            );
            defer route.deinit(allocator);
            return .{
                .proxy_url = try allocator.print("http://127.0.0.1:{d}", .{route.local_http_port}),
                .profile_id = try allocator.dupe(u8, route.profile_id),
            };
        }
    }

    // 2. Otherwise pick and verify an unbound healthy profile for this new API key.
    const now_sec = std.Io.Timestamp.now(app_runtime.io(), .real).toSeconds();
    while (true) {
        var reserved = try collectActiveLoginReservationsAlloc(allocator, codex_home, &loaded.store, now_sec);
        defer reserved.deinit(allocator);
        const idx = loaded.store.findBestAvailableProfileIndexExcludingSet(null, null, reserved.items) orelse break;
        const prof = &loaded.store.profiles.items[idx];
        tunnel_mod.ensureProfileTunnel(allocator, codex_home, prof, true, true) catch |err| switch (err) {
            error.VpnTunnelUnreachable, error.VpnIpMismatch => continue,
            else => return err,
        };
        try store_mod.saveStore(allocator, loaded.path, &loaded.store);
        return .{
            .proxy_url = try allocator.print("http://127.0.0.1:{d}", .{prof.local_http_port}),
            .profile_id = try allocator.dupe(u8, prof.id),
        };
    }

    try store_mod.saveStore(allocator, loaded.path, &loaded.store);
    return error.VpnNoAvailableProfile;
}

/// Returns `true` if a VPN store is configured and enabled OR if the store exists
/// in a misconfigured/corrupted state (fail-closed). Returns `false` ONLY when VPN
/// isolation is not configured or explicitly `enabled: false`.
pub fn isIsolationEnabled(allocator: std.mem.Allocator, codex_home: []const u8) bool {
    var loaded = (store_mod.loadStoreForCodexHome(allocator, codex_home) catch return true) orelse return false;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);
    return loaded.store.enabled;
}

/// Phase 1 of an atomic hermetic session switch:
/// Verifies & starts the target account's tunnel and pauses active Mode-2 gateway traffic
/// (`verified_ok = false`, cutting all connections from the previous account) BEFORE
/// `auth.json` is rewritten and the daemon reloads.
pub fn prepareSwitchTransition(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    account_key: []const u8,
) !?ActiveRouteInfo {
    var lock = try store_mod.StoreLock.acquire(allocator, codex_home);
    defer lock.release();

    var loaded = (try store_mod.loadStoreForCodexHome(allocator, codex_home)) orelse return null;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    if (!loaded.store.enabled) return null;

    var route = try ensureBoundRouteOnStore(
        allocator,
        codex_home,
        loaded.path,
        &loaded.store,
        account_key,
        true,
    );
    errdefer route.deinit(allocator);

    // Pause Mode-2 gateway traffic and drain all open connections from the old account
    // during the auth.json rewrite + codex daemon reload window.
    try syncGatewayStateAndReload(allocator, codex_home, &loaded.store, account_key, false);
    return route;
}

/// Phase 2 of an atomic hermetic session switch:
/// Enables Mode-2 gateway traffic (`verified_ok = true`) for `account_key` AFTER
/// `auth.json` has been updated and daemon coordination has completed.
pub fn finalizeSwitchTransition(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    account_key: []const u8,
) !void {
    var lock = try store_mod.StoreLock.acquire(allocator, codex_home);
    defer lock.release();

    var loaded = (try store_mod.loadStoreForCodexHome(allocator, codex_home)) orelse return;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    if (!loaded.store.enabled) return;

    try syncGatewayStateAndReload(allocator, codex_home, &loaded.store, account_key, true);
}

/// One-shot session activation (verifies tunnel, updates gateway state, cuts old connections).
pub fn activateSessionRoute(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    account_key: []const u8,
) !?ActiveRouteInfo {
    var lock = try store_mod.StoreLock.acquire(allocator, codex_home);
    defer lock.release();

    var loaded = (try store_mod.loadStoreForCodexHome(allocator, codex_home)) orelse return null;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    if (!loaded.store.enabled) return null;

    var route = try ensureBoundRouteOnStore(
        allocator,
        codex_home,
        loaded.path,
        &loaded.store,
        account_key,
        true,
    );
    errdefer route.deinit(allocator);

    try syncGatewayStateAndReload(allocator, codex_home, &loaded.store, account_key, true);
    return route;
}

/// Re-synchronize the gateway with the registry's current active account (e.g. after `remove` or `import --purge`).
pub fn syncGatewayAfterRegistryMutation(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    active_account_key: ?[]const u8,
) !void {
    var lock = try store_mod.StoreLock.acquire(allocator, codex_home);
    defer lock.release();

    var loaded = (try store_mod.loadStoreForCodexHome(allocator, codex_home)) orelse return;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);
    if (!loaded.store.enabled) return;

    if (active_account_key) |ak| {
        if (ensureBoundRouteOnStore(allocator, codex_home, loaded.path, &loaded.store, ak, false)) |route_val| {
            var r = route_val;
            r.deinit(allocator);
            try syncGatewayStateAndReload(allocator, codex_home, &loaded.store, ak, true);
            return;
        } else |_| {
            try syncGatewayStateAndReload(allocator, codex_home, &loaded.store, ak, false);
            return;
        }
    }
    try syncGatewayStateAndReload(allocator, codex_home, &loaded.store, null, false);
}

pub fn syncGatewayStateAndReload(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    store: *const store_mod.VpnStore,
    active_account_key: ?[]const u8,
    active_verified_ok: bool,
) !void {
    const gen = gateway_mod.nextGeneration(allocator, codex_home);
    var state = try gateway_mod.buildGatewayStateFromStore(
        allocator,
        store,
        active_account_key,
        gen,
        active_verified_ok,
    );
    defer state.deinit(allocator);
    try gateway_mod.writeGatewayState(allocator, codex_home, &state);
    try gateway_mod.ensureGatewayDaemonRunning(allocator, codex_home, store.gateway_port);
    _ = gateway_mod.notifyGatewayControl(allocator, codex_home, store.gateway_port, "reload");
}

fn ensureBoundRouteOnStore(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    store_path: []const u8,
    store: *store_mod.VpnStore,
    account_key: []const u8,
    force_verify_ip: bool,
) !ActiveRouteInfo {
    const now_sec = std.Io.Timestamp.now(app_runtime.io(), .real).toSeconds();

    // Auto-bind if account has no binding yet (respecting active login reservations).
    if (store.findBindingByAccountKeyConst(account_key) == null) {
        var reserved = try collectActiveLoginReservationsAlloc(allocator, codex_home, store, now_sec);
        defer reserved.deinit(allocator);
        const best_idx = store.findBestAvailableProfileIndexExcludingSet(account_key, null, reserved.items) orelse
            return error.VpnNoAvailableProfile;
        const pid = try allocator.dupe(u8, store.profiles.items[best_idx].id);
        defer allocator.free(pid);
        try store.bindAccount(allocator, account_key, pid, now_sec);
        try store_mod.saveStore(allocator, store_path, store);
    }

    const binding = store.findBindingByAccountKeyConst(account_key) orelse return error.VpnRouteUnbound;
    const profile_id = try allocator.dupe(u8, binding.profile_id);
    defer allocator.free(profile_id);

    const profile_idx = store.findProfileIndexById(profile_id) orelse return error.VpnProfileNotFound;
    const profile = &store.profiles.items[profile_idx];

    var failover_triggered = false;
    tunnel_mod.ensureProfileTunnel(allocator, codex_home, profile, true, force_verify_ip) catch |err| switch (err) {
        error.VpnTunnelUnreachable, error.VpnIpMismatch => {
            try store_mod.saveStore(allocator, store_path, store);
            if (!store.auto_failover) return err;
            var fo = try failoverAccountOnStore(allocator, codex_home, store_path, store, account_key);
            fo.deinit(allocator);
            failover_triggered = true;
        },
        else => return err,
    };

    try store_mod.saveStore(allocator, store_path, store);

    const final_binding = store.findBindingByAccountKeyConst(account_key) orelse return error.VpnRouteUnbound;
    const final_profile = store.findProfileByIdConst(final_binding.profile_id) orelse return error.VpnProfileNotFound;

    return .{
        .account_key = try allocator.dupe(u8, account_key),
        .profile_id = try allocator.dupe(u8, final_profile.id),
        .remark = try allocator.dupe(u8, final_profile.remark),
        .pinned_egress_ip = try allocator.dupe(u8, final_profile.pinned_egress_ip),
        .local_http_port = final_profile.local_http_port,
        .gateway_port = store.gateway_port,
        .failover_triggered = failover_triggered,
    };
}

/// Attempt to replenish the local reserve pool from the store's configured local VPN client
/// when failover exhausts existing local reserve candidates.
fn tryReplenishReservePool(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    store: *store_mod.VpnStore,
) void {
    tryReplenishReservePoolCount(allocator, codex_home, store, 4);
}

fn tryReplenishReservePoolCount(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    store: *store_mod.VpnStore,
    max_add: usize,
) void {
    const pull_src: pull_mod.PullSource = if (store.source) |src|
        (if (std.mem.eql(u8, src.client, "happ"))
            .happ
        else if (std.mem.eql(u8, src.client, "hiddify"))
            .hiddify
        else
            .auto)
    else
        .auto;

    var pulled = pull_mod.pullCandidates(allocator, pull_src, null) catch return;
    defer pulled.deinit(allocator);
    const xray_bin = pull_mod.resolveXrayExecutableAlloc(allocator) catch return;
    defer allocator.free(xray_bin);

    const now_sec = std.Io.Timestamp.now(app_runtime.io(), .real).toSeconds();
    var added: usize = 0;
    for (pulled.candidates.items) |*cand| {
        if (added >= max_add) break;
        if (store.findProfileByIdConst(cand.id) != null) continue;
        var res = probe_mod.probeOutboundCandidate(allocator, xray_bin, codex_home, cand.outbound_json, true) catch continue;
        defer res.deinit(allocator);
        if (!res.ok or res.egress_ip == null) continue;

        const profile: store_mod.VpnProfile = .{
            .id = allocator.dupe(u8, cand.id) catch continue,
            .remark = allocator.dupe(u8, cand.remark) catch continue,
            .protocol = allocator.dupe(u8, cand.protocol) catch continue,
            .server_host = allocator.dupe(u8, cand.server_host) catch continue,
            .server_port = cand.server_port,
            .pinned_egress_ip = allocator.dupe(u8, res.egress_ip.?) catch continue,
            .country = allocator.dupe(u8, res.country orelse "") catch continue,
            .local_http_port = 0,
            .local_socks_port = 0,
            .status = .healthy,
            .latency_ms = res.latency_ms,
            .verified_at = now_sec,
            .last_checked_at = now_sec,
            .failure_count = 0,
            .outbound_json = allocator.dupe(u8, cand.outbound_json) catch continue,
        };
        const outcome = store.upsertVerifiedProfile(allocator, profile) catch continue;
        if (outcome == .inserted) added += 1;
    }
    if (store.source == null) {
        store.setSource(allocator, pulled.source_label, now_sec) catch {};
    }
}

/// Replace an account's dead or IP-drifted VPN config with a verified, unused,
/// static-IP config from the reserve pool (auto-pulling from the local VPN client if needed).
pub fn failoverAccountOnStore(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    store_path: []const u8,
    store: *store_mod.VpnStore,
    account_key: []const u8,
) !FailoverItem {
    const now_sec = std.Io.Timestamp.now(app_runtime.io(), .real).toSeconds();
    const binding = store.findBindingByAccountKeyConst(account_key) orelse return error.VpnRouteUnbound;
    const old_id = try allocator.dupe(u8, binding.profile_id);
    errdefer allocator.free(old_id);
    const old_ip = try allocator.dupe(u8, binding.pinned_egress_ip);
    errdefer allocator.free(old_ip);

    // Stop and mark the dead profile unhealthy (avoid double-counting failure_count).
    tunnel_mod.stopProfileTunnel(allocator, codex_home, old_id);
    if (store.findProfileById(old_id)) |old_prof| {
        if (old_prof.status == .healthy) {
            old_prof.status = .unhealthy;
            old_prof.failure_count += 1;
        }
        old_prof.last_checked_at = now_sec;
    }

    var replenished = false;
    while (true) {
        var reserved = try collectActiveLoginReservationsAlloc(allocator, codex_home, store, now_sec);
        defer reserved.deinit(allocator);

        if (store.findBestAvailableProfileIndexExcludingSet(account_key, old_id, reserved.items)) |cand_idx| {
            const cand = &store.profiles.items[cand_idx];
            tunnel_mod.ensureProfileTunnel(allocator, codex_home, cand, true, true) catch |err| switch (err) {
                error.VpnTunnelUnreachable, error.VpnIpMismatch => {
                    continue;
                },
                else => return err,
            };

            const new_id = try allocator.dupe(u8, cand.id);
            errdefer allocator.free(new_id);
            const new_ip = try allocator.dupe(u8, cand.pinned_egress_ip);
            errdefer allocator.free(new_ip);
            const new_remark = try allocator.dupe(u8, cand.remark);
            errdefer allocator.free(new_remark);

            try store.recordFailover(allocator, account_key, new_id, now_sec);
            try store.transferProfileCredentials(allocator, old_id, new_id);
            try store_mod.saveStore(allocator, store_path, store);

            return .{
                .account_key = try allocator.dupe(u8, account_key),
                .old_profile_id = old_id,
                .old_ip = old_ip,
                .new_profile_id = new_id,
                .new_ip = new_ip,
                .new_remark = new_remark,
            };
        }

        if (!replenished) {
            replenished = true;
            tryReplenishReservePool(allocator, codex_home, store);
            continue;
        }
        break;
    }

    try store_mod.saveStore(allocator, store_path, store);
    return error.VpnNoHealthyFailoverCandidate;
}

/// Reserve a fresh verified static-IP profile for a brand-new login session before
/// the account key is known. Writes a timed reservation lock so concurrent logins
/// never collide on the same IP. Call `commitLoginProfileBinding` or
/// `releaseLoginProfileReservation` when done.
pub fn prepareLoginSessionProfile(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    explicit_profile_id: ?[]const u8,
) !?ActiveRouteInfo {
    var lock = try store_mod.StoreLock.acquire(allocator, codex_home);
    defer lock.release();

    var loaded = (try store_mod.loadStoreForCodexHome(allocator, codex_home)) orelse return null;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    if (!loaded.store.enabled) return null;

    const now_sec = std.Io.Timestamp.now(app_runtime.io(), .real).toSeconds();

    if (explicit_profile_id) |pid| {
        const idx = loaded.store.findProfileIndexById(pid) orelse
            loaded.store.findProfileIndexByEmail(pid) orelse
            return error.VpnProfileNotFound;
        const prof = &loaded.store.profiles.items[idx];
        // Allow logging into a profile that is already assigned to this email (or unbound);
        // reject only if another active login reservation holds it.
        if (isProfileReservedForLogin(allocator, codex_home, prof.id, now_sec)) return error.VpnProfileAlreadyBound;
        try tunnel_mod.ensureProfileTunnel(allocator, codex_home, prof, true, true);
        try writeLoginReservation(allocator, codex_home, prof.id, now_sec);
        try store_mod.saveStore(allocator, loaded.path, &loaded.store);
        return .{
            .account_key = try allocator.dupe(u8, ""),
            .profile_id = try allocator.dupe(u8, prof.id),
            .remark = try allocator.dupe(u8, prof.remark),
            .pinned_egress_ip = try allocator.dupe(u8, prof.pinned_egress_ip),
            .local_http_port = prof.local_http_port,
            .gateway_port = loaded.store.gateway_port,
            .account_email = if (prof.account_email) |v| try allocator.dupe(u8, v) else null,
            .account_password = if (prof.account_password) |v| try allocator.dupe(u8, v) else null,
            .totp_secret = if (prof.totp_secret) |v| try allocator.dupe(u8, v) else null,
        };
    }

    while (true) {
        var reserved = try collectActiveLoginReservationsAlloc(allocator, codex_home, &loaded.store, now_sec);
        defer reserved.deinit(allocator);
        const idx = loaded.store.findBestAvailableProfileIndexExcludingSet(null, null, reserved.items) orelse break;
        const prof = &loaded.store.profiles.items[idx];
        tunnel_mod.ensureProfileTunnel(allocator, codex_home, prof, true, true) catch |err| switch (err) {
            error.VpnTunnelUnreachable, error.VpnIpMismatch => continue,
            else => return err,
        };
        try writeLoginReservation(allocator, codex_home, prof.id, now_sec);
        try store_mod.saveStore(allocator, loaded.path, &loaded.store);
        return .{
            .account_key = try allocator.dupe(u8, ""),
            .profile_id = try allocator.dupe(u8, prof.id),
            .remark = try allocator.dupe(u8, prof.remark),
            .pinned_egress_ip = try allocator.dupe(u8, prof.pinned_egress_ip),
            .local_http_port = prof.local_http_port,
            .gateway_port = loaded.store.gateway_port,
        };
    }

    try store_mod.saveStore(allocator, loaded.path, &loaded.store);
    return error.VpnNoAvailableProfile;
}

pub fn commitLoginProfileBinding(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    account_key: []const u8,
    profile_id: []const u8,
) !void {
    var lock = try store_mod.StoreLock.acquire(allocator, codex_home);
    defer lock.release();

    defer releaseLoginProfileReservation(allocator, codex_home, profile_id);

    var loaded = (try store_mod.loadStoreForCodexHome(allocator, codex_home)) orelse return;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    const now_sec = std.Io.Timestamp.now(app_runtime.io(), .real).toSeconds();
    // Preserve static IP if the user re-logged into an already-bound healthy account.
    if (loaded.store.findBindingByAccountKeyConst(account_key)) |existing| {
        if (!std.mem.eql(u8, existing.profile_id, profile_id)) {
            if (loaded.store.findProfileById(existing.profile_id)) |existing_prof| {
                if (existing_prof.status == .healthy) {
                    tunnel_mod.stopProfileTunnel(allocator, codex_home, profile_id);
                    try tunnel_mod.ensureProfileTunnel(allocator, codex_home, existing_prof, true, false);
                    try store_mod.saveStore(allocator, loaded.path, &loaded.store);
                    try syncGatewayStateAndReload(allocator, codex_home, &loaded.store, account_key, true);
                    return;
                }
            }
        }
    }

    try loaded.store.bindAccount(allocator, account_key, profile_id, now_sec);
    try store_mod.saveStore(allocator, loaded.path, &loaded.store);
    try syncGatewayStateAndReload(allocator, codex_home, &loaded.store, account_key, true);
}

/// Check health + static-IP integrity of bound accounts.
pub fn checkAccounts(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    target_account_key: ?[]const u8,
) !std.ArrayList(CheckItem) {
    var lock = try store_mod.StoreLock.acquire(allocator, codex_home);
    defer lock.release();

    var loaded = (try store_mod.loadStoreForCodexHome(allocator, codex_home)) orelse return error.VpnNotConfigured;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    var items: std.ArrayList(CheckItem) = .empty;
    errdefer {
        for (items.items) |*item| item.deinit(allocator);
        items.deinit(allocator);
    }

    for (loaded.store.bindings.items) |*b| {
        if (target_account_key) |target| {
            if (!std.mem.eql(u8, b.account_key, target)) continue;
        }
        const prof_idx = loaded.store.findProfileIndexById(b.profile_id) orelse {
            try items.append(allocator, .{
                .account_key = try allocator.dupe(u8, b.account_key),
                .profile_id = try allocator.dupe(u8, b.profile_id),
                .pinned_ip = try allocator.dupe(u8, b.pinned_egress_ip),
                .ok = false,
                .error_name = "VpnProfileNotFound",
            });
            continue;
        };
        const prof = &loaded.store.profiles.items[prof_idx];
        var item: CheckItem = .{
            .account_key = try allocator.dupe(u8, b.account_key),
            .profile_id = try allocator.dupe(u8, b.profile_id),
            .pinned_ip = try allocator.dupe(u8, b.pinned_egress_ip),
            .ok = true,
        };
        tunnel_mod.ensureProfileTunnel(allocator, codex_home, prof, true, true) catch |err| {
            item.ok = false;
            item.ip_changed = (err == error.VpnIpMismatch);
            item.error_name = @errorName(err);
        };
        if (item.ok) item.latency_ms = prof.latency_ms;
        try items.append(allocator, item);
    }

    try store_mod.saveStore(allocator, loaded.path, &loaded.store);
    return items;
}

/// Failover one specific account or every currently unhealthy bound account.
pub fn failoverAccounts(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    target_account_key: ?[]const u8,
    force_replace: bool,
) !std.ArrayList(FailoverItem) {
    var lock = try store_mod.StoreLock.acquire(allocator, codex_home);
    defer lock.release();

    var loaded = (try store_mod.loadStoreForCodexHome(allocator, codex_home)) orelse return error.VpnNotConfigured;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    var account_keys: std.ArrayList([]u8) = .empty;
    defer {
        for (account_keys.items) |k| allocator.free(k);
        account_keys.deinit(allocator);
    }

    for (loaded.store.bindings.items) |*b| {
        if (target_account_key) |target| {
            if (!std.mem.eql(u8, b.account_key, target)) continue;
            try account_keys.append(allocator, try allocator.dupe(u8, b.account_key));
        } else {
            const prof = loaded.store.findProfileById(b.profile_id);
            const needs_failover = if (force_replace or prof == null) true else blk: {
                tunnel_mod.ensureProfileTunnel(allocator, codex_home, prof.?, true, true) catch break :blk true;
                break :blk false;
            };
            if (needs_failover) {
                try account_keys.append(allocator, try allocator.dupe(u8, b.account_key));
            }
        }
    }

    var results: std.ArrayList(FailoverItem) = .empty;
    errdefer {
        for (results.items) |*r| r.deinit(allocator);
        results.deinit(allocator);
    }

    // Ensure gateway state is reloaded even if a later account in a multi-account failover fails.
    defer if (results.items.len > 0) {
        var reg = registry.loadRegistry(allocator, codex_home) catch null;
        defer if (reg) |*r| r.deinit(allocator);
        const active_key = if (reg) |*r| r.active_account_key else null;
        syncGatewayStateAndReload(allocator, codex_home, &loaded.store, active_key, true) catch {};
    };

    for (account_keys.items) |ak| {
        const item = try failoverAccountOnStore(allocator, codex_home, loaded.path, &loaded.store, ak);
        try results.append(allocator, item);
    }

    return results;
}

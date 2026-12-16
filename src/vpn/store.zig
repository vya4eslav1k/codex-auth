const std = @import("std");
const builtin = @import("builtin");
const app_runtime = @import("../core/runtime.zig");
const registry = @import("../registry/root.zig");

pub const current_schema_version: u32 = 1;
pub const default_config_filename = "vpn-configs.local.json";
pub const config_path_env = "CODEX_AUTH_VPN_CONFIG";
pub const config_pointer_filename = "vpn-config-path";
pub const runtime_dir_name = "vpn-runtime";
pub const store_lock_filename = "store.lock";
pub const default_gateway_port: u16 = 17890;
pub const default_base_port: u16 = 18200;

/// Advisory cross-process exclusive file lock guarding store and gateway mutations.
pub const StoreLock = struct {
    file: std.Io.File,

    pub fn acquire(allocator: std.mem.Allocator, codex_home: []const u8) !StoreLock {
        const dir = try runtimeDirAlloc(allocator, codex_home);
        defer allocator.free(dir);
        try registry.ensurePrivateDir(dir);

        const lock_path = try std.Io.Dir.path.join(allocator, &.{ dir, store_lock_filename });
        defer allocator.free(lock_path);

        const file = try std.Io.Dir.cwd().createFile(app_runtime.io(), lock_path, .{
            .truncate = false,
            .lock = .exclusive,
            .permissions = registry.private_file_permissions,
        });
        return .{ .file = file };
    }

    pub fn release(self: *StoreLock) void {
        self.file.close(app_runtime.io());
        self.* = undefined;
    }
};

pub const ProfileStatus = enum {
    healthy,
    unhealthy,
    ip_changed,

    pub fn label(self: ProfileStatus) []const u8 {
        return switch (self) {
            .healthy => "healthy",
            .unhealthy => "unhealthy",
            .ip_changed => "ip_changed",
        };
    }

    pub fn parse(text: []const u8) ProfileStatus {
        if (std.mem.eql(u8, text, "healthy")) return .healthy;
        if (std.mem.eql(u8, text, "ip_changed")) return .ip_changed;
        return .unhealthy;
    }
};

pub const VpnProfile = struct {
    id: []u8,
    remark: []u8,
    protocol: []u8,
    server_host: []u8,
    server_port: u16,
    pinned_egress_ip: []u8,
    country: []u8,
    local_http_port: u16,
    local_socks_port: u16,
    status: ProfileStatus = .healthy,
    latency_ms: ?u64 = null,
    verified_at: i64 = 0,
    last_checked_at: i64 = 0,
    failure_count: u32 = 0,
    outbound_json: []u8,
    account_email: ?[]u8 = null,
    account_password: ?[]u8 = null,
    totp_secret: ?[]u8 = null,

    pub fn deinit(self: *VpnProfile, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.remark);
        allocator.free(self.protocol);
        allocator.free(self.server_host);
        allocator.free(self.pinned_egress_ip);
        allocator.free(self.country);
        allocator.free(self.outbound_json);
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

    pub fn clone(self: *const VpnProfile, allocator: std.mem.Allocator) !VpnProfile {
        const id = try allocator.dupe(u8, self.id);
        errdefer allocator.free(id);
        const remark = try allocator.dupe(u8, self.remark);
        errdefer allocator.free(remark);
        const protocol = try allocator.dupe(u8, self.protocol);
        errdefer allocator.free(protocol);
        const server_host = try allocator.dupe(u8, self.server_host);
        errdefer allocator.free(server_host);
        const pinned_egress_ip = try allocator.dupe(u8, self.pinned_egress_ip);
        errdefer allocator.free(pinned_egress_ip);
        const country = try allocator.dupe(u8, self.country);
        errdefer allocator.free(country);
        const outbound_json = try allocator.dupe(u8, self.outbound_json);
        errdefer allocator.free(outbound_json);
        const account_email = if (self.account_email) |v| try allocator.dupe(u8, v) else null;
        errdefer if (account_email) |v| allocator.free(v);
        const account_password = if (self.account_password) |v| try allocator.dupe(u8, v) else null;
        errdefer if (account_password) |v| allocator.free(v);
        const totp_secret = if (self.totp_secret) |v| try allocator.dupe(u8, v) else null;
        errdefer if (totp_secret) |v| allocator.free(v);
        return .{
            .id = id,
            .remark = remark,
            .protocol = protocol,
            .server_host = server_host,
            .server_port = self.server_port,
            .pinned_egress_ip = pinned_egress_ip,
            .country = country,
            .local_http_port = self.local_http_port,
            .local_socks_port = self.local_socks_port,
            .status = self.status,
            .latency_ms = self.latency_ms,
            .verified_at = self.verified_at,
            .last_checked_at = self.last_checked_at,
            .failure_count = self.failure_count,
            .outbound_json = outbound_json,
            .account_email = account_email,
            .account_password = account_password,
            .totp_secret = totp_secret,
        };
    }
};

pub const AccountBinding = struct {
    account_key: []u8,
    profile_id: []u8,
    pinned_egress_ip: []u8,
    bound_at: i64 = 0,
    failover_count: u32 = 0,
    previous_profile_ids: std.ArrayList([]u8) = .empty,

    pub fn deinit(self: *AccountBinding, allocator: std.mem.Allocator) void {
        allocator.free(self.account_key);
        allocator.free(self.profile_id);
        allocator.free(self.pinned_egress_ip);
        for (self.previous_profile_ids.items) |prev| allocator.free(prev);
        self.previous_profile_ids.deinit(allocator);
        self.* = undefined;
    }

    pub fn hasPreviousProfile(self: *const AccountBinding, profile_id: []const u8) bool {
        for (self.previous_profile_ids.items) |prev| {
            if (std.mem.eql(u8, prev, profile_id)) return true;
        }
        return false;
    }
};

pub const SourceInfo = struct {
    client: []u8,
    last_synced_at: i64 = 0,

    pub fn deinit(self: *SourceInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.client);
        self.* = undefined;
    }
};

pub const VpnStore = struct {
    schema_version: u32 = current_schema_version,
    enabled: bool = true,
    strict: bool = true,
    auto_failover: bool = true,
    gateway_port: u16 = default_gateway_port,
    base_port: u16 = default_base_port,
    source: ?SourceInfo = null,
    profiles: std.ArrayList(VpnProfile) = .empty,
    bindings: std.ArrayList(AccountBinding) = .empty,

    pub fn initEmpty() VpnStore {
        return .{};
    }

    pub fn deinit(self: *VpnStore, allocator: std.mem.Allocator) void {
        if (self.source) |*src| src.deinit(allocator);
        for (self.profiles.items) |*p| p.deinit(allocator);
        self.profiles.deinit(allocator);
        for (self.bindings.items) |*b| b.deinit(allocator);
        self.bindings.deinit(allocator);
        self.* = undefined;
    }

    pub fn findProfileIndexById(self: *const VpnStore, profile_id: []const u8) ?usize {
        for (self.profiles.items, 0..) |*p, idx| {
            if (std.mem.eql(u8, p.id, profile_id)) return idx;
        }
        return null;
    }

    pub fn findProfileById(self: *VpnStore, profile_id: []const u8) ?*VpnProfile {
        const idx = self.findProfileIndexById(profile_id) orelse return null;
        return &self.profiles.items[idx];
    }

    pub fn findProfileByIdConst(self: *const VpnStore, profile_id: []const u8) ?*const VpnProfile {
        const idx = self.findProfileIndexById(profile_id) orelse return null;
        return &self.profiles.items[idx];
    }

    pub fn findProfileIndexByEgressIp(self: *const VpnStore, egress_ip: []const u8) ?usize {
        for (self.profiles.items, 0..) |*p, idx| {
            if (std.mem.eql(u8, p.pinned_egress_ip, egress_ip)) return idx;
        }
        return null;
    }

    pub fn findProfileIndexByEmail(self: *const VpnStore, email: []const u8) ?usize {
        for (self.profiles.items, 0..) |*p, idx| {
            if (p.account_email) |pe| {
                if (std.ascii.eqlIgnoreCase(pe, email)) return idx;
            }
        }
        return null;
    }

    pub fn findProfileByEmail(self: *VpnStore, email: []const u8) ?*VpnProfile {
        const idx = self.findProfileIndexByEmail(email) orelse return null;
        return &self.profiles.items[idx];
    }

    pub fn findProfileByEmailConst(self: *const VpnStore, email: []const u8) ?*const VpnProfile {
        const idx = self.findProfileIndexByEmail(email) orelse return null;
        return &self.profiles.items[idx];
    }

    pub fn setProfileCredentials(
        self: *VpnStore,
        allocator: std.mem.Allocator,
        profile_id: []const u8,
        email: ?[]const u8,
        password: ?[]const u8,
        totp_secret: ?[]const u8,
    ) !void {
        const prof = self.findProfileById(profile_id) orelse return error.VpnProfileNotFound;
        if (email) |val| {
            const duped = if (val.len > 0) try allocator.dupe(u8, val) else null;
            if (prof.account_email) |old| allocator.free(old);
            prof.account_email = duped;
        }
        if (password) |val| {
            const duped = if (val.len > 0) try allocator.dupe(u8, val) else null;
            if (prof.account_password) |old| {
                @memset(old, 0);
                allocator.free(old);
            }
            prof.account_password = duped;
        }
        if (totp_secret) |val| {
            const duped = if (val.len > 0) try allocator.dupe(u8, val) else null;
            if (prof.totp_secret) |old| {
                @memset(old, 0);
                allocator.free(old);
            }
            prof.totp_secret = duped;
        }
    }

    /// Move saved login credentials from an old (dead/drifted) profile to a new failover profile.
    pub fn transferProfileCredentials(
        self: *VpnStore,
        allocator: std.mem.Allocator,
        from_profile_id: []const u8,
        to_profile_id: []const u8,
    ) !void {
        if (std.mem.eql(u8, from_profile_id, to_profile_id)) return;
        const from_idx = self.findProfileIndexById(from_profile_id) orelse return;
        const to_idx = self.findProfileIndexById(to_profile_id) orelse return;
        const src = &self.profiles.items[from_idx];
        const dst = &self.profiles.items[to_idx];

        if (src.account_email) |v| {
            const duped = try allocator.dupe(u8, v);
            if (dst.account_email) |old| allocator.free(old);
            dst.account_email = duped;
            allocator.free(v);
            src.account_email = null;
        }
        if (src.account_password) |v| {
            const duped = try allocator.dupe(u8, v);
            if (dst.account_password) |old| {
                @memset(old, 0);
                allocator.free(old);
            }
            dst.account_password = duped;
            @memset(v, 0);
            allocator.free(v);
            src.account_password = null;
        }
        if (src.totp_secret) |v| {
            const duped = try allocator.dupe(u8, v);
            if (dst.totp_secret) |old| {
                @memset(old, 0);
                allocator.free(old);
            }
            dst.totp_secret = duped;
            @memset(v, 0);
            allocator.free(v);
            src.totp_secret = null;
        }
    }

    pub fn findBindingIndexByAccountKey(self: *const VpnStore, account_key: []const u8) ?usize {
        for (self.bindings.items, 0..) |*b, idx| {
            if (std.mem.eql(u8, b.account_key, account_key)) return idx;
        }
        return null;
    }

    pub fn findBindingByAccountKey(self: *VpnStore, account_key: []const u8) ?*AccountBinding {
        const idx = self.findBindingIndexByAccountKey(account_key) orelse return null;
        return &self.bindings.items[idx];
    }

    pub fn findBindingByAccountKeyConst(self: *const VpnStore, account_key: []const u8) ?*const AccountBinding {
        const idx = self.findBindingIndexByAccountKey(account_key) orelse return null;
        return &self.bindings.items[idx];
    }

    /// Returns true if `profile_id` is currently bound OR was historically bound
    /// to any account other than `account_key` (prevents cross-account IP contamination).
    pub fn isProfileBoundToOther(self: *const VpnStore, profile_id: []const u8, account_key: ?[]const u8) bool {
        for (self.bindings.items) |*b| {
            if (account_key) |key| {
                if (std.mem.eql(u8, b.account_key, key)) continue;
            }
            if (std.mem.eql(u8, b.profile_id, profile_id)) return true;
            if (b.hasPreviousProfile(profile_id)) return true;
        }
        return false;
    }

    pub fn isEgressIpBoundToOther(self: *const VpnStore, egress_ip: []const u8, account_key: ?[]const u8) bool {
        for (self.bindings.items) |*b| {
            if (account_key) |key| {
                if (std.mem.eql(u8, b.account_key, key)) continue;
            }
            if (std.mem.eql(u8, b.pinned_egress_ip, egress_ip)) return true;
            for (b.previous_profile_ids.items) |prev_id| {
                if (self.findProfileByIdConst(prev_id)) |prev_prof| {
                    if (std.mem.eql(u8, prev_prof.pinned_egress_ip, egress_ip)) return true;
                }
            }
        }
        return false;
    }

    pub fn isPortUsed(self: *const VpnStore, port: u16) bool {
        if (port == self.gateway_port) return true;
        for (self.profiles.items) |*p| {
            if (p.local_http_port == port or p.local_socks_port == port) return true;
        }
        return false;
    }

    fn isLoopbackPortFree(port: u16) bool {
        const addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
        var server = addr.listen(app_runtime.io(), .{ .reuse_address = true }) catch return false;
        server.deinit(app_runtime.io());
        return true;
    }

    pub fn allocatePortPair(self: *const VpnStore) !struct { http: u16, socks: u16 } {
        var port: u32 = self.base_port;
        while (port + 1 <= 65000) : (port += 2) {
            const p_http: u16 = @intCast(port);
            const p_socks: u16 = @intCast(port + 1);
            if (!self.isPortUsed(p_http) and !self.isPortUsed(p_socks) and
                isLoopbackPortFree(p_http) and isLoopbackPortFree(p_socks))
            {
                return .{ .http = p_http, .socks = p_socks };
            }
        }
        return error.VpnPortExhausted;
    }

    /// Upsert a verified profile while preserving static-IP immutability:
    /// - If an existing profile already drifted IP (`.ip_changed`), keep it permanently quarantined!
    /// - If an existing profile now reports a different IP, quarantine it as `.ip_changed`.
    pub fn upsertVerifiedProfile(
        self: *VpnStore,
        allocator: std.mem.Allocator,
        profile: VpnProfile,
    ) !enum { inserted, updated, ip_drift_detected, duplicate_ip_skipped } {
        var owned = profile;
        errdefer owned.deinit(allocator);

        if (self.findProfileIndexById(owned.id)) |idx| {
            const existing = &self.profiles.items[idx];
            if (existing.status == .ip_changed or !std.mem.eql(u8, existing.pinned_egress_ip, owned.pinned_egress_ip)) {
                existing.status = .ip_changed;
                existing.last_checked_at = owned.last_checked_at;
                existing.failure_count += 1;
                owned.deinit(allocator);
                return .ip_drift_detected;
            }
            // Preserve allocated local ports AND saved account credentials so running tunnels & creds stay intact.
            const http_port = existing.local_http_port;
            const socks_port = existing.local_socks_port;
            const saved_email = existing.account_email;
            const saved_password = existing.account_password;
            const saved_totp = existing.totp_secret;
            existing.account_email = null;
            existing.account_password = null;
            existing.totp_secret = null;
            existing.deinit(allocator);
            owned.local_http_port = http_port;
            owned.local_socks_port = socks_port;
            if (owned.account_email == null) owned.account_email = saved_email else if (saved_email) |v| allocator.free(v);
            if (owned.account_password == null) owned.account_password = saved_password else if (saved_password) |v| {
                @memset(v, 0);
                allocator.free(v);
            }
            if (owned.totp_secret == null) owned.totp_secret = saved_totp else if (saved_totp) |v| {
                @memset(v, 0);
                allocator.free(v);
            }
            self.profiles.items[idx] = owned;
            return .updated;
        }

        // Enforce distinct static egress IP across the pool.
        if (self.findProfileIndexByEgressIp(owned.pinned_egress_ip) != null) {
            owned.deinit(allocator);
            return .duplicate_ip_skipped;
        }

        if (owned.local_http_port == 0 or owned.local_socks_port == 0 or
            self.isPortUsed(owned.local_http_port) or self.isPortUsed(owned.local_socks_port))
        {
            const ports = try self.allocatePortPair();
            owned.local_http_port = ports.http;
            owned.local_socks_port = ports.socks;
        }

        try self.profiles.append(allocator, owned);
        return .inserted;
    }

    /// Bind an account exclusively to one healthy profile with a unique pinned IP.
    pub fn bindAccount(
        self: *VpnStore,
        allocator: std.mem.Allocator,
        account_key: []const u8,
        profile_id: []const u8,
        now_sec: i64,
    ) !void {
        const profile = self.findProfileByIdConst(profile_id) orelse return error.VpnProfileNotFound;
        if (profile.status != .healthy) return error.VpnProfileUnhealthy;
        if (self.isProfileBoundToOther(profile_id, account_key)) return error.VpnProfileAlreadyBound;
        if (self.isEgressIpBoundToOther(profile.pinned_egress_ip, account_key)) return error.VpnIpAlreadyBound;

        if (self.findBindingByAccountKey(account_key)) |binding| {
            if (std.mem.eql(u8, binding.profile_id, profile_id)) {
                return;
            }
            const old_id = binding.profile_id;
            const new_id = try allocator.dupe(u8, profile_id);
            errdefer allocator.free(new_id);
            const new_ip = try allocator.dupe(u8, profile.pinned_egress_ip);
            errdefer allocator.free(new_ip);
            if (!binding.hasPreviousProfile(old_id)) {
                try binding.previous_profile_ids.append(allocator, old_id);
            } else {
                allocator.free(old_id);
            }
            allocator.free(binding.pinned_egress_ip);
            binding.profile_id = new_id;
            binding.pinned_egress_ip = new_ip;
            binding.bound_at = now_sec;
            return;
        }

        const key_copy = try allocator.dupe(u8, account_key);
        errdefer allocator.free(key_copy);
        const id_copy = try allocator.dupe(u8, profile_id);
        errdefer allocator.free(id_copy);
        const ip_copy = try allocator.dupe(u8, profile.pinned_egress_ip);
        errdefer allocator.free(ip_copy);
        try self.bindings.append(allocator, .{
            .account_key = key_copy,
            .profile_id = id_copy,
            .pinned_egress_ip = ip_copy,
            .bound_at = now_sec,
            .failover_count = 0,
            .previous_profile_ids = .empty,
        });
    }

    pub fn recordFailover(
        self: *VpnStore,
        allocator: std.mem.Allocator,
        account_key: []const u8,
        new_profile_id: []const u8,
        now_sec: i64,
    ) !void {
        try self.bindAccount(allocator, account_key, new_profile_id, now_sec);
        if (self.findBindingByAccountKey(account_key)) |binding| {
            binding.failover_count += 1;
        }
    }

    /// Pick the best unbound healthy profile whose pinned IP is not bound (currently or historically)
    /// to any other account. Prefers lowest latency and avoids profiles previously failed for this account.
    pub fn findBestAvailableProfileIndex(
        self: *const VpnStore,
        account_key: ?[]const u8,
        exclude_profile_id: ?[]const u8,
    ) ?usize {
        return self.findBestAvailableProfileIndexExcludingSet(account_key, exclude_profile_id, null);
    }

    pub fn findBestAvailableProfileIndexExcludingSet(
        self: *const VpnStore,
        account_key: ?[]const u8,
        exclude_profile_id: ?[]const u8,
        reserved_profile_ids: ?[]const []const u8,
    ) ?usize {
        const existing_binding = if (account_key) |key| self.findBindingByAccountKeyConst(key) else null;

        var best_idx: ?usize = null;
        var best_latency: u64 = std.math.maxInt(u64);
        var best_was_prev = true;

        for (self.profiles.items, 0..) |*p, idx| {
            if (p.status != .healthy) continue;
            if (exclude_profile_id) |excl| {
                if (std.mem.eql(u8, p.id, excl)) continue;
            }
            if (reserved_profile_ids) |reserved| {
                var is_res = false;
                for (reserved) |rid| {
                    if (std.mem.eql(u8, p.id, rid)) {
                        is_res = true;
                        break;
                    }
                }
                if (is_res) continue;
            }
            if (self.isProfileBoundToOther(p.id, account_key)) continue;
            if (self.isEgressIpBoundToOther(p.pinned_egress_ip, account_key)) continue;
            // Skip profiles already assigned to a pre-configured account email (unless no account_key conflict exists for that exact profile).
            if (p.account_email != null and (existing_binding == null or !std.mem.eql(u8, existing_binding.?.profile_id, p.id))) continue;

            const was_prev = if (existing_binding) |b| b.hasPreviousProfile(p.id) else false;
            const latency = p.latency_ms orelse (std.math.maxInt(u64) - 1);

            if (best_idx == null or
                (!was_prev and best_was_prev) or
                (was_prev == best_was_prev and latency < best_latency))
            {
                best_idx = idx;
                best_latency = latency;
                best_was_prev = was_prev;
            }
        }
        return best_idx;
    }

    pub fn setSource(self: *VpnStore, allocator: std.mem.Allocator, client: []const u8, synced_at: i64) !void {
        const client_copy = try allocator.dupe(u8, client);
        if (self.source) |*old| old.deinit(allocator);
        self.source = .{
            .client = client_copy,
            .last_synced_at = synced_at,
        };
    }

    pub fn reserveCount(self: *const VpnStore) usize {
        var count: usize = 0;
        for (self.profiles.items) |*p| {
            if (p.status != .healthy) continue;
            if (p.account_email == null and !self.isProfileBoundToOther(p.id, null) and !self.isEgressIpBoundToOther(p.pinned_egress_ip, null)) {
                count += 1;
            }
        }
        return count;
    }
};

pub fn runtimeDirAlloc(allocator: std.mem.Allocator, codex_home: []const u8) ![]u8 {
    return std.Io.Dir.path.join(allocator, &.{ codex_home, runtime_dir_name });
}

fn pointerFilePathAlloc(allocator: std.mem.Allocator, codex_home: []const u8) ![]u8 {
    return std.Io.Dir.path.join(allocator, &.{ codex_home, config_pointer_filename });
}

fn pathExists(path: []const u8) bool {
    std.Io.Dir.cwd().access(app_runtime.io(), path, .{}) catch return false;
    return true;
}

/// Only treat CWD as the codex-auth checkout if `build.zig.zon` explicitly identifies `.codex_auth`,
/// preventing accidental writes of `vpn-configs.local.json` into unrelated Zig projects.
fn cwdLooksLikeCodexAuthRepo() bool {
    if (!pathExists("build.zig") or !pathExists(".gitignore") or !pathExists("build.zig.zon")) return false;
    var file = std.Io.Dir.cwd().openFile(app_runtime.io(), "build.zig.zon", .{}) catch return false;
    defer file.close(app_runtime.io());
    const data = registry.readFileAlloc(file, app_runtime.scratchAllocator(), 32 * 1024) catch return false;
    defer app_runtime.scratchAllocator().free(data);
    return std.mem.find(u8, data, ".codex_auth") != null;
}

pub fn isValidProfileId(id: []const u8) bool {
    if (id.len == 0 or id.len > 64) return false;
    if (std.mem.eql(u8, id, ".") or std.mem.eql(u8, id, "..")) return false;
    if (std.mem.find(u8, id, "..") != null) return false;
    for (id) |c| {
        const ok = (c >= 'a' and c <= 'z') or
            (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or
            c == '-' or c == '_' or c == '.';
        if (!ok) return false;
    }
    return true;
}

fn isDefaultCodexHome(allocator: std.mem.Allocator, codex_home: []const u8) bool {
    const user_home = registry.resolveUserHome(allocator) catch return false;
    defer allocator.free(user_home);
    const default_home = std.Io.Dir.path.join(allocator, &.{ user_home, ".codex" }) catch return false;
    defer allocator.free(default_home);
    if (!std.mem.eql(u8, codex_home, default_home)) return false;
    if (registry.getNonEmptyEnvVarOwned(allocator, "CODEX_HOME") catch null) |env_home| {
        defer allocator.free(env_home);
        return std.mem.eql(u8, env_home, default_home);
    }
    return true;
}

pub fn resolveStorePathAlloc(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    explicit_path: ?[]const u8,
    for_write: bool,
) ![]u8 {
    if (explicit_path) |path| {
        if (path.len > 0) return try allocator.dupe(u8, path);
    }

    if (try registry.getNonEmptyEnvVarOwned(allocator, config_path_env)) |env_path| {
        return env_path;
    }

    const pointer_path = try pointerFilePathAlloc(allocator, codex_home);
    defer allocator.free(pointer_path);
    if (readTrimmedSmallFileAlloc(allocator, pointer_path)) |pointed| {
        return pointed;
    }

    // Only default to repo-local `./vpn-configs.local.json` when explicitly initializing/writing
    // a new VPN store for the default `~/.codex` home (never overwrite the shared repo file when
    // `CODEX_HOME` points to a separate/isolated directory).
    if (for_write and isDefaultCodexHome(allocator, codex_home) and cwdLooksLikeCodexAuthRepo()) {
        if (app_runtime.realPathFileAlloc(allocator, std.Io.Dir.cwd(), ".")) |cwd_real| {
            defer allocator.free(cwd_real);
            return try std.Io.Dir.path.join(allocator, &.{ cwd_real, default_config_filename });
        } else |_| {}
    }

    return std.Io.Dir.path.join(allocator, &.{ codex_home, default_config_filename });
}

fn hasExplicitStoreConfiguration(allocator: std.mem.Allocator, codex_home: []const u8) bool {
    if (registry.getNonEmptyEnvVarOwned(allocator, config_path_env) catch null) |env_path| {
        allocator.free(env_path);
        return true;
    }
    const pointer_path = pointerFilePathAlloc(allocator, codex_home) catch return false;
    defer allocator.free(pointer_path);
    if (readTrimmedSmallFileAlloc(allocator, pointer_path)) |pointed| {
        allocator.free(pointed);
        return true;
    }
    return false;
}

pub fn persistStorePathPointer(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    store_path: []const u8,
) !void {
    if (try registry.getNonEmptyEnvVarOwned(allocator, config_path_env)) |env_path| {
        allocator.free(env_path);
        return;
    }
    try registry.ensurePrivateDir(codex_home);
    const pointer_path = try pointerFilePathAlloc(allocator, codex_home);
    defer allocator.free(pointer_path);

    const abs_path = app_runtime.realPathFileAlloc(allocator, std.Io.Dir.cwd(), store_path) catch
        try allocator.dupe(u8, store_path);
    defer allocator.free(abs_path);

    const payload = try allocator.print("{s}\n", .{abs_path});
    defer allocator.free(payload);
    try writePrivateAtomicFile(allocator, pointer_path, payload);
}

fn readTrimmedSmallFileAlloc(allocator: std.mem.Allocator, path: []const u8) ?[]u8 {
    var file = std.Io.Dir.cwd().openFile(app_runtime.io(), path, .{}) catch return null;
    defer file.close(app_runtime.io());
    const raw = registry.readFileAlloc(file, allocator, 16 * 1024) catch return null;
    defer allocator.free(raw);
    const trimmed = std.mem.trim(u8, raw, &std.ascii.whitespace);
    if (trimmed.len == 0) return null;
    return allocator.dupe(u8, trimmed) catch null;
}

pub fn loadStoreIfExists(allocator: std.mem.Allocator, store_path: []const u8) !?VpnStore {
    var file = std.Io.Dir.cwd().openFile(app_runtime.io(), store_path, .{}) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer file.close(app_runtime.io());

    const data = try registry.readFileAlloc(file, allocator, 16 * 1024 * 1024);
    defer allocator.free(data);

    return try parseStoreJson(allocator, data);
}

/// Loads the VPN store for `codex_home`.
/// Returns `null` ONLY when VPN isolation has not been configured.
/// Fails closed with `error.VpnConfigMissing` if `CODEX_AUTH_VPN_CONFIG` or
/// `<codex_home>/vpn-config-path` points to a missing file.
pub fn loadStoreForCodexHome(allocator: std.mem.Allocator, codex_home: []const u8) !?struct {
    path: []u8,
    store: VpnStore,
} {
    const explicit = hasExplicitStoreConfiguration(allocator, codex_home);
    const path = try resolveStorePathAlloc(allocator, codex_home, null, false);
    errdefer allocator.free(path);
    const maybe_store = try loadStoreIfExists(allocator, path);
    if (maybe_store) |store| {
        return .{ .path = path, .store = store };
    }
    if (explicit) return error.VpnConfigMissing;
    allocator.free(path);
    return null;
}

fn clampedU32(val: i64) u32 {
    if (val <= 0) return 0;
    if (val > std.math.maxInt(u32)) return std.math.maxInt(u32);
    return @intCast(val);
}

pub fn parseStoreJson(allocator: std.mem.Allocator, data: []const u8) !VpnStore {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, data, .{});
    defer parsed.deinit();

    const root = switch (parsed.value) {
        .object => |obj| obj,
        else => return error.InvalidVpnStore,
    };

    var store = VpnStore.initEmpty();
    errdefer store.deinit(allocator);

    if (root.get("schema_version")) |v| {
        if (v == .integer and v.integer > 0 and v.integer <= std.math.maxInt(u32)) {
            store.schema_version = @intCast(v.integer);
        }
    }
    if (root.get("enabled")) |v| {
        if (v == .bool) store.enabled = v.bool;
    }
    if (root.get("strict")) |v| {
        if (v == .bool) store.strict = v.bool;
    }
    if (root.get("auto_failover")) |v| {
        if (v == .bool) store.auto_failover = v.bool;
    }
    if (root.get("gateway_port")) |v| {
        if (v == .integer and v.integer > 0 and v.integer <= 65535) store.gateway_port = @intCast(v.integer);
    }
    if (root.get("base_port")) |v| {
        if (v == .integer and v.integer > 0 and v.integer <= 65535) store.base_port = @intCast(v.integer);
    }

    if (root.get("source")) |src_val| {
        if (src_val == .object) {
            const client = jsonString(src_val.object, "client") orelse "unknown";
            const synced = jsonInt(src_val.object, "last_synced_at") orelse 0;
            try store.setSource(allocator, client, synced);
        }
    }

    if (root.get("profiles")) |profiles_val| {
        if (profiles_val == .array) {
            for (profiles_val.array.items) |item| {
                if (item != .object) continue;
                const obj = item.object;
                const id_s = jsonString(obj, "id") orelse continue;
                if (!isValidProfileId(id_s)) return error.InvalidVpnStoreJson;
                const ip_s = jsonString(obj, "pinned_egress_ip") orelse continue;
                const outbound_s = jsonString(obj, "outbound_json") orelse continue;
                const server_port_i = jsonInt(obj, "server_port") orelse 0;
                const http_port_i = jsonInt(obj, "local_http_port") orelse 0;
                const socks_port_i = jsonInt(obj, "local_socks_port") orelse 0;

                const id = try allocator.dupe(u8, id_s);
                errdefer allocator.free(id);
                const remark = try allocator.dupe(u8, jsonString(obj, "remark") orelse "");
                errdefer allocator.free(remark);
                const protocol = try allocator.dupe(u8, jsonString(obj, "protocol") orelse "vless");
                errdefer allocator.free(protocol);
                const server_host = try allocator.dupe(u8, jsonString(obj, "server_host") orelse "");
                errdefer allocator.free(server_host);
                const pinned_ip = try allocator.dupe(u8, ip_s);
                errdefer allocator.free(pinned_ip);
                const country = try allocator.dupe(u8, jsonString(obj, "country") orelse "");
                errdefer allocator.free(country);
                const outbound_json = try allocator.dupe(u8, outbound_s);
                errdefer allocator.free(outbound_json);
                const account_email = if (jsonString(obj, "account_email")) |s| (if (s.len > 0) try allocator.dupe(u8, s) else null) else null;
                errdefer if (account_email) |v| allocator.free(v);
                const account_password = if (jsonString(obj, "account_password")) |s| (if (s.len > 0) try allocator.dupe(u8, s) else null) else null;
                errdefer if (account_password) |v| {
                    std.crypto.secureZero(u8, v);
                    allocator.free(v);
                };
                const totp_secret = if (jsonString(obj, "totp_secret")) |s| (if (s.len > 0) try allocator.dupe(u8, s) else null) else null;
                errdefer if (totp_secret) |v| {
                    std.crypto.secureZero(u8, v);
                    allocator.free(v);
                };

                try store.profiles.append(allocator, .{
                    .id = id,
                    .remark = remark,
                    .protocol = protocol,
                    .server_host = server_host,
                    .server_port = if (server_port_i > 0 and server_port_i <= 65535) @intCast(server_port_i) else 443,
                    .pinned_egress_ip = pinned_ip,
                    .country = country,
                    .local_http_port = if (http_port_i > 0 and http_port_i <= 65535) @intCast(http_port_i) else 0,
                    .local_socks_port = if (socks_port_i > 0 and socks_port_i <= 65535) @intCast(socks_port_i) else 0,
                    .status = ProfileStatus.parse(jsonString(obj, "status") orelse "healthy"),
                    .latency_ms = if (jsonInt(obj, "latency_ms")) |ms| (if (ms >= 0) @as(u64, @intCast(ms)) else null) else null,
                    .verified_at = jsonInt(obj, "verified_at") orelse 0,
                    .last_checked_at = jsonInt(obj, "last_checked_at") orelse 0,
                    .failure_count = if (jsonInt(obj, "failure_count")) |fc| clampedU32(fc) else 0,
                    .outbound_json = outbound_json,
                    .account_email = account_email,
                    .account_password = account_password,
                    .totp_secret = totp_secret,
                });
            }
        }
    }

    if (root.get("bindings")) |bindings_val| {
        if (bindings_val == .array) {
            for (bindings_val.array.items) |item| {
                if (item != .object) continue;
                const obj = item.object;
                const key_s = jsonString(obj, "account_key") orelse continue;
                const prof_s = jsonString(obj, "profile_id") orelse continue;
                const ip_s = jsonString(obj, "pinned_egress_ip") orelse continue;

                const account_key = try allocator.dupe(u8, key_s);
                errdefer allocator.free(account_key);
                const profile_id = try allocator.dupe(u8, prof_s);
                errdefer allocator.free(profile_id);
                const pinned_egress_ip = try allocator.dupe(u8, ip_s);
                errdefer allocator.free(pinned_egress_ip);

                var prevs: std.ArrayList([]u8) = .empty;
                errdefer {
                    for (prevs.items) |p| allocator.free(p);
                    prevs.deinit(allocator);
                }
                if (obj.get("previous_profile_ids")) |prev_val| {
                    if (prev_val == .array) {
                        for (prev_val.array.items) |pv| {
                            if (pv == .string and pv.string.len > 0) {
                                try prevs.append(allocator, try allocator.dupe(u8, pv.string));
                            }
                        }
                    }
                }

                try store.bindings.append(allocator, .{
                    .account_key = account_key,
                    .profile_id = profile_id,
                    .pinned_egress_ip = pinned_egress_ip,
                    .bound_at = jsonInt(obj, "bound_at") orelse 0,
                    .failover_count = if (jsonInt(obj, "failover_count")) |fc| clampedU32(fc) else 0,
                    .previous_profile_ids = prevs,
                });
            }
        }
    }

    return store;
}

pub fn serializeStoreJsonAlloc(allocator: std.mem.Allocator, store: *const VpnStore) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();

    var jw: std.json.Stringify = .{
        .writer = &out.writer,
        .options = .{ .whitespace = .indent_2 },
    };

    try jw.beginObject();
    try jw.objectField("schema_version");
    try jw.write(store.schema_version);
    try jw.objectField("enabled");
    try jw.write(store.enabled);
    try jw.objectField("strict");
    try jw.write(store.strict);
    try jw.objectField("auto_failover");
    try jw.write(store.auto_failover);
    try jw.objectField("gateway_port");
    try jw.write(store.gateway_port);
    try jw.objectField("base_port");
    try jw.write(store.base_port);

    if (store.source) |src| {
        try jw.objectField("source");
        try jw.beginObject();
        try jw.objectField("client");
        try jw.write(src.client);
        try jw.objectField("last_synced_at");
        try jw.write(src.last_synced_at);
        try jw.endObject();
    }

    try jw.objectField("profiles");
    try jw.beginArray();
    for (store.profiles.items) |*p| {
        try jw.beginObject();
        try jw.objectField("id");
        try jw.write(p.id);
        try jw.objectField("remark");
        try jw.write(p.remark);
        try jw.objectField("protocol");
        try jw.write(p.protocol);
        try jw.objectField("server_host");
        try jw.write(p.server_host);
        try jw.objectField("server_port");
        try jw.write(p.server_port);
        try jw.objectField("pinned_egress_ip");
        try jw.write(p.pinned_egress_ip);
        try jw.objectField("country");
        try jw.write(p.country);
        try jw.objectField("local_http_port");
        try jw.write(p.local_http_port);
        try jw.objectField("local_socks_port");
        try jw.write(p.local_socks_port);
        try jw.objectField("status");
        try jw.write(p.status.label());
        try jw.objectField("latency_ms");
        try jw.write(p.latency_ms);
        try jw.objectField("verified_at");
        try jw.write(p.verified_at);
        try jw.objectField("last_checked_at");
        try jw.write(p.last_checked_at);
        try jw.objectField("failure_count");
        try jw.write(p.failure_count);
        try jw.objectField("outbound_json");
        try jw.write(p.outbound_json);
        if (p.account_email) |v| {
            try jw.objectField("account_email");
            try jw.write(v);
        }
        if (p.account_password) |v| {
            try jw.objectField("account_password");
            try jw.write(v);
        }
        if (p.totp_secret) |v| {
            try jw.objectField("totp_secret");
            try jw.write(v);
        }
        try jw.endObject();
    }
    try jw.endArray();

    try jw.objectField("bindings");
    try jw.beginArray();
    for (store.bindings.items) |*b| {
        try jw.beginObject();
        try jw.objectField("account_key");
        try jw.write(b.account_key);
        try jw.objectField("profile_id");
        try jw.write(b.profile_id);
        try jw.objectField("pinned_egress_ip");
        try jw.write(b.pinned_egress_ip);
        try jw.objectField("bound_at");
        try jw.write(b.bound_at);
        try jw.objectField("failover_count");
        try jw.write(b.failover_count);
        try jw.objectField("previous_profile_ids");
        try jw.beginArray();
        for (b.previous_profile_ids.items) |prev| {
            try jw.write(prev);
        }
        try jw.endArray();
        try jw.endObject();
    }
    try jw.endArray();

    try jw.endObject();
    try out.writer.writeAll("\n");
    return try out.toOwnedSlice();
}

pub fn saveStore(allocator: std.mem.Allocator, store_path: []const u8, store: *const VpnStore) !void {
    if (std.Io.Dir.path.dirname(store_path)) |dir| {
        try std.Io.Dir.cwd().createDirPath(app_runtime.io(), dir);
    }
    const encoded = try serializeStoreJsonAlloc(allocator, store);
    defer {
        std.crypto.secureZero(u8, encoded);
        allocator.free(encoded);
    }
    try writePrivateAtomicFile(allocator, store_path, encoded);
}

pub fn writePrivateAtomicFile(allocator: std.mem.Allocator, path: []const u8, data: []const u8) !void {
    if (std.Io.Dir.path.dirname(path)) |dir| {
        try std.Io.Dir.cwd().createDirPath(app_runtime.io(), dir);
    }
    if (builtin.target.os.tag != .windows) {
        var buf: [4096]u8 = undefined;
        var atomic_file = try std.Io.Dir.cwd().createFileAtomic(app_runtime.io(), path, .{
            .replace = true,
            .permissions = registry.private_file_permissions,
        });
        defer atomic_file.deinit(app_runtime.io());
        var writer = atomic_file.file.writer(app_runtime.io(), &buf);
        try writer.interface.writeAll(data);
        try writer.interface.flush();
        try atomic_file.replace(app_runtime.io());
        registry.hardenSensitiveFile(path) catch {};
        return;
    }

    const tmp_path = try allocator.print("{s}.tmp.{d}", .{
        path,
        @as(i128, std.Io.Timestamp.now(app_runtime.io(), .real).toNanoseconds()),
    });
    defer allocator.free(tmp_path);
    {
        var file = try std.Io.Dir.cwd().createFile(app_runtime.io(), tmp_path, .{ .truncate = true });
        defer file.close(app_runtime.io());
        try file.writeStreamingAll(app_runtime.io(), data);
    }
    try std.Io.Dir.cwd().rename(tmp_path, std.Io.Dir.cwd(), path, app_runtime.io());
}

fn jsonString(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const val = obj.get(key) orelse return null;
    return switch (val) {
        .string => |s| s,
        else => null,
    };
}

fn jsonInt(obj: std.json.ObjectMap, key: []const u8) ?i64 {
    const val = obj.get(key) orelse return null;
    return switch (val) {
        .integer => |i| i,
        else => null,
    };
}

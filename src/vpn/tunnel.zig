const std = @import("std");
const builtin = @import("builtin");
const app_runtime = @import("../core/runtime.zig");
const http_child = @import("../api/http_child.zig");
const registry = @import("../registry/root.zig");
const store_mod = @import("store.zig");
const probe_mod = @import("probe.zig");
const pull_mod = @import("pull.zig");

pub const health_cache_ttl_secs: i64 = 60;

pub fn profileConfigPathAlloc(allocator: std.mem.Allocator, codex_home: []const u8, profile_id: []const u8) ![]u8 {
    if (!store_mod.isValidProfileId(profile_id)) return error.InvalidVpnProfileId;
    const runtime_dir = try store_mod.runtimeDirAlloc(allocator, codex_home);
    defer allocator.free(runtime_dir);
    const filename = try allocator.print("xray-{s}.json", .{profile_id});
    defer allocator.free(filename);
    return std.Io.Dir.path.join(allocator, &.{ runtime_dir, filename });
}

pub fn profilePidPathAlloc(allocator: std.mem.Allocator, codex_home: []const u8, profile_id: []const u8) ![]u8 {
    if (!store_mod.isValidProfileId(profile_id)) return error.InvalidVpnProfileId;
    const runtime_dir = try store_mod.runtimeDirAlloc(allocator, codex_home);
    defer allocator.free(runtime_dir);
    const filename = try allocator.print("xray-{s}.pid", .{profile_id});
    defer allocator.free(filename);
    return std.Io.Dir.path.join(allocator, &.{ runtime_dir, filename });
}

pub fn readPidFile(allocator: std.mem.Allocator, path: []const u8) ?i64 {
    var file = std.Io.Dir.cwd().openFile(app_runtime.io(), path, .{}) catch return null;
    defer file.close(app_runtime.io());
    const data = registry.readFileAlloc(file, allocator, 1024) catch return null;
    defer allocator.free(data);
    const trimmed = std.mem.trim(u8, data, &std.ascii.whitespace);
    if (trimmed.len == 0) return null;
    return std.fmt.parseInt(i64, trimmed, 10) catch null;
}

pub fn writePidFile(allocator: std.mem.Allocator, path: []const u8, pid: i64) !void {
    const text = try allocator.print("{d}\n", .{pid});
    defer allocator.free(text);
    try store_mod.writePrivateAtomicFile(allocator, path, text);
}

pub fn isPidAlive(pid: i64) bool {
    if (pid <= 0) return false;
    if (comptime builtin.target.os.tag == .windows) return false;
    const rc = std.c.kill(@intCast(pid), @enumFromInt(0));
    if (rc == 0) return true;
    return std.posix.errno(rc) == .PERM;
}

/// Inspect the OS command line for `pid` to guard against PID reuse before sending signals.
pub fn pidCommandMatches(allocator: std.mem.Allocator, pid: i64, expected_substr: []const u8) bool {
    if (pid <= 0) return false;
    if (comptime builtin.target.os.tag == .windows) return false;

    const pid_str = allocator.print("{d}", .{pid}) catch return false;
    defer allocator.free(pid_str);

    const ps_bin = if (builtin.target.os.tag == .macos) "/bin/ps" else "ps";
    const argv = [_][]const u8{ ps_bin, "-p", pid_str, "-o", "command=" };
    const res = http_child.runChildCaptureWithOutputLimit(allocator, &argv, 2000, null, 8192) catch return false;
    defer res.deinit(allocator);
    if (res.timed_out) return false;
    switch (res.term) {
        .exited => |code| if (code != 0) return false,
        else => return false,
    }
    return std.ascii.findIgnoreCase(res.stdout, expected_substr) != null;
}

pub fn terminatePidMatching(allocator: std.mem.Allocator, pid: i64, expected_substr: []const u8) void {
    if (pid <= 0) return;
    if (comptime builtin.target.os.tag == .windows) return;
    if (!isPidAlive(pid)) return;
    if (!pidCommandMatches(allocator, pid, expected_substr)) return;
    terminatePid(pid);
}

pub fn terminatePid(pid: i64) void {
    if (pid <= 0) return;
    if (comptime builtin.target.os.tag == .windows) return;
    _ = std.c.kill(@intCast(pid), std.c.SIG.TERM);
    var i: usize = 0;
    while (i < 20) : (i += 1) {
        if (!isPidAlive(pid)) return;
        std.Io.sleep(app_runtime.io(), .fromMilliseconds(25), .awake) catch return;
    }
    if (isPidAlive(pid)) {
        _ = std.c.kill(@intCast(pid), std.c.SIG.KILL);
    }
}

pub fn isProfileTunnelRunning(allocator: std.mem.Allocator, codex_home: []const u8, profile: *const store_mod.VpnProfile) bool {
    if (profile.local_http_port == 0) return false;
    if (!probe_mod.isLoopbackPortOpen(profile.local_http_port)) return false;
    const pid_path = profilePidPathAlloc(allocator, codex_home, profile.id) catch return false;
    defer allocator.free(pid_path);
    const pid = readPidFile(allocator, pid_path) orelse return false;
    return isPidAlive(pid);
}

pub fn stopProfileTunnel(allocator: std.mem.Allocator, codex_home: []const u8, profile_id: []const u8) void {
    const pid_path = profilePidPathAlloc(allocator, codex_home, profile_id) catch return;
    defer allocator.free(pid_path);
    if (readPidFile(allocator, pid_path)) |pid| {
        terminatePidMatching(allocator, pid, "xray");
    }
    std.Io.Dir.cwd().deleteFile(app_runtime.io(), pid_path) catch {};
}

pub fn stopAllProfileTunnels(allocator: std.mem.Allocator, codex_home: []const u8, store: *const store_mod.VpnStore) void {
    for (store.profiles.items) |*p| {
        stopProfileTunnel(allocator, codex_home, p.id);
    }
}

/// Ensure a profile's isolated local Xray tunnel is running on 127.0.0.1:<local_http_port>.
/// When `verify_ip` is true (or `force_probe` is true), verifies live connectivity and
/// enforces the static-IP immutability invariant (`live_ip == profile.pinned_egress_ip`).
pub fn ensureProfileTunnel(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    profile: *store_mod.VpnProfile,
    verify_ip: bool,
    force_probe: bool,
) !void {
    if (!store_mod.isValidProfileId(profile.id)) return error.InvalidVpnProfileId;
    if (profile.status == .ip_changed) return error.VpnIpMismatch;
    if (profile.local_http_port == 0) return error.InvalidVpnProfilePort;

    const runtime_dir = try store_mod.runtimeDirAlloc(allocator, codex_home);
    defer allocator.free(runtime_dir);
    try registry.ensurePrivateDir(runtime_dir);

    var just_started = false;
    if (!isProfileTunnelRunning(allocator, codex_home, profile)) {
        stopProfileTunnel(allocator, codex_home, profile.id);

        const xray_bin = try pull_mod.resolveXrayExecutableAlloc(allocator);
        defer allocator.free(xray_bin);

        const cfg_json = try probe_mod.buildHermeticXrayConfigAlloc(
            allocator,
            profile.outbound_json,
            profile.local_http_port,
            if (profile.local_socks_port != 0) profile.local_socks_port else null,
        );
        defer allocator.free(cfg_json);

        const cfg_path = try profileConfigPathAlloc(allocator, codex_home, profile.id);
        defer allocator.free(cfg_path);
        try store_mod.writePrivateAtomicFile(allocator, cfg_path, cfg_json);

        var child = try std.process.spawn(app_runtime.io(), .{
            .argv = &.{ xray_bin, "run", "-c", cfg_path },
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
            .pgid = if (comptime builtin.target.os.tag == .windows) null else 0,
            .create_no_window = true,
        });

        const pid_path = try profilePidPathAlloc(allocator, codex_home, profile.id);
        defer allocator.free(pid_path);
        if (comptime builtin.target.os.tag != .windows) {
            if (child.id) |pid| {
                try writePidFile(allocator, pid_path, @intCast(pid));
            }
        }

        if (!probe_mod.waitForLoopbackPort(profile.local_http_port, 3000)) {
            child.kill(app_runtime.io());
            std.Io.Dir.cwd().deleteFile(app_runtime.io(), pid_path) catch {};
            profile.status = .unhealthy;
            profile.failure_count += 1;
            return error.VpnTunnelUnreachable;
        }
        just_started = true;
    }

    const now_sec = std.Io.Timestamp.now(app_runtime.io(), .real).toSeconds();
    const cache_expired = (now_sec - profile.last_checked_at) >= health_cache_ttl_secs;
    if (!verify_ip or (!force_probe and !just_started and !cache_expired and profile.status == .healthy)) {
        return;
    }

    const proxy_url = try allocator.print("http://127.0.0.1:{d}", .{profile.local_http_port});
    defer allocator.free(proxy_url);

    var res = try probe_mod.probeProxyEndpoint(allocator, proxy_url, "6");
    defer res.deinit(allocator);

    profile.last_checked_at = now_sec;
    if (!res.ok or res.egress_ip == null) {
        stopProfileTunnel(allocator, codex_home, profile.id);
        profile.status = .unhealthy;
        profile.failure_count += 1;
        return error.VpnTunnelUnreachable;
    }

    // Strict static-IP immutability check: reject immediately if exit IP drifted.
    if (!std.mem.eql(u8, res.egress_ip.?, profile.pinned_egress_ip)) {
        stopProfileTunnel(allocator, codex_home, profile.id);
        profile.status = .ip_changed;
        profile.failure_count += 1;
        return error.VpnIpMismatch;
    }

    profile.status = .healthy;
    profile.latency_ms = res.latency_ms;
    profile.failure_count = 0;
}

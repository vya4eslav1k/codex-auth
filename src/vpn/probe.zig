const std = @import("std");
const builtin = @import("builtin");
const app_runtime = @import("../core/runtime.zig");
const http_child = @import("../api/http_child.zig");
const http_executable = @import("../api/http_executable.zig");
const registry = @import("../registry/root.zig");
const store_mod = @import("store.zig");

pub const default_probe_url = "https://chatgpt.com/cdn-cgi/trace";
pub const fallback_ip_probe_url = "https://api.ipify.org";
pub const probe_url_env = "CODEX_AUTH_VPN_PROBE_URL";
pub const probe_timeout_secs: []const u8 = "8";
pub const probe_child_timeout_ms: u64 = 10_000;

pub const ProbeResult = struct {
    ok: bool = false,
    egress_ip: ?[]u8 = null,
    country: ?[]u8 = null,
    latency_ms: u64 = 0,
    error_reason: ?[]u8 = null,

    pub fn deinit(self: *ProbeResult, allocator: std.mem.Allocator) void {
        if (self.egress_ip) |v| allocator.free(v);
        if (self.country) |v| allocator.free(v);
        if (self.error_reason) |v| allocator.free(v);
        self.* = undefined;
    }
};

pub const TraceInfo = struct {
    ip: []u8,
    country: []u8,

    pub fn deinit(self: *TraceInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.ip);
        allocator.free(self.country);
        self.* = undefined;
    }
};

/// Parse Cloudflare/ChatGPT `/cdn-cgi/trace` key=value output or a plain IP body.
pub fn parseTraceOrIpAlloc(allocator: std.mem.Allocator, body: []const u8) !?TraceInfo {
    const trimmed = std.mem.trim(u8, body, &std.ascii.whitespace);
    if (trimmed.len == 0) return null;

    var found_ip: ?[]const u8 = null;
    var found_loc: ?[]const u8 = null;

    var lines = std.mem.splitScalar(u8, trimmed, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (std.mem.startsWith(u8, line, "ip=")) {
            found_ip = std.mem.trim(u8, line[3..], " \t\r");
        } else if (std.mem.startsWith(u8, line, "loc=")) {
            found_loc = std.mem.trim(u8, line[4..], " \t\r");
        }
    }

    const candidate_ip = found_ip orelse blk: {
        // Fallback: single-line plain IP response (e.g. api.ipify.org or mock probe).
        if (std.mem.findScalar(u8, trimmed, '\n') == null) break :blk trimmed;
        break :blk null;
    };
    const ip_str = candidate_ip orelse return null;
    if (!isValidPublicIp(ip_str)) return null;

    const ip_owned = try allocator.dupe(u8, ip_str);
    errdefer allocator.free(ip_owned);
    const loc_owned = try allocator.dupe(u8, found_loc orelse "");
    return .{
        .ip = ip_owned,
        .country = loc_owned,
    };
}

/// Validates IPv4/IPv6 syntax and rejects loopback, RFC1918 private, link-local,
/// and unspecified addresses (allowing explicit test override via CODEX_AUTH_VPN_ALLOW_PRIVATE_IP=1).
pub fn isValidPublicIp(ip_text: []const u8) bool {
    const parsed = std.Io.net.IpAddress.parse(ip_text, 0) catch return false;
    if (app_runtime.envValue("CODEX_AUTH_VPN_ALLOW_PRIVATE_IP")) |val| {
        if (std.mem.eql(u8, val, "1")) return true;
    }
    return switch (parsed) {
        .ip4 => |ip4| blk: {
            const b = ip4.bytes;
            if (b[0] == 0 or b[0] == 10 or b[0] == 127) break :blk false;
            if (b[0] == 169 and b[1] == 254) break :blk false;
            if (b[0] == 172 and (b[1] >= 16 and b[1] <= 31)) break :blk false;
            if (b[0] == 192 and b[1] == 168) break :blk false;
            if (b[0] == 100 and (b[1] >= 64 and b[1] <= 127)) break :blk false;
            break :blk true;
        },
        .ip6 => |ip6| blk: {
            const b = ip6.bytes;
            var all_zero = true;
            for (b) |byte| {
                if (byte != 0) {
                    all_zero = false;
                    break;
                }
            }
            if (all_zero) break :blk false;
            // ::1 loopback
            var is_loopback = true;
            for (b[0..15]) |byte| {
                if (byte != 0) {
                    is_loopback = false;
                    break;
                }
            }
            if (is_loopback and b[15] == 1) break :blk false;
            // ::ffff:0:0/96 IPv4-mapped IPv6 — validate embedded IPv4 address!
            var is_v4_mapped = true;
            for (b[0..10]) |byte| {
                if (byte != 0) {
                    is_v4_mapped = false;
                    break;
                }
            }
            if (is_v4_mapped and b[10] == 0xff and b[11] == 0xff) {
                if (b[12] == 0 or b[12] == 10 or b[12] == 127) break :blk false;
                if (b[12] == 169 and b[13] == 254) break :blk false;
                if (b[12] == 172 and (b[13] >= 16 and b[13] <= 31)) break :blk false;
                if (b[12] == 192 and b[13] == 168) break :blk false;
                if (b[12] == 100 and (b[13] >= 64 and b[13] <= 127)) break :blk false;
                break :blk true;
            }
            // fc00::/7 unique local, fe80::/10 link-local, ff00::/8 multicast
            if ((b[0] & 0xfe) == 0xfc) break :blk false;
            if (b[0] == 0xfe and (b[1] & 0xc0) == 0x80) break :blk false;
            if (b[0] == 0xff) break :blk false;
            break :blk true;
        },
    };
}

/// Build a hermetic single-outbound Xray config JSON:
/// - Listens ONLY on 127.0.0.1 (never 0.0.0.0, never system TUN).
/// - Contains ONLY the single static `proxy` outbound and a `blackhole` fallback.
/// - Never includes a `freedom` (direct) outbound so traffic cannot leak directly.
pub fn buildHermeticXrayConfigAlloc(
    allocator: std.mem.Allocator,
    outbound_json: []const u8,
    http_port: u16,
    socks_port: ?u16,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    const w = &out.writer;

    try w.writeAll("{\n");
    try w.writeAll("  \"log\": { \"loglevel\": \"warning\" },\n");
    try w.writeAll("  \"inbounds\": [\n");
    try w.print(
        "    {{ \"tag\": \"http-in\", \"listen\": \"127.0.0.1\", \"port\": {d}, \"protocol\": \"http\" }}",
        .{http_port},
    );
    if (socks_port) |sp| {
        try w.print(
            ",\n    {{ \"tag\": \"socks-in\", \"listen\": \"127.0.0.1\", \"port\": {d}, \"protocol\": \"socks\", \"settings\": {{ \"udp\": true }} }}",
            .{sp},
        );
    }
    try w.writeAll("\n  ],\n");
    try w.writeAll("  \"outbounds\": [\n    ");
    try w.writeAll(outbound_json);
    try w.writeAll(",\n    { \"tag\": \"block\", \"protocol\": \"blackhole\" }\n");
    try w.writeAll("  ],\n");
    try w.writeAll("  \"routing\": {\n");
    try w.writeAll("    \"domainStrategy\": \"AsIs\",\n");
    try w.writeAll("    \"rules\": [\n");
    try w.writeAll("      { \"type\": \"field\", \"network\": \"tcp,udp\", \"outboundTag\": \"proxy\" }\n");
    try w.writeAll("    ]\n");
    try w.writeAll("  }\n");
    try w.writeAll("}\n");
    return try out.toOwnedSlice();
}

pub fn pickEphemeralLoopbackPort() !u16 {
    const addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
    var server = try addr.listen(app_runtime.io(), .{ .reuse_address = true });
    defer server.deinit(app_runtime.io());
    return server.socket.address.getPort();
}

pub fn isLoopbackPortOpen(port: u16) bool {
    const addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    const stream = addr.connect(app_runtime.io(), .{
        .mode = .stream,
    }) catch return false;
    stream.close(app_runtime.io());
    return true;
}

pub fn waitForLoopbackPort(port: u16, timeout_ms: u64) bool {
    const io = app_runtime.io();
    const deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{
        .clock = .awake,
        .raw = .fromMilliseconds(@intCast(timeout_ms)),
    });
    while (true) {
        if (isLoopbackPortOpen(port)) return true;
        if (std.Io.Clock.Timestamp.now(io, .awake).compare(.gte, deadline)) return false;
        std.Io.sleep(io, .fromMilliseconds(50), .awake) catch return false;
    }
}

/// Create a clean environment map with all proxy variables stripped so curl
/// strictly obeys the explicit `--proxy` argument without inherited overrides.
pub fn buildCleanProxyEnvMap(allocator: std.mem.Allocator) !std.process.Environ.Map {
    var env_map = try app_runtime.getEnvMap(allocator);
    const strip_keys = [_][]const u8{
        "HTTP_PROXY", "http_proxy",
        "HTTPS_PROXY", "https_proxy",
        "ALL_PROXY", "all_proxy",
        "NO_PROXY", "no_proxy",
    };
    for (strip_keys) |k| {
        _ = env_map.swapRemove(k);
    }
    return env_map;
}

/// Probe reachability and egress IP through a specific proxy URL (strictly no bypass).
pub fn probeProxyEndpoint(
    allocator: std.mem.Allocator,
    proxy_url: []const u8,
    timeout_secs_override: ?[]const u8,
) !ProbeResult {
    const curl_bin = try http_executable.resolveCurlExecutableForLaunchAlloc(allocator);
    defer allocator.free(curl_bin);

    const probe_url_env_val = try registry.getNonEmptyEnvVarOwned(allocator, probe_url_env);
    defer if (probe_url_env_val) |v| allocator.free(v);
    const probe_url = probe_url_env_val orelse default_probe_url;

    const timeout_secs = timeout_secs_override orelse probe_timeout_secs;

    var clean_env = try buildCleanProxyEnvMap(allocator);
    defer clean_env.deinit();

    const started_ms = std.Io.Timestamp.now(app_runtime.io(), .real).toMilliseconds();
    const argv = [_][]const u8{
        curl_bin,
        "--disable",
        "--silent",
        "--show-error",
        "--location",
        "--max-time",
        timeout_secs,
        "--proxy",
        proxy_url,
        "--noproxy",
        "",
        probe_url,
    };

    const res = http_child.runChildCapture(
        allocator,
        &argv,
        probe_child_timeout_ms,
        &clean_env,
    ) catch |err| {
        return .{
            .ok = false,
            .error_reason = try allocator.dupe(u8, @errorName(err)),
        };
    };
    defer res.deinit(allocator);

    const finished_ms = std.Io.Timestamp.now(app_runtime.io(), .real).toMilliseconds();
    const elapsed: u64 = if (finished_ms > started_ms) @intCast(finished_ms - started_ms) else 0;

    if (res.timed_out) {
        return .{
            .ok = false,
            .latency_ms = elapsed,
            .error_reason = try allocator.dupe(u8, "TimedOut"),
        };
    }

    switch (res.term) {
        .exited => |code| if (code != 0) {
            const msg = std.mem.trim(u8, res.stderr, &std.ascii.whitespace);
            return .{
                .ok = false,
                .latency_ms = elapsed,
                .error_reason = try allocator.dupe(u8, if (msg.len > 0) msg[0..@min(msg.len, 120)] else "CurlFailed"),
            };
        },
        else => {
            return .{
                .ok = false,
                .latency_ms = elapsed,
                .error_reason = try allocator.dupe(u8, "CurlTerminated"),
            };
        },
    }

    var trace = (try parseTraceOrIpAlloc(allocator, res.stdout)) orelse {
        return .{
            .ok = false,
            .latency_ms = elapsed,
            .error_reason = try allocator.dupe(u8, "InvalidTraceResponse"),
        };
    };
    const ip = trace.ip;
    const country = trace.country;
    trace = undefined;
    return .{
        .ok = true,
        .egress_ip = ip,
        .country = country,
        .latency_ms = elapsed,
    };
}

/// Best-effort check of the host's current default egress IP (so sync can prefer distinct IPs).
pub fn probeCurrentDefaultIpAlloc(allocator: std.mem.Allocator) ?[]u8 {
    const curl_bin = http_executable.resolveCurlExecutableForLaunchAlloc(allocator) catch return null;
    defer allocator.free(curl_bin);

    const probe_url_env_val = registry.getNonEmptyEnvVarOwned(allocator, probe_url_env) catch null;
    defer if (probe_url_env_val) |v| allocator.free(v);
    const probe_url = probe_url_env_val orelse default_probe_url;

    const argv = [_][]const u8{
        curl_bin,
        "--disable",
        "--silent",
        "--location",
        "--max-time",
        "5",
        probe_url,
    };
    const res = http_child.runChildCapture(allocator, &argv, 6000, null) catch return null;
    defer res.deinit(allocator);
    if (res.timed_out) return null;
    switch (res.term) {
        .exited => |code| if (code != 0) return null,
        else => return null,
    }
    const trace = (parseTraceOrIpAlloc(allocator, res.stdout) catch return null) orelse return null;
    allocator.free(trace.country);
    return trace.ip;
}

/// Spawn an ephemeral isolated Xray instance for a single outbound candidate,
/// verify reachability to OpenAI/ChatGPT, and verify static IP stability across probes.
pub fn probeOutboundCandidate(
    allocator: std.mem.Allocator,
    xray_bin: []const u8,
    codex_home: []const u8,
    outbound_json: []const u8,
    double_check_static: bool,
) !ProbeResult {
    const port = try pickEphemeralLoopbackPort();
    const cfg_json = try buildHermeticXrayConfigAlloc(allocator, outbound_json, port, null);
    defer allocator.free(cfg_json);

    const runtime_dir = try store_mod.runtimeDirAlloc(allocator, codex_home);
    defer allocator.free(runtime_dir);
    try registry.ensurePrivateDir(runtime_dir);

    const stamp = @as(i128, std.Io.Timestamp.now(app_runtime.io(), .real).toNanoseconds());
    const cfg_name = try allocator.print("probe-{d}-{d}.json", .{ port, stamp });
    defer allocator.free(cfg_name);
    const cfg_path = try std.Io.Dir.path.join(allocator, &.{ runtime_dir, cfg_name });
    defer allocator.free(cfg_path);

    try store_mod.writePrivateAtomicFile(allocator, cfg_path, cfg_json);
    defer std.Io.Dir.cwd().deleteFile(app_runtime.io(), cfg_path) catch {};

    var child = std.process.spawn(app_runtime.io(), .{
        .argv = &.{ xray_bin, "run", "-c", cfg_path },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
        .create_no_window = true,
    }) catch |err| {
        return .{
            .ok = false,
            .error_reason = try allocator.dupe(u8, @errorName(err)),
        };
    };
    defer child.kill(app_runtime.io());

    if (!waitForLoopbackPort(port, 2500)) {
        return .{
            .ok = false,
            .error_reason = try allocator.dupe(u8, "XrayStartupTimeout"),
        };
    }

    const proxy_url = try allocator.print("http://127.0.0.1:{d}", .{port});
    defer allocator.free(proxy_url);

    var first = try probeProxyEndpoint(allocator, proxy_url, "6");
    if (!first.ok) return first;

    if (double_check_static) {
        var second = try probeProxyEndpoint(allocator, proxy_url, "6");
        defer second.deinit(allocator);
        if (!second.ok) {
            first.deinit(allocator);
            return .{
                .ok = false,
                .error_reason = try allocator.dupe(u8, "StabilitySecondProbeFailed"),
            };
        }
        if (first.egress_ip == null or second.egress_ip == null or
            !std.mem.eql(u8, first.egress_ip.?, second.egress_ip.?))
        {
            first.deinit(allocator);
            return .{
                .ok = false,
                .error_reason = try allocator.dupe(u8, "NonStaticIpRejected"),
            };
        }
    }

    return first;
}

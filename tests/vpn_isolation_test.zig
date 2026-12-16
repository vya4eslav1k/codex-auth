const std = @import("std");
const codex_auth = @import("codex_auth");
const vpn = codex_auth.vpn;
const cli = codex_auth.cli;
const app_runtime = codex_auth.core.runtime;

fn makeFakeProfileWithPorts(
    allocator: std.mem.Allocator,
    id: []const u8,
    ip: []const u8,
    http_port: u16,
    socks_port: u16,
    latency_ms: u64,
) !vpn.store.VpnProfile {
    return .{
        .id = try allocator.dupe(u8, id),
        .remark = try allocator.dupe(u8, "DE Server"),
        .protocol = try allocator.dupe(u8, "vless"),
        .server_host = try allocator.dupe(u8, "198.51.100.10"),
        .server_port = 443,
        .pinned_egress_ip = try allocator.dupe(u8, ip),
        .country = try allocator.dupe(u8, "DE"),
        .local_http_port = http_port,
        .local_socks_port = socks_port,
        .status = .healthy,
        .latency_ms = latency_ms,
        .verified_at = 1_700_000_000,
        .last_checked_at = 1_700_000_000,
        .failure_count = 0,
        .outbound_json = try allocator.dupe(u8, "{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"198.51.100.10\",\"port\":443}]}}"),
    };
}

fn makeFakeProfile(
    allocator: std.mem.Allocator,
    id: []const u8,
    ip: []const u8,
    port: u16,
    latency_ms: u64,
) !vpn.store.VpnProfile {
    return makeFakeProfileWithPorts(allocator, id, ip, port, port + 1, latency_ms);
}

test "VPN puller extracts latest Happ subscription URL from log" {
    const allocator = std.testing.allocator;
    const log =
        \\[16.12.2026 09:16:03] Subscription #-1 starting update from: https://old.example.com/sub/1
        \\[16.12.2026 16:10:17] Subscription #-2 starting update from: https://auth.example.com/sub/latest-token
        \\[16.12.2026 16:10:18] Server response: code: 200
    ;
    const url = (try vpn.pull.extractLatestHappSubscriptionUrlAlloc(allocator, log)).?;
    defer allocator.free(url);
    try std.testing.expectEqualStrings("https://auth.example.com/sub/latest-token", url);
}

test "VPN puller filters out dynamic balancers/observatory/banners and keeps static single-server configs" {
    const allocator = std.testing.allocator;
    const sample_json =
        \\[
        \\  {
        \\    "remarks": "🇪🇺 Авто | Самый быстрый",
        \\    "observatory": {"subjectSelector": ["proxy"]},
        \\    "outbounds": [
        \\      {"tag": "a", "protocol": "vless", "settings": {"vnext": [{"address": "203.0.113.1", "port": 443}]}},
        \\      {"tag": "b", "protocol": "vless", "settings": {"vnext": [{"address": "203.0.113.2", "port": 443}]}}
        \\    ]
        \\  },
        \\  {
        \\    "remarks": "⬇️ Divider Banner ⬇️",
        \\    "outbounds": [
        \\      {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "203.0.113.3", "port": 443}]}}
        \\    ]
        \\  },
        \\  {
        \\    "remarks": "Loopback Dummy",
        \\    "outbounds": [
        \\      {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "127.0.0.1", "port": 443}]}}
        \\    ]
        \\  },
        \\  {
        \\    "remarks": "🇩🇪 Germany Static #1",
        \\    "outbounds": [
        \\      {"tag": "custom-tag", "protocol": "vless", "settings": {"vnext": [{"address": "198.51.100.20", "port": 443}]}},
        \\      {"tag": "direct", "protocol": "freedom"},
        \\      {"tag": "block", "protocol": "blackhole"}
        \\    ]
        \\  },
        \\  {
        \\    "remarks": "🇳🇱 Netherlands Hysteria",
        \\    "outbounds": [
        \\      {"tag": "hy", "protocol": "hysteria", "settings": {"address": "198.51.100.30", "port": 8443}}
        \\    ]
        \\  }
        \\]
    ;

    var pulled = try vpn.pull.parseStaticCandidatesFromJson(allocator, "happ", sample_json);
    defer pulled.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 2), pulled.candidates.items.len);
    try std.testing.expectEqualStrings("vless", pulled.candidates.items[0].protocol);
    try std.testing.expectEqualStrings("198.51.100.20", pulled.candidates.items[0].server_host);
    try std.testing.expectEqual(@as(u16, 443), pulled.candidates.items[0].server_port);
    try std.testing.expect(std.mem.find(u8, pulled.candidates.items[0].outbound_json, "\"tag\":\"proxy\"") != null);

    try std.testing.expectEqualStrings("hysteria", pulled.candidates.items[1].protocol);
    try std.testing.expectEqualStrings("198.51.100.30", pulled.candidates.items[1].server_host);
    try std.testing.expectEqual(@as(u16, 8443), pulled.candidates.items[1].server_port);
}

test "VPN puller strips proxySettings/sendThrough and produces key-order-independent profile IDs" {
    const allocator = std.testing.allocator;
    const json_a =
        \\{
        \\  "remarks": "Static A",
        \\  "outbounds": [{
        \\    "tag": "out1",
        \\    "proxySettings": {"tag": "chain"},
        \\    "sendThrough": "0.0.0.0",
        \\    "protocol": "vless",
        \\    "settings": {"vnext": [{"port": 443, "address": "198.51.100.40"}]}
        \\  }]
        \\}
    ;
    const json_b =
        \\{
        \\  "remarks": "Static B",
        \\  "outbounds": [{
        \\    "settings": {"vnext": [{"address": "198.51.100.40", "port": 443}]},
        \\    "protocol": "vless",
        \\    "tag": "out2"
        \\  }]
        \\}
    ;

    var pulled_a = try vpn.pull.parseStaticCandidatesFromJson(allocator, "file", json_a);
    defer pulled_a.deinit(allocator);
    var pulled_b = try vpn.pull.parseStaticCandidatesFromJson(allocator, "file", json_b);
    defer pulled_b.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 1), pulled_a.candidates.items.len);
    try std.testing.expectEqual(@as(usize, 1), pulled_b.candidates.items.len);
    try std.testing.expectEqualStrings(pulled_a.candidates.items[0].id, pulled_b.candidates.items[0].id);
    try std.testing.expect(std.mem.find(u8, pulled_a.candidates.items[0].outbound_json, "proxySettings") == null);
    try std.testing.expect(std.mem.find(u8, pulled_a.candidates.items[0].outbound_json, "sendThrough") == null);
}

test "Hermetic Xray config binds only 127.0.0.1 and has no freedom direct outbound" {
    const allocator = std.testing.allocator;
    const cfg = try vpn.probe.buildHermeticXrayConfigAlloc(
        allocator,
        "{\"tag\":\"proxy\",\"protocol\":\"vless\"}",
        18201,
        18202,
    );
    defer allocator.free(cfg);

    try std.testing.expect(std.mem.find(u8, cfg, "\"listen\": \"127.0.0.1\"") != null);
    try std.testing.expect(std.mem.find(u8, cfg, "\"port\": 18201") != null);
    try std.testing.expect(std.mem.find(u8, cfg, "\"port\": 18202") != null);
    try std.testing.expect(std.mem.find(u8, cfg, "\"protocol\": \"blackhole\"") != null);
    try std.testing.expect(std.mem.find(u8, cfg, "freedom") == null);
    try std.testing.expect(std.mem.find(u8, cfg, "0.0.0.0") == null);
}

test "Trace parser extracts public IP and country and rejects private/loopback IPs" {
    const allocator = std.testing.allocator;
    const trace_body =
        \\fl=29f1
        \\h=chatgpt.com
        \\ip=50.7.87.190
        \\loc=DE
        \\tls=TLSv1.3
    ;
    var parsed = (try vpn.probe.parseTraceOrIpAlloc(allocator, trace_body)).?;
    defer parsed.deinit(allocator);
    try std.testing.expectEqualStrings("50.7.87.190", parsed.ip);
    try std.testing.expectEqualStrings("DE", parsed.country);

    try std.testing.expect(!vpn.probe.isValidPublicIp("127.0.0.1"));
    try std.testing.expect(!vpn.probe.isValidPublicIp("192.168.1.54"));
    try std.testing.expect(!vpn.probe.isValidPublicIp("10.0.0.1"));
    try std.testing.expect(vpn.probe.isValidPublicIp("50.7.87.190"));
}

test "VPN store enforces static-IP immutability, unique bindings, failover, and JSON round-trip" {
    const allocator = std.testing.allocator;
    var store = vpn.store.VpnStore.initEmpty();
    defer store.deinit(allocator);

    const r1 = try store.upsertVerifiedProfile(allocator, try makeFakeProfile(allocator, "vpn-aaa", "50.7.87.190", 18201, 120));
    try std.testing.expectEqual(.inserted, r1);

    // Duplicate IP must be rejected even with a different profile ID.
    const r_dup = try store.upsertVerifiedProfile(allocator, try makeFakeProfile(allocator, "vpn-dup", "50.7.87.190", 18203, 90));
    try std.testing.expectEqual(.duplicate_ip_skipped, r_dup);

    const r2 = try store.upsertVerifiedProfile(allocator, try makeFakeProfile(allocator, "vpn-bbb", "50.7.87.191", 18205, 80));
    try std.testing.expectEqual(.inserted, r2);

    // Bind Account A exclusively to vpn-aaa.
    try store.bindAccount(allocator, "user-a::acct-a", "vpn-aaa", 1_700_000_001);
    // Account B cannot bind to vpn-aaa (already bound).
    try std.testing.expectError(error.VpnProfileAlreadyBound, store.bindAccount(allocator, "user-b::acct-b", "vpn-aaa", 1_700_000_002));

    // IP drift detection: same ID reporting a different egress IP must NOT mutate pinned_egress_ip.
    const r_drift = try store.upsertVerifiedProfile(allocator, try makeFakeProfile(allocator, "vpn-aaa", "198.51.100.99", 18201, 50));
    try std.testing.expectEqual(.ip_drift_detected, r_drift);
    const drifted = store.findProfileByIdConst("vpn-aaa").?;
    try std.testing.expectEqual(vpn.store.ProfileStatus.ip_changed, drifted.status);
    try std.testing.expectEqualStrings("50.7.87.190", drifted.pinned_egress_ip);

    // Re-syncing an already-drifted profile with its original IP MUST keep it quarantined as ip_changed.
    const r_quarantine = try store.upsertVerifiedProfile(allocator, try makeFakeProfile(allocator, "vpn-aaa", "50.7.87.190", 18201, 50));
    try std.testing.expectEqual(.ip_drift_detected, r_quarantine);
    try std.testing.expectEqual(vpn.store.ProfileStatus.ip_changed, store.findProfileByIdConst("vpn-aaa").?.status);

    // Failover switches Account A from drifted vpn-aaa to healthy reserve vpn-bbb.
    try store.recordFailover(allocator, "user-a::acct-a", "vpn-bbb", 1_700_000_010);
    const binding = store.findBindingByAccountKeyConst("user-a::acct-a").?;
    try std.testing.expectEqualStrings("vpn-bbb", binding.profile_id);
    try std.testing.expectEqualStrings("50.7.87.191", binding.pinned_egress_ip);
    try std.testing.expectEqual(@as(u32, 1), binding.failover_count);
    try std.testing.expect(binding.hasPreviousProfile("vpn-aaa"));

    // Historical profile/IP isolation: even if vpn-aaa were manually marked healthy again,
    // Account B MUST NOT be allowed to bind to Account A's historical profile/IP!
    store.findProfileById("vpn-aaa").?.status = .healthy;
    try std.testing.expectError(error.VpnProfileAlreadyBound, store.bindAccount(allocator, "user-b::acct-b", "vpn-aaa", 1_700_000_011));
    try std.testing.expect(store.findBestAvailableProfileIndex("user-b::acct-b", null) == null);
    store.findProfileById("vpn-aaa").?.status = .ip_changed;

    // JSON round-trip preserves everything.
    const encoded = try vpn.store.serializeStoreJsonAlloc(allocator, &store);
    defer allocator.free(encoded);
    var reloaded = try vpn.store.parseStoreJson(allocator, encoded);
    defer reloaded.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 2), reloaded.profiles.items.len);
    try std.testing.expectEqual(@as(usize, 1), reloaded.bindings.items.len);
    try std.testing.expectEqualStrings("vpn-bbb", reloaded.bindings.items[0].profile_id);
    try std.testing.expectEqual(@as(u32, 1), reloaded.bindings.items[0].failover_count);
}

test "Clean browser launcher builds cache-free incognito Chromium argv with session proxy" {
    const allocator = std.testing.allocator;
    const browser: vpn.browser_login.DetectedBrowser = .{
        .path = try allocator.dupe(u8, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        .kind = .chromium,
    };
    defer allocator.free(browser.path);

    var launch = try vpn.browser_login.buildCleanBrowserArgvAlloc(
        allocator,
        &browser,
        "/tmp/clean-profile-123",
        18201,
        "https://auth.openai.com/oauth/authorize?test=1",
    );
    defer launch.deinit(allocator);

    var has_udd = false;
    var has_incognito = false;
    var has_cache_disabled = false;
    var has_proxy = false;
    var has_loopback_bypass = false;
    for (launch.argv) |arg| {
        if (std.mem.eql(u8, arg, "--user-data-dir=/tmp/clean-profile-123")) has_udd = true;
        if (std.mem.eql(u8, arg, "--incognito")) has_incognito = true;
        if (std.mem.eql(u8, arg, "--disk-cache-size=1")) has_cache_disabled = true;
        if (std.mem.eql(u8, arg, "--proxy-server=http://127.0.0.1:18201")) has_proxy = true;
        if (std.mem.eql(u8, arg, "--proxy-bypass-list=localhost;127.0.0.1;[::1]")) has_loopback_bypass = true;
    }
    try std.testing.expect(has_udd);
    try std.testing.expect(has_incognito);
    try std.testing.expect(has_cache_disabled);
    try std.testing.expect(has_proxy);
    try std.testing.expect(has_loopback_bypass);
}

test "OAuth token form body RFC 3986 percent-encodes reserved characters" {
    const allocator = std.testing.allocator;
    const body = try vpn.browser_login.buildOAuthTokenFormBodyAlloc(
        allocator,
        "code+with/chars&x=1",
        "verifier_~-.",
        "http://localhost:1455/auth/callback",
    );
    defer allocator.free(body);

    try std.testing.expect(std.mem.find(u8, body, "code=code%2Bwith%2Fchars%26x%3D1&") != null);
    try std.testing.expect(std.mem.find(u8, body, "redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback&") != null);
    try std.testing.expect(std.mem.find(u8, body, "code_verifier=verifier_~-.") != null);
}

test "CLI parser error and help paths do not leak allocated option strings" {
    const allocator = std.testing.allocator;

    const bad_sync = [_][:0]const u8{ "codex-auth", "vpn", "sync", "--path", "/tmp/x", "--config", "/tmp/y", "--unknown" };
    var r1 = try cli.commands.parseArgs(allocator, &bad_sync);
    cli.commands.freeParseResult(allocator, &r1);

    const help_sync = [_][:0]const u8{ "codex-auth", "vpn", "sync", "--path", "/tmp/x", "--help" };
    var r2 = try cli.commands.parseArgs(allocator, &help_sync);
    cli.commands.freeParseResult(allocator, &r2);

    const bad_exec = [_][:0]const u8{ "codex-auth", "exec", "--account", "acct", "--help" };
    var r3 = try cli.commands.parseArgs(allocator, &bad_exec);
    cli.commands.freeParseResult(allocator, &r3);

    const bad_login = [_][:0]const u8{ "codex-auth", "login", "--vpn", "vpn-1", "--unknown" };
    var r4 = try cli.commands.parseArgs(allocator, &bad_login);
    cli.commands.freeParseResult(allocator, &r4);

    const bad_env = [_][:0]const u8{ "codex-auth", "vpn", "env", "--account", "acct", "--extra" };
    var r5 = try cli.commands.parseArgs(allocator, &bad_env);
    cli.commands.freeParseResult(allocator, &r5);
}

test "CLI parser supports vpn, exec, and login clean-browser/vpn options" {
    const allocator = std.testing.allocator;

    const sync_args = [_][:0]const u8{ "codex-auth", "vpn", "sync", "--limit", "5", "--source", "happ" };
    var r_sync = try cli.commands.parseArgs(allocator, &sync_args);
    defer cli.commands.freeParseResult(allocator, &r_sync);
    switch (r_sync) {
        .command => |cmd| switch (cmd) {
            .vpn => |v| switch (v) {
                .sync => |s| {
                    try std.testing.expectEqual(@as(usize, 5), s.limit);
                    try std.testing.expectEqual(cli.types.VpnSyncSource.happ, s.source);
                },
                else => return error.TestUnexpectedResult,
            },
            else => return error.TestUnexpectedResult,
        },
        else => return error.TestUnexpectedResult,
    }

    const exec_args = [_][:0]const u8{ "codex-auth", "exec", "--account", "work", "--", "codext", "--version" };
    var r_exec = try cli.commands.parseArgs(allocator, &exec_args);
    defer cli.commands.freeParseResult(allocator, &r_exec);
    switch (r_exec) {
        .command => |cmd| switch (cmd) {
            .exec => |e| {
                try std.testing.expectEqualStrings("work", e.account_selector.?);
                try std.testing.expectEqual(@as(usize, 2), e.argv.len);
                try std.testing.expectEqualStrings("codext", e.argv[0]);
            },
            else => return error.TestUnexpectedResult,
        },
        else => return error.TestUnexpectedResult,
    }

    const login_args = [_][:0]const u8{ "codex-auth", "login", "--clean-browser", "--vpn", "vpn-abc" };
    var r_login = try cli.commands.parseArgs(allocator, &login_args);
    defer cli.commands.freeParseResult(allocator, &r_login);
    switch (r_login) {
        .command => |cmd| switch (cmd) {
            .login => |l| {
                try std.testing.expect(l.clean_browser);
                try std.testing.expectEqualStrings("vpn-abc", l.vpn_profile_id.?);
            },
            else => return error.TestUnexpectedResult,
        },
        else => return error.TestUnexpectedResult,
    }
}

const MockUpstreamCtx = struct {
    io: std.Io,
    server: *std.Io.net.Server,
    body: []const u8,
    stop: *std.atomic.Value(bool),

    fn run(self: *MockUpstreamCtx) void {
        while (!self.stop.load(.acquire)) {
            const conn = self.server.accept(self.io) catch break;
            defer conn.close(self.io);
            var buf: [2048]u8 = undefined;
            var slices: [1][]u8 = .{&buf};
            _ = conn.read(self.io, &slices) catch continue;
            var wbuf: [512]u8 = undefined;
            var writer = conn.writer(self.io, &wbuf);
            writer.interface.print(
                "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
                .{ self.body.len, self.body },
            ) catch continue;
            writer.interface.flush() catch continue;
        }
    }
};

fn encodeB64UrlAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    const enc = std.base64.url_safe_no_pad.Encoder;
    const out = try allocator.alloc(u8, enc.calcSize(input.len));
    _ = enc.encode(out, input);
    return out;
}

fn writeMockAuthJson(allocator: std.mem.Allocator, dir_path: []const u8, user_id: []const u8, account_id: []const u8) !void {
    const hdr = try encodeB64UrlAlloc(allocator, "{\"alg\":\"none\"}");
    defer allocator.free(hdr);
    const payload_json = try allocator.print(
        "{{\"email\":\"{s}@example.com\",\"https://api.openai.com/auth\":{{\"chatgpt_user_id\":\"{s}\",\"chatgpt_account_id\":\"{s}\"}}}}",
        .{ user_id, user_id, account_id },
    );
    defer allocator.free(payload_json);
    const payload = try encodeB64UrlAlloc(allocator, payload_json);
    defer allocator.free(payload);

    const auth_json = try allocator.print(
        "{{\"auth_mode\":\"chatgpt\",\"tokens\":{{\"id_token\":\"{s}.{s}.sig\",\"access_token\":\"tok\",\"account_id\":\"{s}\"}}}}\n",
        .{ hdr, payload, account_id },
    );
    defer allocator.free(auth_json);

    const auth_path = try std.Io.Dir.path.join(allocator, &.{ dir_path, "auth.json" });
    defer allocator.free(auth_path);
    try vpn.store.writePrivateAtomicFile(allocator, auth_path, auth_json);
}

fn sendProxyHttpGetAlloc(allocator: std.mem.Allocator, port: u16, extra_header: ?[]const u8) ![]u8 {
    const io = app_runtime.io();
    const addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    const stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);

    var wbuf: [1024]u8 = undefined;
    var writer = stream.writer(io, &wbuf);
    try writer.interface.writeAll("GET http://chatgpt.com/cdn-cgi/trace HTTP/1.1\r\nHost: chatgpt.com\r\n");
    if (extra_header) |h| {
        try writer.interface.print("{s}\r\n", .{h});
    }
    try writer.interface.writeAll("Connection: close\r\n\r\n");
    try writer.interface.flush();

    var resp = std.ArrayList(u8).empty;
    errdefer resp.deinit(allocator);
    var rbuf: [1024]u8 = undefined;
    while (true) {
        var slices: [1][]u8 = .{&rbuf};
        const n = stream.read(io, &slices) catch break;
        if (n == 0) break;
        try resp.appendSlice(allocator, rbuf[0..n]);
    }
    return try resp.toOwnedSlice(allocator);
}

test "Hermetic gateway enforces auth identity matching, fail-closed block, dynamic switch, and pinned mode" {
    const allocator = std.testing.allocator;
    const io = app_runtime.io();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const home_path = try app_runtime.realPathFileAlloc(allocator, tmp.dir, ".");
    defer allocator.free(home_path);

    // Start two mock upstream proxies representing Account A's VPN and Account B's VPN.
    const loopback0: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
    var up_a = try loopback0.listen(io, .{ .reuse_address = true });
    defer up_a.deinit(io);
    const up_a_port = up_a.socket.address.getPort();

    var up_b = try loopback0.listen(io, .{ .reuse_address = true });
    defer up_b.deinit(io);
    const up_b_port = up_b.socket.address.getPort();

    var stop_up = std.atomic.Value(bool).init(false);
    var ctx_a: MockUpstreamCtx = .{ .io = io, .server = &up_a, .body = "VPN_A_IP=50.7.87.190", .stop = &stop_up };
    var ctx_b: MockUpstreamCtx = .{ .io = io, .server = &up_b, .body = "VPN_B_IP=50.7.87.191", .stop = &stop_up };
    const t_a = try std.Thread.spawn(.{}, MockUpstreamCtx.run, .{&ctx_a});
    const t_b = try std.Thread.spawn(.{}, MockUpstreamCtx.run, .{&ctx_b});
    defer {
        stop_up.store(true, .release);
        // Wake up blocking accept() loops cleanly without double-closing fds.
        _ = vpn.probe.isLoopbackPortOpen(up_a_port);
        _ = vpn.probe.isLoopbackPortOpen(up_b_port);
        t_a.join();
        t_b.join();
    }

    // Write initial gateway state bound to Account A.
    var store = vpn.store.VpnStore.initEmpty();
    defer store.deinit(allocator);
    _ = try store.upsertVerifiedProfile(allocator, try makeFakeProfileWithPorts(allocator, "vpn-a", "50.7.87.190", up_a_port, 18901, 10));
    _ = try store.upsertVerifiedProfile(allocator, try makeFakeProfileWithPorts(allocator, "vpn-b", "50.7.87.191", up_b_port, 18903, 10));
    try store.bindAccount(allocator, "user-a::acct-a", "vpn-a", 1);
    try store.bindAccount(allocator, "user-b::acct-b", "vpn-b", 1);

    var state_a = try vpn.gateway.buildGatewayStateFromStore(allocator, &store, "user-a::acct-a", 1, true);
    defer state_a.deinit(allocator);
    try vpn.gateway.writeGatewayState(allocator, home_path, &state_a);

    const gw_port = try vpn.probe.pickEphemeralLoopbackPort();
    const GwThread = struct {
        fn run(alloc: std.mem.Allocator, home: []const u8, port: u16) void {
            vpn.gateway.runGatewayServer(alloc, home, port) catch {};
        }
    };
    const gw_thread = try std.Thread.spawn(.{}, GwThread.run, .{ allocator, home_path, gw_port });
    defer {
        _ = vpn.gateway.notifyGatewayControl(allocator, home_path, gw_port, "shutdown");
        gw_thread.join();
    }
    try std.testing.expect(vpn.probe.waitForLoopbackPort(gw_port, 2000));

    // 1. HERMETICITY: auth.json has Account B while gateway is bound to Account A -> MUST BLOCK (403)!
    try writeMockAuthJson(allocator, home_path, "user-b", "acct-b");
    {
        const resp = try sendProxyHttpGetAlloc(allocator, gw_port, null);
        defer allocator.free(resp);
        try std.testing.expect(std.mem.find(u8, resp, "403 Forbidden") != null);
        try std.testing.expect(std.mem.find(u8, resp, "AuthIdentityMismatch") != null);
    }

    // 2. MATCHING AUTH: auth.json has Account A -> routes strictly to VPN A!
    try writeMockAuthJson(allocator, home_path, "user-a", "acct-a");
    {
        const resp = try sendProxyHttpGetAlloc(allocator, gw_port, null);
        defer allocator.free(resp);
        try std.testing.expect(std.mem.find(u8, resp, "VPN_A_IP=50.7.87.190") != null);
    }

    // 3. SESSION SWITCH: update gateway state to Account B + reload + update auth.json -> routes strictly to VPN B!
    var state_b = try vpn.gateway.buildGatewayStateFromStore(allocator, &store, "user-b::acct-b", 2, true);
    defer state_b.deinit(allocator);
    try vpn.gateway.writeGatewayState(allocator, home_path, &state_b);
    try std.testing.expect(vpn.gateway.notifyGatewayControl(allocator, home_path, gw_port, "reload"));
    try writeMockAuthJson(allocator, home_path, "user-b", "acct-b");
    {
        const resp = try sendProxyHttpGetAlloc(allocator, gw_port, null);
        defer allocator.free(resp);
        try std.testing.expect(std.mem.find(u8, resp, "VPN_B_IP=50.7.87.191") != null);
    }

    // 4. PINNED-ACCOUNT MODE: request with Proxy-Authorization for Account A still routes to VPN A even while active session is Account B!
    const token = try vpn.gateway.ensureGatewayTokenAlloc(allocator, home_path);
    defer allocator.free(token);
    const creds = try allocator.print("user-a::acct-a:{s}", .{token});
    defer allocator.free(creds);
    const enc = std.base64.standard.Encoder;
    const creds_b64 = try allocator.alloc(u8, enc.calcSize(creds.len));
    defer allocator.free(creds_b64);
    _ = enc.encode(creds_b64, creds);
    const auth_hdr = try allocator.print("Proxy-Authorization: Basic {s}", .{creds_b64});
    defer allocator.free(auth_hdr);
    {
        const resp = try sendProxyHttpGetAlloc(allocator, gw_port, auth_hdr);
        defer allocator.free(resp);
        try std.testing.expect(std.mem.find(u8, resp, "VPN_A_IP=50.7.87.190") != null);
    }

    // 5. INVALID PROXY-AUTH MUST RETURN 407 (NEVER fall through to Mode 2!).
    {
        const resp = try sendProxyHttpGetAlloc(allocator, gw_port, "Proxy-Authorization: Basic d3Jvbmc6dG9rZW4=");
        defer allocator.free(resp);
        try std.testing.expect(std.mem.find(u8, resp, "407 Proxy Authentication Required") != null);
    }

    // 6. CORRUPT AUTH.JSON IN STRICT MODE MUST FAIL CLOSED (403 Forbidden).
    {
        const auth_path = try std.Io.Dir.path.join(allocator, &.{ home_path, "auth.json" });
        defer allocator.free(auth_path);
        try vpn.store.writePrivateAtomicFile(allocator, auth_path, "{broken-json");
        const resp = try sendProxyHttpGetAlloc(allocator, gw_port, null);
        defer allocator.free(resp);
        try std.testing.expect(std.mem.find(u8, resp, "403 Forbidden") != null);
        try std.testing.expect(std.mem.find(u8, resp, "AuthIdentityMismatch") != null);
    }

    // 7. AUTHENTICATED PING VERIFIES GATEWAY IDENTITY.
    try std.testing.expect(vpn.gateway.isGatewayRunning(allocator, home_path, gw_port));
}

test "loadStoreForCodexHome fails closed without double-free when explicit pointer is missing" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const home_path = try app_runtime.realPathFileAlloc(allocator, tmp.dir, ".");
    defer allocator.free(home_path);

    const ptr_path = try std.Io.Dir.path.join(allocator, &.{ home_path, vpn.store.config_pointer_filename });
    defer allocator.free(ptr_path);
    const missing_path = try std.Io.Dir.path.join(allocator, &.{ home_path, "missing-store.json" });
    defer allocator.free(missing_path);
    try vpn.store.writePrivateAtomicFile(allocator, ptr_path, missing_path);

    try std.testing.expectError(error.VpnConfigMissing, vpn.store.loadStoreForCodexHome(allocator, home_path));
    try std.testing.expect(vpn.manager.isIsolationEnabled(allocator, home_path));
}

test "RFC 6238 TOTP generator matches official test vectors and parses Base32 and otpauth URIs" {
    const allocator = std.testing.allocator;
    // RFC 6238 ASCII secret "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    var cfg_sha1 = try vpn.totp.parseSecretOrUriAlloc(
        allocator,
        "otpauth://totp/OpenAI:alice@example.com?secret=gezd gnbv-gy3t qojq gezd gnbv gy3t qojq&digits=8&period=30&algorithm=SHA1",
    );
    defer cfg_sha1.deinit(allocator);
    const c_59 = vpn.totp.generateCodeAt(&cfg_sha1, 59);
    try std.testing.expectEqualStrings("94287082", c_59.slice());
    try std.testing.expectEqual(@as(u32, 1), c_59.remaining_secs);
    const c_60 = vpn.totp.generateCodeAt(&cfg_sha1, 60);
    try std.testing.expectEqual(c_59.counter + 1, c_60.counter);
    try std.testing.expectEqual(@as(u32, 30), c_60.remaining_secs);

    // Default 6-digit raw Base32 matches last 6 digits of RFC 6238 vector at T=59 ("287082").
    var cfg_6 = try vpn.totp.parseSecretOrUriAlloc(allocator, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    defer cfg_6.deinit(allocator);
    const c6 = vpn.totp.generateCodeAt(&cfg_6, 59);
    try std.testing.expectEqualStrings("287082", c6.slice());

    // Invalid Base32 rejected cleanly.
    try std.testing.expectError(error.InvalidTotpSecret, vpn.totp.parseSecretOrUriAlloc(allocator, "INVALID!@#189"));
}

test "Batch credentials parser handles delimited lines, otpauth URIs, CSV headers, and JSON arrays" {
    const allocator = std.testing.allocator;
    const text_batch =
        \\# comment line
        \\email,password,totp_secret
        \\alice@example.com:Pass123!:GEZDGNBVGY3TQOJQ
        \\bob@example.com|My:Pass|otpauth://totp/OpenAI:bob?secret=JBSWY3DPEHPK3PXP&digits=6&period=30
    ;
    var list = try vpn.manager.parseBatchCredentialsAlloc(allocator, text_batch);
    defer {
        for (list.items) |*item| item.deinit(allocator);
        list.deinit(allocator);
    }
    try std.testing.expectEqual(@as(usize, 2), list.items.len);
    try std.testing.expectEqualStrings("alice@example.com", list.items[0].email);
    try std.testing.expectEqualStrings("Pass123!", list.items[0].password);
    try std.testing.expectEqualStrings("GEZDGNBVGY3TQOJQ", list.items[0].totp_secret);
    try std.testing.expectEqualStrings("bob@example.com", list.items[1].email);
    try std.testing.expectEqualStrings("My:Pass", list.items[1].password);
    try std.testing.expect(std.mem.startsWith(u8, list.items[1].totp_secret, "otpauth://totp/"));

    const json_batch =
        \\[{"email":"carol@example.com","password":"pw","2fa":"JBSWY3DPEHPK3PXP"}]
    ;
    var jlist = try vpn.manager.parseBatchCredentialsAlloc(allocator, json_batch);
    defer {
        for (jlist.items) |*item| item.deinit(allocator);
        jlist.deinit(allocator);
    }
    try std.testing.expectEqual(@as(usize, 1), jlist.items.len);
    try std.testing.expectEqualStrings("carol@example.com", jlist.items[0].email);
    try std.testing.expectEqualStrings("JBSWY3DPEHPK3PXP", jlist.items[0].totp_secret);
}

test "VPN store persists account credentials per profile, preserves across re-sync, and transfers on failover" {
    const allocator = std.testing.allocator;
    var store = vpn.store.VpnStore.initEmpty();
    defer store.deinit(allocator);

    _ = try store.upsertVerifiedProfile(allocator, try makeFakeProfile(allocator, "vpn-p1", "50.7.87.201", 18301, 20));
    _ = try store.upsertVerifiedProfile(allocator, try makeFakeProfile(allocator, "vpn-p2", "50.7.87.202", 18303, 30));

    try store.setProfileCredentials(allocator, "vpn-p1", "alice@example.com", "secret-pw", "JBSWY3DPEHPK3PXP");
    // Assigned profile is excluded from unassigned reserve count & auto-pick for other accounts.
    try std.testing.expectEqual(@as(usize, 1), store.reserveCount());
    const best_other = store.findBestAvailableProfileIndex(null, null).?;
    try std.testing.expectEqualStrings("vpn-p2", store.profiles.items[best_other].id);

    // Re-syncing vpn-p1 preserves saved credentials.
    _ = try store.upsertVerifiedProfile(allocator, try makeFakeProfile(allocator, "vpn-p1", "50.7.87.201", 18301, 15));
    const after_resync = store.findProfileByEmailConst("ALICE@example.com").?;
    try std.testing.expectEqualStrings("secret-pw", after_resync.account_password.?);
    try std.testing.expectEqualStrings("JBSWY3DPEHPK3PXP", after_resync.totp_secret.?);

    // JSON round-trip preserves credentials.
    const json = try vpn.store.serializeStoreJsonAlloc(allocator, &store);
    defer allocator.free(json);
    var reloaded = try vpn.store.parseStoreJson(allocator, json);
    defer reloaded.deinit(allocator);
    const p1 = reloaded.findProfileByIdConst("vpn-p1").?;
    try std.testing.expectEqualStrings("alice@example.com", p1.account_email.?);
    try std.testing.expectEqualStrings("secret-pw", p1.account_password.?);
    try std.testing.expectEqualStrings("JBSWY3DPEHPK3PXP", p1.totp_secret.?);

    // Transfer credentials on failover moves them from vpn-p1 to vpn-p2 cleanly.
    try reloaded.transferProfileCredentials(allocator, "vpn-p1", "vpn-p2");
    try std.testing.expect(reloaded.findProfileByIdConst("vpn-p1").?.account_email == null);
    const p2 = reloaded.findProfileByIdConst("vpn-p2").?;
    try std.testing.expectEqualStrings("alice@example.com", p2.account_email.?);
    try std.testing.expectEqualStrings("secret-pw", p2.account_password.?);
    try std.testing.expectEqualStrings("JBSWY3DPEHPK3PXP", p2.totp_secret.?);
}

test "Multi-window OAuth callback broker routes concurrent callbacks strictly by state" {
    const allocator = std.testing.allocator;
    const io = app_runtime.io();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const home_path = try app_runtime.realPathFileAlloc(allocator, tmp.dir, ".");
    defer allocator.free(home_path);

    const loopback0: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
    var target_a = try loopback0.listen(io, .{ .reuse_address = true });
    defer target_a.deinit(io);
    const port_a = target_a.socket.address.getPort();

    var target_b = try loopback0.listen(io, .{ .reuse_address = true });
    defer target_b.deinit(io);
    const port_b = target_b.socket.address.getPort();

    var stop_targets = std.atomic.Value(bool).init(false);
    var ctx_a: MockUpstreamCtx = .{ .io = io, .server = &target_a, .body = "CALLBACK_FOR_WINDOW_A", .stop = &stop_targets };
    var ctx_b: MockUpstreamCtx = .{ .io = io, .server = &target_b, .body = "CALLBACK_FOR_WINDOW_B", .stop = &stop_targets };
    const ta = try std.Thread.spawn(.{}, MockUpstreamCtx.run, .{&ctx_a});
    const tb = try std.Thread.spawn(.{}, MockUpstreamCtx.run, .{&ctx_b});
    defer {
        stop_targets.store(true, .release);
        _ = vpn.probe.isLoopbackPortOpen(port_a);
        _ = vpn.probe.isLoopbackPortOpen(port_b);
        ta.join();
        tb.join();
    }

    const state_a_path = try vpn.browser_login.oauthStatePortFilePathAlloc(allocator, home_path, "state_window_A_1234");
    defer allocator.free(state_a_path);
    const port_a_str = try allocator.print("{d}\n", .{port_a});
    defer allocator.free(port_a_str);
    try vpn.store.writePrivateAtomicFile(allocator, state_a_path, port_a_str);

    const state_b_path = try vpn.browser_login.oauthStatePortFilePathAlloc(allocator, home_path, "state_window_B_5678");
    defer allocator.free(state_b_path);
    const port_b_str = try allocator.print("{d}\n", .{port_b});
    defer allocator.free(port_b_str);
    try vpn.store.writePrivateAtomicFile(allocator, state_b_path, port_b_str);

    const broker_port = try vpn.probe.pickEphemeralLoopbackPort();
    const BrokerThread = struct {
        fn run(alloc: std.mem.Allocator, home: []const u8, port: u16) void {
            vpn.browser_login.runOAuthBrokerServer(alloc, home, port, false) catch {};
        }
    };
    const broker_t = try std.Thread.spawn(.{}, BrokerThread.run, .{ allocator, home_path, broker_port });
    defer {
        vpn.browser_login.shutdownOAuthBroker(allocator, home_path, broker_port);
        broker_t.join();
    }
    try std.testing.expect(vpn.probe.waitForLoopbackPort(broker_port, 2000));

    // Unauthenticated CSRF shutdown MUST be rejected with 403 Forbidden.
    {
        const addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(broker_port) };
        const s = try addr.connect(io, .{ .mode = .stream });
        defer s.close(io);
        var wb: [256]u8 = undefined;
        var w = s.writer(io, &wb);
        try w.interface.writeAll("POST /_codex_auth_oauth_broker/shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        try w.interface.flush();
        var rb: [256]u8 = undefined;
        var sl: [1][]u8 = .{&rb};
        const rn = try s.read(io, &sl);
        try std.testing.expect(std.mem.find(u8, rb[0..rn], "403 Forbidden") != null);
    }

    const sendRawGet = struct {
        fn call(alloc: std.mem.Allocator, port: u16, path: []const u8) ![]u8 {
            const addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
            const s = try addr.connect(app_runtime.io(), .{ .mode = .stream });
            defer s.close(app_runtime.io());
            var wb: [512]u8 = undefined;
            var w = s.writer(app_runtime.io(), &wb);
            try w.interface.print("GET {s} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", .{path});
            try w.interface.flush();
            var resp = std.ArrayList(u8).empty;
            errdefer resp.deinit(alloc);
            var rb: [512]u8 = undefined;
            while (true) {
                var sl: [1][]u8 = .{&rb};
                const n = s.read(app_runtime.io(), &sl) catch break;
                if (n == 0) break;
                try resp.appendSlice(alloc, rb[0..n]);
            }
            return try resp.toOwnedSlice(alloc);
        }
    }.call;

    // Out-of-order completion: Window B finishes before Window A!
    const resp_b = try sendRawGet(allocator, broker_port, "/auth/callback?code=cb&state=state_window_B_5678");
    defer allocator.free(resp_b);
    try std.testing.expect(std.mem.find(u8, resp_b, "CALLBACK_FOR_WINDOW_B") != null);

    const resp_a = try sendRawGet(allocator, broker_port, "/auth/callback?code=ca&state=state_window_A_1234");
    defer allocator.free(resp_a);
    try std.testing.expect(std.mem.find(u8, resp_a, "CALLBACK_FOR_WINDOW_A") != null);
}

test "CLI parser supports vpn accounts, vpn totp, and login 2FA flags without leaks" {
    const allocator = std.testing.allocator;

    const add_args = [_][:0]const u8{ "codex-auth", "vpn", "accounts", "add", "a@b.com", "pw", "JBSWY3DPEHPK3PXP", "--profile", "vpn-1" };
    var r_add = try cli.commands.parseArgs(allocator, &add_args);
    cli.commands.freeParseResult(allocator, &r_add);

    const imp_args = [_][:0]const u8{ "codex-auth", "vpn", "accounts", "import", "/tmp/accts.txt" };
    var r_imp = try cli.commands.parseArgs(allocator, &imp_args);
    cli.commands.freeParseResult(allocator, &r_imp);

    const log_batch = [_][:0]const u8{ "codex-auth", "vpn", "accounts", "login", "--all" };
    var r_lb = try cli.commands.parseArgs(allocator, &log_batch);
    cli.commands.freeParseResult(allocator, &r_lb);

    const totp_args = [_][:0]const u8{ "codex-auth", "vpn", "totp", "a@b.com", "--watch", "--copy" };
    var r_totp = try cli.commands.parseArgs(allocator, &totp_args);
    cli.commands.freeParseResult(allocator, &r_totp);

    const login_2fa = [_][:0]const u8{ "codex-auth", "login", "--email", "a@b.com", "--password", "pw", "--totp", "JBSWY3DPEHPK3PXP", "--no-activate" };
    var r_l2 = try cli.commands.parseArgs(allocator, &login_2fa);
    cli.commands.freeParseResult(allocator, &r_l2);

    // Bad-flag leak checks.
    const bad_add = [_][:0]const u8{ "codex-auth", "vpn", "accounts", "add", "a@b.com", "pw", "--unknown" };
    var r_ba = try cli.commands.parseArgs(allocator, &bad_add);
    cli.commands.freeParseResult(allocator, &r_ba);

    const bad_login = [_][:0]const u8{ "codex-auth", "login", "--email", "a@b.com", "--password", "pw", "--totp", "JBSWY3DPEHPK3PXP", "--bad" };
    var r_bl = try cli.commands.parseArgs(allocator, &bad_login);
    cli.commands.freeParseResult(allocator, &r_bl);

    // Flexible --creds, --terminal, and single-arg add/login leak checks.
    const add_raw = [_][:0]const u8{ "codex-auth", "vpn", "accounts", "add", "u@ex.com | %RGy#3e | RMUIRS762J6A4CVDBXMXBRUFGOMP3EAB" };
    var r_ar = try cli.commands.parseArgs(allocator, &add_raw);
    cli.commands.freeParseResult(allocator, &r_ar);

    const log_creds = [_][:0]const u8{ "codex-auth", "vpn", "accounts", "login", "--creds", "u@ex.com | pw | RMUIRS762J6A4CVDBXMXBRUFGOMP3EAB" };
    var r_lc = try cli.commands.parseArgs(allocator, &log_creds);
    cli.commands.freeParseResult(allocator, &r_lc);

    const login_term = [_][:0]const u8{ "codex-auth", "login", "--terminal", "--creds", "RMUIRS762J6A4CVDBXMXBRUFGOMP3EAB;pw;u@ex.com", "--no-prompt" };
    var r_lt = try cli.commands.parseArgs(allocator, &login_term);
    cli.commands.freeParseResult(allocator, &r_lt);

    const login_pos = [_][:0]const u8{ "codex-auth", "login", "u@ex.com | pw | RMUIRS762J6A4CVDBXMXBRUFGOMP3EAB" };
    var r_lp = try cli.commands.parseArgs(allocator, &login_pos);
    cli.commands.freeParseResult(allocator, &r_lp);
}

test "Flexible credential parser handles arbitrary delimiters and field orderings" {
    const allocator = std.testing.allocator;

    const Case = struct {
        line: []const u8,
        want_email: []const u8,
        want_pass: []const u8,
        want_totp: []const u8,
        require_email: bool = true,
    };

    const cases = [_]Case{
        .{
            .line = "police_jacuzzi9a@icloud.com | %RGyBnTHsH#t&3#e | RMUIRS762J6A4CVDBXMXBRUFGOMP3EAB",
            .want_email = "police_jacuzzi9a@icloud.com",
            .want_pass = "%RGyBnTHsH#t&3#e",
            .want_totp = "RMUIRS762J6A4CVDBXMXBRUFGOMP3EAB",
        },
        .{
            .line = "RMUIRS762J6A4CVDBXMXBRUFGOMP3EAB:%RGyBnTHsH#t&3#e:police_jacuzzi9a@icloud.com",
            .want_email = "police_jacuzzi9a@icloud.com",
            .want_pass = "%RGyBnTHsH#t&3#e",
            .want_totp = "RMUIRS762J6A4CVDBXMXBRUFGOMP3EAB",
        },
        .{
            .line = "Nhincaigi7979;IPDT3XFUI2YQXYEZASEWPM22PI3GHUXZ;doroliaxeetteeri@googlemail.com",
            .want_email = "doroliaxeetteeri@googlemail.com",
            .want_pass = "Nhincaigi7979",
            .want_totp = "IPDT3XFUI2YQXYEZASEWPM22PI3GHUXZ",
        },
        .{
            .line = "doroliaxeetteeri@googlemail.com | pass:with:colons | IPDT3XFUI2YQXYEZASEWPM22PI3GHUXZ",
            .want_email = "doroliaxeetteeri@googlemail.com",
            .want_pass = "pass:with:colons",
            .want_totp = "IPDT3XFUI2YQXYEZASEWPM22PI3GHUXZ",
        },
        .{
            .line = "IPDT3XFUI2YQXYEZASEWPM22PI3GHUXZ  doroliaxeetteeri@googlemail.com  Nhincaigi7979",
            .want_email = "doroliaxeetteeri@googlemail.com",
            .want_pass = "Nhincaigi7979",
            .want_totp = "IPDT3XFUI2YQXYEZASEWPM22PI3GHUXZ",
        },
        .{
            .line = "otpauth://totp/OpenAI:test@example.com?secret=JBSWY3DPEHPK3PXP&issuer=OpenAI | myPass!9 | test@example.com",
            .want_email = "test@example.com",
            .want_pass = "myPass!9",
            .want_totp = "otpauth://totp/OpenAI:test@example.com?secret=JBSWY3DPEHPK3PXP&issuer=OpenAI",
        },
        .{
            .line = "RMUIRS762J6A4CVDBXMXBRUFGOMP3EAB",
            .want_email = "",
            .want_pass = "",
            .want_totp = "RMUIRS762J6A4CVDBXMXBRUFGOMP3EAB",
            .require_email = false,
        },
    };

    for (cases) |c| {
        var parsed = try vpn.manager.parseFlexibleCredentialLineAlloc(allocator, c.line, c.require_email);
        defer parsed.deinit(allocator);
        try std.testing.expectEqualStrings(c.want_email, parsed.email);
        try std.testing.expectEqualStrings(c.want_pass, parsed.password);
        try std.testing.expectEqualStrings(c.want_totp, parsed.totp_secret);
    }

    // Regression: delimiters in password must not corrupt email; lowercase passphrases must not be treated as TOTP.
    {
        var p1 = try vpn.manager.parseFlexibleCredentialLineAlloc(allocator, "alice@example.com:pass|word", true);
        defer p1.deinit(allocator);
        try std.testing.expectEqualStrings("alice@example.com", p1.email);
        try std.testing.expectEqualStrings("pass|word", p1.password);
        try std.testing.expectEqualStrings("", p1.totp_secret);

        var p2 = try vpn.manager.parseFlexibleCredentialLineAlloc(allocator, "alice@example.com:correcthorsebattery", true);
        defer p2.deinit(allocator);
        try std.testing.expectEqualStrings("alice@example.com", p2.email);
        try std.testing.expectEqualStrings("correcthorsebattery", p2.password);
        try std.testing.expectEqualStrings("", p2.totp_secret);

        // Broken 3-field line must NOT fall back into storing the entire line as email.
        try std.testing.expectError(
            error.InvalidBatchCredentialsFormat,
            vpn.manager.parseFlexibleCredentialLineAlloc(allocator, "alice@example.com:p:ass:not_a_totp_key!", true),
        );
    }

    // Regression: otpauth percent-decoding and hotp rejection.
    {
        var cfg = try vpn.totp.parseSecretOrUriAlloc(allocator, "otpauth://totp/OpenAI:a@b.com?secret=JBSWY3DPEHPK3PXP%3D%3D#frag");
        defer cfg.deinit(allocator);
        try std.testing.expectError(
            error.InvalidTotpSecret,
            vpn.totp.parseSecretOrUriAlloc(allocator, "otpauth://hotp/OpenAI:a@b.com?secret=JBSWY3DPEHPK3PXP"),
        );
    }

    // Regression: profile ID path traversal rejection & IPv4-mapped IPv6 rejection.
    try std.testing.expect(vpn.store.isValidProfileId("vpn-1fd34cc861eb"));
    try std.testing.expect(!vpn.store.isValidProfileId("../tmp/pwn"));
    try std.testing.expect(!vpn.store.isValidProfileId("a/b"));
    try std.testing.expect(!vpn.probe.isValidPublicIp("::ffff:127.0.0.1"));
    try std.testing.expect(!vpn.probe.isValidPublicIp("::ffff:10.0.0.1"));
    try std.testing.expect(vpn.probe.isValidPublicIp("203.23.179.142"));
}

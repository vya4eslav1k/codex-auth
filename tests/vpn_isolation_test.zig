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

const std = @import("std");
const builtin = @import("builtin");
const app_runtime = @import("../core/runtime.zig");
const auth = @import("../auth/auth.zig");
const registry = @import("../registry/root.zig");
const store_mod = @import("store.zig");
const probe_mod = @import("probe.zig");
const tunnel_mod = @import("tunnel.zig");

pub const gateway_pid_filename = "gateway.pid";
pub const gateway_token_filename = "gateway.token";
pub const gateway_state_filename = "gateway.state.json";

pub const RouteEntry = struct {
    account_key: []u8,
    profile_id: []u8,
    upstream_port: u16,
    pinned_ip: []u8,
    verified_ok: bool,

    pub fn deinit(self: *RouteEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.account_key);
        allocator.free(self.profile_id);
        allocator.free(self.pinned_ip);
        self.* = undefined;
    }
};

pub const GatewayState = struct {
    active_account_key: ?[]u8 = null,
    active_profile_id: ?[]u8 = null,
    active_upstream_port: u16 = 0,
    active_pinned_ip: ?[]u8 = null,
    strict: bool = true,
    verified_ok: bool = false,
    generation: u64 = 1,
    routes: std.ArrayList(RouteEntry) = .empty,

    pub fn deinit(self: *GatewayState, allocator: std.mem.Allocator) void {
        if (self.active_account_key) |v| allocator.free(v);
        if (self.active_profile_id) |v| allocator.free(v);
        if (self.active_pinned_ip) |v| allocator.free(v);
        for (self.routes.items) |*r| r.deinit(allocator);
        self.routes.deinit(allocator);
        self.* = undefined;
    }

    pub fn findRouteByAccountKey(self: *const GatewayState, account_key: []const u8) ?*const RouteEntry {
        for (self.routes.items) |*r| {
            if (std.mem.eql(u8, r.account_key, account_key)) return r;
        }
        return null;
    }
};

pub fn gatewayPidPathAlloc(allocator: std.mem.Allocator, codex_home: []const u8) ![]u8 {
    const dir = try store_mod.runtimeDirAlloc(allocator, codex_home);
    defer allocator.free(dir);
    return std.Io.Dir.path.join(allocator, &.{ dir, gateway_pid_filename });
}

pub fn gatewayTokenPathAlloc(allocator: std.mem.Allocator, codex_home: []const u8) ![]u8 {
    const dir = try store_mod.runtimeDirAlloc(allocator, codex_home);
    defer allocator.free(dir);
    return std.Io.Dir.path.join(allocator, &.{ dir, gateway_token_filename });
}

pub fn gatewayStatePathAlloc(allocator: std.mem.Allocator, codex_home: []const u8) ![]u8 {
    const dir = try store_mod.runtimeDirAlloc(allocator, codex_home);
    defer allocator.free(dir);
    return std.Io.Dir.path.join(allocator, &.{ dir, gateway_state_filename });
}

pub fn ensureGatewayTokenAlloc(allocator: std.mem.Allocator, codex_home: []const u8) ![]u8 {
    const dir = try store_mod.runtimeDirAlloc(allocator, codex_home);
    defer allocator.free(dir);
    try registry.ensurePrivateDir(dir);

    const token_path = try gatewayTokenPathAlloc(allocator, codex_home);
    defer allocator.free(token_path);

    if (std.Io.Dir.cwd().openFile(app_runtime.io(), token_path, .{})) |file| {
        defer file.close(app_runtime.io());
        const raw = try registry.readFileAlloc(file, allocator, 1024);
        defer allocator.free(raw);
        const trimmed = std.mem.trim(u8, raw, &std.ascii.whitespace);
        if (trimmed.len >= 16) return try allocator.dupe(u8, trimmed);
    } else |_| {}

    var raw_bytes: [16]u8 = undefined;
    app_runtime.io().random(&raw_bytes);
    const hex = "0123456789abcdef";
    var token: [32]u8 = undefined;
    for (raw_bytes, 0..) |b, i| {
        token[i * 2] = hex[b >> 4];
        token[i * 2 + 1] = hex[b & 0x0f];
    }
    const payload = try allocator.print("{s}\n", .{token[0..]});
    defer allocator.free(payload);
    try store_mod.writePrivateAtomicFile(allocator, token_path, payload);
    return try allocator.dupe(u8, token[0..]);
}

pub fn buildGatewayStateFromStore(
    allocator: std.mem.Allocator,
    store: *const store_mod.VpnStore,
    active_account_key: ?[]const u8,
    generation: u64,
    active_verified_ok: bool,
) !GatewayState {
    var state: GatewayState = .{
        .strict = store.strict,
        .generation = generation,
        .verified_ok = false,
    };
    errdefer state.deinit(allocator);

    for (store.bindings.items) |*b| {
        const profile = store.findProfileByIdConst(b.profile_id) orelse continue;
        const ok = profile.status == .healthy and
            profile.local_http_port != 0 and
            std.mem.eql(u8, profile.pinned_egress_ip, b.pinned_egress_ip);

        const key_copy = try allocator.dupe(u8, b.account_key);
        errdefer allocator.free(key_copy);
        const pid_copy = try allocator.dupe(u8, b.profile_id);
        errdefer allocator.free(pid_copy);
        const ip_copy = try allocator.dupe(u8, b.pinned_egress_ip);
        errdefer allocator.free(ip_copy);
        try state.routes.append(allocator, .{
            .account_key = key_copy,
            .profile_id = pid_copy,
            .upstream_port = profile.local_http_port,
            .pinned_ip = ip_copy,
            .verified_ok = ok,
        });
    }

    if (active_account_key) |key| {
        state.active_account_key = try allocator.dupe(u8, key);
        if (state.findRouteByAccountKey(key)) |route| {
            state.active_profile_id = try allocator.dupe(u8, route.profile_id);
            state.active_upstream_port = route.upstream_port;
            state.active_pinned_ip = try allocator.dupe(u8, route.pinned_ip);
            state.verified_ok = route.verified_ok and active_verified_ok;
        }
    }

    return state;
}

pub fn writeGatewayState(allocator: std.mem.Allocator, codex_home: []const u8, state: *const GatewayState) !void {
    const dir = try store_mod.runtimeDirAlloc(allocator, codex_home);
    defer allocator.free(dir);
    try registry.ensurePrivateDir(dir);

    const path = try gatewayStatePathAlloc(allocator, codex_home);
    defer allocator.free(path);

    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer, .options = .{ .whitespace = .indent_2 } };

    try jw.beginObject();
    try jw.objectField("active_account_key");
    try jw.write(state.active_account_key);
    try jw.objectField("active_profile_id");
    try jw.write(state.active_profile_id);
    try jw.objectField("active_upstream_port");
    try jw.write(state.active_upstream_port);
    try jw.objectField("active_pinned_ip");
    try jw.write(state.active_pinned_ip);
    try jw.objectField("strict");
    try jw.write(state.strict);
    try jw.objectField("verified_ok");
    try jw.write(state.verified_ok);
    try jw.objectField("generation");
    try jw.write(state.generation);
    try jw.objectField("routes");
    try jw.beginArray();
    for (state.routes.items) |*r| {
        try jw.beginObject();
        try jw.objectField("account_key");
        try jw.write(r.account_key);
        try jw.objectField("profile_id");
        try jw.write(r.profile_id);
        try jw.objectField("upstream_port");
        try jw.write(r.upstream_port);
        try jw.objectField("pinned_ip");
        try jw.write(r.pinned_ip);
        try jw.objectField("verified_ok");
        try jw.write(r.verified_ok);
        try jw.endObject();
    }
    try jw.endArray();
    try jw.endObject();
    try out.writer.writeAll("\n");

    const encoded = try out.toOwnedSlice();
    defer allocator.free(encoded);
    try store_mod.writePrivateAtomicFile(allocator, path, encoded);
}

pub fn loadGatewayState(allocator: std.mem.Allocator, codex_home: []const u8) !?GatewayState {
    const path = try gatewayStatePathAlloc(allocator, codex_home);
    defer allocator.free(path);

    var file = std.Io.Dir.cwd().openFile(app_runtime.io(), path, .{}) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer file.close(app_runtime.io());
    const data = try registry.readFileAlloc(file, allocator, 4 * 1024 * 1024);
    defer allocator.free(data);

    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, data, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return null;
    const obj = parsed.value.object;

    var state: GatewayState = .{};
    errdefer state.deinit(allocator);

    if (obj.get("active_account_key")) |v| {
        if (v == .string and v.string.len > 0) state.active_account_key = try allocator.dupe(u8, v.string);
    }
    if (obj.get("active_profile_id")) |v| {
        if (v == .string and v.string.len > 0) state.active_profile_id = try allocator.dupe(u8, v.string);
    }
    if (obj.get("active_pinned_ip")) |v| {
        if (v == .string and v.string.len > 0) state.active_pinned_ip = try allocator.dupe(u8, v.string);
    }
    if (obj.get("active_upstream_port")) |v| {
        if (v == .integer and v.integer >= 0 and v.integer <= 65535) state.active_upstream_port = @intCast(v.integer);
    }
    if (obj.get("strict")) |v| {
        if (v == .bool) state.strict = v.bool;
    }
    if (obj.get("verified_ok")) |v| {
        if (v == .bool) state.verified_ok = v.bool;
    }
    if (obj.get("generation")) |v| {
        if (v == .integer and v.integer >= 0) state.generation = @intCast(v.integer);
    }
    if (obj.get("routes")) |routes_val| {
        if (routes_val == .array) {
            for (routes_val.array.items) |item| {
                if (item != .object) continue;
                const ro = item.object;
                const ak = if (ro.get("account_key")) |v| (if (v == .string) v.string else continue) else continue;
                const pid = if (ro.get("profile_id")) |v| (if (v == .string) v.string else continue) else continue;
                const pip = if (ro.get("pinned_ip")) |v| (if (v == .string) v.string else continue) else continue;
                const up = if (ro.get("upstream_port")) |v| (if (v == .integer and v.integer >= 0 and v.integer <= 65535) @as(u16, @intCast(v.integer)) else 0) else 0;
                const ok = if (ro.get("verified_ok")) |v| (if (v == .bool) v.bool else false) else false;
                try state.routes.append(allocator, .{
                    .account_key = try allocator.dupe(u8, ak),
                    .profile_id = try allocator.dupe(u8, pid),
                    .upstream_port = up,
                    .pinned_ip = try allocator.dupe(u8, pip),
                    .verified_ok = ok,
                });
            }
        }
    }

    return state;
}

pub fn nextGeneration(allocator: std.mem.Allocator, codex_home: []const u8) u64 {
    var prev_opt = loadGatewayState(allocator, codex_home) catch null;
    if (prev_opt) |*prev| {
        defer prev.deinit(allocator);
        return prev.generation + 1;
    }
    return 1;
}

/// Verifies both that the loopback port is open and that the process listening
/// on it is THIS `codex_home`'s authenticated Hermetic Session Gateway.
pub fn isGatewayRunning(allocator: std.mem.Allocator, codex_home: []const u8, port: u16) bool {
    if (!probe_mod.isLoopbackPortOpen(port)) return false;
    return notifyGatewayControl(allocator, codex_home, port, "ping");
}

pub fn notifyGatewayControl(allocator: std.mem.Allocator, codex_home: []const u8, port: u16, action: []const u8) bool {
    const token = ensureGatewayTokenAlloc(allocator, codex_home) catch return false;
    defer allocator.free(token);

    const addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    const stream = addr.connect(app_runtime.io(), .{
        .mode = .stream,
    }) catch return false;
    defer stream.close(app_runtime.io());

    const req = allocator.print(
        "POST /_codex_auth_control/{s} HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nX-Codex-Auth-Token: {s}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        .{ action, port, token },
    ) catch return false;
    defer allocator.free(req);

    var wbuf: [512]u8 = undefined;
    var writer = stream.writer(app_runtime.io(), &wbuf);
    writer.interface.writeAll(req) catch return false;
    writer.interface.flush() catch return false;

    var rbuf: [256]u8 = undefined;
    var bufs: [1][]u8 = .{&rbuf};
    const n = stream.read(app_runtime.io(), &bufs) catch return false;
    return n > 0 and std.mem.find(u8, rbuf[0..n], "200 OK") != null;
}

pub fn stopGateway(allocator: std.mem.Allocator, codex_home: []const u8, port: u16) void {
    const stopped_cleanly = notifyGatewayControl(allocator, codex_home, port, "shutdown");
    const pid_path = gatewayPidPathAlloc(allocator, codex_home) catch return;
    defer allocator.free(pid_path);
    if (tunnel_mod.readPidFile(allocator, pid_path)) |pid| {
        if (!stopped_cleanly or tunnel_mod.isPidAlive(pid)) {
            tunnel_mod.terminatePidMatching(allocator, pid, "codex-auth");
        }
    }
    std.Io.Dir.cwd().deleteFile(app_runtime.io(), pid_path) catch {};
}

/// Spawn the built-in `codex-auth vpn gateway` daemon process in the background
/// so sessions survive after short-lived CLI commands return.
pub fn ensureGatewayDaemonRunning(allocator: std.mem.Allocator, codex_home: []const u8, port: u16) !void {
    if (isGatewayRunning(allocator, codex_home, port)) return;

    const self_exe = try std.process.executablePathAlloc(app_runtime.io(), allocator);
    defer allocator.free(self_exe);

    const port_str = try allocator.print("{d}", .{port});
    defer allocator.free(port_str);

    var env_map = try app_runtime.getEnvMap(allocator);
    defer env_map.deinit();
    try env_map.put("CODEX_HOME", codex_home);

    const child = try std.process.spawn(app_runtime.io(), .{
        .argv = &.{ self_exe, "vpn", "gateway", "--port", port_str },
        .environ_map = &env_map,
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
        .pgid = if (comptime builtin.target.os.tag == .windows) null else 0,
        .create_no_window = true,
    });

    if (comptime builtin.target.os.tag != .windows) {
        if (child.id) |pid| {
            const pid_path = try gatewayPidPathAlloc(allocator, codex_home);
            defer allocator.free(pid_path);
            try tunnel_mod.writePidFile(allocator, pid_path, @intCast(pid));
        }
    }

    if (!probe_mod.waitForLoopbackPort(port, 3000) or !isGatewayRunning(allocator, codex_home, port)) {
        return error.VpnGatewayStartFailed;
    }
}

// ---------------------------------------------------------------------------
// Built-in Hermetic Local Session Gateway HTTP/CONNECT Proxy Server
// ---------------------------------------------------------------------------

const ActiveConn = struct {
    id: u64,
    client: std.Io.net.Stream,
    upstream: std.Io.net.Stream,
    account_key: []u8,
    upstream_port: u16,
    pinned_mode: bool,
    generation: u64,
};

const GatewayServerCtx = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    codex_home: []const u8,
    token: []const u8,
    listen_port: u16,
    server: *std.Io.net.Server,
    shutdown_requested: std.atomic.Value(bool) = .init(false),
    active_workers: std.atomic.Value(usize) = .init(0),
    next_conn_id: std.atomic.Value(u64) = .init(1),
    active_generation: std.atomic.Value(u64) = .init(0),
    conns_mutex: std.Io.Mutex = .init,
    conns: std.ArrayList(ActiveConn) = .empty,

    fn deinit(self: *GatewayServerCtx) void {
        self.conns_mutex.lockUncancelable(self.io);
        defer self.conns_mutex.unlock(self.io);
        // All worker threads have already exited and unregistered their connections.
        std.debug.assert(self.conns.items.len == 0);
        self.conns.deinit(self.allocator);
    }

    fn allocConnArg(self: *GatewayServerCtx, client: std.Io.net.Stream) !*ConnThreadArg {
        self.conns_mutex.lockUncancelable(self.io);
        defer self.conns_mutex.unlock(self.io);
        const arg = try self.allocator.create(ConnThreadArg);
        arg.* = .{ .ctx = self, .client = client };
        return arg;
    }

    fn destroyConnArg(self: *GatewayServerCtx, arg: *ConnThreadArg) void {
        self.conns_mutex.lockUncancelable(self.io);
        defer self.conns_mutex.unlock(self.io);
        self.allocator.destroy(arg);
    }

    fn registerConn(
        self: *GatewayServerCtx,
        client: std.Io.net.Stream,
        upstream: std.Io.net.Stream,
        account_key: []const u8,
        upstream_port: u16,
        pinned_mode: bool,
        generation: u64,
    ) !u64 {
        const id = self.next_conn_id.fetchAdd(1, .monotonic);

        self.conns_mutex.lockUncancelable(self.io);
        defer self.conns_mutex.unlock(self.io);

        if (self.shutdown_requested.load(.acquire)) return error.GatewayShuttingDown;
        if (!pinned_mode and self.active_generation.load(.acquire) > generation) {
            return error.StaleRouteGeneration;
        }

        const key_copy = try self.allocator.dupe(u8, account_key);
        errdefer self.allocator.free(key_copy);

        try self.conns.append(self.allocator, .{
            .id = id,
            .client = client,
            .upstream = upstream,
            .account_key = key_copy,
            .upstream_port = upstream_port,
            .pinned_mode = pinned_mode,
            .generation = generation,
        });
        return id;
    }

    fn unregisterConn(self: *GatewayServerCtx, id: u64) void {
        self.conns_mutex.lockUncancelable(self.io);
        defer self.conns_mutex.unlock(self.io);
        for (self.conns.items, 0..) |*c, idx| {
            if (c.id == id) {
                self.allocator.free(c.account_key);
                _ = self.conns.swapRemove(idx);
                return;
            }
        }
    }

    /// Immediately tear down every active dynamic-session tunnel that does not match
    /// the new active account/generation, AND any pinned-account tunnel whose route
    /// was invalidated or failed over to a different upstream port.
    fn dropStaleConnectionsForState(self: *GatewayServerCtx, state: *const GatewayState) void {
        self.conns_mutex.lockUncancelable(self.io);
        defer self.conns_mutex.unlock(self.io);
        for (self.conns.items) |*c| {
            if (c.pinned_mode) {
                const route = state.findRouteByAccountKey(c.account_key);
                const still_valid = route != null and route.?.verified_ok and route.?.upstream_port == c.upstream_port;
                if (!still_valid) {
                    c.client.shutdown(self.io, .both) catch {};
                    c.upstream.shutdown(self.io, .both) catch {};
                }
                continue;
            }
            const same_acct = if (state.active_account_key) |ak| std.mem.eql(u8, c.account_key, ak) else false;
            if (!state.verified_ok or !same_acct or c.generation < state.generation or c.upstream_port != state.active_upstream_port) {
                c.client.shutdown(self.io, .both) catch {};
                c.upstream.shutdown(self.io, .both) catch {};
            }
        }
    }

    fn dropAllConnections(self: *GatewayServerCtx) void {
        self.conns_mutex.lockUncancelable(self.io);
        defer self.conns_mutex.unlock(self.io);
        for (self.conns.items) |*c| {
            c.client.shutdown(self.io, .both) catch {};
            c.upstream.shutdown(self.io, .both) catch {};
        }
    }
};

const ConnThreadArg = struct {
    ctx: *GatewayServerCtx,
    client: std.Io.net.Stream,
};

/// Run the Hermetic Local Session Gateway server in the foreground.
/// Listens strictly on 127.0.0.1:<port> — never affects system proxy or other processes.
const max_gateway_workers: usize = 256;

fn setSocketTimeoutSeconds(stream: std.Io.net.Stream, secs: u32) void {
    if (comptime builtin.target.os.tag == .windows) return;
    const tv = std.c.timeval{
        .sec = @intCast(secs),
        .usec = 0,
    };
    _ = std.c.setsockopt(stream.socket.handle, std.c.SOL.SOCKET, std.c.SO.RCVTIMEO, &tv, @sizeOf(std.c.timeval));
    _ = std.c.setsockopt(stream.socket.handle, std.c.SOL.SOCKET, std.c.SO.SNDTIMEO, &tv, @sizeOf(std.c.timeval));
}

pub fn runGatewayServer(allocator: std.mem.Allocator, codex_home: []const u8, port: u16) !void {
    const io = app_runtime.io();
    const token = try ensureGatewayTokenAlloc(allocator, codex_home);
    defer allocator.free(token);

    if (comptime builtin.target.os.tag != .windows) {
        const pid_path = try gatewayPidPathAlloc(allocator, codex_home);
        defer allocator.free(pid_path);
        const self_pid = std.c.getpid();
        try tunnel_mod.writePidFile(allocator, pid_path, @intCast(self_pid));
    }

    const listen_addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    var server = try listen_addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);

    var ctx: GatewayServerCtx = .{
        .allocator = allocator,
        .io = io,
        .codex_home = codex_home,
        .token = token,
        .listen_port = server.socket.address.getPort(),
        .server = &server,
    };
    defer {
        ctx.shutdown_requested.store(true, .release);
        ctx.dropAllConnections();
        while (ctx.active_workers.load(.acquire) > 0) {
            std.Io.sleep(io, .fromMilliseconds(2), .awake) catch {};
        }
        ctx.deinit();
    }

    while (!ctx.shutdown_requested.load(.acquire)) {
        const client = server.accept(io) catch |err| {
            if (ctx.shutdown_requested.load(.acquire)) break;
            if (err == error.SocketNotListening or err == error.Canceled) break;
            std.Io.sleep(io, .fromMilliseconds(20), .awake) catch {};
            continue;
        };
        if (ctx.shutdown_requested.load(.acquire)) {
            client.close(io);
            break;
        }

        if (ctx.active_workers.load(.acquire) >= max_gateway_workers) {
            sendSimpleHttpResponse(io, client, "503 Service Unavailable", "worker-limit", null, "Gateway worker limit reached\n");
            client.close(io);
            continue;
        }

        const arg = ctx.allocConnArg(client) catch {
            client.close(io);
            continue;
        };
        _ = ctx.active_workers.fetchAdd(1, .acq_rel);
        const thread = std.Thread.spawn(.{}, handleClientThread, .{arg}) catch {
            _ = ctx.active_workers.fetchSub(1, .acq_rel);
            ctx.destroyConnArg(arg);
            client.close(io);
            continue;
        };
        thread.detach();
    }
}

fn handleClientThread(arg: *ConnThreadArg) void {
    const ctx = arg.ctx;
    const client = arg.client;
    ctx.destroyConnArg(arg);
    defer _ = ctx.active_workers.fetchSub(1, .acq_rel);
    defer client.close(ctx.io);

    handleClientConnection(ctx, client) catch {};
}

fn sendSimpleHttpResponse(
    io: std.Io,
    stream: std.Io.net.Stream,
    status_line: []const u8,
    reason_header: ?[]const u8,
    extra_header: ?[]const u8,
    body: []const u8,
) void {
    var wbuf: [1024]u8 = undefined;
    var writer = stream.writer(io, &wbuf);
    writer.interface.print("HTTP/1.1 {s}\r\n", .{status_line}) catch return;
    if (reason_header) |h| {
        writer.interface.print("X-Codex-Auth-Isolation: {s}\r\n", .{h}) catch return;
    }
    if (extra_header) |eh| {
        writer.interface.print("{s}\r\n", .{eh}) catch return;
    }
    writer.interface.print("Content-Type: text/plain\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ body.len, body }) catch return;
    writer.interface.flush() catch {};
}

const ResolvedRoute = struct {
    account_key: []u8,
    upstream_port: u16,
    pinned_mode: bool,
    generation: u64,
};

fn handleClientConnection(ctx: *GatewayServerCtx, client: std.Io.net.Stream) !void {
    // Bound initial header read so idle preconnect sockets never wedge shutdown.
    setSocketTimeoutSeconds(client, 5);
    var header_buf: [16 * 1024]u8 = undefined;
    var total_read: usize = 0;
    var header_end: ?usize = null;

    while (total_read < header_buf.len) {
        var slices: [1][]u8 = .{header_buf[total_read..]};
        const n = client.read(ctx.io, &slices) catch return;
        if (n == 0) return;
        total_read += n;
        if (std.mem.find(u8, header_buf[0..total_read], "\r\n\r\n")) |idx| {
            header_end = idx + 4;
            break;
        }
    }
    const hdr_len = header_end orelse {
        sendSimpleHttpResponse(ctx.io, client, "400 Bad Request", "malformed-headers", null, "Invalid HTTP proxy request\n");
        return;
    };
    // Clear socket timeout before long-lived streaming / WebSocket tunnel relay.
    setSocketTimeoutSeconds(client, 0);
    const raw_headers = header_buf[0..hdr_len];
    const trailing_bytes = header_buf[hdr_len..total_read];

    const first_line_end = std.mem.find(u8, raw_headers, "\r\n") orelse return;
    const request_line = raw_headers[0..first_line_end];

    // Scope per-connection parsing/forwarding allocations to an Arena freed BEFORE long-lived TCP relay.
    var upstream: std.Io.net.Stream = undefined;
    var conn_id: u64 = 0;
    {
        var arena_state = std.heap.ArenaAllocator.init(app_runtime.fastAllocator());
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        // Built-in local authenticated control endpoint.
        if (std.mem.startsWith(u8, request_line, "POST /_codex_auth_control/")) {
            const hdr_token = findHeaderValue(raw_headers, "X-Codex-Auth-Token");
            if (hdr_token == null or !timingSafeEql(hdr_token.?, ctx.token)) {
                sendSimpleHttpResponse(ctx.io, client, "403 Forbidden", "unauthorized-control", null, "Forbidden\n");
                return;
            }
            if (std.mem.startsWith(u8, request_line, "POST /_codex_auth_control/ping")) {
                sendSimpleHttpResponse(ctx.io, client, "200 OK", "pong", null, "OK");
                return;
            }
            if (std.mem.startsWith(u8, request_line, "POST /_codex_auth_control/shutdown")) {
                ctx.shutdown_requested.store(true, .release);
                ctx.dropAllConnections();
                sendSimpleHttpResponse(ctx.io, client, "200 OK", "shutdown", null, "OK");
                // Wake blocking accept() cleanly on all platforms (macOS shutdown on listening fd returns ENOTCONN).
                const wake_addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(ctx.listen_port) };
                if (wake_addr.connect(ctx.io, .{ .mode = .stream })) |wake_stream| {
                    wake_stream.close(ctx.io);
                } else |_| {}
                return;
            }
            if (std.mem.startsWith(u8, request_line, "POST /_codex_auth_control/reload")) {
                var st_opt = try loadGatewayState(arena, ctx.codex_home);
                if (st_opt) |*st| {
                    ctx.active_generation.store(st.generation, .release);
                    ctx.dropStaleConnectionsForState(st);
                } else {
                    ctx.dropAllConnections();
                }
                sendSimpleHttpResponse(ctx.io, client, "200 OK", "reloaded", null, "OK");
                return;
            }
            sendSimpleHttpResponse(ctx.io, client, "404 Not Found", "unknown-control", null, "Not Found\n");
            return;
        }

        // Resolve hermetic route: Mode 1 (pinned Proxy-Authorization) or Mode 2 (active session).
        const route = resolveHermeticRoute(ctx, arena, raw_headers) catch |err| {
            switch (err) {
                error.ProxyAuthRequired => {
                    sendSimpleHttpResponse(
                        ctx.io,
                        client,
                        "407 Proxy Authentication Required",
                        "proxy-auth-required",
                        "Proxy-Authenticate: Basic realm=\"codex-auth-vpn\"",
                        "Invalid proxy credentials.\n",
                    );
                },
                error.AuthIdentityMismatch => {
                    sendSimpleHttpResponse(ctx.io, client, "403 Forbidden", @errorName(err), null, "Hermetic VPN isolation blocked request.\n");
                },
                else => {
                    sendSimpleHttpResponse(ctx.io, client, "503 Service Unavailable", @errorName(err), null, "Hermetic VPN isolation blocked request.\n");
                },
            }
            return;
        };

        // Connect strictly to the bound local Xray HTTP proxy (NEVER direct to target!).
        const upstream_addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(route.upstream_port) };
        upstream = upstream_addr.connect(ctx.io, .{
            .mode = .stream,
        }) catch {
            sendSimpleHttpResponse(ctx.io, client, "503 Service Unavailable", "upstream-xray-unreachable", null, "Bound VPN tunnel is not reachable.\n");
            return;
        };

        conn_id = ctx.registerConn(client, upstream, route.account_key, route.upstream_port, route.pinned_mode, route.generation) catch |err| {
            upstream.close(ctx.io);
            sendSimpleHttpResponse(ctx.io, client, "503 Service Unavailable", @errorName(err), null, "Hermetic VPN route changed.\n");
            return;
        };

        const is_connect = std.ascii.startsWithIgnoreCase(request_line, "CONNECT ");
        const forwarded_headers = rewriteProxyHeadersAlloc(arena, raw_headers, !is_connect) catch {
            ctx.unregisterConn(conn_id);
            upstream.close(ctx.io);
            return;
        };

        var wbuf: [4096]u8 = undefined;
        var up_writer = upstream.writer(ctx.io, &wbuf);
        up_writer.interface.writeAll(forwarded_headers) catch {
            ctx.unregisterConn(conn_id);
            upstream.close(ctx.io);
            return;
        };
        if (trailing_bytes.len > 0) {
            up_writer.interface.writeAll(trailing_bytes) catch {
                ctx.unregisterConn(conn_id);
                upstream.close(ctx.io);
                return;
            };
        }
        up_writer.interface.flush() catch {
            ctx.unregisterConn(conn_id);
            upstream.close(ctx.io);
            return;
        };
    }

    defer ctx.unregisterConn(conn_id);
    defer upstream.close(ctx.io);

    // Bidirectional TCP relay (works for both HTTPS CONNECT tunnels and Connection: close plain HTTP).
    relayBidirectional(ctx.io, client, upstream);
}

fn resolveHermeticRoute(
    ctx: *GatewayServerCtx,
    allocator: std.mem.Allocator,
    raw_headers: []const u8,
) !ResolvedRoute {
    var state = (try loadGatewayState(allocator, ctx.codex_home)) orelse return error.VpnRouteUnbound;
    defer state.deinit(allocator);

    // Monotonically advance active_generation (never regress under concurrent reloads!).
    const prev_gen = ctx.active_generation.fetchMax(state.generation, .acq_rel);
    if (state.generation < prev_gen) {
        return error.VpnTunnelUnverified;
    }
    if (state.generation > prev_gen) {
        ctx.dropStaleConnectionsForState(&state);
    }

    // Mode 1: Pinned single-account proxy auth (`http://<account_key>:<gateway_token>@127.0.0.1:<port>`).
    // Fail-closed: if Proxy-Authorization is supplied with invalid credentials, return 407 immediately —
    // NEVER fall through to Mode 2!
    if (findHeaderValue(raw_headers, "Proxy-Authorization")) |auth_hdr| {
        const pinned_key = (try parseBasicProxyAuthAccountAlloc(allocator, auth_hdr, ctx.token)) orelse
            return error.ProxyAuthRequired;
        defer allocator.free(pinned_key);
        const route = state.findRouteByAccountKey(pinned_key) orelse return error.VpnRouteUnbound;
        if (!route.verified_ok or route.upstream_port == 0) return error.VpnTunnelUnverified;
        return .{
            .account_key = try allocator.dupe(u8, route.account_key),
            .upstream_port = route.upstream_port,
            .pinned_mode = true,
            .generation = state.generation,
        };
    }

    // Mode 2: Active-session dynamic gateway — strictly verify live auth.json matches bound active account!
    const active_key = state.active_account_key orelse return error.VpnRouteUnbound;
    if (!state.verified_ok or state.active_upstream_port == 0) return error.VpnTunnelUnverified;

    if (state.strict) {
        const live_id = readLiveAuthIdentityAlloc(allocator, ctx.codex_home);
        switch (live_id) {
            .missing => {},
            .invalid => return error.AuthIdentityMismatch,
            .chatgpt => |rk| {
                defer allocator.free(rk);
                if (!std.mem.eql(u8, rk, active_key)) {
                    return error.AuthIdentityMismatch;
                }
            },
            .apikey_sha256 => |hash_hex| {
                defer allocator.free(hash_hex);
                const suffix = try allocator.print("::{s}", .{hash_hex});
                defer allocator.free(suffix);
                if (!std.mem.startsWith(u8, active_key, "apikey::") or !std.mem.endsWith(u8, active_key, suffix)) {
                    return error.AuthIdentityMismatch;
                }
            },
        }
    }

    return .{
        .account_key = try allocator.dupe(u8, active_key),
        .upstream_port = state.active_upstream_port,
        .pinned_mode = false,
        .generation = state.generation,
    };
}

const LiveAuthIdentity = union(enum) {
    missing,
    invalid,
    chatgpt: []u8,
    apikey_sha256: []u8,
};

fn readLiveAuthIdentityAlloc(allocator: std.mem.Allocator, codex_home: []const u8) LiveAuthIdentity {
    const auth_path = registry.activeAuthPath(allocator, codex_home) catch return .invalid;
    defer allocator.free(auth_path);

    std.Io.Dir.cwd().access(app_runtime.io(), auth_path, .{}) catch |err| switch (err) {
        error.FileNotFound => return .missing,
        else => return .invalid,
    };

    const info = auth.parseAuthInfo(allocator, auth_path) catch return .invalid;
    defer info.deinit(allocator);

    if (info.auth_mode == .apikey) {
        const api_key = info.openai_api_key orelse return .invalid;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(api_key, &digest, .{});
        const hex_chars = "0123456789abcdef";
        const out = allocator.alloc(u8, 64) catch return .invalid;
        for (digest, 0..) |b, i| {
            out[i * 2] = hex_chars[b >> 4];
            out[i * 2 + 1] = hex_chars[b & 0x0f];
        }
        return .{ .apikey_sha256 = out };
    }

    if (info.record_key) |rk| {
        const duped = allocator.dupe(u8, rk) catch return .invalid;
        return .{ .chatgpt = duped };
    }
    return .invalid;
}

pub fn timingSafeEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| {
        diff |= (x ^ y);
    }
    return diff == 0;
}

fn findHeaderValue(raw_headers: []const u8, name: []const u8) ?[]const u8 {
    var lines = std.mem.splitSequence(u8, raw_headers, "\r\n");
    _ = lines.next(); // skip request line
    while (lines.next()) |line| {
        if (line.len == 0) break;
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        const key = std.mem.trim(u8, line[0..colon], " \t");
        if (std.ascii.eqlIgnoreCase(key, name)) {
            return std.mem.trim(u8, line[colon + 1 ..], " \t");
        }
    }
    return null;
}

pub fn parseBasicProxyAuthAccountAlloc(allocator: std.mem.Allocator, auth_hdr: []const u8, expected_token: []const u8) !?[]u8 {
    const prefix = "Basic ";
    if (!std.ascii.startsWithIgnoreCase(auth_hdr, prefix)) return null;
    const b64 = std.mem.trim(u8, auth_hdr[prefix.len..], " \t");
    const dec_len = std.base64.standard.Decoder.calcSizeForSlice(b64) catch return null;
    const decoded = try allocator.alloc(u8, dec_len);
    defer allocator.free(decoded);
    std.base64.standard.Decoder.decode(decoded, b64) catch return null;

    // Split on the LAST ':' because account_key contains `::` (e.g. `user::acct:token`).
    const sep = std.mem.findScalarLast(u8, decoded, ':') orelse return null;
    const user = decoded[0..sep];
    const pass = decoded[sep + 1 ..];
    if (!timingSafeEql(pass, expected_token)) return null;
    if (user.len == 0) return null;
    return try allocator.dupe(u8, user);
}

fn rewriteProxyHeadersAlloc(allocator: std.mem.Allocator, raw_headers: []const u8, force_close: bool) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    var lines = std.mem.splitSequence(u8, raw_headers, "\r\n");
    var first = true;
    while (lines.next()) |line| {
        if (first) {
            first = false;
            try out.appendSlice(allocator, line);
            try out.appendSlice(allocator, "\r\n");
            continue;
        }
        if (line.len == 0) {
            if (force_close) {
                try out.appendSlice(allocator, "Connection: close\r\nProxy-Connection: close\r\n");
            }
            try out.appendSlice(allocator, "\r\n");
            break;
        }
        if (std.mem.findScalar(u8, line, ':')) |colon| {
            const key = std.mem.trim(u8, line[0..colon], " \t");
            if (std.ascii.eqlIgnoreCase(key, "Proxy-Authorization")) continue;
            if (force_close and (std.ascii.eqlIgnoreCase(key, "Connection") or std.ascii.eqlIgnoreCase(key, "Proxy-Connection"))) continue;
        }
        try out.appendSlice(allocator, line);
        try out.appendSlice(allocator, "\r\n");
    }
    return try out.toOwnedSlice(allocator);
}

const RelayHalfArg = struct {
    io: std.Io,
    src: std.Io.net.Stream,
    dst: std.Io.net.Stream,
};

fn relayHalf(arg: RelayHalfArg) void {
    var buf: [16 * 1024]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var writer = arg.dst.writer(arg.io, &wbuf);
    var write_failed = false;
    while (true) {
        var slices: [1][]u8 = .{&buf};
        const n = arg.src.read(arg.io, &slices) catch break;
        if (n == 0) break;
        writer.interface.writeAll(buf[0..n]) catch {
            write_failed = true;
            break;
        };
        writer.interface.flush() catch {
            write_failed = true;
            break;
        };
    }
    if (write_failed) {
        arg.src.shutdown(arg.io, .both) catch {};
        arg.dst.shutdown(arg.io, .both) catch {};
    } else {
        arg.dst.shutdown(arg.io, .send) catch {};
    }
}

fn relayBidirectional(io: std.Io, client: std.Io.net.Stream, upstream: std.Io.net.Stream) void {
    const t = std.Thread.spawn(.{}, relayHalf, .{RelayHalfArg{
        .io = io,
        .src = upstream,
        .dst = client,
    }}) catch {
        sendSimpleHttpResponse(io, client, "503 Service Unavailable", "relay-spawn-failed", null, "Gateway overloaded.\n");
        return;
    };
    relayHalf(.{ .io = io, .src = client, .dst = upstream });
    t.join();
}

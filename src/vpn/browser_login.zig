const std = @import("std");
const builtin = @import("builtin");
const app_runtime = @import("../core/runtime.zig");
const auth = @import("../auth/auth.zig");
const http_child = @import("../api/http_child.zig");
const http_executable = @import("../api/http_executable.zig");
const io_util = @import("../core/io_util.zig");
const registry = @import("../registry/root.zig");
const store_mod = @import("store.zig");
const probe_mod = @import("probe.zig");
const tunnel_mod = @import("tunnel.zig");
const totp_mod = @import("totp.zig");

pub const openai_client_id = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const openai_authorize_url = "https://auth.openai.com/oauth/authorize";
pub const openai_token_url = "https://auth.openai.com/oauth/token";
pub const openai_device_url = "https://auth.openai.com/codex/device";
pub const default_callback_port: u16 = 1455;
pub const browser_bin_env = "CODEX_AUTH_BROWSER_BIN";
pub const token_url_env = "CODEX_AUTH_OAUTH_TOKEN_URL";
pub const oauth_callback_timeout_secs: i64 = 10 * 60;
const oauth_state_file_prefix = "oauth-state-";
const oauth_state_file_suffix = ".port";
const oauth_broker_idle_shutdown_secs: i64 = 15;

pub const LoginDisplayHints = struct {
    profile_id: ?[]const u8 = null,
    email: ?[]const u8 = null,
    password: ?[]const u8 = null,
    totp_secret: ?[]const u8 = null,
};

pub const BrowserKind = enum {
    chromium,
    firefox,
    custom,
};

pub const DetectedBrowser = struct {
    path: []u8,
    kind: BrowserKind,

    pub fn deinit(self: *DetectedBrowser, allocator: std.mem.Allocator) void {
        allocator.free(self.path);
        self.* = undefined;
    }
};

pub fn detectCleanBrowserAlloc(allocator: std.mem.Allocator) !?DetectedBrowser {
    if (try registry.getNonEmptyEnvVarOwned(allocator, browser_bin_env)) |env_bin| {
        const kind: BrowserKind = if (std.ascii.findIgnoreCase(env_bin, "firefox") != null)
            .firefox
        else if (std.ascii.findIgnoreCase(env_bin, "chrome") != null or
            std.ascii.findIgnoreCase(env_bin, "chromium") != null or
            std.ascii.findIgnoreCase(env_bin, "brave") != null or
            std.ascii.findIgnoreCase(env_bin, "edge") != null)
            .chromium
        else
            .custom;
        return .{ .path = env_bin, .kind = kind };
    }

    if (builtin.target.os.tag == .macos) {
        const mac_chromium_paths = [_][]const u8{
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        };
        for (mac_chromium_paths) |p| {
            if (isExecutable(p)) {
                return .{ .path = try allocator.dupe(u8, p), .kind = .chromium };
            }
        }
        const mac_firefox = "/Applications/Firefox.app/Contents/MacOS/firefox";
        if (isExecutable(mac_firefox)) {
            return .{ .path = try allocator.dupe(u8, mac_firefox), .kind = .firefox };
        }
    } else if (builtin.target.os.tag == .linux) {
        const linux_chromium = [_][]const u8{ "google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser", "microsoft-edge" };
        for (linux_chromium) |name| {
            if (http_executable.ensureExecutableAvailableAlloc(allocator, name)) |p| {
                return .{ .path = p, .kind = .chromium };
            } else |_| {}
        }
        if (http_executable.ensureExecutableAvailableAlloc(allocator, "firefox")) |p| {
            return .{ .path = p, .kind = .firefox };
        } else |_| {}
    }

    return null;
}

fn isExecutable(path: []const u8) bool {
    const stat = std.Io.Dir.cwd().statFile(app_runtime.io(), path, .{}) catch return false;
    if (stat.kind != .file) return false;
    if (builtin.target.os.tag != .windows) {
        std.Io.Dir.cwd().access(app_runtime.io(), path, .{ .execute = true }) catch return false;
    }
    return true;
}

/// Build arguments for launching a completely fresh, cache-free, incognito browser window
/// optionally pinned strictly to a session HTTP proxy (`127.0.0.1:<proxy_port>`).
pub fn buildCleanBrowserArgvAlloc(
    allocator: std.mem.Allocator,
    browser: *const DetectedBrowser,
    ephemeral_profile_dir: []const u8,
    proxy_port: ?u16,
    url: []const u8,
) !struct {
    argv: [][]const u8,
    owned_strings: [][]u8,

    pub fn deinit(self: *@This(), alloc: std.mem.Allocator) void {
        for (self.owned_strings) |s| alloc.free(s);
        alloc.free(self.owned_strings);
        alloc.free(self.argv);
    }
} {
    var argv = std.ArrayList([]const u8).empty;
    errdefer argv.deinit(allocator);
    var owned = std.ArrayList([]u8).empty;
    errdefer {
        for (owned.items) |s| allocator.free(s);
        owned.deinit(allocator);
    }

    try argv.append(allocator, browser.path);

    switch (browser.kind) {
        .chromium => {
            const udd = try allocator.print("--user-data-dir={s}", .{ephemeral_profile_dir});
            try owned.append(allocator, udd);
            try argv.append(allocator, udd);
            try argv.appendSlice(allocator, &.{
                "--incognito",
                "--new-window",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-application-cache",
                "--disk-cache-size=1",
                "--media-cache-size=1",
            });
            if (proxy_port) |port| {
                const proxy_arg = try allocator.print("--proxy-server=http://127.0.0.1:{d}", .{port});
                try owned.append(allocator, proxy_arg);
                try argv.append(allocator, proxy_arg);
                try argv.append(allocator, "--proxy-bypass-list=localhost;127.0.0.1;[::1]");
                try argv.append(allocator, "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1");
                try argv.append(allocator, "--force-webrtc-ip-handling-policy=disable_non_proxied_udp");
            }
            try argv.append(allocator, url);
        },
        .firefox => {
            try argv.appendSlice(allocator, &.{
                "-no-remote",
                "-profile",
                ephemeral_profile_dir,
                "-private-window",
                url,
            });
        },
        .custom => {
            try argv.append(allocator, url);
        },
    }

    return .{
        .argv = try argv.toOwnedSlice(allocator),
        .owned_strings = try owned.toOwnedSlice(allocator),
    };
}

fn writeFirefoxProxyPrefs(allocator: std.mem.Allocator, profile_dir: []const u8, proxy_port: ?u16) !void {
    const user_js_path = try std.Io.Dir.path.join(allocator, &.{ profile_dir, "user.js" });
    defer allocator.free(user_js_path);
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    try out.writer.writeAll("user_pref(\"browser.cache.disk.enable\", false);\n");
    try out.writer.writeAll("user_pref(\"browser.cache.memory.enable\", false);\n");
    try out.writer.writeAll("user_pref(\"browser.privatebrowsing.autostart\", true);\n");
    if (proxy_port) |port| {
        try out.writer.print("user_pref(\"network.proxy.type\", 1);\n", .{});
        try out.writer.print("user_pref(\"network.proxy.http\", \"127.0.0.1\");\n", .{});
        try out.writer.print("user_pref(\"network.proxy.http_port\", {d});\n", .{port});
        try out.writer.print("user_pref(\"network.proxy.ssl\", \"127.0.0.1\");\n", .{});
        try out.writer.print("user_pref(\"network.proxy.ssl_port\", {d});\n", .{port});
        try out.writer.print("user_pref(\"network.proxy.no_proxies_on\", \"localhost, 127.0.0.1, ::1\");\n", .{});
        try out.writer.writeAll("user_pref(\"network.trr.mode\", 5);\n");
        try out.writer.writeAll("user_pref(\"media.peerconnection.enabled\", false);\n");
    }
    const content = try out.toOwnedSlice();
    defer allocator.free(content);
    try store_mod.writePrivateAtomicFile(allocator, user_js_path, content);
}

pub fn generateUniqueDirNameAlloc(allocator: std.mem.Allocator, prefix: []const u8) ![]u8 {
    var rnd: [6]u8 = undefined;
    app_runtime.io().random(&rnd);
    const hex = "0123456789abcdef";
    var suffix: [12]u8 = undefined;
    for (rnd, 0..) |b, i| {
        suffix[i * 2] = hex[b >> 4];
        suffix[i * 2 + 1] = hex[b & 0x0f];
    }
    const stamp = std.Io.Timestamp.now(app_runtime.io(), .real).toMilliseconds();
    if (comptime builtin.target.os.tag == .windows) {
        return allocator.print("{s}-{d}-{s}", .{ prefix, stamp, suffix[0..] });
    }
    const pid = std.c.getpid();
    return allocator.print("{s}-{d}-{d}-{s}", .{ prefix, pid, stamp, suffix[0..] });
}

pub fn generatePkcePairAlloc(allocator: std.mem.Allocator) !struct {
    verifier: []u8,
    challenge: []u8,
    state: []u8,
} {
    var raw_verifier: [32]u8 = undefined;
    var raw_state: [24]u8 = undefined;
    app_runtime.io().random(&raw_verifier);
    app_runtime.io().random(&raw_state);

    const enc = std.base64.url_safe_no_pad.Encoder;
    const verifier = try allocator.alloc(u8, enc.calcSize(raw_verifier.len));
    errdefer allocator.free(verifier);
    _ = enc.encode(verifier, &raw_verifier);

    var sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(verifier, &sha, .{});
    const challenge = try allocator.alloc(u8, enc.calcSize(sha.len));
    errdefer allocator.free(challenge);
    _ = enc.encode(challenge, &sha);

    const state = try allocator.alloc(u8, enc.calcSize(raw_state.len));
    errdefer allocator.free(state);
    _ = enc.encode(state, &raw_state);

    return .{
        .verifier = verifier,
        .challenge = challenge,
        .state = state,
    };
}

/// RFC 3986 percent-encoding for `application/x-www-form-urlencoded` values.
pub fn percentEncodeAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    const hex = "0123456789ABCDEF";
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    for (input) |b| {
        if (std.ascii.isAlphanumeric(b) or b == '-' or b == '_' or b == '.' or b == '~') {
            try out.append(allocator, b);
        } else {
            try out.append(allocator, '%');
            try out.append(allocator, hex[b >> 4]);
            try out.append(allocator, hex[b & 0x0f]);
        }
    }
    return try out.toOwnedSlice(allocator);
}

fn shutdownBrowserGracefully(io: std.Io, child: *std.process.Child) void {
    if (comptime builtin.target.os.tag != .windows) {
        if (child.id) |pid| {
            _ = std.c.kill(-pid, std.c.SIG.TERM);
            var waited_ms: usize = 0;
            var exited = false;
            while (waited_ms < 300) : (waited_ms += 25) {
                var status: c_int = 0;
                const r = std.c.waitpid(pid, &status, std.c.W.NOHANG);
                if (r == pid or r < 0) {
                    exited = true;
                    break;
                }
                std.Io.sleep(io, .fromMilliseconds(25), .awake) catch break;
            }
            if (!exited) {
                _ = std.c.kill(-pid, std.c.SIG.KILL);
            }
        }
    }
    child.kill(io);
}

// ---------------------------------------------------------------------------
// Live Auto-Refreshing 2FA TOTP Ticker (prints a new code every time it expires)
// ---------------------------------------------------------------------------

const TotpTickerCtx = struct {
    io: std.Io,
    config: totp_mod.TotpConfig,
    done: *std.atomic.Value(bool),
};

fn totpTickerThread(ctx: *TotpTickerCtx) void {
    var stderr_io: io_util.Stderr = undefined;
    stderr_io.init();
    const out = stderr_io.out();

    var last_counter: ?u64 = null;
    while (!ctx.done.load(.acquire)) {
        const now_sec = std.Io.Timestamp.now(ctx.io, .real).toSeconds();
        const code = totp_mod.generateCodeAt(&ctx.config, now_sec);
        if (last_counter == null) {
            out.print("[2FA] Code: {s}  (valid for {d}s)\n", .{ code.slice(), code.remaining_secs }) catch {};
            out.flush() catch {};
            last_counter = code.counter;
        } else if (code.counter != last_counter.?) {
            out.print("[2FA] Previous code expired -> New code: {s}  (valid for {d}s)\n", .{ code.slice(), code.remaining_secs }) catch {};
            out.flush() catch {};
            last_counter = code.counter;
        }
        std.Io.sleep(ctx.io, .fromMilliseconds(250), .awake) catch return;
    }
}

// ---------------------------------------------------------------------------
// Multi-Window OAuth Callback Broker (routes 127.0.0.1:1455 callbacks by `state`)
// ---------------------------------------------------------------------------

fn isSafeOAuthState(state: []const u8) bool {
    if (state.len < 8 or state.len > 128) return false;
    for (state) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
    }
    return true;
}

pub fn oauthStatePortFilePathAlloc(allocator: std.mem.Allocator, codex_home: []const u8, state: []const u8) ![]u8 {
    if (!isSafeOAuthState(state)) return error.OAuthStateMismatch;
    const runtime_dir = try store_mod.runtimeDirAlloc(allocator, codex_home);
    defer allocator.free(runtime_dir);
    const filename = try allocator.print("{s}{s}{s}", .{ oauth_state_file_prefix, state, oauth_state_file_suffix });
    defer allocator.free(filename);
    return std.Io.Dir.path.join(allocator, &.{ runtime_dir, filename });
}

fn setStreamTimeoutSeconds(stream: std.Io.net.Stream, secs: u32) void {
    if (comptime builtin.target.os.tag == .windows) return;
    const tv = std.c.timeval{
        .sec = @intCast(secs),
        .usec = 0,
    };
    _ = std.c.setsockopt(stream.socket.handle, std.c.SOL.SOCKET, std.c.SO.RCVTIMEO, &tv, @sizeOf(std.c.timeval));
    _ = std.c.setsockopt(stream.socket.handle, std.c.SOL.SOCKET, std.c.SO.SNDTIMEO, &tv, @sizeOf(std.c.timeval));
}

fn codexHomeFingerprintHex(codex_home: []const u8) [16]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(codex_home, &digest, .{});
    const hex = "0123456789abcdef";
    var out: [16]u8 = undefined;
    for (digest[0..8], 0..) |b, i| {
        out[i * 2] = hex[b >> 4];
        out[i * 2 + 1] = hex[b & 0x0f];
    }
    return out;
}

fn oauthBrokerTokenPathAlloc(allocator: std.mem.Allocator, codex_home: []const u8) ![]u8 {
    const dir = try store_mod.runtimeDirAlloc(allocator, codex_home);
    defer allocator.free(dir);
    return std.Io.Dir.path.join(allocator, &.{ dir, "oauth-broker.token" });
}

fn ensureOAuthBrokerTokenAlloc(allocator: std.mem.Allocator, codex_home: []const u8) ![]u8 {
    const path = try oauthBrokerTokenPathAlloc(allocator, codex_home);
    defer allocator.free(path);
    if (std.Io.Dir.cwd().openFile(app_runtime.io(), path, .{})) |file| {
        defer file.close(app_runtime.io());
        const existing = registry.readFileAlloc(file, allocator, 256) catch "";
        defer if (existing.len > 0) allocator.free(existing);
        const trimmed = std.mem.trim(u8, existing, &std.ascii.whitespace);
        if (trimmed.len >= 32) return try allocator.dupe(u8, trimmed);
    } else |_| {}

    var rnd: [16]u8 = undefined;
    app_runtime.io().random(&rnd);
    const hex = "0123456789abcdef";
    var token = try allocator.alloc(u8, 32);
    errdefer allocator.free(token);
    for (rnd, 0..) |b, i| {
        token[i * 2] = hex[b >> 4];
        token[i * 2 + 1] = hex[b & 0x0f];
    }
    const line = try allocator.print("{s}\n", .{token});
    defer {
        std.crypto.secureZero(u8, line);
        allocator.free(line);
    }
    try store_mod.writePrivateAtomicFile(allocator, path, line);
    return token;
}

pub fn shutdownOAuthBroker(allocator: std.mem.Allocator, codex_home: []const u8, port: u16) void {
    const io = app_runtime.io();
    const token = ensureOAuthBrokerTokenAlloc(allocator, codex_home) catch return;
    defer {
        std.crypto.secureZero(u8, token);
        allocator.free(token);
    }
    const addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    const s = addr.connect(io, .{ .mode = .stream }) catch return;
    defer s.close(io);
    setStreamTimeoutSeconds(s, 2);
    var wb: [512]u8 = undefined;
    var w = s.writer(io, &wb);
    w.interface.print(
        "POST /_codex_auth_oauth_broker/shutdown HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nX-Codex-Auth-Token: {s}\r\nConnection: close\r\n\r\n",
        .{ port, token },
    ) catch return;
    w.interface.flush() catch return;
    var rb: [128]u8 = undefined;
    var sl: [1][]u8 = .{&rb};
    _ = s.read(io, &sl) catch {};
}

fn pingOAuthBrokerForHome(io: std.Io, codex_home: []const u8, port: u16) bool {
    const addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    const stream = addr.connect(io, .{ .mode = .stream }) catch return false;
    defer stream.close(io);
    setStreamTimeoutSeconds(stream, 2);
    var wbuf: [256]u8 = undefined;
    var writer = stream.writer(io, &wbuf);
    writer.interface.print(
        "GET /_codex_auth_oauth_broker/ping HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nConnection: close\r\n\r\n",
        .{port},
    ) catch return false;
    writer.interface.flush() catch return false;

    var rbuf: [256]u8 = undefined;
    var slices: [1][]u8 = .{&rbuf};
    const n = stream.read(io, &slices) catch return false;
    const fp = codexHomeFingerprintHex(codex_home);
    return n > 0 and
        std.mem.find(u8, rbuf[0..n], "codex-auth-oauth-broker") != null and
        std.mem.find(u8, rbuf[0..n], &fp) != null;
}

fn ensureOAuthBrokerRunning(allocator: std.mem.Allocator, codex_home: []const u8, port: u16) !void {
    const io = app_runtime.io();
    if (pingOAuthBrokerForHome(io, codex_home, port)) return;

    // Brief retry in case a previous broker is mid-shutdown (avoids false OAuthCallbackPortInUse race).
    var wait_checks: usize = 0;
    while (probe_mod.isLoopbackPortOpen(port) and wait_checks < 10) : (wait_checks += 1) {
        if (pingOAuthBrokerForHome(io, codex_home, port)) return;
        std.Io.sleep(io, .fromMilliseconds(100), .awake) catch break;
    }
    if (probe_mod.isLoopbackPortOpen(port)) return error.OAuthCallbackPortInUse;

    const self_exe = try std.process.executablePathAlloc(io, allocator);
    defer allocator.free(self_exe);
    const port_str = try allocator.print("{d}", .{port});
    defer allocator.free(port_str);

    var env_map = try app_runtime.getEnvMap(allocator);
    defer env_map.deinit();
    try env_map.put("CODEX_HOME", codex_home);

    _ = try std.process.spawn(io, .{
        .argv = &.{ self_exe, "vpn", "oauth-broker", "--port", port_str },
        .environ_map = &env_map,
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
        .pgid = if (comptime builtin.target.os.tag == .windows) null else 0,
        .create_no_window = true,
    });

    const deadline_ms = std.Io.Timestamp.now(io, .real).toMilliseconds() + 3000;
    while (std.Io.Timestamp.now(io, .real).toMilliseconds() < deadline_ms) {
        if (pingOAuthBrokerForHome(io, codex_home, port)) return;
        std.Io.sleep(io, .fromMilliseconds(50), .awake) catch break;
    }
    return error.OAuthCallbackPortInUse;
}

fn hasActiveOAuthStateFiles(allocator: std.mem.Allocator, codex_home: []const u8) bool {
    const io = app_runtime.io();
    const runtime_dir = store_mod.runtimeDirAlloc(allocator, codex_home) catch return false;
    defer allocator.free(runtime_dir);

    var dir = std.Io.Dir.cwd().openDir(io, runtime_dir, .{ .iterate = true }) catch return false;
    defer dir.close(io);
    var it = dir.iterate();
    var any_live = false;
    while (it.next(io) catch null) |entry| {
        if (std.mem.startsWith(u8, entry.name, oauth_state_file_prefix) and
            std.mem.endsWith(u8, entry.name, oauth_state_file_suffix))
        {
            const full_path = std.Io.Dir.path.join(allocator, &.{ runtime_dir, entry.name }) catch continue;
            defer allocator.free(full_path);
            const live = blk: {
                var f = std.Io.Dir.cwd().openFile(io, full_path, .{}) catch break :blk false;
                defer f.close(io);
                const raw = registry.readFileAlloc(f, allocator, 64) catch break :blk false;
                defer allocator.free(raw);
                const p = std.fmt.parseInt(u16, std.mem.trim(u8, raw, &std.ascii.whitespace), 10) catch break :blk false;
                break :blk p != 0 and probe_mod.isLoopbackPortOpen(p);
            };
            if (live) {
                any_live = true;
            } else {
                // Prune orphaned state files left behind by Ctrl+C / force-closed terminal windows.
                std.Io.Dir.cwd().deleteFile(io, full_path) catch {};
            }
        }
    }
    return any_live;
}

const BrokerWatchdogCtx = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    codex_home: []const u8,
    port: u16,
    stop: *std.atomic.Value(bool),
    last_activity_ms: *std.atomic.Value(i64),
    idle_shutdown: bool,
};

fn brokerIdleWatchdogThread(ctx: BrokerWatchdogCtx) void {
    if (!ctx.idle_shutdown) return;
    var empty_since_ms: ?i64 = null;
    while (!ctx.stop.load(.acquire)) {
        std.Io.sleep(ctx.io, .fromMilliseconds(500), .awake) catch return;
        if (ctx.stop.load(.acquire)) return;
        const now_ms = std.Io.Timestamp.now(ctx.io, .real).toMilliseconds();
        const recently_pinged = (now_ms - ctx.last_activity_ms.load(.acquire)) < oauth_broker_idle_shutdown_secs * 1000;
        if (recently_pinged or hasActiveOAuthStateFiles(ctx.allocator, ctx.codex_home)) {
            empty_since_ms = null;
        } else {
            if (empty_since_ms == null) {
                empty_since_ms = now_ms;
            } else if (now_ms - empty_since_ms.? >= oauth_broker_idle_shutdown_secs * 1000) {
                // Double-check before committing shutdown to close the race with newly starting terminals.
                if (hasActiveOAuthStateFiles(ctx.allocator, ctx.codex_home)) {
                    empty_since_ms = null;
                    continue;
                }
                ctx.stop.store(true, .release);
                const wake_addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(ctx.port) };
                if (wake_addr.connect(ctx.io, .{ .mode = .stream })) |s| s.close(ctx.io) else |_| {}
                return;
            }
        }
    }
}

const BrokerClientArg = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    codex_home: []const u8,
    token: []const u8,
    actual_port: u16,
    stream: std.Io.net.Stream,
    stop: *std.atomic.Value(bool),
    last_activity_ms: *std.atomic.Value(i64),
    active_workers: *std.atomic.Value(usize),
};

fn brokerClientThreadMain(arg: *BrokerClientArg) void {
    const allocator = arg.allocator;
    const io = arg.io;
    const codex_home = arg.codex_home;
    const token = arg.token;
    const actual_port = arg.actual_port;
    const stream = arg.stream;
    const stop = arg.stop;
    const last_activity_ms = arg.last_activity_ms;
    const active_workers = arg.active_workers;
    allocator.destroy(arg);
    defer _ = active_workers.fetchSub(1, .acq_rel);
    defer stream.close(io);

    handleOAuthBrokerClient(allocator, io, codex_home, token, actual_port, stream, stop, last_activity_ms);
}

/// Run the lightweight local OAuth callback state router on `127.0.0.1:<port>` (typically 1455).
/// Dispatches concurrent browser logins to their own ephemeral local callback listeners by `state`,
/// and exits automatically once no active login sessions remain.
pub fn runOAuthBrokerServer(allocator: std.mem.Allocator, codex_home: []const u8, port: u16, auto_idle_exit: bool) !void {
    const io = app_runtime.io();
    const token = try ensureOAuthBrokerTokenAlloc(allocator, codex_home);
    defer {
        std.crypto.secureZero(u8, token);
        allocator.free(token);
    }

    const listen_addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    var server = listen_addr.listen(io, .{ .reuse_address = true }) catch |err| switch (err) {
        error.AddressInUse => return error.OAuthCallbackPortInUse,
        else => return err,
    };
    defer server.deinit(io);
    const actual_port = server.socket.address.getPort();

    var stop = std.atomic.Value(bool).init(false);
    var last_activity_ms = std.atomic.Value(i64).init(std.Io.Timestamp.now(io, .real).toMilliseconds());
    var active_workers = std.atomic.Value(usize).init(0);

    const watchdog = std.Thread.spawn(.{}, brokerIdleWatchdogThread, .{BrokerWatchdogCtx{
        .allocator = allocator,
        .io = io,
        .codex_home = codex_home,
        .port = actual_port,
        .stop = &stop,
        .last_activity_ms = &last_activity_ms,
        .idle_shutdown = auto_idle_exit,
    }}) catch null;
    defer {
        stop.store(true, .release);
        if (watchdog) |t| t.join();
        while (active_workers.load(.acquire) > 0) {
            std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
        }
    }

    while (!stop.load(.acquire)) {
        const stream = server.accept(io) catch |err| {
            if (stop.load(.acquire)) break;
            if (err == error.SocketNotListening or err == error.Canceled) break;
            std.Io.sleep(io, .fromMilliseconds(20), .awake) catch {};
            continue;
        };
        if (stop.load(.acquire)) {
            stream.close(io);
            break;
        }
        if (active_workers.load(.acquire) >= 64) {
            stream.close(io);
            continue;
        }
        const arg = allocator.create(BrokerClientArg) catch {
            stream.close(io);
            continue;
        };
        arg.* = .{
            .allocator = allocator,
            .io = io,
            .codex_home = codex_home,
            .token = token,
            .actual_port = actual_port,
            .stream = stream,
            .stop = &stop,
            .last_activity_ms = &last_activity_ms,
            .active_workers = &active_workers,
        };
        _ = active_workers.fetchAdd(1, .acq_rel);
        const t = std.Thread.spawn(.{}, brokerClientThreadMain, .{arg}) catch {
            _ = active_workers.fetchSub(1, .acq_rel);
            allocator.destroy(arg);
            stream.close(io);
            continue;
        };
        t.detach();
    }
}

fn headerValueCaseInsensitive(raw_headers: []const u8, name: []const u8) ?[]const u8 {
    var lines = std.mem.splitSequence(u8, raw_headers, "\r\n");
    _ = lines.next(); // request line
    while (lines.next()) |line| {
        if (line.len == 0) break;
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, line[0..colon], " \t"), name)) {
            return std.mem.trim(u8, line[colon + 1 ..], " \t");
        }
    }
    return null;
}

fn constantTimeSliceEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| diff |= (x ^ y);
    return diff == 0;
}

fn handleOAuthBrokerClient(
    allocator: std.mem.Allocator,
    io: std.Io,
    codex_home: []const u8,
    token: []const u8,
    actual_port: u16,
    stream: std.Io.net.Stream,
    stop: *std.atomic.Value(bool),
    last_activity_ms: *std.atomic.Value(i64),
) void {
    setStreamTimeoutSeconds(stream, 5);
    var buf: [16 * 1024]u8 = undefined;
    var total_read: usize = 0;
    var found_end = false;
    while (total_read < buf.len) {
        var slices: [1][]u8 = .{buf[total_read..]};
        const n = stream.read(io, &slices) catch return;
        if (n == 0) break;
        total_read += n;
        if (std.mem.find(u8, buf[0..total_read], "\r\n\r\n") != null) {
            found_end = true;
            break;
        }
    }
    if (total_read == 0 or !found_end) return;

    const req = buf[0..total_read];
    const line_end = std.mem.find(u8, req, "\r\n") orelse return;
    const first_line = req[0..line_end];

    if (std.mem.startsWith(u8, first_line, "GET /_codex_auth_oauth_broker/ping")) {
        last_activity_ms.store(std.Io.Timestamp.now(io, .real).toMilliseconds(), .release);
        const fp = codexHomeFingerprintHex(codex_home);
        var body_buf: [64]u8 = undefined;
        const body = std.fmt.bufPrint(&body_buf, "codex-auth-oauth-broker:{s}\n", .{fp[0..]}) catch "codex-auth-oauth-broker\n";
        sendPlainText(io, stream, "200 OK", body);
        return;
    }
    if (std.mem.startsWith(u8, first_line, "POST /_codex_auth_oauth_broker/shutdown")) {
        const hdr_tok = headerValueCaseInsensitive(req, "X-Codex-Auth-Token") orelse {
            sendPlainText(io, stream, "403 Forbidden", "Forbidden\n");
            return;
        };
        if (!constantTimeSliceEql(hdr_tok, token)) {
            sendPlainText(io, stream, "403 Forbidden", "Forbidden\n");
            return;
        }
        stop.store(true, .release);
        sendPlainText(io, stream, "200 OK", "OK\n");
        const wake_addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(actual_port) };
        if (wake_addr.connect(io, .{ .mode = .stream })) |s| s.close(io) else |_| {}
        return;
    }

    var parts = std.mem.splitScalar(u8, first_line, ' ');
    const method = parts.next() orelse return;
    const target = parts.next() orelse return;
    if (!std.mem.eql(u8, method, "GET") or !std.mem.startsWith(u8, target, "/auth/callback?")) {
        sendHtml(io, stream, "404 Not Found", "<html><body>Not found</body></html>");
        return;
    }

    const query = target["/auth/callback?".len..];
    const state_enc = extractQueryParam(query, "state") orelse {
        sendHtml(io, stream, "400 Bad Request", "<html><body>Missing OAuth state.</body></html>");
        return;
    };
    const state_dec = percentDecodeAlloc(allocator, state_enc) catch {
        sendHtml(io, stream, "400 Bad Request", "<html><body>Invalid OAuth state.</body></html>");
        return;
    };
    defer allocator.free(state_dec);

    const state_path = oauthStatePortFilePathAlloc(allocator, codex_home, state_dec) catch {
        sendHtml(io, stream, "400 Bad Request", "<html><body>Invalid OAuth state.</body></html>");
        return;
    };
    defer allocator.free(state_path);

    var file = std.Io.Dir.cwd().openFile(io, state_path, .{}) catch {
        sendHtml(io, stream, "404 Not Found", "<html><body>No active codex-auth login window matches this state.</body></html>");
        return;
    };
    defer file.close(io);
    const port_raw = registry.readFileAlloc(file, allocator, 64) catch return;
    defer allocator.free(port_raw);
    const target_port = std.fmt.parseInt(u16, std.mem.trim(u8, port_raw, &std.ascii.whitespace), 10) catch {
        sendHtml(io, stream, "502 Bad Gateway", "<html><body>Invalid login callback port.</body></html>");
        return;
    };
    if (target_port == 0 or target_port == actual_port) {
        sendHtml(io, stream, "502 Bad Gateway", "<html><body>Invalid login callback port.</body></html>");
        return;
    }

    const dst_addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(target_port) };
    const dst = dst_addr.connect(io, .{ .mode = .stream }) catch {
        sendHtml(io, stream, "502 Bad Gateway", "<html><body>Login terminal window is no longer listening.</body></html>");
        return;
    };
    defer dst.close(io);
    setStreamTimeoutSeconds(dst, 5);

    var wbuf: [4096]u8 = undefined;
    var dst_writer = dst.writer(io, &wbuf);
    dst_writer.interface.writeAll(req) catch return;
    dst_writer.interface.flush() catch return;

    var resp_buf: [8192]u8 = undefined;
    var cli_wbuf: [4096]u8 = undefined;
    var cli_writer = stream.writer(io, &cli_wbuf);
    while (true) {
        var r_slices: [1][]u8 = .{&resp_buf};
        const rn = dst.read(io, &r_slices) catch break;
        if (rn == 0) break;
        cli_writer.interface.writeAll(resp_buf[0..rn]) catch break;
        cli_writer.interface.flush() catch break;
    }
}

fn sendPlainText(io: std.Io, stream: std.Io.net.Stream, status: []const u8, body: []const u8) void {
    var wbuf: [512]u8 = undefined;
    var writer = stream.writer(io, &wbuf);
    writer.interface.print(
        "HTTP/1.1 {s}\r\nContent-Type: text/plain\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ status, body.len, body },
    ) catch return;
    writer.interface.flush() catch {};
}

/// Run an isolated OAuth 2.0 PKCE login using a brand-new cache-free browser window
/// (and optional session VPN proxy + live auto-refreshing 2FA TOTP display).
/// Supports multiple concurrent login terminals via the local port-1455 OAuth state broker.
pub fn runCleanBrowserOAuthLogin(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    login_codex_home: []const u8,
    proxy_port: ?u16,
    pinned_ip: ?[]const u8,
    hints: LoginDisplayHints,
) !void {
    const io = app_runtime.io();
    const pkce = try generatePkcePairAlloc(allocator);
    defer allocator.free(pkce.verifier);
    defer allocator.free(pkce.challenge);
    defer allocator.free(pkce.state);

    const runtime_dir = try store_mod.runtimeDirAlloc(allocator, codex_home);
    defer allocator.free(runtime_dir);
    try registry.ensurePrivateDir(runtime_dir);

    // Bind a dedicated ephemeral local callback port for THIS login window and register it
    // with the local OAuth callback broker on 127.0.0.1:1455 so N terminals can log in in parallel!
    const local_addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
    var server = try local_addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    const local_port = server.socket.address.getPort();

    const state_port_path = try oauthStatePortFilePathAlloc(allocator, codex_home, pkce.state);
    defer allocator.free(state_port_path);
    const local_port_str = try allocator.print("{d}\n", .{local_port});
    defer allocator.free(local_port_str);
    try store_mod.writePrivateAtomicFile(allocator, state_port_path, local_port_str);
    defer std.Io.Dir.cwd().deleteFile(io, state_port_path) catch {};

    try ensureOAuthBrokerRunning(allocator, codex_home, default_callback_port);

    const redirect_uri = try allocator.print("http://localhost:{d}/auth/callback", .{default_callback_port});
    defer allocator.free(redirect_uri);

    const auth_url = try allocator.print(
        "{s}?response_type=code&client_id={s}&redirect_uri=http%3A%2F%2Flocalhost%3A{d}%2Fauth%2Fcallback" ++
            "&code_challenge={s}&code_challenge_method=S256&state={s}" ++
            "&scope=openid+profile+email+offline_access&id_token_add_organizations=true&codex_cli_simplified_flow=true&originator=codex_cli_rs",
        .{ openai_authorize_url, openai_client_id, default_callback_port, pkce.challenge, pkce.state },
    );
    defer allocator.free(auth_url);

    // Ephemeral clean browser profile directory (always deleted after login).
    const browser_dir_name = try generateUniqueDirNameAlloc(allocator, "browser-clean");
    defer allocator.free(browser_dir_name);
    const ephemeral_profile_dir = try std.Io.Dir.path.join(allocator, &.{ runtime_dir, browser_dir_name });
    defer allocator.free(ephemeral_profile_dir);
    try registry.ensurePrivateDir(ephemeral_profile_dir);
    defer std.Io.Dir.cwd().deleteTree(io, ephemeral_profile_dir) catch {};

    var stderr_io: io_util.Stderr = undefined;
    stderr_io.init();
    const err_out = stderr_io.out();

    try err_out.writeAll("============================================================\n");
    if (hints.email) |e| try err_out.print("Account:   {s}\n", .{e});
    if (hints.password) |p| {
        if (p.len > 0) try err_out.print("Password:  {s}\n", .{p});
    }
    if (pinned_ip) |ip| {
        try err_out.print("VPN:       {s} (pinned IP: {s}, proxy 127.0.0.1:{?d})\n", .{
            hints.profile_id orelse "isolated",
            ip,
            proxy_port,
        });
    }
    if (hints.totp_secret) |sec| {
        if (sec.len > 0) {
            try err_out.writeAll("2FA TOTP:  live auto-refresh enabled (new 6-digit code prints on expiry)\n");
        }
    }
    try err_out.writeAll("============================================================\n");
    try err_out.flush();

    var browser_child: ?std.process.Child = null;
    defer {
        if (browser_child) |*c| {
            shutdownBrowserGracefully(io, c);
        }
    }

    var detected_browser = try detectCleanBrowserAlloc(allocator);
    if (detected_browser) |*browser| {
        defer browser.deinit(allocator);
        if (browser.kind == .firefox) {
            try writeFirefoxProxyPrefs(allocator, ephemeral_profile_dir, proxy_port);
        }
        var launch = try buildCleanBrowserArgvAlloc(allocator, browser, ephemeral_profile_dir, proxy_port, auth_url);
        defer launch.deinit(allocator);

        var env_map = if (proxy_port != null)
            try probe_mod.buildCleanProxyEnvMap(allocator)
        else
            try app_runtime.getEnvMap(allocator);
        defer env_map.deinit();
        if (proxy_port) |port| {
            const p_url = try allocator.print("http://127.0.0.1:{d}", .{port});
            defer allocator.free(p_url);
            try env_map.put("HTTP_PROXY", p_url);
            try env_map.put("HTTPS_PROXY", p_url);
            try env_map.put("ALL_PROXY", p_url);
            try env_map.put("http_proxy", p_url);
            try env_map.put("https_proxy", p_url);
            try env_map.put("all_proxy", p_url);
            try env_map.put("NO_PROXY", "localhost,127.0.0.1,::1");
            try env_map.put("no_proxy", "localhost,127.0.0.1,::1");
        }

        try err_out.print("Opening a new cache-free browser window for sign-in / registration...\n", .{});
        try err_out.print("If the browser did not open, navigate to:\n{s}\n\n", .{auth_url});
        try err_out.flush();

        browser_child = std.process.spawn(io, .{
            .argv = launch.argv,
            .environ_map = &env_map,
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
            .pgid = if (comptime builtin.target.os.tag == .windows) null else 0,
            .create_no_window = true,
        }) catch null;
    } else {
        if (proxy_port != null) {
            try err_out.print("error: VPN isolation requires a supported Chromium/Firefox browser for hermetic proxy login (refusing direct fallback).\n", .{});
            try err_out.flush();
            return error.VpnProxyBrowserRequired;
        }
        try err_out.print("No supported Chromium/Firefox browser found for cache-free launch.\n", .{});
        try err_out.print("Open this URL in a private/incognito window:\n{s}\n\n", .{auth_url});
        try err_out.flush();
    }

    // Start live auto-refreshing 2FA TOTP ticker thread if this profile has a TOTP secret.
    var totp_done = std.atomic.Value(bool).init(false);
    var totp_ctx: ?TotpTickerCtx = null;
    var totp_thread: ?std.Thread = null;
    if (hints.totp_secret) |sec| {
        if (sec.len > 0) {
            const cfg = try totp_mod.parseSecretOrUriAlloc(allocator, sec);
            totp_ctx = .{
                .io = io,
                .config = cfg,
                .done = &totp_done,
            };
            totp_thread = std.Thread.spawn(.{}, totpTickerThread, .{&totp_ctx.?}) catch null;
        }
    }
    defer {
        totp_done.store(true, .release);
        if (totp_thread) |t| t.join();
        if (totp_ctx) |*c| c.config.deinit(allocator);
    }

    // Wait for OAuth callback forwarded from 127.0.0.1:1455 to our local_port.
    const code = try acceptOAuthCallbackCodeAlloc(allocator, io, &server, pkce.state, local_port);
    defer allocator.free(code);

    // Stop TOTP ticker immediately once OAuth callback succeeds.
    totp_done.store(true, .release);

    // Exchange code for tokens STRICTLY via the session VPN proxy (if active).
    const auth_json = try exchangeOAuthCodeForAuthJsonAlloc(
        allocator,
        code,
        pkce.verifier,
        redirect_uri,
        proxy_port,
    );
    defer allocator.free(auth_json);

    const login_auth_path = try registry.activeAuthPath(allocator, login_codex_home);
    defer allocator.free(login_auth_path);
    try store_mod.writePrivateAtomicFile(allocator, login_auth_path, auth_json);
}

const TimeoutWakeCtx = struct {
    io: std.Io,
    port: u16,
    done: *std.atomic.Value(bool),
    timed_out: *std.atomic.Value(bool),
};

fn oauthTimeoutWakeThread(ctx: TimeoutWakeCtx) void {
    const deadline_ms = std.Io.Timestamp.now(ctx.io, .real).toMilliseconds() + oauth_callback_timeout_secs * 1000;
    while (!ctx.done.load(.acquire)) {
        if (std.Io.Timestamp.now(ctx.io, .real).toMilliseconds() >= deadline_ms) {
            ctx.timed_out.store(true, .release);
            const addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(ctx.port) };
            if (addr.connect(ctx.io, .{ .mode = .stream })) |s| {
                s.close(ctx.io);
            } else |_| {}
            return;
        }
        std.Io.sleep(ctx.io, .fromMilliseconds(200), .awake) catch return;
    }
}

fn acceptOAuthCallbackCodeAlloc(
    allocator: std.mem.Allocator,
    io: std.Io,
    server: *std.Io.net.Server,
    expected_state: []const u8,
    port: u16,
) ![]u8 {
    var done = std.atomic.Value(bool).init(false);
    var timed_out = std.atomic.Value(bool).init(false);
    const watchdog = std.Thread.spawn(.{}, oauthTimeoutWakeThread, .{TimeoutWakeCtx{
        .io = io,
        .port = port,
        .done = &done,
        .timed_out = &timed_out,
    }}) catch null;
    defer {
        done.store(true, .release);
        if (watchdog) |t| t.join();
    }

    while (true) {
        const stream = try server.accept(io);
        defer stream.close(io);
        if (timed_out.load(.acquire)) return error.OAuthCallbackTimedOut;
        setStreamTimeoutSeconds(stream, 5);

        var buf: [16 * 1024]u8 = undefined;
        var total_read: usize = 0;
        var found_end = false;
        while (total_read < buf.len) {
            var slices: [1][]u8 = .{buf[total_read..]};
            const n = stream.read(io, &slices) catch break;
            if (n == 0) break;
            total_read += n;
            if (std.mem.find(u8, buf[0..total_read], "\r\n\r\n") != null) {
                found_end = true;
                break;
            }
        }
        if (total_read == 0 or !found_end) continue;

        const req = buf[0..total_read];
        const line_end = std.mem.find(u8, req, "\r\n") orelse continue;
        const first_line = req[0..line_end];

        // Expect: GET /auth/callback?code=...&state=... HTTP/1.1
        var parts = std.mem.splitScalar(u8, first_line, ' ');
        const method = parts.next() orelse continue;
        const target = parts.next() orelse continue;
        if (!std.mem.eql(u8, method, "GET")) continue;
        if (!std.mem.startsWith(u8, target, "/auth/callback?")) {
            sendHtml(io, stream, "404 Not Found", "<html><body>Not found</body></html>");
            continue;
        }

        const query = target["/auth/callback?".len..];
        const code_enc = extractQueryParam(query, "code");
        const state_enc = extractQueryParam(query, "state");
        const err_enc = extractQueryParam(query, "error");

        // Validate `state` in constant time BEFORE handling `error=` or `code=` so
        // unauthenticated local probes cannot abort an in-progress login.
        const state_raw = state_enc orelse {
            sendHtml(io, stream, "400 Bad Request", "<html><body>Missing OAuth state.</body></html>");
            continue;
        };
        const state_dec = percentDecodeAlloc(allocator, state_raw) catch {
            sendHtml(io, stream, "400 Bad Request", "<html><body>Invalid OAuth state.</body></html>");
            continue;
        };
        defer allocator.free(state_dec);
        if (!constantTimeSliceEql(state_dec, expected_state)) {
            sendHtml(io, stream, "400 Bad Request", "<html><body>Invalid OAuth state.</body></html>");
            continue;
        }

        if (err_enc != null) {
            sendHtml(io, stream, "400 Bad Request", "<html><body><h2>Authentication failed</h2><p>You can close this window.</p></body></html>");
            return error.CodexLoginFailed;
        }
        if (code_enc == null) {
            sendHtml(io, stream, "400 Bad Request", "<html><body>Missing OAuth code.</body></html>");
            continue;
        }

        const code_dec = try percentDecodeAlloc(allocator, code_enc.?);
        sendHtml(
            io,
            stream,
            "200 OK",
            "<html><body style=\"font-family:system-ui;padding:2rem\"><h2>Codex login complete</h2><p>Session credentials saved under isolated VPN. You can close this window.</p></body></html>",
        );
        return code_dec;
    }
}

fn sendHtml(io: std.Io, stream: std.Io.net.Stream, status: []const u8, html: []const u8) void {
    var wbuf: [1024]u8 = undefined;
    var writer = stream.writer(io, &wbuf);
    writer.interface.print(
        "HTTP/1.1 {s}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ status, html.len, html },
    ) catch return;
    writer.interface.flush() catch {};
}

pub fn extractQueryParam(query: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        const eq = std.mem.findScalar(u8, pair, '=') orelse continue;
        if (std.mem.eql(u8, pair[0..eq], name)) {
            return pair[eq + 1 ..];
        }
    }
    return null;
}

pub fn percentDecodeAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < input.len) {
        if (input[i] == '+') {
            try out.append(allocator, ' ');
            i += 1;
        } else if (input[i] == '%' and i + 2 < input.len) {
            const val = std.fmt.parseInt(u8, input[i + 1 .. i + 3], 16) catch {
                try out.append(allocator, input[i]);
                i += 1;
                continue;
            };
            try out.append(allocator, val);
            i += 3;
        } else {
            try out.append(allocator, input[i]);
            i += 1;
        }
    }
    return try out.toOwnedSlice(allocator);
}

pub fn buildOAuthTokenFormBodyAlloc(
    allocator: std.mem.Allocator,
    code: []const u8,
    code_verifier: []const u8,
    redirect_uri: []const u8,
) ![]u8 {
    const enc_code = try percentEncodeAlloc(allocator, code);
    defer allocator.free(enc_code);
    const enc_redirect = try percentEncodeAlloc(allocator, redirect_uri);
    defer allocator.free(enc_redirect);
    const enc_client = try percentEncodeAlloc(allocator, openai_client_id);
    defer allocator.free(enc_client);
    const enc_verifier = try percentEncodeAlloc(allocator, code_verifier);
    defer allocator.free(enc_verifier);

    return allocator.print(
        "grant_type=authorization_code&code={s}&redirect_uri={s}&client_id={s}&code_verifier={s}",
        .{ enc_code, enc_redirect, enc_client, enc_verifier },
    );
}

fn exchangeOAuthCodeForAuthJsonAlloc(
    allocator: std.mem.Allocator,
    code: []const u8,
    code_verifier: []const u8,
    redirect_uri: []const u8,
    proxy_port: ?u16,
) ![]u8 {
    const curl_bin = try http_executable.resolveCurlExecutableForLaunchAlloc(allocator);
    defer allocator.free(curl_bin);

    const token_url_env_val = try registry.getNonEmptyEnvVarOwned(allocator, token_url_env);
    defer if (token_url_env_val) |v| allocator.free(v);
    const token_url = token_url_env_val orelse openai_token_url;

    const form_body = try buildOAuthTokenFormBodyAlloc(allocator, code, code_verifier, redirect_uri);
    defer allocator.free(form_body);

    var clean_env: ?std.process.Environ.Map = if (proxy_port != null)
        try probe_mod.buildCleanProxyEnvMap(allocator)
    else
        null;
    defer if (clean_env) |*m| m.deinit();

    var argv = std.ArrayList([]const u8).empty;
    defer argv.deinit(allocator);
    try argv.appendSlice(allocator, &.{
        curl_bin,
        "--disable",
        "--silent",
        "--show-error",
        "--max-time",
        "15",
        "-X",
        "POST",
        "-H",
        "Content-Type: application/x-www-form-urlencoded",
        "-H",
        "Accept: application/json",
        "--write-out",
        "\n%{http_code}",
        "--data-binary",
        "@-",
    });

    const proxy_url = if (proxy_port) |port| try allocator.print("http://127.0.0.1:{d}", .{port}) else null;
    defer if (proxy_url) |p| allocator.free(p);

    if (proxy_url) |p| {
        try argv.appendSlice(allocator, &.{ "--proxy", p, "--noproxy", "" });
    }
    try argv.append(allocator, token_url);

    const res = try http_child.runChildCaptureWithInputAndOutputLimit(
        allocator,
        argv.items,
        form_body,
        20_000,
        if (clean_env) |*m| m else null,
        4 * 1024 * 1024,
    );
    defer res.deinit(allocator);
    if (res.timed_out) return error.TimedOut;
    switch (res.term) {
        .exited => |exit_code| if (exit_code != 0) return error.CodexLoginFailed,
        else => return error.CodexLoginFailed,
    }

    const trimmed = std.mem.trimEnd(u8, res.stdout, "\r\n");
    const status_idx = std.mem.findScalarLast(u8, trimmed, '\n') orelse return error.CodexLoginFailed;
    const status_str = std.mem.trim(u8, trimmed[status_idx + 1 ..], " \r\t");
    const status_code = std.fmt.parseInt(u16, status_str, 10) catch return error.CodexLoginFailed;
    if (status_code < 200 or status_code > 299) return error.CodexLoginFailed;
    const body = trimmed[0..status_idx];

    return try convertOAuthTokenResponseToStandardAuthJsonAlloc(allocator, body);
}

pub fn convertOAuthTokenResponseToStandardAuthJsonAlloc(allocator: std.mem.Allocator, body: []const u8) ![]u8 {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{});
    defer parsed.deinit();
    const obj = switch (parsed.value) {
        .object => |o| o,
        else => return error.CodexLoginFailed,
    };

    const id_token = switch (obj.get("id_token") orelse return error.MissingIdToken) {
        .string => |s| s,
        else => return error.MissingIdToken,
    };
    const access_token = switch (obj.get("access_token") orelse return error.MissingAccessToken) {
        .string => |s| s,
        else => return error.MissingAccessToken,
    };
    const refresh_token: ?[]const u8 = if (obj.get("refresh_token")) |v| (if (v == .string and v.string.len > 0) v.string else null) else null;

    var cpa_out: std.Io.Writer.Allocating = .init(allocator);
    defer cpa_out.deinit();
    var jw: std.json.Stringify = .{ .writer = &cpa_out.writer };
    try jw.beginObject();
    try jw.objectField("id_token");
    try jw.write(id_token);
    try jw.objectField("access_token");
    try jw.write(access_token);
    if (refresh_token) |rt| {
        try jw.objectField("refresh_token");
        try jw.write(rt);
    }
    try jw.endObject();
    const cpa_json = try cpa_out.toOwnedSlice();
    defer allocator.free(cpa_json);

    return try auth.convertCpaAuthJson(allocator, cpa_json);
}

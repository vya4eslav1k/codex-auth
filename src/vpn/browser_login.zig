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

pub const openai_client_id = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const openai_authorize_url = "https://auth.openai.com/oauth/authorize";
pub const openai_token_url = "https://auth.openai.com/oauth/token";
pub const openai_device_url = "https://auth.openai.com/codex/device";
pub const default_callback_port: u16 = 1455;
pub const browser_bin_env = "CODEX_AUTH_BROWSER_BIN";
pub const token_url_env = "CODEX_AUTH_OAUTH_TOKEN_URL";
pub const oauth_callback_timeout_secs: i64 = 5 * 60;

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
            std.Io.sleep(io, .fromMilliseconds(300), .awake) catch {};
            if (tunnel_mod.isPidAlive(@intCast(pid))) {
                _ = std.c.kill(-pid, std.c.SIG.KILL);
            }
        }
    }
    child.kill(io);
}

/// Run an isolated OAuth 2.0 PKCE login using a brand-new cache-free browser window
/// (and optional session VPN proxy). Writes standard `auth.json` to `login_codex_home`.
pub fn runCleanBrowserOAuthLogin(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    login_codex_home: []const u8,
    proxy_port: ?u16,
    pinned_ip: ?[]const u8,
) !void {
    const io = app_runtime.io();
    const pkce = try generatePkcePairAlloc(allocator);
    defer allocator.free(pkce.verifier);
    defer allocator.free(pkce.challenge);
    defer allocator.free(pkce.state);

    const listen_addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(default_callback_port) };
    var server = listen_addr.listen(io, .{ .reuse_address = true }) catch |err| switch (err) {
        error.AddressInUse => return error.OAuthCallbackPortInUse,
        else => return err,
    };
    defer server.deinit(io);
    const actual_port = server.socket.address.getPort();

    const redirect_uri = try allocator.print("http://localhost:{d}/auth/callback", .{actual_port});
    defer allocator.free(redirect_uri);

    const auth_url = try allocator.print(
        "{s}?response_type=code&client_id={s}&redirect_uri=http%3A%2F%2Flocalhost%3A{d}%2Fauth%2Fcallback" ++
            "&code_challenge={s}&code_challenge_method=S256&state={s}" ++
            "&scope=openid+profile+email+offline_access&id_token_add_organizations=true&codex_cli_simplified_flow=true&originator=codex_cli_rs",
        .{ openai_authorize_url, openai_client_id, actual_port, pkce.challenge, pkce.state },
    );
    defer allocator.free(auth_url);

    // Ephemeral clean browser profile directory (always deleted after login).
    const runtime_dir = try store_mod.runtimeDirAlloc(allocator, codex_home);
    defer allocator.free(runtime_dir);
    try registry.ensurePrivateDir(runtime_dir);

    const browser_dir_name = try generateUniqueDirNameAlloc(allocator, "browser-clean");
    defer allocator.free(browser_dir_name);
    const ephemeral_profile_dir = try std.Io.Dir.path.join(allocator, &.{ runtime_dir, browser_dir_name });
    defer allocator.free(ephemeral_profile_dir);
    try registry.ensurePrivateDir(ephemeral_profile_dir);
    defer std.Io.Dir.cwd().deleteTree(io, ephemeral_profile_dir) catch {};

    var stderr_io: io_util.Stderr = undefined;
    stderr_io.init();
    const err_out = stderr_io.out();

    if (pinned_ip) |ip| {
        try err_out.print("Isolated login VPN active (pinned egress IP: {s}, local proxy: 127.0.0.1:{?d}).\n", .{ ip, proxy_port });
    }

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
        try err_out.print("If the browser did not open, navigate to:\n{s}\n", .{auth_url});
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
        try err_out.print("No supported Chromium/Firefox browser found for cache-free launch.\n", .{});
        try err_out.print("Open this URL in a private/incognito window:\n{s}\n", .{auth_url});
        try err_out.flush();
    }

    // Wait for OAuth callback on http://localhost:1455/auth/callback (with timeout).
    const code = try acceptOAuthCallbackCodeAlloc(allocator, io, &server, pkce.state, actual_port);
    defer allocator.free(code);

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

        if (err_enc != null) {
            sendHtml(io, stream, "400 Bad Request", "<html><body><h2>Authentication failed</h2><p>You can close this window.</p></body></html>");
            return error.CodexLoginFailed;
        }
        if (code_enc == null or state_enc == null) {
            sendHtml(io, stream, "400 Bad Request", "<html><body>Missing OAuth parameters.</body></html>");
            continue;
        }

        const state_dec = try percentDecodeAlloc(allocator, state_enc.?);
        defer allocator.free(state_dec);
        if (!std.mem.eql(u8, state_dec, expected_state)) {
            sendHtml(io, stream, "400 Bad Request", "<html><body>Invalid OAuth state.</body></html>");
            return error.OAuthStateMismatch;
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

    // Strip inherited proxy env ONLY when an explicit session VPN proxy is enforced.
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

    // Pass form body via stdin so OAuth authorization code and PKCE verifier never appear in argv/ps.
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

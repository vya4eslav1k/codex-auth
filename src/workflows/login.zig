const std = @import("std");
const cli = @import("../cli/root.zig");
const registry = @import("../registry/root.zig");
const auth = @import("../auth/auth.zig");
const me_api = @import("../api/me.zig");
const account_names = @import("account_names.zig");
const app_runtime = @import("../core/runtime.zig");
const vpn = @import("../vpn/root.zig");
const io_util = @import("../core/io_util.zig");

const defaultAccountFetcher = account_names.defaultAccountFetcher;
const refreshAccountNamesAfterLogin = account_names.refreshAccountNamesAfterLogin;

fn loginScratchCodexHomeAlloc(allocator: std.mem.Allocator, codex_home: []const u8) ![]u8 {
    const name = try vpn.browser_login.generateUniqueDirNameAlloc(allocator, "login");
    defer allocator.free(name);
    return try std.Io.Dir.path.join(allocator, &[_][]const u8{ codex_home, "accounts", name });
}

pub fn handleLogin(allocator: std.mem.Allocator, codex_home: []const u8, opts: cli.types.LoginOptions) !void {
    if (opts.totp_secret) |sec| {
        if (sec.len > 0) {
            var cfg = try vpn.totp.parseSecretOrUriAlloc(allocator, sec);
            cfg.deinit(allocator);
        }
    }

    try registry.ensureAccountsDir(allocator, codex_home);
    const login_codex_home = try loginScratchCodexHomeAlloc(allocator, codex_home);
    defer allocator.free(login_codex_home);
    defer std.Io.Dir.cwd().deleteTree(app_runtime.io(), login_codex_home) catch {};
    try registry.ensurePrivateDir(login_codex_home);

    // Reserve a dedicated, verified static-IP VPN profile when VPN isolation is enabled.
    // Lookup by explicit `--vpn <profile_id|email>` or `--email <email>` if provided.
    const profile_lookup: ?[]const u8 = opts.vpn_profile_id orelse opts.email;
    var reserved_vpn = try vpn.manager.prepareLoginSessionProfile(allocator, codex_home, profile_lookup);
    var reservation_committed = false;
    defer {
        if (reserved_vpn) |*info| {
            if (!reservation_committed) {
                vpn.manager.releaseLoginProfileReservation(allocator, codex_home, info.profile_id);
            }
            info.deinit(allocator);
        }
    }

    const proxy_port: ?u16 = if (reserved_vpn) |*info| info.local_http_port else null;
    const pinned_ip: ?[]const u8 = if (reserved_vpn) |*info| info.pinned_egress_ip else null;

    const hints: vpn.browser_login.LoginDisplayHints = .{
        .profile_id = if (reserved_vpn) |*info| info.profile_id else null,
        .email = opts.email orelse (if (reserved_vpn) |*info| info.account_email else null),
        .password = opts.password orelse (if (reserved_vpn) |*info| info.account_password else null),
        .totp_secret = opts.totp_secret orelse (if (reserved_vpn) |*info| info.totp_secret else null),
    };

    // Use fresh cache-free browser window OAuth flow whenever VPN isolation is active
    // or `--clean-browser` / `--totp` is requested (unless `--device-auth` or `--no-clean-browser`).
    const use_clean_browser = !opts.device_auth and !opts.no_clean_browser and
        (opts.clean_browser or reserved_vpn != null or hints.totp_secret != null);

    if (use_clean_browser) {
        try vpn.browser_login.runCleanBrowserOAuthLogin(
            allocator,
            codex_home,
            login_codex_home,
            proxy_port,
            pinned_ip,
            hints,
        );
    } else {
        try cli.login.runCodexLoginWithProxy(opts, login_codex_home, proxy_port);
    }

    const login_auth_path = try registry.activeAuthPath(allocator, login_codex_home);
    defer allocator.free(login_auth_path);

    const info = try auth.parseAuthInfo(allocator, login_auth_path);
    defer info.deinit(allocator);

    const auth_path = try registry.activeAuthPath(allocator, codex_home);
    defer allocator.free(auth_path);

    if (info.auth_mode == .apikey) {
        const api_key = info.openai_api_key orelse return error.MissingOpenAIAPIKey;
        const proxy_url: ?[]u8 = if (proxy_port) |p| try allocator.print("http://127.0.0.1:{d}", .{p}) else null;
        defer if (proxy_url) |u| allocator.free(u);

        var me = try me_api.fetchMeForApiKeyWithProxy(allocator, api_key, proxy_url);
        defer me.deinit(allocator);

        const record_key = try registry.apiKeyAccountKeyAlloc(allocator, me.user_id, api_key);
        defer allocator.free(record_key);
        const dest = try registry.accountAuthPath(allocator, codex_home, record_key);
        defer allocator.free(dest);

        try registry.ensureAccountsDir(allocator, codex_home);
        try registry.copyManagedFile(login_auth_path, dest);

        var should_activate = !opts.no_activate;
        {
            var lock = try vpn.store.StoreLock.acquire(allocator, codex_home);
            defer lock.release();

            var reg = try registry.loadRegistry(allocator, codex_home);
            defer reg.deinit(allocator);
            if (reg.active_account_key == null) should_activate = true;

            const record = try registry.accountFromApiKeyMe(allocator, "", &info, &me);
            try registry.upsertAccount(allocator, &reg, record);
            if (should_activate) {
                try registry.setActiveAccountKey(allocator, &reg, record_key);
            }
            try registry.saveRegistry(allocator, codex_home, &reg);
        }

        if (reserved_vpn) |*vpn_info| {
            try vpn.manager.commitLoginProfileBinding(allocator, codex_home, record_key, vpn_info.profile_id);
            reservation_committed = true;
            if (opts.email != null or opts.password != null or opts.totp_secret != null) {
                persistAdHocProfileCredentials(allocator, codex_home, vpn_info.profile_id, opts.email, opts.password, opts.totp_secret);
            }
        }
        if (should_activate) {
            try registry.copyManagedFile(login_auth_path, auth_path);
        }
        return;
    }

    const email = info.email orelse return error.MissingEmail;
    const record_key = info.record_key orelse return error.MissingChatgptUserId;
    const dest = try registry.accountAuthPath(allocator, codex_home, record_key);
    defer allocator.free(dest);

    try registry.ensureAccountsDir(allocator, codex_home);
    try registry.copyManagedFile(login_auth_path, dest);

    var should_activate = !opts.no_activate;
    {
        var lock = try vpn.store.StoreLock.acquire(allocator, codex_home);
        defer lock.release();

        var reg = try registry.loadRegistry(allocator, codex_home);
        defer reg.deinit(allocator);
        if (reg.accounts.items.len > 0 and !opts.no_activate) {
            _ = try registry.syncActiveAccountFromAuth(allocator, codex_home, &reg);
        }
        if (reg.active_account_key == null) should_activate = true;

        const record = try registry.accountFromAuth(allocator, "", &info);
        try registry.upsertAccount(allocator, &reg, record);
        if (should_activate) {
            try registry.setActiveAccountKey(allocator, &reg, record_key);
        }
        if (reserved_vpn == null) {
            _ = try refreshAccountNamesAfterLogin(allocator, &reg, &info, defaultAccountFetcher);
        } else {
            _ = account_names.refreshAccountNamesForAuthInfoIsolated(allocator, codex_home, &reg, &info) catch {};
        }
        try registry.saveRegistry(allocator, codex_home, &reg);
    }

    if (reserved_vpn) |*vpn_info| {
        try vpn.manager.commitLoginProfileBinding(allocator, codex_home, record_key, vpn_info.profile_id);
        reservation_committed = true;
        if (opts.email != null or opts.password != null or opts.totp_secret != null) {
            persistAdHocProfileCredentials(allocator, codex_home, vpn_info.profile_id, opts.email orelse email, opts.password, opts.totp_secret);
        }
    }
    if (should_activate) {
        try registry.copyManagedFile(login_auth_path, auth_path);
    }

    if (use_clean_browser or reserved_vpn != null) {
        var stderr_io: io_util.Stderr = undefined;
        stderr_io.init();
        const out = stderr_io.out();
        if (reserved_vpn) |*vpn_info| {
            try out.print("Logged in: {s} | VPN: {s} ({s})\n", .{ email, vpn_info.profile_id, vpn_info.pinned_egress_ip });
        } else {
            try out.print("Logged in: {s}\n", .{email});
        }
        try out.flush();
    }
}

fn persistAdHocProfileCredentials(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    profile_id: []const u8,
    email: ?[]const u8,
    password: ?[]const u8,
    totp_secret: ?[]const u8,
) void {
    var lock = vpn.store.StoreLock.acquire(allocator, codex_home) catch return;
    defer lock.release();
    var loaded = (vpn.store.loadStoreForCodexHome(allocator, codex_home) catch return) orelse return;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);
    loaded.store.setProfileCredentials(allocator, profile_id, email, password, totp_secret) catch return;
    vpn.store.saveStore(allocator, loaded.path, &loaded.store) catch {};
}

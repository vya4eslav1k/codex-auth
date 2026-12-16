const std = @import("std");
const cli = @import("../cli/root.zig");
const registry = @import("../registry/root.zig");
const auth = @import("../auth/auth.zig");
const me_api = @import("../api/me.zig");
const account_names = @import("account_names.zig");
const app_runtime = @import("../core/runtime.zig");
const vpn = @import("../vpn/root.zig");

const defaultAccountFetcher = account_names.defaultAccountFetcher;
const refreshAccountNamesAfterLogin = account_names.refreshAccountNamesAfterLogin;

fn loginScratchCodexHomeAlloc(allocator: std.mem.Allocator, codex_home: []const u8) ![]u8 {
    const name = try vpn.browser_login.generateUniqueDirNameAlloc(allocator, "login");
    defer allocator.free(name);
    return try std.Io.Dir.path.join(allocator, &[_][]const u8{ codex_home, "accounts", name });
}

pub fn handleLogin(allocator: std.mem.Allocator, codex_home: []const u8, opts: cli.types.LoginOptions) !void {
    var reg = try registry.loadRegistry(allocator, codex_home);
    defer reg.deinit(allocator);
    if (reg.accounts.items.len > 0) {
        _ = try registry.syncActiveAccountFromAuth(allocator, codex_home, &reg);
    }

    try registry.ensureAccountsDir(allocator, codex_home);
    const login_codex_home = try loginScratchCodexHomeAlloc(allocator, codex_home);
    defer allocator.free(login_codex_home);
    defer std.Io.Dir.cwd().deleteTree(app_runtime.io(), login_codex_home) catch {};
    try registry.ensurePrivateDir(login_codex_home);

    // Reserve a dedicated, verified static-IP VPN profile when VPN isolation is enabled.
    var reserved_vpn = try vpn.manager.prepareLoginSessionProfile(allocator, codex_home, opts.vpn_profile_id);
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

    // Use fresh cache-free browser window OAuth flow whenever VPN isolation is active
    // or `--clean-browser` is requested (unless `--device-auth` or `--no-clean-browser`).
    const use_clean_browser = !opts.device_auth and !opts.no_clean_browser and
        (opts.clean_browser or reserved_vpn != null);

    if (use_clean_browser) {
        try vpn.browser_login.runCleanBrowserOAuthLogin(
            allocator,
            codex_home,
            login_codex_home,
            proxy_port,
            pinned_ip,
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

        if (reserved_vpn) |*vpn_info| {
            try vpn.manager.commitLoginProfileBinding(allocator, codex_home, record_key, vpn_info.profile_id);
            reservation_committed = true;
        }
        try registry.copyManagedFile(login_auth_path, auth_path);

        const record = try registry.accountFromApiKeyMe(allocator, "", &info, &me);
        try registry.upsertAccount(allocator, &reg, record);
        try registry.setActiveAccountKey(allocator, &reg, record_key);
        try registry.saveRegistry(allocator, codex_home, &reg);
        return;
    }

    const email = info.email orelse return error.MissingEmail;
    _ = email;
    const record_key = info.record_key orelse return error.MissingChatgptUserId;
    const dest = try registry.accountAuthPath(allocator, codex_home, record_key);
    defer allocator.free(dest);

    try registry.ensureAccountsDir(allocator, codex_home);
    try registry.copyManagedFile(login_auth_path, dest);

    if (reserved_vpn) |*vpn_info| {
        try vpn.manager.commitLoginProfileBinding(allocator, codex_home, record_key, vpn_info.profile_id);
        reservation_committed = true;
    }
    try registry.copyManagedFile(login_auth_path, auth_path);

    const record = try registry.accountFromAuth(allocator, "", &info);
    try registry.upsertAccount(allocator, &reg, record);
    try registry.setActiveAccountKey(allocator, &reg, record_key);
    if (reserved_vpn == null) {
        _ = try refreshAccountNamesAfterLogin(allocator, &reg, &info, defaultAccountFetcher);
    } else {
        _ = try account_names.refreshAccountNamesForAuthInfoIsolated(allocator, codex_home, &reg, &info);
    }
    try registry.saveRegistry(allocator, codex_home, &reg);
}

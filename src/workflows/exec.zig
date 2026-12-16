const std = @import("std");
const app_runtime = @import("../core/runtime.zig");
const cli = @import("../cli/root.zig");
const registry = @import("../registry/root.zig");
const vpn = @import("../vpn/root.zig");
const query_mod = @import("query.zig");

/// Execute a command inside a hermetically isolated VPN session without affecting
/// any other process on the system.
///
/// - Without `--account`: routes through the Hermetic Session Gateway (`127.0.0.1:<gateway_port>`)
///   so `codex-auth switch` switches this session's traffic atomically.
/// - With `--account <selector>`: pins the child strictly to that account's verified
///   dedicated VPN tunnel AND an isolated auth home snapshot, allowing multiple
///   concurrent isolated sessions on separate IPs!
pub fn handleExec(allocator: std.mem.Allocator, codex_home: []const u8, opts: cli.types.ExecOptions) !void {
    var env_map = try vpn.probe.buildCleanProxyEnvMap(allocator);
    defer env_map.deinit();

    var temp_isolated_home: ?[]u8 = null;
    defer if (temp_isolated_home) |dir| {
        std.Io.Dir.cwd().deleteTree(app_runtime.io(), dir) catch {};
        allocator.free(dir);
    };

    if (opts.account_selector) |selector| {
        var reg = try registry.loadRegistry(allocator, codex_home);
        defer reg.deinit(allocator);
        var res = try query_mod.resolveSwitchQueryLocally(allocator, &reg, selector);
        defer res.deinit(allocator);
        const account_key = switch (res) {
            .direct => |key| key,
            .not_found => return error.AccountNotFound,
            .multiple => return error.AmbiguousQuery,
        };

        // Resolve and verify the pinned VPN tunnel for this exact account (fail-closed).
        const direct_tunnel_url = (try vpn.manager.ensureIsolatedProxyUrlForAccountAlloc(allocator, codex_home, account_key, true)) orelse
            return error.VpnNotConfigured;
        defer allocator.free(direct_tunnel_url);

        // Give the pinned session an isolated CODEX_HOME containing ONLY this account's auth.json
        // so switching the global active account in another terminal cannot mix credentials!
        const runtime_dir = try vpn.store.runtimeDirAlloc(allocator, codex_home);
        defer allocator.free(runtime_dir);
        try registry.ensurePrivateDir(runtime_dir);

        const dir_name = try vpn.browser_login.generateUniqueDirNameAlloc(allocator, "session");
        defer allocator.free(dir_name);
        const isolated_home = try std.Io.Dir.path.join(allocator, &.{ runtime_dir, dir_name });
        temp_isolated_home = isolated_home;
        try registry.ensurePrivateDir(isolated_home);

        const src_auth = try registry.accountAuthPath(allocator, codex_home, account_key);
        defer allocator.free(src_auth);
        const dst_auth = try registry.activeAuthPath(allocator, isolated_home);
        defer allocator.free(dst_auth);
        try registry.copyManagedFile(src_auth, dst_auth);

        // Strip global CODEX_AUTH_VPN_CONFIG so `codext` inside this pinned session doesn't
        // misread another account's global gateway state; instead pin this account's verified tunnel
        // via CODEX_AUTH_PINNED_PROXY + standard proxy env vars.
        _ = env_map.swapRemove(vpn.store.config_path_env);

        try env_map.put("CODEX_HOME", isolated_home);
        try env_map.put("CODEX_AUTH_PINNED_PROXY", direct_tunnel_url);
        try env_map.put("HTTP_PROXY", direct_tunnel_url);
        try env_map.put("HTTPS_PROXY", direct_tunnel_url);
        try env_map.put("ALL_PROXY", direct_tunnel_url);
        try env_map.put("http_proxy", direct_tunnel_url);
        try env_map.put("https_proxy", direct_tunnel_url);
        try env_map.put("all_proxy", direct_tunnel_url);
        try env_map.put("NO_PROXY", "localhost,127.0.0.1,::1");
        try env_map.put("no_proxy", "localhost,127.0.0.1,::1");
    } else {
        var loaded = (try vpn.store.loadStoreForCodexHome(allocator, codex_home)) orelse return error.VpnNotConfigured;
        defer allocator.free(loaded.path);
        defer loaded.store.deinit(allocator);
        if (!loaded.store.enabled) return error.VpnNotConfigured;

        var reg = try registry.loadRegistry(allocator, codex_home);
        defer reg.deinit(allocator);
        if (reg.active_account_key) |ak| {
            var info_opt = try vpn.manager.activateSessionRoute(allocator, codex_home, ak);
            if (info_opt) |*info| info.deinit(allocator);
        } else {
            try vpn.gateway.ensureGatewayDaemonRunning(allocator, codex_home, loaded.store.gateway_port);
        }

        const gw_url = try allocator.print("http://127.0.0.1:{d}", .{loaded.store.gateway_port});
        defer allocator.free(gw_url);
        try env_map.put("CODEX_HOME", codex_home);
        try env_map.put("HTTP_PROXY", gw_url);
        try env_map.put("HTTPS_PROXY", gw_url);
        try env_map.put("ALL_PROXY", gw_url);
        try env_map.put("http_proxy", gw_url);
        try env_map.put("https_proxy", gw_url);
        try env_map.put("all_proxy", gw_url);
        try env_map.put("NO_PROXY", "localhost,127.0.0.1,::1");
        try env_map.put("no_proxy", "localhost,127.0.0.1,::1");
    }

    var child = try std.process.spawn(app_runtime.io(), .{
        .argv = opts.argv,
        .environ_map = &env_map,
        .stdin = .inherit,
        .stdout = .inherit,
        .stderr = .inherit,
    });
    const term = try child.wait(app_runtime.io());
    switch (term) {
        .exited => |code| if (code != 0) return error.ChildProcessFailed,
        else => return error.ChildProcessFailed,
    }
}

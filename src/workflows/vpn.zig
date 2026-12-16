const std = @import("std");
const builtin = @import("builtin");
const app_runtime = @import("../core/runtime.zig");
const cli = @import("../cli/root.zig");
const http_child = @import("../api/http_child.zig");
const io_util = @import("../core/io_util.zig");
const registry = @import("../registry/root.zig");
const vpn = @import("../vpn/root.zig");
const query_mod = @import("query.zig");

pub fn handleVpn(allocator: std.mem.Allocator, codex_home: []const u8, opts: cli.types.VpnOptions) !void {
    switch (opts) {
        .sync => |sync_opts| try handleSync(allocator, codex_home, sync_opts),
        .status => |status_opts| try handleStatus(allocator, codex_home, status_opts.json),
        .bind => |bind_opts| try handleBind(allocator, codex_home, bind_opts),
        .check => |check_opts| try handleCheck(allocator, codex_home, check_opts.selector),
        .failover => |fo_opts| try handleFailover(allocator, codex_home, fo_opts.selector, fo_opts.force),
        .gateway => |gw_opts| try handleGateway(allocator, codex_home, gw_opts),
        .env => |env_opts| try handleEnv(allocator, codex_home, env_opts.selector),
        .toggle => |enabled| try handleToggle(allocator, codex_home, enabled),
        .accounts => |acct_opts| try handleAccounts(allocator, codex_home, acct_opts),
        .totp => |totp_opts| try handleTotp(allocator, codex_home, totp_opts),
        .oauth_broker => |broker_opts| try handleOAuthBroker(allocator, codex_home, broker_opts.port),
    }
}

fn handleSync(allocator: std.mem.Allocator, codex_home: []const u8, opts: cli.types.VpnSyncOptions) !void {
    const pull_source: vpn.pull.PullSource = switch (opts.source) {
        .auto => .auto,
        .happ => .happ,
        .hiddify => .hiddify,
        .file => .file,
        .url => .url,
    };

    var summary = try vpn.manager.syncConfigs(allocator, codex_home, .{
        .source = pull_source,
        .source_path_or_url = opts.source_path,
        .config_path = opts.config_path,
        .limit = opts.limit,
        .double_check_static = opts.double_check_static,
        .avoid_default_ip = opts.avoid_default_ip,
    });
    defer summary.deinit(allocator);

    var stdout: io_util.Stdout = undefined;
    stdout.init();
    const out = stdout.out();
    try out.print("Synced VPN configs from {s} -> {s}\n", .{ summary.source_label, summary.store_path });
    try out.print(
        "Candidates: {d} | Probed: {d} | Added: {d} | Updated: {d} | Failed: {d} | Duplicate IP skipped: {d} | Default IP skipped: {d} | IP drift rejected: {d}\n",
        .{
            summary.total_candidates,
            summary.probed,
            summary.added,
            summary.updated,
            summary.failed,
            summary.skipped_duplicate_ip,
            summary.skipped_default_ip,
            summary.ip_drift_rejected,
        },
    );
    try out.print("Total healthy static-IP profiles available: {d}\n", .{summary.total_healthy_profiles});
    try out.flush();
}

fn handleStatus(allocator: std.mem.Allocator, codex_home: []const u8, json_mode: bool) !void {
    const loaded_opt = try vpn.store.loadStoreForCodexHome(allocator, codex_home);
    if (loaded_opt == null) {
        var stdout: io_util.Stdout = undefined;
        stdout.init();
        const out = stdout.out();
        if (json_mode) {
            try out.writeAll("{\"configured\":false,\"enabled\":false}\n");
        } else {
            try out.writeAll("VPN session isolation is not configured yet. Run `codex-auth vpn sync` to pull and verify configs.\n");
        }
        try out.flush();
        return;
    }

    var loaded = loaded_opt.?;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    const gw_running = vpn.gateway.isGatewayRunning(allocator, codex_home, loaded.store.gateway_port);

    var stdout: io_util.Stdout = undefined;
    stdout.init();
    const out = stdout.out();

    if (json_mode) {
        var buf: std.Io.Writer.Allocating = .init(allocator);
        defer buf.deinit();
        var jw: std.json.Stringify = .{ .writer = &buf.writer, .options = .{ .whitespace = .indent_2 } };
        try jw.beginObject();
        try jw.objectField("configured");
        try jw.write(true);
        try jw.objectField("config_path");
        try jw.write(loaded.path);
        try jw.objectField("enabled");
        try jw.write(loaded.store.enabled);
        try jw.objectField("strict");
        try jw.write(loaded.store.strict);
        try jw.objectField("auto_failover");
        try jw.write(loaded.store.auto_failover);
        try jw.objectField("gateway_port");
        try jw.write(loaded.store.gateway_port);
        try jw.objectField("gateway_running");
        try jw.write(gw_running);
        try jw.objectField("profiles_total");
        try jw.write(loaded.store.profiles.items.len);
        try jw.objectField("reserve_healthy");
        try jw.write(loaded.store.reserveCount());
        try jw.objectField("bindings");
        try jw.beginArray();
        for (loaded.store.bindings.items) |*b| {
            const prof = loaded.store.findProfileByIdConst(b.profile_id);
            try jw.beginObject();
            try jw.objectField("account_key");
            try jw.write(b.account_key);
            try jw.objectField("profile_id");
            try jw.write(b.profile_id);
            try jw.objectField("pinned_egress_ip");
            try jw.write(b.pinned_egress_ip);
            try jw.objectField("failover_count");
            try jw.write(b.failover_count);
            if (prof) |p| {
                try jw.objectField("status");
                try jw.write(p.status.label());
                try jw.objectField("local_http_port");
                try jw.write(p.local_http_port);
                try jw.objectField("tunnel_running");
                try jw.write(vpn.tunnel.isProfileTunnelRunning(allocator, codex_home, p));
            }
            try jw.endObject();
        }
        try jw.endArray();
        try jw.endObject();
        const encoded = try buf.toOwnedSlice();
        defer allocator.free(encoded);
        try out.print("{s}\n", .{encoded});
        try out.flush();
        return;
    }

    try out.print("Config file:    {s}\n", .{loaded.path});
    try out.print("Isolation:      {s} (strict: {s}, auto-failover: {s})\n", .{
        if (loaded.store.enabled) "enabled" else "disabled",
        if (loaded.store.strict) "yes" else "no",
        if (loaded.store.auto_failover) "yes" else "no",
    });
    try out.print("Gateway:        127.0.0.1:{d} ({s})\n", .{
        loaded.store.gateway_port,
        if (gw_running) "running" else "stopped",
    });
    try out.print("Profiles:       {d} total ({d} healthy unbound reserve)\n", .{
        loaded.store.profiles.items.len,
        loaded.store.reserveCount(),
    });

    if (loaded.store.bindings.items.len > 0) {
        try out.writeAll("\nSession Bindings:\n");
        for (loaded.store.bindings.items) |*b| {
            const prof = loaded.store.findProfileByIdConst(b.profile_id);
            const status_label = if (prof) |p| p.status.label() else "missing";
            const port: u16 = if (prof) |p| p.local_http_port else 0;
            const running = if (prof) |p| vpn.tunnel.isProfileTunnelRunning(allocator, codex_home, p) else false;
            const remark = if (prof) |p| p.remark else "";
            try out.print("  {s} -> {s} | IP {s} | port {d} | {s} ({s}) | failovers: {d} | {s}\n", .{
                b.account_key,
                b.profile_id,
                b.pinned_egress_ip,
                port,
                status_label,
                if (running) "up" else "down",
                b.failover_count,
                remark,
            });
        }
    }
    try out.flush();
}

fn resolveAccountSelectorAlloc(allocator: std.mem.Allocator, codex_home: []const u8, selector: []const u8) ![]u8 {
    var reg = try registry.loadRegistry(allocator, codex_home);
    defer reg.deinit(allocator);
    var res = try query_mod.resolveSwitchQueryLocally(allocator, &reg, selector);
    defer res.deinit(allocator);
    return switch (res) {
        .direct => |key| try allocator.dupe(u8, key),
        .not_found => error.AccountNotFound,
        .multiple => error.AmbiguousQuery,
    };
}

fn handleBind(allocator: std.mem.Allocator, codex_home: []const u8, opts: cli.types.VpnBindOptions) !void {
    const account_key = try resolveAccountSelectorAlloc(allocator, codex_home, opts.selector);
    defer allocator.free(account_key);

    var lock = try vpn.store.StoreLock.acquire(allocator, codex_home);
    defer lock.release();

    var loaded = (try vpn.store.loadStoreForCodexHome(allocator, codex_home)) orelse return error.VpnNotConfigured;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    const profile_id = if (opts.profile_id) |pid| blk: {
        if (!vpn.store.isValidProfileId(pid)) return error.InvalidVpnProfileId;
        break :blk try allocator.dupe(u8, pid);
    } else blk: {
        const idx = loaded.store.findBestAvailableProfileIndex(account_key, null) orelse return error.VpnNoAvailableProfile;
        break :blk try allocator.dupe(u8, loaded.store.profiles.items[idx].id);
    };
    defer allocator.free(profile_id);

    const prof = loaded.store.findProfileById(profile_id) orelse return error.VpnProfileNotFound;
    try vpn.tunnel.ensureProfileTunnel(allocator, codex_home, prof, true, true);

    const now_sec = std.Io.Timestamp.now(app_runtime.io(), .real).toSeconds();
    try loaded.store.bindAccount(allocator, account_key, profile_id, now_sec);
    try vpn.store.saveStore(allocator, loaded.path, &loaded.store);

    var reg = registry.loadRegistry(allocator, codex_home) catch null;
    defer if (reg) |*r| r.deinit(allocator);
    const active_key = if (reg) |*r| r.active_account_key else null;
    if (active_key) |ak| {
        if (std.mem.eql(u8, ak, account_key)) {
            try vpn.manager.syncGatewayStateAndReload(allocator, codex_home, &loaded.store, ak, true);
        }
    }

    var stdout: io_util.Stdout = undefined;
    stdout.init();
    const out = stdout.out();
    try out.print("Bound {s} -> {s} (pinned IP: {s}, local port: {d})\n", .{
        account_key,
        prof.id,
        prof.pinned_egress_ip,
        prof.local_http_port,
    });
    try out.flush();
}

fn handleCheck(allocator: std.mem.Allocator, codex_home: []const u8, selector: ?[]const u8) !void {
    const target_key = if (selector) |sel| try resolveAccountSelectorAlloc(allocator, codex_home, sel) else null;
    defer if (target_key) |k| allocator.free(k);

    var items = try vpn.manager.checkAccounts(allocator, codex_home, target_key);
    defer {
        for (items.items) |*item| item.deinit(allocator);
        items.deinit(allocator);
    }

    var stdout: io_util.Stdout = undefined;
    stdout.init();
    const out = stdout.out();
    var any_failed = false;
    for (items.items) |*item| {
        if (item.ok) {
            try out.print("OK   {s} -> {s} (pinned IP {s}, {?d}ms)\n", .{
                item.account_key,
                item.profile_id,
                item.pinned_ip,
                item.latency_ms,
            });
        } else {
            any_failed = true;
            try out.print("FAIL {s} -> {s} (pinned IP {s}): {s}\n", .{
                item.account_key,
                item.profile_id,
                item.pinned_ip,
                item.error_name orelse "Unhealthy",
            });
        }
    }
    if (items.items.len == 0) {
        try out.writeAll("No bound sessions to check.\n");
    }
    try out.flush();
    if (any_failed) return error.VpnHealthCheckFailed;
}

fn handleFailover(allocator: std.mem.Allocator, codex_home: []const u8, selector: ?[]const u8, force: bool) !void {
    const target_key = if (selector) |sel| try resolveAccountSelectorAlloc(allocator, codex_home, sel) else null;
    defer if (target_key) |k| allocator.free(k);

    var items = try vpn.manager.failoverAccounts(allocator, codex_home, target_key, force);
    defer {
        for (items.items) |*item| item.deinit(allocator);
        items.deinit(allocator);
    }

    var stdout: io_util.Stdout = undefined;
    stdout.init();
    const out = stdout.out();
    if (items.items.len == 0) {
        try out.writeAll("All checked VPN configs are healthy; no failover needed.\n");
    } else {
        for (items.items) |*item| {
            try out.print("Failover {s}: {s} ({s}) -> {s} ({s}) {s}\n", .{
                item.account_key,
                item.old_profile_id,
                item.old_ip,
                item.new_profile_id,
                item.new_ip,
                item.new_remark,
            });
        }
    }
    try out.flush();
}

fn handleGateway(allocator: std.mem.Allocator, codex_home: []const u8, opts: cli.types.VpnGatewayOptions) !void {
    var port: u16 = opts.port orelse vpn.store.default_gateway_port;
    if (opts.port == null) {
        var loaded_opt = try vpn.store.loadStoreForCodexHome(allocator, codex_home);
        if (loaded_opt) |*loaded| {
            defer allocator.free(loaded.path);
            defer loaded.store.deinit(allocator);
            port = loaded.store.gateway_port;
        }
    }

    var stdout: io_util.Stdout = undefined;
    stdout.init();
    const out = stdout.out();

    switch (opts.action) {
        .run_foreground => {
            try vpn.gateway.runGatewayServer(allocator, codex_home, port);
        },
        .start_daemon => {
            try vpn.gateway.ensureGatewayDaemonRunning(allocator, codex_home, port);
            try out.print("Hermetic VPN gateway running on 127.0.0.1:{d}\n", .{port});
            try out.flush();
        },
        .stop => {
            vpn.gateway.stopGateway(allocator, codex_home, port);
            try out.print("Hermetic VPN gateway stopped (port {d}).\n", .{port});
            try out.flush();
        },
        .status => {
            const running = vpn.gateway.isGatewayRunning(allocator, codex_home, port);
            try out.print("Gateway 127.0.0.1:{d}: {s}\n", .{ port, if (running) "running" else "stopped" });
            try out.flush();
        },
    }
}

fn handleEnv(allocator: std.mem.Allocator, codex_home: []const u8, selector: ?[]const u8) !void {
    var loaded = (try vpn.store.loadStoreForCodexHome(allocator, codex_home)) orelse return error.VpnNotConfigured;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    var stdout: io_util.Stdout = undefined;
    stdout.init();
    const out = stdout.out();

    if (selector) |sel| {
        const account_key = try resolveAccountSelectorAlloc(allocator, codex_home, sel);
        defer allocator.free(account_key);
        const proxy_url = (try vpn.manager.ensureIsolatedProxyUrlForAccountAlloc(allocator, codex_home, account_key, false)) orelse
            return error.VpnNotConfigured;
        defer allocator.free(proxy_url);

        try out.print("export HTTP_PROXY=\"{s}\"\n", .{proxy_url});
        try out.print("export HTTPS_PROXY=\"{s}\"\n", .{proxy_url});
        try out.print("export ALL_PROXY=\"{s}\"\n", .{proxy_url});
        try out.print("export http_proxy=\"{s}\"\n", .{proxy_url});
        try out.print("export https_proxy=\"{s}\"\n", .{proxy_url});
        try out.print("export all_proxy=\"{s}\"\n", .{proxy_url});
        try out.writeAll("export NO_PROXY=\"localhost,127.0.0.1,::1\"\n");
        try out.writeAll("export no_proxy=\"localhost,127.0.0.1,::1\"\n");
        try out.flush();
        return;
    }

    // Active-session gateway mode: automatically switches when `codex-auth switch` runs.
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
    try out.print("export HTTP_PROXY=\"{s}\"\n", .{gw_url});
    try out.print("export HTTPS_PROXY=\"{s}\"\n", .{gw_url});
    try out.print("export ALL_PROXY=\"{s}\"\n", .{gw_url});
    try out.print("export http_proxy=\"{s}\"\n", .{gw_url});
    try out.print("export https_proxy=\"{s}\"\n", .{gw_url});
    try out.print("export all_proxy=\"{s}\"\n", .{gw_url});
    try out.writeAll("export NO_PROXY=\"localhost,127.0.0.1,::1\"\n");
    try out.writeAll("export no_proxy=\"localhost,127.0.0.1,::1\"\n");
    try out.flush();
}

fn handleToggle(allocator: std.mem.Allocator, codex_home: []const u8, enabled: bool) !void {
    var lock = try vpn.store.StoreLock.acquire(allocator, codex_home);
    defer lock.release();

    var loaded = (try vpn.store.loadStoreForCodexHome(allocator, codex_home)) orelse return error.VpnNotConfigured;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    loaded.store.enabled = enabled;
    try vpn.store.saveStore(allocator, loaded.path, &loaded.store);
    if (!enabled) {
        vpn.gateway.stopGateway(allocator, codex_home, loaded.store.gateway_port);
        vpn.tunnel.stopAllProfileTunnels(allocator, codex_home, &loaded.store);
    }

    var stdout: io_util.Stdout = undefined;
    stdout.init();
    const out = stdout.out();
    try out.print("VPN session isolation {s}.\n", .{if (enabled) "enabled" else "disabled"});
    try out.flush();
}

fn handleOAuthBroker(allocator: std.mem.Allocator, codex_home: []const u8, port: u16) !void {
    try vpn.browser_login.runOAuthBrokerServer(allocator, codex_home, port, true);
}

fn handleAccounts(allocator: std.mem.Allocator, codex_home: []const u8, opts: cli.types.VpnAccountsOptions) !void {
    switch (opts) {
        .add => |add_opts| try handleAccountsAdd(allocator, codex_home, add_opts),
        .import_batch => |imp_opts| try handleAccountsImport(allocator, codex_home, imp_opts.path),
        .list => try handleAccountsList(allocator, codex_home),
        .login => |login_opts| try handleAccountsLogin(allocator, codex_home, login_opts),
    }
}

fn handleAccountsAdd(allocator: std.mem.Allocator, codex_home: []const u8, opts: cli.types.VpnAccountsAddOptions) !void {
    var parsed: vpn.manager.AccountCredentialInput = if (opts.raw_line) |raw|
        try vpn.manager.parseFlexibleCredentialLineAlloc(allocator, raw, true)
    else blk: {
        var toks: [3][]const u8 = undefined;
        var count: usize = 0;
        if (opts.email.len > 0) {
            toks[count] = opts.email;
            count += 1;
        }
        if (opts.password.len > 0) {
            toks[count] = opts.password;
            count += 1;
        }
        if (opts.totp_secret.len > 0) {
            toks[count] = opts.totp_secret;
            count += 1;
        }
        break :blk try vpn.manager.classifyCredentialTokensAlloc(allocator, toks[0..count], true);
    };
    defer parsed.deinit(allocator);

    var input = [_]vpn.manager.AccountCredentialInput{parsed};
    var assigned = try vpn.manager.upsertAccountCredentialsBatch(allocator, codex_home, &input, opts.profile_id);
    defer {
        for (assigned.items) |*a| a.deinit(allocator);
        assigned.deinit(allocator);
    }

    var stdout: io_util.Stdout = undefined;
    stdout.init();
    const out = stdout.out();
    for (assigned.items) |*a| {
        try out.print("{s} {s} -> {s} (pinned IP {s}) | 2FA: {s}\n", .{
            if (a.updated_existing) "Updated" else "Saved",
            a.email,
            a.profile_id,
            a.pinned_egress_ip,
            if (parsed.totp_secret.len > 0) "configured" else "none",
        });
    }
    try out.flush();
}

fn handleAccountsImport(allocator: std.mem.Allocator, codex_home: []const u8, path: []const u8) !void {
    const raw_text: []u8 = if (std.mem.eql(u8, path, "-")) blk: {
        break :blk try registry.readFileAlloc(std.Io.File.stdin(), allocator, 8 * 1024 * 1024);
    } else blk: {
        var file = try std.Io.Dir.cwd().openFile(app_runtime.io(), path, .{});
        defer file.close(app_runtime.io());
        break :blk try registry.readFileAlloc(file, allocator, 8 * 1024 * 1024);
    };
    defer {
        std.crypto.secureZero(u8, raw_text);
        allocator.free(raw_text);
    }

    var inputs = try vpn.manager.parseBatchCredentialsAlloc(allocator, raw_text);
    defer {
        for (inputs.items) |*item| item.deinit(allocator);
        inputs.deinit(allocator);
    }
    if (inputs.items.len == 0) return error.InvalidBatchCredentialsFormat;

    var assigned = try vpn.manager.upsertAccountCredentialsBatch(allocator, codex_home, inputs.items, null);
    defer {
        for (assigned.items) |*a| a.deinit(allocator);
        assigned.deinit(allocator);
    }

    var stdout: io_util.Stdout = undefined;
    stdout.init();
    const out = stdout.out();
    try out.print("Saved {d} account profile(s) with dedicated static-IP VPN configs:\n", .{assigned.items.len});
    for (assigned.items) |*a| {
        try out.print("  {s} -> {s} | IP {s} | {s}{s}\n", .{
            a.email,
            a.profile_id,
            a.pinned_egress_ip,
            a.remark,
            if (a.updated_existing) " [updated]" else "",
        });
    }
    try out.writeAll("\nRun `codex-auth vpn accounts login --all` to open a dedicated login terminal + clean browser for each account.\n");
    try out.flush();
}

fn handleAccountsList(allocator: std.mem.Allocator, codex_home: []const u8) !void {
    const loaded_opt = try vpn.store.loadStoreForCodexHome(allocator, codex_home);
    if (loaded_opt == null) return error.VpnNotConfigured;
    var loaded = loaded_opt.?;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    var stdout: io_util.Stdout = undefined;
    stdout.init();
    const out = stdout.out();

    var count: usize = 0;
    for (loaded.store.profiles.items) |*p| {
        const email = p.account_email orelse continue;
        count += 1;
        const has_pass = p.account_password != null and p.account_password.?.len > 0;
        const has_totp = p.totp_secret != null and p.totp_secret.?.len > 0;
        var logged_in = false;
        for (loaded.store.bindings.items) |*b| {
            if (std.mem.eql(u8, b.profile_id, p.id)) {
                logged_in = true;
                break;
            }
        }
        try out.print("  {s} | {s} | IP {s} | {s} | pass:{s} 2fa:{s} | session:{s}\n", .{
            p.id,
            email,
            p.pinned_egress_ip,
            p.status.label(),
            if (has_pass) "yes" else "no",
            if (has_totp) "yes" else "no",
            if (logged_in) "logged-in" else "pending-login",
        });
    }
    if (count == 0) {
        try out.writeAll("No saved account credential profiles yet. Run `codex-auth vpn accounts import <file>` or `codex-auth vpn accounts add <email> <password> <totp>`.\n");
    }
    try out.flush();
}

fn shellQuoteSingleAlloc(allocator: std.mem.Allocator, value: []const u8) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    try out.append(allocator, '\'');
    for (value) |c| {
        if (c == '\'') {
            try out.appendSlice(allocator, "'\"'\"'");
        } else {
            try out.append(allocator, c);
        }
    }
    try out.append(allocator, '\'');
    return try out.toOwnedSlice(allocator);
}

fn canonicalPathAlloc(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return app_runtime.realPathFileAlloc(allocator, std.Io.Dir.cwd(), path) catch
        try allocator.dupe(u8, path);
}

fn appendAutoCloseScriptTrailer(allocator: std.mem.Allocator, script: *std.ArrayList(u8)) !void {
    try script.appendSlice(allocator, "echo \"\"\n");
    try script.appendSlice(allocator, "if [ \"$code\" -eq 0 ]; then\n");
    try script.appendSlice(allocator, "  echo \"Login finished successfully. Closing window...\"\n");
    try script.appendSlice(allocator, "  if [ -n \"$my_tty\" ] && [ \"${TERM_PROGRAM:-}\" = \"Apple_Terminal\" ]; then\n");
    try script.appendSlice(allocator, "    nohup sh -c 'sleep 0.5; /usr/bin/osascript \\\n");
    try script.appendSlice(allocator, "      -e \"on run argv\" \\\n");
    try script.appendSlice(allocator, "      -e \"set targetTty to item 1 of argv\" \\\n");
    try script.appendSlice(allocator, "      -e \"tell application \\\"Terminal\\\"\" \\\n");
    try script.appendSlice(allocator, "      -e \"  repeat with w in windows\" \\\n");
    try script.appendSlice(allocator, "      -e \"    repeat with t in tabs of w\" \\\n");
    try script.appendSlice(allocator, "      -e \"      if (tty of t as text) is targetTty then\" \\\n");
    try script.appendSlice(allocator, "      -e \"        if (count of tabs of w) is 1 then\" \\\n");
    try script.appendSlice(allocator, "      -e \"          close w saving no\" \\\n");
    try script.appendSlice(allocator, "      -e \"        end if\" \\\n");
    try script.appendSlice(allocator, "      -e \"        return\" \\\n");
    try script.appendSlice(allocator, "      -e \"      end if\" \\\n");
    try script.appendSlice(allocator, "      -e \"    end repeat\" \\\n");
    try script.appendSlice(allocator, "      -e \"  end repeat\" \\\n");
    try script.appendSlice(allocator, "      -e \"end tell\" \\\n");
    try script.appendSlice(allocator, "      -e \"end run\" \"$1\"' _ \"$my_tty\" </dev/null >/dev/null 2>&1 &\n");
    try script.appendSlice(allocator, "  fi\n");
    try script.appendSlice(allocator, "  exit 0\n");
    try script.appendSlice(allocator, "else\n");
    try script.appendSlice(allocator, "  echo \"Login exited with code $code. Press Enter to close...\"\n");
    try script.appendSlice(allocator, "  read _\n");
    try script.appendSlice(allocator, "fi\n");
}

/// Launch a dedicated Terminal window on macOS for one profile's login flow.
/// Uses a private 0700 `.command` launcher script so NO passwords/secrets ever appear in `argv`.
pub fn launchLoginTerminalForProfile(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    self_exe: []const u8,
    profile_id: []const u8,
    no_activate: bool,
) !void {
    if (comptime builtin.target.os.tag != .macos) {
        return error.MacAppPlatformRequiresMacOS;
    }
    if (!vpn.store.isValidProfileId(profile_id)) return error.InvalidVpnProfileId;

    const abs_home = try canonicalPathAlloc(allocator, codex_home);
    defer allocator.free(abs_home);
    const runtime_dir = try vpn.store.runtimeDirAlloc(allocator, abs_home);
    defer allocator.free(runtime_dir);
    try registry.ensurePrivateDir(runtime_dir);

    const uniq = try vpn.browser_login.generateUniqueDirNameAlloc(allocator, "term");
    defer allocator.free(uniq);
    const script_name = try allocator.print("login-{s}.command", .{uniq});
    defer allocator.free(script_name);
    const script_path = try std.Io.Dir.path.join(allocator, &.{ runtime_dir, script_name });
    defer allocator.free(script_path);

    const q_home = try shellQuoteSingleAlloc(allocator, abs_home);
    defer allocator.free(q_home);
    const q_exe = try shellQuoteSingleAlloc(allocator, self_exe);
    defer allocator.free(q_exe);
    const q_pid = try shellQuoteSingleAlloc(allocator, profile_id);
    defer allocator.free(q_pid);

    const env_cfg = try registry.getNonEmptyEnvVarOwned(allocator, vpn.store.config_path_env);
    defer if (env_cfg) |v| allocator.free(v);
    const abs_cfg = if (env_cfg) |v| try canonicalPathAlloc(allocator, v) else null;
    defer if (abs_cfg) |v| allocator.free(v);
    const q_cfg = if (abs_cfg) |v| try shellQuoteSingleAlloc(allocator, v) else null;
    defer if (q_cfg) |v| allocator.free(v);

    var script = std.ArrayList(u8).empty;
    defer script.deinit(allocator);
    try script.appendSlice(allocator, "#!/bin/sh\n");
    try script.appendSlice(allocator, "trap 'rm -f \"$0\"' EXIT HUP INT TERM\n");
    try script.appendSlice(allocator, "my_tty=\"$(tty 2>/dev/null || true)\"\n");
    try script.print(allocator, "export CODEX_HOME={s}\n", .{q_home});
    if (q_cfg) |cfg_val| {
        try script.print(allocator, "export {s}={s}\n", .{ vpn.store.config_path_env, cfg_val });
    }
    try script.print(allocator, "printf '\\033]0;codex-auth login (%s)\\007' {s}\n", .{q_pid});
    if (no_activate) {
        try script.print(allocator, "{s} login --vpn {s} --no-activate\n", .{ q_exe, q_pid });
    } else {
        try script.print(allocator, "{s} login --vpn {s}\n", .{ q_exe, q_pid });
    }
    try script.appendSlice(allocator, "code=$?\n");
    try appendAutoCloseScriptTrailer(allocator, &script);

    try vpn.store.writePrivateAtomicFile(allocator, script_path, script.items);
    errdefer std.Io.Dir.cwd().deleteFile(app_runtime.io(), script_path) catch {};

    const chmod_z = try allocator.allocSentinel(u8, script_path.len, 0);
    defer allocator.free(chmod_z);
    @memcpy(chmod_z, script_path);
    _ = std.c.chmod(chmod_z.ptr, 0o700);

    const terminal_app = (try registry.getNonEmptyEnvVarOwned(allocator, "CODEX_AUTH_TERMINAL_APP")) orelse
        try allocator.dupe(u8, "Terminal");
    defer allocator.free(terminal_app);

    var child = try std.process.spawn(app_runtime.io(), .{
        .argv = &.{ "/usr/bin/open", "-a", terminal_app, script_path },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    const term = try child.wait(app_runtime.io());
    switch (term) {
        .exited => |code| if (code != 0) return error.TerminalLaunchFailed,
        else => return error.TerminalLaunchFailed,
    }
}

/// Launch a dedicated Terminal window on macOS for an interactive or ad-hoc login.
/// Optional credentials are written to a 0600 one-shot temp file (deleted immediately on read)
/// so secrets never appear in `argv` or shell history.
pub fn launchLoginTerminalAdHoc(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    self_exe: []const u8,
    profile_id: ?[]const u8,
    no_activate: bool,
    creds_line: ?[]const u8,
) !void {
    if (comptime builtin.target.os.tag != .macos) {
        return error.MacAppPlatformRequiresMacOS;
    }
    if (profile_id) |pid| {
        if (!vpn.store.isValidProfileId(pid)) return error.InvalidVpnProfileId;
    }

    const abs_home = try canonicalPathAlloc(allocator, codex_home);
    defer allocator.free(abs_home);
    const runtime_dir = try vpn.store.runtimeDirAlloc(allocator, abs_home);
    defer allocator.free(runtime_dir);
    try registry.ensurePrivateDir(runtime_dir);

    const uniq = try vpn.browser_login.generateUniqueDirNameAlloc(allocator, "term");
    defer allocator.free(uniq);

    var creds_file_path: ?[]u8 = null;
    defer if (creds_file_path) |p| allocator.free(p);
    errdefer if (creds_file_path) |p| std.Io.Dir.cwd().deleteFile(app_runtime.io(), p) catch {};
    if (creds_line) |raw| {
        if (raw.len > 0) {
            const fname = try allocator.print("{s}.creds", .{uniq});
            defer allocator.free(fname);
            creds_file_path = try std.Io.Dir.path.join(allocator, &.{ runtime_dir, fname });
            try vpn.store.writePrivateAtomicFile(allocator, creds_file_path.?, raw);
        }
    }

    const script_name = try allocator.print("login-{s}.command", .{uniq});
    defer allocator.free(script_name);
    const script_path = try std.Io.Dir.path.join(allocator, &.{ runtime_dir, script_name });
    defer allocator.free(script_path);

    const q_home = try shellQuoteSingleAlloc(allocator, abs_home);
    defer allocator.free(q_home);
    const q_exe = try shellQuoteSingleAlloc(allocator, self_exe);
    defer allocator.free(q_exe);

    const env_cfg = try registry.getNonEmptyEnvVarOwned(allocator, vpn.store.config_path_env);
    defer if (env_cfg) |v| allocator.free(v);
    const abs_cfg = if (env_cfg) |v| try canonicalPathAlloc(allocator, v) else null;
    defer if (abs_cfg) |v| allocator.free(v);
    const q_cfg = if (abs_cfg) |v| try shellQuoteSingleAlloc(allocator, v) else null;
    defer if (q_cfg) |v| allocator.free(v);

    var script = std.ArrayList(u8).empty;
    defer script.deinit(allocator);
    try script.appendSlice(allocator, "#!/bin/sh\n");
    try script.appendSlice(allocator, "trap 'rm -f \"$0\" \"${CODEX_AUTH_LOGIN_CREDS_FILE:-}\"' EXIT HUP INT TERM\n");
    try script.appendSlice(allocator, "my_tty=\"$(tty 2>/dev/null || true)\"\n");
    try script.print(allocator, "export CODEX_HOME={s}\n", .{q_home});
    if (q_cfg) |cfg_val| {
        try script.print(allocator, "export {s}={s}\n", .{ vpn.store.config_path_env, cfg_val });
    }
    if (creds_file_path) |cf| {
        const q_cf = try shellQuoteSingleAlloc(allocator, cf);
        defer allocator.free(q_cf);
        try script.print(allocator, "export CODEX_AUTH_LOGIN_CREDS_FILE={s}\n", .{q_cf});
    }
    try script.appendSlice(allocator, "printf '\\033]0;codex-auth login\\007'\n");
    try script.print(allocator, "{s} login", .{q_exe});
    if (profile_id) |pid| {
        const q_pid = try shellQuoteSingleAlloc(allocator, pid);
        defer allocator.free(q_pid);
        try script.print(allocator, " --vpn {s}", .{q_pid});
    }
    if (no_activate) {
        try script.appendSlice(allocator, " --no-activate");
    }
    try script.appendSlice(allocator, "\n");
    try script.appendSlice(allocator, "code=$?\n");
    try appendAutoCloseScriptTrailer(allocator, &script);

    try vpn.store.writePrivateAtomicFile(allocator, script_path, script.items);
    errdefer std.Io.Dir.cwd().deleteFile(app_runtime.io(), script_path) catch {};

    const chmod_z = try allocator.allocSentinel(u8, script_path.len, 0);
    defer allocator.free(chmod_z);
    @memcpy(chmod_z, script_path);
    _ = std.c.chmod(chmod_z.ptr, 0o700);

    const terminal_app = (try registry.getNonEmptyEnvVarOwned(allocator, "CODEX_AUTH_TERMINAL_APP")) orelse
        try allocator.dupe(u8, "Terminal");
    defer allocator.free(terminal_app);

    var child = try std.process.spawn(app_runtime.io(), .{
        .argv = &.{ "/usr/bin/open", "-a", terminal_app, script_path },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    const term = try child.wait(app_runtime.io());
    switch (term) {
        .exited => |code| if (code != 0) return error.TerminalLaunchFailed,
        else => return error.TerminalLaunchFailed,
    }
}

fn handleAccountsLogin(allocator: std.mem.Allocator, codex_home: []const u8, opts: cli.types.VpnAccountsLoginOptions) !void {
    const raw_creds: ?[]const u8 = opts.creds_line orelse blk: {
        if (opts.selector) |sel| {
            if (vpn.manager.looksLikeCredentialLine(sel)) break :blk sel;
        }
        break :blk null;
    };

    if (raw_creds) |raw| {
        var parsed = try vpn.manager.parseFlexibleCredentialLineAlloc(allocator, raw, false);
        defer parsed.deinit(allocator);

        const self_exe = try std.process.executablePathAlloc(app_runtime.io(), allocator);
        defer allocator.free(self_exe);

        var stdout: io_util.Stdout = undefined;
        stdout.init();
        const out = stdout.out();

        if (parsed.email.len > 0) {
            var input = [_]vpn.manager.AccountCredentialInput{parsed};
            var assigned = try vpn.manager.upsertAccountCredentialsBatch(allocator, codex_home, &input, null);
            defer {
                for (assigned.items) |*a| a.deinit(allocator);
                assigned.deinit(allocator);
            }
            const a = &assigned.items[0];
            try launchLoginTerminalForProfile(allocator, codex_home, self_exe, a.profile_id, true);
            try out.print("Opened terminal: {s} -> {s} (pinned IP {s}) | 2FA: {s}\n", .{
                a.email,
                a.profile_id,
                a.pinned_egress_ip,
                if (parsed.totp_secret.len > 0) "configured" else "none",
            });
            try out.flush();
            return;
        }

        try launchLoginTerminalAdHoc(allocator, codex_home, self_exe, null, true, raw);
        try out.writeAll("Opened isolated login terminal window with provided credentials.\n");
        try out.flush();
        return;
    }

    var loaded = (try vpn.store.loadStoreForCodexHome(allocator, codex_home)) orelse return error.VpnNotConfigured;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);

    const TargetItem = struct {
        profile_id: []u8,
        email: []u8,
        pinned_ip: []u8,
    };
    var targets: std.ArrayList(TargetItem) = .empty;
    defer {
        for (targets.items) |t| {
            allocator.free(t.profile_id);
            allocator.free(t.email);
            allocator.free(t.pinned_ip);
        }
        targets.deinit(allocator);
    }

    for (loaded.store.profiles.items) |*p| {
        const email = p.account_email orelse continue;
        if (opts.selector) |sel| {
            if (!std.ascii.eqlIgnoreCase(email, sel) and !std.mem.eql(u8, p.id, sel)) continue;
            if (p.status == .ip_changed) return error.VpnIpMismatch;
        } else {
            // `--all` batch login only opens terminals for healthy pending-login profiles.
            if (p.status != .healthy) continue;
            var already_logged_in = false;
            for (loaded.store.bindings.items) |*b| {
                if (std.mem.eql(u8, b.profile_id, p.id)) {
                    already_logged_in = true;
                    break;
                }
            }
            if (already_logged_in) continue;
        }
        try targets.append(allocator, .{
            .profile_id = try allocator.dupe(u8, p.id),
            .email = try allocator.dupe(u8, email),
            .pinned_ip = try allocator.dupe(u8, p.pinned_egress_ip),
        });
    }

    if (targets.items.len == 0) return error.NoConfiguredAccountProfiles;

    const self_exe = try std.process.executablePathAlloc(app_runtime.io(), allocator);
    defer allocator.free(self_exe);

    var stdout: io_util.Stdout = undefined;
    stdout.init();
    const out = stdout.out();
    try out.print("Launching {d} isolated login terminal window(s)...\n", .{targets.items.len});
    for (targets.items) |t| {
        try launchLoginTerminalForProfile(allocator, codex_home, self_exe, t.profile_id, true);
        try out.print("  Opened terminal: {s} -> {s} (pinned IP {s})\n", .{ t.email, t.profile_id, t.pinned_ip });
        // Slight stagger so Terminal.app creates cleanly separated windows.
        std.Io.sleep(app_runtime.io(), .fromMilliseconds(250), .awake) catch {};
    }
    try out.flush();
}

fn copyToClipboardBestEffort(allocator: std.mem.Allocator, text: []const u8) bool {
    if (comptime builtin.target.os.tag != .macos) return false;
    const res = http_child.runChildCaptureWithInputAndOutputLimit(
        allocator,
        &.{"/usr/bin/pbcopy"},
        text,
        2000,
        null,
        1024,
    ) catch return false;
    defer res.deinit(allocator);
    return switch (res.term) {
        .exited => |code| code == 0,
        else => false,
    };
}

fn resolveTotpSecretForTargetAlloc(allocator: std.mem.Allocator, codex_home: []const u8, target: []const u8) ![]u8 {
    // 1. Check saved profiles in vpn-configs.local.json by email or profile ID.
    if (vpn.store.loadStoreForCodexHome(allocator, codex_home) catch null) |loaded_val| {
        var loaded = loaded_val;
        defer allocator.free(loaded.path);
        defer loaded.store.deinit(allocator);
        if (loaded.store.findProfileByIdConst(target) orelse loaded.store.findProfileByEmailConst(target)) |prof| {
            if (prof.totp_secret) |sec| {
                if (sec.len > 0) return try allocator.dupe(u8, sec);
            }
            return error.InvalidTotpSecret;
        }
    }
    // 2. Otherwise treat `target` directly as a Base32 secret or `otpauth://` URI.
    return try allocator.dupe(u8, target);
}

fn handleTotp(allocator: std.mem.Allocator, codex_home: []const u8, opts: cli.types.VpnTotpOptions) !void {
    const secret = try resolveTotpSecretForTargetAlloc(allocator, codex_home, opts.target);
    defer {
        @memset(secret, 0);
        allocator.free(secret);
    }

    var cfg = try vpn.totp.parseSecretOrUriAlloc(allocator, secret);
    defer cfg.deinit(allocator);

    var stdout: io_util.Stdout = undefined;
    stdout.init();
    const out = stdout.out();

    if (!opts.watch) {
        const now_sec = std.Io.Timestamp.now(app_runtime.io(), .real).toSeconds();
        const code = vpn.totp.generateCodeAt(&cfg, now_sec);
        const copied = if (opts.copy) copyToClipboardBestEffort(allocator, code.slice()) else false;
        if (copied) {
            try out.print("{s} (valid for {d}s, copied to clipboard)\n", .{ code.slice(), code.remaining_secs });
        } else {
            try out.print("{s} (valid for {d}s)\n", .{ code.slice(), code.remaining_secs });
        }
        try out.flush();
        return;
    }

    var last_counter: ?u64 = null;
    while (true) {
        const now_sec = std.Io.Timestamp.now(app_runtime.io(), .real).toSeconds();
        const code = vpn.totp.generateCodeAt(&cfg, now_sec);
        if (last_counter == null or code.counter != last_counter.?) {
            const copied = if (opts.copy) copyToClipboardBestEffort(allocator, code.slice()) else false;
            if (last_counter == null) {
                try out.print("[2FA] Code: {s}  (valid for {d}s{s})\n", .{
                    code.slice(),
                    code.remaining_secs,
                    if (copied) ", copied" else "",
                });
            } else {
                try out.print("[2FA] Previous code expired -> New code: {s}  (valid for {d}s{s})\n", .{
                    code.slice(),
                    code.remaining_secs,
                    if (copied) ", copied" else "",
                });
            }
            try out.flush();
            last_counter = code.counter;
        }
        std.Io.sleep(app_runtime.io(), .fromMilliseconds(250), .awake) catch break;
    }
}

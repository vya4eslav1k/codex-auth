const std = @import("std");
const cli = @import("../cli/root.zig");
const registry = @import("../registry/root.zig");
const auth = @import("../auth/auth.zig");
const me_api = @import("../api/me.zig");
const account_names = @import("account_names.zig");
const app_runtime = @import("../core/runtime.zig");
const vpn = @import("../vpn/root.zig");
const vpn_workflow = @import("vpn.zig");
const io_util = @import("../core/io_util.zig");

const defaultAccountFetcher = account_names.defaultAccountFetcher;
const refreshAccountNamesAfterLogin = account_names.refreshAccountNamesAfterLogin;

fn loginScratchCodexHomeAlloc(allocator: std.mem.Allocator, codex_home: []const u8) ![]u8 {
    const name = try vpn.browser_login.generateUniqueDirNameAlloc(allocator, "login");
    defer allocator.free(name);
    return try std.Io.Dir.path.join(allocator, &[_][]const u8{ codex_home, "accounts", name });
}

fn readLineFromStdinAlloc(allocator: std.mem.Allocator, max_bytes: usize) !?[]u8 {
    const stdin = std.Io.File.stdin();
    var line = std.ArrayList(u8).empty;
    errdefer {
        @memset(line.items, 0);
        line.deinit(allocator);
    }

    var byte_buf: [1]u8 = undefined;
    var saw_any = false;
    while (line.items.len < max_bytes) {
        var buffers = [_][]u8{&byte_buf};
        const n = stdin.readStreaming(app_runtime.io(), &buffers) catch |err| switch (err) {
            error.EndOfStream => 0,
            else => return err,
        };
        if (n == 0) {
            if (!saw_any) return null;
            break;
        }
        saw_any = true;
        if (byte_buf[0] == '\n') break;
        try line.append(allocator, byte_buf[0]);
    }
    return try line.toOwnedSlice(allocator);
}

fn isSafeOneShotCredsPath(allocator: std.mem.Allocator, codex_home: []const u8, candidate: []const u8) bool {
    const runtime_dir = vpn.store.runtimeDirAlloc(allocator, codex_home) catch return false;
    defer allocator.free(runtime_dir);
    const dir_part = std.Io.Dir.path.dirname(candidate) orelse return false;
    const base = std.Io.Dir.path.basename(candidate);
    if (!std.mem.startsWith(u8, base, "term-") or !std.mem.endsWith(u8, base, ".creds")) return false;
    if (std.mem.findAny(u8, base, "/\\") != null or std.mem.find(u8, base, "..") != null) return false;
    const real_runtime = app_runtime.realPathFileAlloc(allocator, std.Io.Dir.cwd(), runtime_dir) catch
        allocator.dupe(u8, runtime_dir) catch return false;
    defer allocator.free(real_runtime);
    const real_dir = app_runtime.realPathFileAlloc(allocator, std.Io.Dir.cwd(), dir_part) catch
        allocator.dupe(u8, dir_part) catch return false;
    defer allocator.free(real_dir);
    return std.mem.eql(u8, real_runtime, real_dir);
}

fn consumeOneShotCredsFileAlloc(allocator: std.mem.Allocator, codex_home: []const u8) ?[]u8 {
    const path = (registry.getNonEmptyEnvVarOwned(allocator, "CODEX_AUTH_LOGIN_CREDS_FILE") catch return null) orelse return null;
    defer allocator.free(path);
    if (!isSafeOneShotCredsPath(allocator, codex_home, path)) return null;
    defer std.Io.Dir.cwd().deleteFile(app_runtime.io(), path) catch {};

    var file = std.Io.Dir.cwd().openFile(app_runtime.io(), path, .{}) catch return null;
    defer file.close(app_runtime.io());
    return registry.readFileAlloc(file, allocator, 16 * 1024) catch null;
}

fn serializeOneShotCredsJsonAlloc(
    allocator: std.mem.Allocator,
    email: ?[]const u8,
    password: ?[]const u8,
    totp_secret: ?[]const u8,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer {
        std.crypto.secureZero(u8, out.written());
        out.deinit();
    }
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try jw.beginObject();
    if (email) |e| {
        if (e.len > 0) {
            try jw.objectField("email");
            try jw.write(e);
        }
    }
    if (password) |p| {
        if (p.len > 0) {
            try jw.objectField("password");
            try jw.write(p);
        }
    }
    if (totp_secret) |s| {
        if (s.len > 0) {
            try jw.objectField("totp_secret");
            try jw.write(s);
        }
    }
    try jw.endObject();
    return try out.toOwnedSlice();
}

fn parseOneShotOrFlexibleCreds(
    allocator: std.mem.Allocator,
    raw: []const u8,
    out_email: *?[]u8,
    out_password: *?[]u8,
    out_totp: *?[]u8,
) !void {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return;

    if (trimmed[0] == '{') {
        if (std.json.parseFromSlice(std.json.Value, allocator, trimmed, .{})) |parsed_val| {
            var parsed = parsed_val;
            defer parsed.deinit();
            if (parsed.value == .object) {
                const obj = parsed.value.object;
                if (obj.get("email")) |v| if (v == .string and v.string.len > 0) {
                    const dup = try allocator.dupe(u8, v.string);
                    if (out_email.*) |old| allocator.free(old);
                    out_email.* = dup;
                };
                if (obj.get("password")) |v| if (v == .string and v.string.len > 0) {
                    const dup = try allocator.dupe(u8, v.string);
                    freeSecretOpt(allocator, out_password);
                    out_password.* = dup;
                };
                if (obj.get("totp_secret")) |v| if (v == .string and v.string.len > 0) {
                    const dup = try allocator.dupe(u8, v.string);
                    freeSecretOpt(allocator, out_totp);
                    out_totp.* = dup;
                };
                return;
            }
        } else |_| {}
    }

    var parsed = try vpn.manager.parseFlexibleCredentialLineAlloc(allocator, trimmed, false);
    defer parsed.deinit(allocator);
    if (parsed.email.len > 0) {
        const dup = try allocator.dupe(u8, parsed.email);
        if (out_email.*) |old| allocator.free(old);
        out_email.* = dup;
    }
    if (parsed.password.len > 0) {
        const dup = try allocator.dupe(u8, parsed.password);
        freeSecretOpt(allocator, out_password);
        out_password.* = dup;
    }
    if (parsed.totp_secret.len > 0) {
        const dup = try allocator.dupe(u8, parsed.totp_secret);
        freeSecretOpt(allocator, out_totp);
        out_totp.* = dup;
    }
}

fn profileAlreadyHasSavedCreds(allocator: std.mem.Allocator, codex_home: []const u8, profile_id_or_email: []const u8) bool {
    var loaded = (vpn.store.loadStoreForCodexHome(allocator, codex_home) catch return false) orelse return false;
    defer allocator.free(loaded.path);
    defer loaded.store.deinit(allocator);
    const prof = loaded.store.findProfileByIdConst(profile_id_or_email) orelse
        loaded.store.findProfileByEmailConst(profile_id_or_email) orelse return false;
    return (prof.account_email != null and prof.account_email.?.len > 0) or
        (prof.totp_secret != null and prof.totp_secret.?.len > 0);
}

fn freeSecretOpt(allocator: std.mem.Allocator, opt: *?[]u8) void {
    if (opt.*) |v| {
        std.crypto.secureZero(u8, v);
        allocator.free(v);
        opt.* = null;
    }
}

pub fn handleLogin(allocator: std.mem.Allocator, codex_home: []const u8, opts: cli.types.LoginOptions) !void {
    var resolved_email: ?[]u8 = null;
    defer if (resolved_email) |e| allocator.free(e);
    var resolved_password: ?[]u8 = null;
    defer freeSecretOpt(allocator, &resolved_password);
    var resolved_totp: ?[]u8 = null;
    defer freeSecretOpt(allocator, &resolved_totp);

    // 1. Load optional one-shot credentials file (used when launched via `--terminal` without saved email).
    const file_creds = consumeOneShotCredsFileAlloc(allocator, codex_home);
    defer if (file_creds) |c| {
        std.crypto.secureZero(u8, c);
        allocator.free(c);
    };

    const raw_creds_source: ?[]const u8 = opts.creds_line orelse file_creds;
    if (raw_creds_source) |raw| {
        try parseOneShotOrFlexibleCreds(allocator, raw, &resolved_email, &resolved_password, &resolved_totp);
    }

    // 2. Explicit flags override parsed credentials if supplied (allocate before freeing to avoid OOM double-free).
    if (opts.email) |e| {
        const dup = try allocator.dupe(u8, e);
        if (resolved_email) |old| allocator.free(old);
        resolved_email = dup;
    }
    if (opts.password) |p| {
        const dup = try allocator.dupe(u8, p);
        freeSecretOpt(allocator, &resolved_password);
        resolved_password = dup;
    }
    if (opts.totp_secret) |s| {
        const dup = try allocator.dupe(u8, s);
        freeSecretOpt(allocator, &resolved_totp);
        resolved_totp = dup;
    }

    if (resolved_totp) |sec| {
        if (sec.len > 0) {
            var cfg = try vpn.totp.parseSecretOrUriAlloc(allocator, sec);
            cfg.deinit(allocator);
        }
    }

    // 3. `--terminal` mode: open a dedicated macOS Terminal window and exit immediately.
    if (opts.terminal) {
        const self_exe = try std.process.executablePathAlloc(app_runtime.io(), allocator);
        defer allocator.free(self_exe);

        var stdout: io_util.Stdout = undefined;
        stdout.init();
        const out = stdout.out();

        if (resolved_email) |em| {
            var inp = [_]vpn.manager.AccountCredentialInput{.{
                .email = em,
                .password = resolved_password orelse "",
                .totp_secret = resolved_totp orelse "",
            }};
            var assigned = try vpn.manager.upsertAccountCredentialsBatch(allocator, codex_home, &inp, opts.vpn_profile_id);
            defer {
                for (assigned.items) |*a| a.deinit(allocator);
                assigned.deinit(allocator);
            }
            const a = &assigned.items[0];
            try vpn_workflow.launchLoginTerminalForProfile(allocator, codex_home, self_exe, a.profile_id, opts.no_activate);
            try out.print("Opened terminal: {s} -> {s} (pinned IP {s})\n", .{
                a.email,
                a.profile_id,
                a.pinned_egress_ip,
            });
            try out.flush();
            return;
        }

        if (opts.vpn_profile_id) |pid| {
            // Resolve and validate the requested VPN profile against the store before writing any launcher.
            var loaded = (try vpn.store.loadStoreForCodexHome(allocator, codex_home)) orelse return error.VpnNotConfigured;
            defer allocator.free(loaded.path);
            defer loaded.store.deinit(allocator);
            const prof = loaded.store.findProfileByIdConst(pid) orelse
                loaded.store.findProfileByEmailConst(pid) orelse
                return error.VpnProfileNotFound;
            if (!vpn.store.isValidProfileId(prof.id)) return error.InvalidVpnProfileId;

            if (resolved_password == null and resolved_totp == null) {
                try vpn_workflow.launchLoginTerminalForProfile(allocator, codex_home, self_exe, prof.id, opts.no_activate);
                try out.print("Opened terminal for VPN profile {s}.\n", .{prof.id});
                try out.flush();
                return;
            }
            const adhoc_json = try serializeOneShotCredsJsonAlloc(allocator, resolved_email, resolved_password, resolved_totp);
            defer {
                std.crypto.secureZero(u8, adhoc_json);
                allocator.free(adhoc_json);
            }
            try vpn_workflow.launchLoginTerminalAdHoc(allocator, codex_home, self_exe, prof.id, opts.no_activate, adhoc_json);
            try out.print("Opened isolated login terminal window for VPN profile {s}.\n", .{prof.id});
            try out.flush();
            return;
        }

        var adhoc_payload: ?[]u8 = null;
        defer freeSecretOpt(allocator, &adhoc_payload);
        if (resolved_email != null or resolved_password != null or resolved_totp != null) {
            adhoc_payload = try serializeOneShotCredsJsonAlloc(allocator, resolved_email, resolved_password, resolved_totp);
        }
        try vpn_workflow.launchLoginTerminalAdHoc(
            allocator,
            codex_home,
            self_exe,
            null,
            opts.no_activate,
            adhoc_payload,
        );
        try out.writeAll("Opened isolated login terminal window.\n");
        try out.flush();
        return;
    }

    // 4. Interactive terminal prompt when running directly in a TTY with no credentials supplied yet.
    const has_any_cli_creds = resolved_email != null or resolved_password != null or resolved_totp != null;
    const stdin_is_tty = std.Io.File.stdin().isTty(app_runtime.io()) catch false;
    const skip_prompt_for_saved_vpn = if (opts.vpn_profile_id) |pid|
        profileAlreadyHasSavedCreds(allocator, codex_home, pid)
    else
        false;

    if (!has_any_cli_creds and !opts.device_auth and !opts.no_prompt and !skip_prompt_for_saved_vpn and stdin_is_tty) {
        var stderr_io: io_util.Stderr = undefined;
        stderr_io.init();
        const err_out = stderr_io.out();
        try err_out.writeAll("Paste account creds (any order / delimiter: email, password, 2FA) or press Enter to skip:\n");
        while (true) {
            try err_out.writeAll("> ");
            try err_out.flush();
            const maybe_line = try readLineFromStdinAlloc(allocator, 4096);
            if (maybe_line == null) break;
            const line_owned = maybe_line.?;
            defer {
                std.crypto.secureZero(u8, line_owned);
                allocator.free(line_owned);
            }
            const trimmed = std.mem.trim(u8, line_owned, " \t\r\n");
            if (trimmed.len == 0) break;

            var parsed = vpn.manager.parseFlexibleCredentialLineAlloc(allocator, trimmed, false) catch {
                try err_out.writeAll("Could not recognize email or 2FA secret in that line. Paste again (or press Enter to skip):\n");
                continue;
            };
            defer parsed.deinit(allocator);

            if (parsed.email.len > 0) resolved_email = try allocator.dupe(u8, parsed.email);
            if (parsed.password.len > 0) resolved_password = try allocator.dupe(u8, parsed.password);
            if (parsed.totp_secret.len > 0) resolved_totp = try allocator.dupe(u8, parsed.totp_secret);

            try err_out.print("  Parsed: email={s} | password={s} | 2FA={s}\n", .{
                if (resolved_email) |e| e else "-",
                if (resolved_password != null and resolved_password.?.len > 0) "yes" else "no",
                if (resolved_totp != null and resolved_totp.?.len > 0) "yes" else "no",
            });
            try err_out.flush();
            break;
        }
    }

    try registry.ensureAccountsDir(allocator, codex_home);
    const login_codex_home = try loginScratchCodexHomeAlloc(allocator, codex_home);
    defer allocator.free(login_codex_home);
    defer std.Io.Dir.cwd().deleteTree(app_runtime.io(), login_codex_home) catch {};
    try registry.ensurePrivateDir(login_codex_home);

    // Reserve a dedicated, verified static-IP VPN profile when VPN isolation is enabled.
    // Reuses existing profile if `opts.vpn_profile_id` or `resolved_email` already has one,
    // or allocates a fresh verified static-IP VPN profile automatically.
    var reserved_vpn = try vpn.manager.prepareLoginSessionProfile(
        allocator,
        codex_home,
        opts.vpn_profile_id,
        resolved_email,
    );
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
        .email = resolved_email orelse (if (reserved_vpn) |*info| info.account_email else null),
        .password = resolved_password orelse (if (reserved_vpn) |*info| info.account_password else null),
        .totp_secret = resolved_totp orelse (if (reserved_vpn) |*info| info.totp_secret else null),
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
                try registry.copyManagedFile(login_auth_path, auth_path);
            }
            try registry.saveRegistry(allocator, codex_home, &reg);
        }

        if (reserved_vpn) |*vpn_info| {
            var committed = try vpn.manager.commitLoginProfileBinding(allocator, codex_home, record_key, vpn_info.profile_id, should_activate);
            defer if (committed) |*c| c.deinit(allocator);
            reservation_committed = true;
            const effective_pid = if (committed) |*c| c.profile_id else vpn_info.profile_id;
            if (resolved_email != null or resolved_password != null or resolved_totp != null) {
                persistAdHocProfileCredentials(allocator, codex_home, effective_pid, resolved_email, resolved_password, resolved_totp);
            }
        }
        return;
    }

    const email = info.email orelse return error.MissingEmail;
    const record_key = info.record_key orelse return error.MissingChatgptUserId;
    const dest = try registry.accountAuthPath(allocator, codex_home, record_key);
    defer allocator.free(dest);

    try registry.ensureAccountsDir(allocator, codex_home);
    try registry.copyManagedFile(login_auth_path, dest);

    // Sync any prior active auth BEFORE taking StoreLock (syncActiveAccountFromAuth may touch VPN for API keys).
    var pre_reg = try registry.loadRegistry(allocator, codex_home);
    defer pre_reg.deinit(allocator);
    if (pre_reg.accounts.items.len > 0 and !opts.no_activate) {
        if (try registry.syncActiveAccountFromAuth(allocator, codex_home, &pre_reg)) {
            try registry.saveRegistry(allocator, codex_home, &pre_reg);
        }
    }

    var should_activate = !opts.no_activate;
    if (pre_reg.active_account_key == null) should_activate = true;

    // Fetch workspace account names OUTSIDE StoreLock using the ALREADY-VERIFIED login tunnel port
    // (avoids StoreLock self-deadlock AND avoids double-binding a second VPN profile!).
    var refreshed_reg_names_buf: ?registry.Registry = null;
    defer if (refreshed_reg_names_buf) |*r| r.deinit(allocator);

    {
        var lock = try vpn.store.StoreLock.acquire(allocator, codex_home);
        defer lock.release();

        var reg = try registry.loadRegistry(allocator, codex_home);
        defer reg.deinit(allocator);
        if (reg.active_account_key == null) should_activate = true;

        const record = try registry.accountFromAuth(allocator, "", &info);
        try registry.upsertAccount(allocator, &reg, record);
        if (should_activate) {
            try registry.setActiveAccountKey(allocator, &reg, record_key);
            // Write auth.json BEFORE commitLoginProfileBinding activates Mode-2 gateway for this account!
            try registry.copyManagedFile(login_auth_path, auth_path);
        }
        if (reserved_vpn == null) {
            _ = try refreshAccountNamesAfterLogin(allocator, &reg, &info, defaultAccountFetcher);
        }
        try registry.saveRegistry(allocator, codex_home, &reg);
    }

    var committed_route: ?vpn.manager.CommittedLoginRoute = null;
    defer if (committed_route) |*c| c.deinit(allocator);
    if (reserved_vpn) |*vpn_info| {
        committed_route = try vpn.manager.commitLoginProfileBinding(allocator, codex_home, record_key, vpn_info.profile_id, should_activate);
        reservation_committed = true;
        const effective_pid = if (committed_route) |*c| c.profile_id else vpn_info.profile_id;
        if (resolved_email != null or resolved_password != null or resolved_totp != null) {
            persistAdHocProfileCredentials(allocator, codex_home, effective_pid, resolved_email orelse email, resolved_password, resolved_totp);
        }

        // Now refresh workspace account names via the bound VPN proxy OUTSIDE StoreLock.
        if (proxy_port) |p| {
            const p_url = allocator.print("http://127.0.0.1:{d}", .{p}) catch null;
            defer if (p_url) |u| allocator.free(u);
            if (p_url) |u| {
                var reg_names = registry.loadRegistry(allocator, codex_home) catch null;
                defer if (reg_names) |*r| r.deinit(allocator);
                if (reg_names) |*r| {
                    if (account_names.refreshAccountNamesForAuthInfoWithProxy(allocator, r, &info, u) catch false) {
                        var lock = vpn.store.StoreLock.acquire(allocator, codex_home) catch null;
                        defer if (lock) |*l| l.release();
                        registry.saveRegistry(allocator, codex_home, r) catch {};
                    }
                }
            }
        }
    }

    if (use_clean_browser or reserved_vpn != null) {
        var stderr_io: io_util.Stderr = undefined;
        stderr_io.init();
        const out = stderr_io.out();
        if (committed_route) |*c| {
            try out.print("Logged in: {s} | VPN: {s} ({s})\n", .{ email, c.profile_id, c.pinned_egress_ip });
        } else if (reserved_vpn) |*vpn_info| {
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
    loaded.store.setProfileCredentials(
        allocator,
        profile_id,
        email,
        if (password) |p| (if (p.len > 0) p else null) else null,
        if (totp_secret) |s| (if (s.len > 0) s else null) else null,
    ) catch return;
    vpn.store.saveStore(allocator, loaded.path, &loaded.store) catch {};
}

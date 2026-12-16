const std = @import("std");
const types = @import("../types.zig");
const common = @import("common.zig");

pub fn parse(allocator: std.mem.Allocator, args: []const [:0]const u8) !types.ParseResult {
    if (args.len == 0) return .{ .command = .{ .help = .vpn } };
    const sub = std.mem.sliceTo(args[0], 0);
    if (common.isHelpFlag(sub)) {
        if (args.len > 1) return common.usageErrorResult(allocator, .vpn, "`--help` must be used by itself for `vpn`.", .{});
        return .{ .command = .{ .help = .vpn } };
    }

    if (std.mem.eql(u8, sub, "sync")) return parseSync(allocator, args[1..]);
    if (std.mem.eql(u8, sub, "status")) return parseStatus(allocator, args[1..]);
    if (std.mem.eql(u8, sub, "bind")) return parseBind(allocator, args[1..]);
    if (std.mem.eql(u8, sub, "check")) return parseCheck(allocator, args[1..]);
    if (std.mem.eql(u8, sub, "failover")) return parseFailover(allocator, args[1..]);
    if (std.mem.eql(u8, sub, "gateway")) return parseGateway(allocator, args[1..]);
    if (std.mem.eql(u8, sub, "env")) return parseEnv(allocator, args[1..]);
    if (std.mem.eql(u8, sub, "enable")) return parseToggle(allocator, args[1..], true);
    if (std.mem.eql(u8, sub, "disable")) return parseToggle(allocator, args[1..], false);
    if (std.mem.eql(u8, sub, "accounts")) return parseAccounts(allocator, args[1..]);
    if (std.mem.eql(u8, sub, "totp")) return parseTotp(allocator, args[1..]);
    if (std.mem.eql(u8, sub, "oauth-broker")) return parseOAuthBroker(allocator, args[1..]);

    return common.usageErrorResult(allocator, .vpn, "unknown `vpn` subcommand `{s}`.", .{sub});
}

fn parseSync(allocator: std.mem.Allocator, args: []const [:0]const u8) !types.ParseResult {
    var opts: types.VpnSyncOptions = .{};
    var keep = false;
    defer if (!keep) {
        if (opts.source_path) |p| allocator.free(p);
        if (opts.config_path) |p| allocator.free(p);
    };

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = std.mem.sliceTo(args[i], 0);
        if (common.isHelpFlag(arg)) return .{ .command = .{ .help = .vpn } };
        if (std.mem.eql(u8, arg, "--limit")) {
            i += 1;
            if (i >= args.len) return common.usageErrorResult(allocator, .vpn, "`--limit` requires a value.", .{});
            const val = std.mem.sliceTo(args[i], 0);
            opts.limit = std.fmt.parseInt(usize, val, 10) catch
                return common.usageErrorResult(allocator, .vpn, "invalid `--limit` value `{s}`.", .{val});
            continue;
        }
        if (std.mem.eql(u8, arg, "--source")) {
            i += 1;
            if (i >= args.len) return common.usageErrorResult(allocator, .vpn, "`--source` requires a value.", .{});
            const val = std.mem.sliceTo(args[i], 0);
            if (std.mem.eql(u8, val, "auto")) {
                opts.source = .auto;
            } else if (std.mem.eql(u8, val, "happ")) {
                opts.source = .happ;
            } else if (std.mem.eql(u8, val, "hiddify")) {
                opts.source = .hiddify;
            } else if (std.mem.eql(u8, val, "file")) {
                opts.source = .file;
            } else if (std.mem.eql(u8, val, "url")) {
                opts.source = .url;
            } else {
                return common.usageErrorResult(allocator, .vpn, "invalid `--source` value `{s}` (expected auto, happ, hiddify, file, or url).", .{val});
            }
            continue;
        }
        if (std.mem.eql(u8, arg, "--path")) {
            i += 1;
            if (i >= args.len) return common.usageErrorResult(allocator, .vpn, "`--path` requires a value.", .{});
            if (opts.source_path) |old| allocator.free(old);
            opts.source_path = try allocator.dupe(u8, std.mem.sliceTo(args[i], 0));
            continue;
        }
        if (std.mem.eql(u8, arg, "--config")) {
            i += 1;
            if (i >= args.len) return common.usageErrorResult(allocator, .vpn, "`--config` requires a value.", .{});
            if (opts.config_path) |old| allocator.free(old);
            opts.config_path = try allocator.dupe(u8, std.mem.sliceTo(args[i], 0));
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-double-check")) {
            opts.double_check_static = false;
            continue;
        }
        if (std.mem.eql(u8, arg, "--allow-default-ip")) {
            opts.avoid_default_ip = false;
            continue;
        }
        return common.usageErrorResult(allocator, .vpn, "unexpected argument `{s}` for `vpn sync`.", .{arg});
    }
    keep = true;
    return .{ .command = .{ .vpn = .{ .sync = opts } } };
}

fn parseStatus(allocator: std.mem.Allocator, args: []const [:0]const u8) !types.ParseResult {
    var json = false;
    for (args) |raw| {
        const arg = std.mem.sliceTo(raw, 0);
        if (common.isHelpFlag(arg)) return .{ .command = .{ .help = .vpn } };
        if (std.mem.eql(u8, arg, "--json")) {
            json = true;
            continue;
        }
        return common.usageErrorResult(allocator, .vpn, "unexpected argument `{s}` for `vpn status`.", .{arg});
    }
    return .{ .command = .{ .vpn = .{ .status = .{ .json = json } } } };
}

fn parseBind(allocator: std.mem.Allocator, args: []const [:0]const u8) !types.ParseResult {
    if (args.len == 0) return common.usageErrorResult(allocator, .vpn, "`vpn bind` requires an account selector.", .{});
    const first = std.mem.sliceTo(args[0], 0);
    if (common.isHelpFlag(first)) return .{ .command = .{ .help = .vpn } };
    if (args.len > 2) return common.usageErrorResult(allocator, .vpn, "too many arguments for `vpn bind`.", .{});

    const selector = try allocator.dupe(u8, first);
    errdefer allocator.free(selector);
    const profile_id: ?[]u8 = if (args.len == 2) try allocator.dupe(u8, std.mem.sliceTo(args[1], 0)) else null;
    return .{ .command = .{ .vpn = .{ .bind = .{
        .selector = selector,
        .profile_id = profile_id,
    } } } };
}

fn parseCheck(allocator: std.mem.Allocator, args: []const [:0]const u8) !types.ParseResult {
    var selector: ?[]u8 = null;
    var keep = false;
    defer if (!keep) {
        if (selector) |s| allocator.free(s);
    };
    for (args) |raw| {
        const arg = std.mem.sliceTo(raw, 0);
        if (common.isHelpFlag(arg)) return .{ .command = .{ .help = .vpn } };
        if (std.mem.eql(u8, arg, "--all")) continue;
        if (std.mem.startsWith(u8, arg, "-")) return common.usageErrorResult(allocator, .vpn, "unknown flag `{s}` for `vpn check`.", .{arg});
        if (selector != null) return common.usageErrorResult(allocator, .vpn, "too many arguments for `vpn check`.", .{});
        selector = try allocator.dupe(u8, arg);
    }
    keep = true;
    return .{ .command = .{ .vpn = .{ .check = .{ .selector = selector } } } };
}

fn parseFailover(allocator: std.mem.Allocator, args: []const [:0]const u8) !types.ParseResult {
    var selector: ?[]u8 = null;
    var keep = false;
    defer if (!keep) {
        if (selector) |s| allocator.free(s);
    };
    var force = false;
    for (args) |raw| {
        const arg = std.mem.sliceTo(raw, 0);
        if (common.isHelpFlag(arg)) return .{ .command = .{ .help = .vpn } };
        if (std.mem.eql(u8, arg, "--all")) continue;
        if (std.mem.eql(u8, arg, "--force")) {
            force = true;
            continue;
        }
        if (std.mem.startsWith(u8, arg, "-")) return common.usageErrorResult(allocator, .vpn, "unknown flag `{s}` for `vpn failover`.", .{arg});
        if (selector != null) return common.usageErrorResult(allocator, .vpn, "too many arguments for `vpn failover`.", .{});
        selector = try allocator.dupe(u8, arg);
    }
    keep = true;
    return .{ .command = .{ .vpn = .{ .failover = .{ .selector = selector, .force = force } } } };
}

fn parseGateway(allocator: std.mem.Allocator, args: []const [:0]const u8) !types.ParseResult {
    var opts: types.VpnGatewayOptions = .{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = std.mem.sliceTo(args[i], 0);
        if (common.isHelpFlag(arg)) return .{ .command = .{ .help = .vpn } };
        if (std.mem.eql(u8, arg, "--port")) {
            i += 1;
            if (i >= args.len) return common.usageErrorResult(allocator, .vpn, "`--port` requires a value.", .{});
            const val = std.mem.sliceTo(args[i], 0);
            opts.port = std.fmt.parseInt(u16, val, 10) catch
                return common.usageErrorResult(allocator, .vpn, "invalid `--port` value `{s}`.", .{val});
            continue;
        }
        if (std.mem.eql(u8, arg, "--daemon")) {
            opts.action = .start_daemon;
            continue;
        }
        if (std.mem.eql(u8, arg, "--stop")) {
            opts.action = .stop;
            continue;
        }
        if (std.mem.eql(u8, arg, "--status")) {
            opts.action = .status;
            continue;
        }
        return common.usageErrorResult(allocator, .vpn, "unexpected argument `{s}` for `vpn gateway`.", .{arg});
    }
    return .{ .command = .{ .vpn = .{ .gateway = opts } } };
}

fn parseEnv(allocator: std.mem.Allocator, args: []const [:0]const u8) !types.ParseResult {
    var selector: ?[]u8 = null;
    var keep = false;
    defer if (!keep) {
        if (selector) |s| allocator.free(s);
    };
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = std.mem.sliceTo(args[i], 0);
        if (common.isHelpFlag(arg)) return .{ .command = .{ .help = .vpn } };
        if (std.mem.eql(u8, arg, "--account")) {
            i += 1;
            if (i >= args.len) return common.usageErrorResult(allocator, .vpn, "`--account` requires a value.", .{});
            if (selector) |old| allocator.free(old);
            selector = try allocator.dupe(u8, std.mem.sliceTo(args[i], 0));
            continue;
        }
        return common.usageErrorResult(allocator, .vpn, "unexpected argument `{s}` for `vpn env`.", .{arg});
    }
    keep = true;
    return .{ .command = .{ .vpn = .{ .env = .{ .selector = selector } } } };
}

fn parseToggle(allocator: std.mem.Allocator, args: []const [:0]const u8, enabled: bool) !types.ParseResult {
    if (args.len > 0) {
        const arg = std.mem.sliceTo(args[0], 0);
        if (common.isHelpFlag(arg) and args.len == 1) return .{ .command = .{ .help = .vpn } };
        return common.usageErrorResult(allocator, .vpn, "unexpected argument `{s}` for `vpn {s}`.", .{ arg, if (enabled) "enable" else "disable" });
    }
    return .{ .command = .{ .vpn = .{ .toggle = enabled } } };
}

fn parseAccounts(allocator: std.mem.Allocator, args: []const [:0]const u8) !types.ParseResult {
    if (args.len == 0) return .{ .command = .{ .vpn = .{ .accounts = .list } } };
    const sub = std.mem.sliceTo(args[0], 0);
    if (common.isHelpFlag(sub)) return .{ .command = .{ .help = .vpn } };

    if (std.mem.eql(u8, sub, "list")) {
        if (args.len > 1) return common.usageErrorResult(allocator, .vpn, "unexpected argument for `vpn accounts list`.", .{});
        return .{ .command = .{ .vpn = .{ .accounts = .list } } };
    }
    if (std.mem.eql(u8, sub, "add")) return parseAccountsAdd(allocator, args[1..]);
    if (std.mem.eql(u8, sub, "import")) return parseAccountsImport(allocator, args[1..]);
    if (std.mem.eql(u8, sub, "login")) return parseAccountsLogin(allocator, args[1..]);

    return common.usageErrorResult(allocator, .vpn, "unknown `vpn accounts` subcommand `{s}` (expected add, import, list, or login).", .{sub});
}

fn parseAccountsAdd(allocator: std.mem.Allocator, args: []const [:0]const u8) !types.ParseResult {
    var positionals: [3]?[]u8 = .{ null, null, null };
    var pos_count: usize = 0;
    var profile_id: ?[]u8 = null;
    var keep = false;
    defer if (!keep) {
        for (positionals) |p| if (p) |v| {
            std.crypto.secureZero(u8, v);
            allocator.free(v);
        };
        if (profile_id) |p| allocator.free(p);
    };

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = std.mem.sliceTo(args[i], 0);
        if (common.isHelpFlag(arg)) return .{ .command = .{ .help = .vpn } };
        if (std.mem.eql(u8, arg, "--profile")) {
            i += 1;
            if (i >= args.len) return common.usageErrorResult(allocator, .vpn, "`--profile` requires a profile ID.", .{});
            const dup = try allocator.dupe(u8, std.mem.sliceTo(args[i], 0));
            if (profile_id) |old| allocator.free(old);
            profile_id = dup;
            continue;
        }
        if (std.mem.startsWith(u8, arg, "-")) return common.usageErrorResult(allocator, .vpn, "unknown flag `{s}` for `vpn accounts add`.", .{arg});
        if (pos_count >= 3) return common.usageErrorResult(allocator, .vpn, "too many arguments for `vpn accounts add` (expected <email> <password> [<totp-secret>]).", .{});
        positionals[pos_count] = try allocator.dupe(u8, arg);
        pos_count += 1;
    }

    if (pos_count == 0) {
        return common.usageErrorResult(allocator, .vpn, "`vpn accounts add` requires `<creds-line>` or `<email> <password> [<totp-secret>]`.", .{});
    }
    if (pos_count == 1) {
        const raw_line = positionals[0].?;
        const empty_e = try allocator.dupe(u8, "");
        errdefer allocator.free(empty_e);
        const empty_p = try allocator.dupe(u8, "");
        errdefer allocator.free(empty_p);
        const empty_t = try allocator.dupe(u8, "");
        errdefer allocator.free(empty_t);
        keep = true;
        return .{ .command = .{ .vpn = .{ .accounts = .{ .add = .{
            .email = empty_e,
            .password = empty_p,
            .totp_secret = empty_t,
            .raw_line = raw_line,
            .profile_id = profile_id,
        } } } } };
    }
    const email = positionals[0].?;
    const password = positionals[1].?;
    const totp_secret = positionals[2] orelse try allocator.dupe(u8, "");
    keep = true;
    return .{ .command = .{ .vpn = .{ .accounts = .{ .add = .{
        .email = email,
        .password = password,
        .totp_secret = totp_secret,
        .raw_line = null,
        .profile_id = profile_id,
    } } } } };
}

fn parseAccountsImport(allocator: std.mem.Allocator, args: []const [:0]const u8) !types.ParseResult {
    if (args.len == 0) return common.usageErrorResult(allocator, .vpn, "`vpn accounts import` requires a file path (or `-` for stdin).", .{});
    const first = std.mem.sliceTo(args[0], 0);
    if (common.isHelpFlag(first)) return .{ .command = .{ .help = .vpn } };
    if (args.len > 1) return common.usageErrorResult(allocator, .vpn, "too many arguments for `vpn accounts import`.", .{});
    return .{ .command = .{ .vpn = .{ .accounts = .{ .import_batch = .{
        .path = try allocator.dupe(u8, first),
    } } } } };
}

fn parseAccountsLogin(allocator: std.mem.Allocator, args: []const [:0]const u8) !types.ParseResult {
    var selector: ?[]u8 = null;
    var creds_line: ?[]u8 = null;
    var all = false;
    var keep = false;
    defer if (!keep) {
        if (selector) |s| allocator.free(s);
        if (creds_line) |c| {
            @memset(c, 0);
            allocator.free(c);
        }
    };

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = std.mem.sliceTo(args[i], 0);
        if (common.isHelpFlag(arg)) return .{ .command = .{ .help = .vpn } };
        if (std.mem.eql(u8, arg, "--all")) {
            all = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--creds")) {
            i += 1;
            if (i >= args.len) return common.usageErrorResult(allocator, .vpn, "`--creds` requires a credential line.", .{});
            const dup = try allocator.dupe(u8, std.mem.sliceTo(args[i], 0));
            if (creds_line) |old| {
                std.crypto.secureZero(u8, old);
                allocator.free(old);
            }
            creds_line = dup;
            continue;
        }
        if (std.mem.startsWith(u8, arg, "-")) return common.usageErrorResult(allocator, .vpn, "unknown flag `{s}` for `vpn accounts login`.", .{arg});
        if (selector != null) return common.usageErrorResult(allocator, .vpn, "too many arguments for `vpn accounts login`.", .{});
        selector = try allocator.dupe(u8, arg);
    }

    if (creds_line != null and (selector != null or all)) {
        return common.usageErrorResult(allocator, .vpn, "`--creds` cannot be combined with a selector or `--all`.", .{});
    }
    if (selector == null and creds_line == null and !all) all = true;
    keep = true;
    return .{ .command = .{ .vpn = .{ .accounts = .{ .login = .{
        .selector = selector,
        .creds_line = creds_line,
        .all = all,
    } } } } };
}

fn parseTotp(allocator: std.mem.Allocator, args: []const [:0]const u8) !types.ParseResult {
    var target: ?[]u8 = null;
    var watch = false;
    var copy = false;
    var keep = false;
    defer if (!keep) {
        if (target) |t| allocator.free(t);
    };

    for (args) |raw| {
        const arg = std.mem.sliceTo(raw, 0);
        if (common.isHelpFlag(arg)) return .{ .command = .{ .help = .vpn } };
        if (std.mem.eql(u8, arg, "--watch") or std.mem.eql(u8, arg, "-w")) {
            watch = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--copy") or std.mem.eql(u8, arg, "-c")) {
            copy = true;
            continue;
        }
        if (std.mem.startsWith(u8, arg, "-")) return common.usageErrorResult(allocator, .vpn, "unknown flag `{s}` for `vpn totp`.", .{arg});
        if (target != null) return common.usageErrorResult(allocator, .vpn, "too many arguments for `vpn totp`.", .{});
        target = try allocator.dupe(u8, arg);
    }

    const owned_target = target orelse return common.usageErrorResult(allocator, .vpn, "`vpn totp` requires an email, profile ID, or Base32/otpauth secret.", .{});
    keep = true;
    return .{ .command = .{ .vpn = .{ .totp = .{
        .target = owned_target,
        .watch = watch,
        .copy = copy,
    } } } };
}

fn parseOAuthBroker(allocator: std.mem.Allocator, args: []const [:0]const u8) !types.ParseResult {
    var port: u16 = 1455;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = std.mem.sliceTo(args[i], 0);
        if (common.isHelpFlag(arg)) return .{ .command = .{ .help = .vpn } };
        if (std.mem.eql(u8, arg, "--port")) {
            i += 1;
            if (i >= args.len) return common.usageErrorResult(allocator, .vpn, "`--port` requires a value.", .{});
            const val = std.mem.sliceTo(args[i], 0);
            port = std.fmt.parseInt(u16, val, 10) catch
                return common.usageErrorResult(allocator, .vpn, "invalid `--port` value `{s}`.", .{val});
            continue;
        }
        return common.usageErrorResult(allocator, .vpn, "unexpected argument `{s}` for `vpn oauth-broker`.", .{arg});
    }
    return .{ .command = .{ .vpn = .{ .oauth_broker = .{ .port = port } } } };
}

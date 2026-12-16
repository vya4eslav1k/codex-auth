const std = @import("std");
const types = @import("../types.zig");
const common = @import("common.zig");

pub fn parse(allocator: std.mem.Allocator, args: []const [:0]const u8) !types.ParseResult {
    if (args.len == 1 and common.isHelpFlag(std.mem.sliceTo(args[0], 0))) {
        return .{ .command = .{ .help = .login } };
    }

    var opts: types.LoginOptions = .{};
    var keep = false;
    defer if (!keep) {
        if (opts.vpn_profile_id) |pid| allocator.free(pid);
        if (opts.email) |e| allocator.free(e);
        if (opts.password) |p| {
            @memset(p, 0);
            allocator.free(p);
        }
        if (opts.totp_secret) |s| {
            @memset(s, 0);
            allocator.free(s);
        }
        if (opts.creds_line) |c| {
            @memset(c, 0);
            allocator.free(c);
        }
    };

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = std.mem.sliceTo(args[i], 0);
        if (std.mem.eql(u8, arg, "--device-auth")) {
            if (opts.device_auth) return common.usageErrorResult(allocator, .login, "duplicate `--device-auth` for `login`.", .{});
            opts.device_auth = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--clean-browser")) {
            if (opts.no_clean_browser) return common.usageErrorResult(allocator, .login, "`--clean-browser` cannot be combined with `--no-clean-browser`.", .{});
            opts.clean_browser = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-clean-browser")) {
            if (opts.clean_browser) return common.usageErrorResult(allocator, .login, "`--no-clean-browser` cannot be combined with `--clean-browser`.", .{});
            opts.no_clean_browser = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-activate")) {
            opts.no_activate = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--vpn")) {
            i += 1;
            if (i >= args.len) return common.usageErrorResult(allocator, .login, "`--vpn` requires a profile ID or email.", .{});
            const dup = try allocator.dupe(u8, std.mem.sliceTo(args[i], 0));
            if (opts.vpn_profile_id) |old| allocator.free(old);
            opts.vpn_profile_id = dup;
            continue;
        }
        if (std.mem.eql(u8, arg, "--email")) {
            i += 1;
            if (i >= args.len) return common.usageErrorResult(allocator, .login, "`--email` requires a value.", .{});
            const dup = try allocator.dupe(u8, std.mem.sliceTo(args[i], 0));
            if (opts.email) |old| allocator.free(old);
            opts.email = dup;
            continue;
        }
        if (std.mem.eql(u8, arg, "--password")) {
            i += 1;
            if (i >= args.len) return common.usageErrorResult(allocator, .login, "`--password` requires a value.", .{});
            const dup = try allocator.dupe(u8, std.mem.sliceTo(args[i], 0));
            if (opts.password) |old| {
                std.crypto.secureZero(u8, old);
                allocator.free(old);
            }
            opts.password = dup;
            continue;
        }
        if (std.mem.eql(u8, arg, "--totp")) {
            i += 1;
            if (i >= args.len) return common.usageErrorResult(allocator, .login, "`--totp` requires a Base32 secret or otpauth:// URI.", .{});
            const dup = try allocator.dupe(u8, std.mem.sliceTo(args[i], 0));
            if (opts.totp_secret) |old| {
                std.crypto.secureZero(u8, old);
                allocator.free(old);
            }
            opts.totp_secret = dup;
            continue;
        }
        if (std.mem.eql(u8, arg, "--creds")) {
            i += 1;
            if (i >= args.len) return common.usageErrorResult(allocator, .login, "`--creds` requires a credential line.", .{});
            const dup = try allocator.dupe(u8, std.mem.sliceTo(args[i], 0));
            if (opts.creds_line) |old| {
                std.crypto.secureZero(u8, old);
                allocator.free(old);
            }
            opts.creds_line = dup;
            continue;
        }
        if (std.mem.eql(u8, arg, "--terminal") or std.mem.eql(u8, arg, "-t")) {
            opts.terminal = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--no-prompt")) {
            opts.no_prompt = true;
            continue;
        }
        if (common.isHelpFlag(arg)) return common.usageErrorResult(allocator, .login, "`--help` must be used by itself for `login`.", .{});
        if (arg.len > 1 and std.mem.startsWith(u8, arg, "-")) return common.usageErrorResult(allocator, .login, "unknown flag `{s}` for `login`.", .{arg});
        if (opts.creds_line == null) {
            opts.creds_line = try allocator.dupe(u8, arg);
            continue;
        }
        return common.usageErrorResult(allocator, .login, "unexpected argument `{s}` for `login`.", .{arg});
    }
    keep = true;
    return .{ .command = .{ .login = opts } };
}

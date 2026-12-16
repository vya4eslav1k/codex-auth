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
        if (std.mem.eql(u8, arg, "--vpn")) {
            i += 1;
            if (i >= args.len) return common.usageErrorResult(allocator, .login, "`--vpn` requires a profile ID.", .{});
            if (opts.vpn_profile_id) |old| allocator.free(old);
            opts.vpn_profile_id = try allocator.dupe(u8, std.mem.sliceTo(args[i], 0));
            continue;
        }
        if (common.isHelpFlag(arg)) return common.usageErrorResult(allocator, .login, "`--help` must be used by itself for `login`.", .{});
        if (arg.len > 1 and std.mem.startsWith(u8, arg, "-")) return common.usageErrorResult(allocator, .login, "unknown flag `{s}` for `login`.", .{arg});
        return common.usageErrorResult(allocator, .login, "unexpected argument `{s}` for `login`.", .{arg});
    }
    keep = true;
    return .{ .command = .{ .login = opts } };
}

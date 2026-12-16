const std = @import("std");
const types = @import("../types.zig");
const common = @import("common.zig");

pub fn parse(allocator: std.mem.Allocator, args: []const [:0]const u8) !types.ParseResult {
    if (args.len == 0) return common.usageErrorResult(allocator, .exec, "`exec` requires a command to run (e.g. `codex-auth exec -- codex`).", .{});
    const first = std.mem.sliceTo(args[0], 0);
    if (args.len == 1 and common.isHelpFlag(first)) return .{ .command = .{ .help = .exec } };

    var account: ?[]u8 = null;
    var keep = false;
    defer if (!keep) {
        if (account) |a| allocator.free(a);
    };

    var cmd_start: usize = 0;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = std.mem.sliceTo(args[i], 0);
        if (std.mem.eql(u8, arg, "--")) {
            cmd_start = i + 1;
            break;
        }
        if (std.mem.eql(u8, arg, "--account")) {
            i += 1;
            if (i >= args.len) return common.usageErrorResult(allocator, .exec, "`--account` requires a value.", .{});
            if (account) |old| allocator.free(old);
            account = try allocator.dupe(u8, std.mem.sliceTo(args[i], 0));
            cmd_start = i + 1;
            continue;
        }
        if (common.isHelpFlag(arg)) return .{ .command = .{ .help = .exec } };
        if (std.mem.startsWith(u8, arg, "-")) return common.usageErrorResult(allocator, .exec, "unknown flag `{s}` for `exec`.", .{arg});
        cmd_start = i;
        break;
    }

    if (cmd_start >= args.len) {
        return common.usageErrorResult(allocator, .exec, "`exec` requires a command after `--`.", .{});
    }

    var argv = std.ArrayList([]const u8).empty;
    errdefer {
        for (argv.items) |item| allocator.free(item);
        argv.deinit(allocator);
    }
    for (args[cmd_start..]) |raw| {
        try argv.append(allocator, try allocator.dupe(u8, std.mem.sliceTo(raw, 0)));
    }

    const owned_argv = try argv.toOwnedSlice(allocator);
    keep = true;
    return .{ .command = .{ .exec = .{
        .account_selector = account,
        .argv = owned_argv,
    } } };
}

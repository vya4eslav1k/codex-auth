const std = @import("std");
const builtin = @import("builtin");
const app_runtime = @import("../core/runtime.zig");
const http_child = @import("../api/http_child.zig");
const http_executable = @import("../api/http_executable.zig");
const registry = @import("../registry/root.zig");

pub const xray_bin_env = "CODEX_AUTH_XRAY_BIN";
pub const happ_log_env = "CODEX_AUTH_HAPP_LOG";
pub const hiddify_config_env = "CODEX_AUTH_HIDDIFY_CONFIG";

pub const PullSource = enum {
    auto,
    happ,
    hiddify,
    file,
    url,
};

pub const CandidateConfig = struct {
    id: []u8,
    remark: []u8,
    protocol: []u8,
    server_host: []u8,
    server_port: u16,
    outbound_json: []u8,

    pub fn deinit(self: *CandidateConfig, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.remark);
        allocator.free(self.protocol);
        allocator.free(self.server_host);
        allocator.free(self.outbound_json);
        self.* = undefined;
    }
};

pub const PulledCandidates = struct {
    source_label: []u8,
    candidates: std.ArrayList(CandidateConfig) = .empty,

    pub fn deinit(self: *PulledCandidates, allocator: std.mem.Allocator) void {
        allocator.free(self.source_label);
        for (self.candidates.items) |*c| c.deinit(allocator);
        self.candidates.deinit(allocator);
        self.* = undefined;
    }
};

pub fn resolveXrayExecutableAlloc(allocator: std.mem.Allocator) ![]u8 {
    if (try registry.getNonEmptyEnvVarOwned(allocator, xray_bin_env)) |env_bin| {
        return env_bin;
    }

    if (builtin.target.os.tag == .macos) {
        const happ_xray = "/Applications/Happ.app/Contents/MacOS/core/xray";
        if (isExecutableFile(happ_xray)) {
            return try allocator.dupe(u8, happ_xray);
        }
    }

    const bin_name = if (builtin.target.os.tag == .windows) "xray.exe" else "xray";
    return http_executable.ensureExecutableAvailableAlloc(allocator, bin_name) catch {
        return error.XrayRequired;
    };
}

fn isExecutableFile(path: []const u8) bool {
    const stat = std.Io.Dir.cwd().statFile(app_runtime.io(), path, .{}) catch return false;
    if (stat.kind != .file) return false;
    if (builtin.target.os.tag != .windows) {
        std.Io.Dir.cwd().access(app_runtime.io(), path, .{ .execute = true }) catch return false;
    }
    return true;
}

pub fn discoverLocalHappLogPathAlloc(allocator: std.mem.Allocator) ![]u8 {
    if (try registry.getNonEmptyEnvVarOwned(allocator, happ_log_env)) |env_path| {
        return env_path;
    }
    const home = try registry.resolveUserHome(allocator);
    defer allocator.free(home);
    return std.Io.Dir.path.join(allocator, &.{
        home,
        "Library",
        "Application Support",
        "Happ",
        "logs",
        "subscription_log.txt",
    });
}

pub fn discoverLocalHiddifyConfigPathAlloc(allocator: std.mem.Allocator) ![]u8 {
    if (try registry.getNonEmptyEnvVarOwned(allocator, hiddify_config_env)) |env_path| {
        return env_path;
    }
    const home = try registry.resolveUserHome(allocator);
    defer allocator.free(home);
    return std.Io.Dir.path.join(allocator, &.{
        home,
        "Library",
        "Application Support",
        "app.hiddify.com",
        "data",
        "current-config.json",
    });
}

/// Extract the latest HTTP(S) subscription URL logged by Happ (`starting update from: <url>`).
pub fn extractLatestHappSubscriptionUrlAlloc(allocator: std.mem.Allocator, log_text: []const u8) !?[]u8 {
    const marker = "starting update from:";
    var latest: ?[]const u8 = null;

    var lines = std.mem.splitScalar(u8, log_text, '\n');
    while (lines.next()) |line| {
        const idx = std.mem.find(u8, line, marker) orelse continue;
        const rest = std.mem.trim(u8, line[idx + marker.len ..], " \t\r");
        if (rest.len == 0) continue;
        // Take first whitespace-delimited token
        var tok_end: usize = rest.len;
        for (rest, 0..) |c, i| {
            if (std.ascii.isWhitespace(c)) {
                tok_end = i;
                break;
            }
        }
        const url = rest[0..tok_end];
        if (std.mem.startsWith(u8, url, "https://") or std.mem.startsWith(u8, url, "http://")) {
            latest = url;
        }
    }

    if (latest) |url| return try allocator.dupe(u8, url);
    return null;
}

/// Fetch subscription JSON via curl `--config -` on stdin so subscription URL tokens
/// are never exposed in process arguments (`ps`).
pub fn fetchSubscriptionJsonAlloc(allocator: std.mem.Allocator, url: []const u8) ![]u8 {
    const curl_bin = try http_executable.resolveCurlExecutableForLaunchAlloc(allocator);
    defer allocator.free(curl_bin);

    var cfg = std.ArrayList(u8).empty;
    defer cfg.deinit(allocator);
    try cfg.appendSlice(allocator, "url = \"");
    for (url) |byte| {
        switch (byte) {
            '\\' => try cfg.appendSlice(allocator, "\\\\"),
            '"' => try cfg.appendSlice(allocator, "\\\""),
            '\n', '\r' => return error.InvalidVpnSubscriptionFormat,
            else => try cfg.append(allocator, byte),
        }
    }
    try cfg.appendSlice(allocator, "\"\nuser-agent = \"Happ/1.0\"\n");

    const argv = [_][]const u8{
        curl_bin,
        "--disable",
        "--silent",
        "--show-error",
        "--proto",
        "=http,https",
        "--proto-redir",
        "=http,https",
        "--location",
        "--max-time",
        "20",
        "--config",
        "-",
    };

    const res = try http_child.runChildCaptureWithInputAndOutputLimit(
        allocator,
        &argv,
        cfg.items,
        25_000,
        null,
        32 * 1024 * 1024,
    );
    defer res.deinit(allocator);
    if (res.timed_out) return error.SubscriptionFetchTimedOut;
    switch (res.term) {
        .exited => |code| if (code != 0) return error.SubscriptionFetchFailed,
        else => return error.SubscriptionFetchFailed,
    }
    return try allocator.dupe(u8, res.stdout);
}

pub fn pullCandidates(
    allocator: std.mem.Allocator,
    source: PullSource,
    explicit_path_or_url: ?[]const u8,
) !PulledCandidates {
    switch (source) {
        .file => {
            const path = explicit_path_or_url orelse return error.MissingSourcePath;
            const data = try readFileLimitedAlloc(allocator, path, 32 * 1024 * 1024);
            defer allocator.free(data);
            return try parseStaticCandidatesFromJson(allocator, "file", data);
        },
        .url => {
            const url = explicit_path_or_url orelse return error.MissingSourceUrl;
            const data = try fetchSubscriptionJsonAlloc(allocator, url);
            defer allocator.free(data);
            return try parseStaticCandidatesFromJson(allocator, "url", data);
        },
        .happ => return try pullFromHapp(allocator),
        .hiddify => return try pullFromHiddify(allocator),
        .auto => {
            if (pullFromHapp(allocator)) |pulled| {
                return pulled;
            } else |err| switch (err) {
                error.OutOfMemory => return err,
                else => {},
            }
            return try pullFromHiddify(allocator);
        },
    }
}

fn pullFromHapp(allocator: std.mem.Allocator) !PulledCandidates {
    const log_path = try discoverLocalHappLogPathAlloc(allocator);
    defer allocator.free(log_path);

    const log_data = readFileLimitedAlloc(allocator, log_path, 32 * 1024 * 1024) catch {
        return error.HappSubscriptionNotFound;
    };
    defer allocator.free(log_data);

    const sub_url = (try extractLatestHappSubscriptionUrlAlloc(allocator, log_data)) orelse
        return error.HappSubscriptionNotFound;
    defer allocator.free(sub_url);

    const json_data = try fetchSubscriptionJsonAlloc(allocator, sub_url);
    defer allocator.free(json_data);

    return try parseStaticCandidatesFromJson(allocator, "happ", json_data);
}

fn pullFromHiddify(allocator: std.mem.Allocator) !PulledCandidates {
    const cfg_path = try discoverLocalHiddifyConfigPathAlloc(allocator);
    defer allocator.free(cfg_path);

    const data = readFileLimitedAlloc(allocator, cfg_path, 32 * 1024 * 1024) catch {
        return error.LocalVpnClientConfigNotFound;
    };
    defer allocator.free(data);

    return try parseStaticCandidatesFromJson(allocator, "hiddify", data);
}

fn readFileLimitedAlloc(allocator: std.mem.Allocator, path: []const u8, max_bytes: usize) ![]u8 {
    var file = try std.Io.Dir.cwd().openFile(app_runtime.io(), path, .{});
    defer file.close(app_runtime.io());
    return try registry.readFileAlloc(file, allocator, max_bytes);
}

/// Parse single-server static Xray configs from a Happ JSON array (or single Xray config object).
/// Strictly filters out dynamic/auto/balancer/observatory configs so IPs cannot rotate.
pub fn parseStaticCandidatesFromJson(
    allocator: std.mem.Allocator,
    source_label: []const u8,
    json_bytes: []const u8,
) !PulledCandidates {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, json_bytes, .{});
    defer parsed.deinit();

    var result: PulledCandidates = .{
        .source_label = try allocator.dupe(u8, source_label),
        .candidates = .empty,
    };
    errdefer result.deinit(allocator);

    var seen_ids = std.StringHashMap(void).init(allocator);
    defer seen_ids.deinit();

    switch (parsed.value) {
        .array => |arr| {
            for (arr.items) |item| {
                if (item != .object) continue;
                try maybeAppendStaticXrayItem(allocator, &result.candidates, &seen_ids, item.object);
            }
        },
        .object => |obj| {
            try maybeAppendStaticXrayItem(allocator, &result.candidates, &seen_ids, obj);
        },
        else => return error.InvalidVpnSubscriptionFormat,
    }

    return result;
}

fn maybeAppendStaticXrayItem(
    allocator: std.mem.Allocator,
    list: *std.ArrayList(CandidateConfig),
    seen_ids: *std.StringHashMap(void),
    obj: std.json.ObjectMap,
) !void {
    // Reject dynamic / observatory / load-balanced configs.
    if (obj.get("observatory")) |obs| {
        if (obs != .null) return;
    }
    if (obj.get("burstObservatory")) |obs| {
        if (obs != .null) return;
    }
    if (obj.get("routing")) |routing_val| {
        if (routing_val == .object) {
            if (routing_val.object.get("balancers")) |bal| {
                if (bal == .array and bal.array.items.len > 0) return;
            }
        }
    }

    const remark_raw = if (obj.get("remarks")) |v| (if (v == .string) v.string else "") else "";
    if (looksDynamicOrBannerRemark(remark_raw)) return;

    const outbounds_val = obj.get("outbounds") orelse return;
    if (outbounds_val != .array) return;

    var proxy_outbound: ?std.json.ObjectMap = null;
    var proxy_count: usize = 0;

    for (outbounds_val.array.items) |ob_val| {
        if (ob_val != .object) continue;
        const proto_val = ob_val.object.get("protocol") orelse continue;
        if (proto_val != .string) continue;
        const proto = proto_val.string;
        if (isNonProxyOutboundProtocol(proto)) continue;
        proxy_count += 1;
        proxy_outbound = ob_val.object;
    }

    // Must be a single static proxy outbound (no multi-outbound pools or balancers).
    if (proxy_count != 1) return;
    const ob = proxy_outbound orelse return;

    const protocol = ob.get("protocol").?.string;
    if (!isSupportedXrayProtocol(protocol)) return;

    const endpoint = extractOutboundEndpoint(protocol, ob) orelse return;
    if (endpoint.host.len == 0 or endpoint.port == 0) return;
    if (isLoopbackOrDummyHost(endpoint.host)) return;

    // Serialize canonical single outbound with tag = "proxy" and deterministic sorted keys.
    const outbound_json = try serializeCanonicalProxyOutboundAlloc(allocator, ob);
    errdefer allocator.free(outbound_json);

    const id = try computeProfileIdAlloc(allocator, outbound_json);
    errdefer allocator.free(id);

    if (seen_ids.contains(id)) {
        allocator.free(id);
        allocator.free(outbound_json);
        return;
    }

    const remark = try allocator.dupe(u8, remark_raw);
    errdefer allocator.free(remark);
    const proto_owned = try allocator.dupe(u8, protocol);
    errdefer allocator.free(proto_owned);
    const host_owned = try allocator.dupe(u8, endpoint.host);
    errdefer allocator.free(host_owned);

    try seen_ids.put(id, {});
    try list.append(allocator, .{
        .id = id,
        .remark = remark,
        .protocol = proto_owned,
        .server_host = host_owned,
        .server_port = endpoint.port,
        .outbound_json = outbound_json,
    });
}

fn isNonProxyOutboundProtocol(proto: []const u8) bool {
    return std.ascii.eqlIgnoreCase(proto, "freedom") or
        std.ascii.eqlIgnoreCase(proto, "blackhole") or
        std.ascii.eqlIgnoreCase(proto, "dns") or
        std.ascii.eqlIgnoreCase(proto, "direct") or
        std.ascii.eqlIgnoreCase(proto, "block");
}

fn isSupportedXrayProtocol(proto: []const u8) bool {
    return std.ascii.eqlIgnoreCase(proto, "vless") or
        std.ascii.eqlIgnoreCase(proto, "vmess") or
        std.ascii.eqlIgnoreCase(proto, "trojan") or
        std.ascii.eqlIgnoreCase(proto, "shadowsocks") or
        std.ascii.eqlIgnoreCase(proto, "hysteria") or
        std.ascii.eqlIgnoreCase(proto, "socks") or
        std.ascii.eqlIgnoreCase(proto, "http");
}

fn looksDynamicOrBannerRemark(remark: []const u8) bool {
    if (std.mem.find(u8, remark, "⬇️") != null) return true;
    if (std.mem.find(u8, remark, "Авто") != null) return true;
    if (std.mem.find(u8, remark, "авто") != null) return true;
    if (std.ascii.findIgnoreCase(remark, "auto") != null) return true;
    if (std.ascii.findIgnoreCase(remark, "load balance") != null) return true;
    if (std.ascii.findIgnoreCase(remark, "fastest") != null) return true;
    return false;
}

fn isLoopbackOrDummyHost(host: []const u8) bool {
    return std.ascii.eqlIgnoreCase(host, "localhost") or
        std.mem.eql(u8, host, "127.0.0.1") or
        std.mem.eql(u8, host, "0.0.0.0") or
        std.mem.eql(u8, host, "::1") or
        std.mem.eql(u8, host, "::");
}

const Endpoint = struct {
    host: []const u8,
    port: u16,
};

fn extractOutboundEndpoint(protocol: []const u8, ob: std.json.ObjectMap) ?Endpoint {
    const settings_val = ob.get("settings") orelse return null;
    if (settings_val != .object) return null;
    const settings = settings_val.object;

    if (std.ascii.eqlIgnoreCase(protocol, "vless") or std.ascii.eqlIgnoreCase(protocol, "vmess")) {
        const vnext = settings.get("vnext") orelse return null;
        if (vnext != .array or vnext.array.items.len != 1) return null;
        const first = vnext.array.items[0];
        if (first != .object) return null;
        return endpointFromObject(first.object, "address");
    }

    if (std.ascii.eqlIgnoreCase(protocol, "trojan") or
        std.ascii.eqlIgnoreCase(protocol, "shadowsocks") or
        std.ascii.eqlIgnoreCase(protocol, "socks") or
        std.ascii.eqlIgnoreCase(protocol, "http"))
    {
        const servers = settings.get("servers") orelse return null;
        if (servers != .array or servers.array.items.len != 1) return null;
        const first = servers.array.items[0];
        if (first != .object) return null;
        return endpointFromObject(first.object, "address");
    }

    if (std.ascii.eqlIgnoreCase(protocol, "hysteria")) {
        return endpointFromObject(settings, "address");
    }

    return null;
}

fn endpointFromObject(obj: std.json.ObjectMap, host_key: []const u8) ?Endpoint {
    const host_val = obj.get(host_key) orelse return null;
    if (host_val != .string or host_val.string.len == 0) return null;
    const port_val = obj.get("port") orelse return null;
    const port: u16 = switch (port_val) {
        .integer => |i| if (i > 0 and i <= 65535) @intCast(i) else return null,
        .string => |s| std.fmt.parseInt(u16, s, 10) catch return null,
        else => return null,
    };
    return .{ .host = host_val.string, .port = port };
}

fn lessThanString(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

fn writeSortedJsonValue(allocator: std.mem.Allocator, jw: *std.json.Stringify, value: std.json.Value) !void {
    switch (value) {
        .object => |obj| {
            var keys = std.ArrayList([]const u8).empty;
            defer keys.deinit(allocator);
            var it = obj.iterator();
            while (it.next()) |entry| {
                try keys.append(allocator, entry.key_ptr.*);
            }
            std.mem.sort([]const u8, keys.items, {}, lessThanString);
            try jw.beginObject();
            for (keys.items) |k| {
                try jw.objectField(k);
                try writeSortedJsonValue(allocator, jw, obj.get(k).?);
            }
            try jw.endObject();
        },
        .array => |arr| {
            try jw.beginArray();
            for (arr.items) |item| {
                try writeSortedJsonValue(allocator, jw, item);
            }
            try jw.endArray();
        },
        else => try jw.write(value),
    }
}

/// Normalize tag to "proxy", drop `proxySettings` and `sendThrough` (chained relays / host bind overrides
/// that could alter routing unexpectedly), and sort all object keys deterministically for stable SHA-256 IDs.
fn serializeCanonicalProxyOutboundAlloc(allocator: std.mem.Allocator, ob: std.json.ObjectMap) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer };

    var keys = std.ArrayList([]const u8).empty;
    defer keys.deinit(allocator);
    var it = ob.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        if (std.mem.eql(u8, key, "tag")) continue;
        if (std.mem.eql(u8, key, "proxySettings")) continue;
        if (std.mem.eql(u8, key, "sendThrough")) continue;
        try keys.append(allocator, key);
    }
    std.mem.sort([]const u8, keys.items, {}, lessThanString);

    try jw.beginObject();
    try jw.objectField("tag");
    try jw.write("proxy");
    for (keys.items) |key| {
        try jw.objectField(key);
        try writeSortedJsonValue(allocator, &jw, ob.get(key).?);
    }
    try jw.endObject();
    return try out.toOwnedSlice();
}

pub fn computeProfileIdAlloc(allocator: std.mem.Allocator, canonical_outbound_json: []const u8) ![]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(canonical_outbound_json, &digest, .{});
    const hex = "0123456789abcdef";
    var buf: [4 + 12]u8 = undefined;
    @memcpy(buf[0..4], "vpn-");
    for (digest[0..6], 0..) |b, i| {
        buf[4 + i * 2] = hex[b >> 4];
        buf[4 + i * 2 + 1] = hex[b & 0x0f];
    }
    return try allocator.dupe(u8, buf[0..]);
}

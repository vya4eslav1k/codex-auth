const std = @import("std");
const app_runtime = @import("../core/runtime.zig");
const chatgpt_http = @import("../api/http.zig");
const cli = @import("../cli/root.zig");
const io_util = @import("../core/io_util.zig");
const registry = @import("../registry/root.zig");
const account_names = @import("account_names.zig");
const targets = @import("targets.zig");
const usage_refresh = @import("usage.zig");

const ForegroundUsageRefreshTarget = targets.ForegroundUsageRefreshTarget;
const LiveTtyTarget = targets.LiveTtyTarget;
const liveTtyPreflightError = targets.liveTtyPreflightError;
const shouldRefreshForegroundUsage = targets.shouldRefreshForegroundUsage;
const shouldRefreshWorkspaceAccountNamesForUserScopeWithAccountApiEnabled = account_names.shouldRefreshWorkspaceAccountNamesForUserScopeWithAccountApiEnabled;
const loadActiveAuthInfoForAccountRefresh = account_names.loadActiveAuthInfoForAccountRefresh;

pub fn isHandledCliError(err: anyerror) bool {
    return err == error.AccountNotFound or
        err == error.AmbiguousQuery or
        err == error.AmbiguousSelector or
        err == error.SelectorResolutionFailed or
        err == error.StateUncertain or
        err == error.NoPreviousAccount or
        err == error.PreviousAccountUnavailable or
        err == error.RegistryError or
        err == error.CodexLoginFailed or
        err == error.CodexDaemonRestartFailed or
        err == error.ListLiveRequiresTty or
        err == error.TuiOutputUnavailable or
        err == error.CurlRequired or
        err == error.SwitchSelectionRequiresTty or
        err == error.AliasSelectionRequiresTty or
        err == error.InvalidAlias or
        err == error.DuplicateAlias or
        err == error.RemoveConfirmationUnavailable or
        err == error.RemoveSelectionRequiresTty or
        err == error.InvalidRemoveSelectionInput or
        err == error.ImportFailed or
        err == error.ResetFailed or
        err == error.AppLaunchConfigValidationFailed or
        err == error.AppIdRequired or
        err == error.AppIdNotFound or
        err == error.AppExecutableNotFound or
        err == error.CodexCliPathNotFound or
        err == error.CodexCliPathNotAccessible or
        err == error.CodexCliPathNotFile or
        err == error.AppLaunchFailed or
        err == error.PowerShellNotFound or
        err == error.UnsupportedRegistryVersion or
        err == error.WindowsAppLaunchRequiresWindows or
        err == error.WindowsAppPlatformRequiresWindows or
        err == error.MacAppPlatformRequiresMacOS or
        err == error.WindowsPassthroughArgsUnsupported or
        err == error.UnsupportedPlatform or
        err == error.ChildProcessFailed or
        err == error.ChildProcessTimedOut or
        err == error.InvalidCodextReleaseResponse or
        err == error.CodextReleaseAssetNotFound or
        err == error.CodextReleaseInstallFailed or
        err == error.VpnNotConfigured or
        err == error.VpnConfigMissing or
        err == error.InvalidVpnStore or
        err == error.InvalidVpnSubscriptionFormat or
        err == error.SubscriptionFetchFailed or
        err == error.SubscriptionFetchTimedOut or
        err == error.MissingSourcePath or
        err == error.MissingSourceUrl or
        err == error.VpnPortExhausted or
        err == error.VpnNoAvailableProfile or
        err == error.VpnProfileNotFound or
        err == error.VpnProfileUnhealthy or
        err == error.VpnProfileAlreadyBound or
        err == error.VpnIpAlreadyBound or
        err == error.VpnTunnelUnreachable or
        err == error.VpnIpMismatch or
        err == error.VpnRouteUnbound or
        err == error.VpnNoHealthyFailoverCandidate or
        err == error.VpnHealthCheckFailed or
        err == error.VpnGatewayStartFailed or
        err == error.XrayRequired or
        err == error.HappSubscriptionNotFound or
        err == error.LocalVpnClientConfigNotFound or
        err == error.OAuthStateMismatch or
        err == error.OAuthCallbackPortInUse or
        err == error.OAuthCallbackTimedOut or
        err == error.InvalidTotpSecret or
        err == error.InvalidBatchCredentialsFormat or
        err == error.NoConfiguredAccountProfiles;
}

pub fn printHandledVpnErrorIfNeeded(err: anyerror) void {
    const msg: ?[]const u8 = switch (err) {
        error.VpnNotConfigured => "VPN session isolation is not configured. Run `codex-auth vpn sync` first.",
        error.VpnConfigMissing => "Configured VPN isolation store file is missing or unreadable (fail-closed).",
        error.InvalidVpnStore => "VPN isolation store JSON is corrupted or invalid (fail-closed).",
        error.InvalidVpnSubscriptionFormat => "VPN subscription returned an unsupported or invalid JSON format.",
        error.SubscriptionFetchFailed => "Failed to fetch VPN subscription from the configured URL.",
        error.SubscriptionFetchTimedOut => "Timed out fetching VPN subscription.",
        error.MissingSourcePath => "`--source file` requires `--path <file>`.",
        error.MissingSourceUrl => "`--source url` requires `--path <url>`.",
        error.VpnPortExhausted => "No free loopback port pair available for a new VPN tunnel.",
        error.VpnNoAvailableProfile => "No healthy unbound static-IP VPN profile is available. Run `codex-auth vpn sync` to add more.",
        error.VpnProfileNotFound => "Requested VPN profile ID was not found in the local VPN store.",
        error.VpnProfileUnhealthy => "Selected VPN profile is unhealthy or quarantined due to IP drift.",
        error.VpnProfileAlreadyBound => "Selected VPN profile is already bound (or reserved) for another account.",
        error.VpnIpAlreadyBound => "Selected VPN profile's static IP is already bound to another account.",
        error.VpnTunnelUnreachable => "Bound VPN tunnel is unreachable. Run `codex-auth vpn failover` to replace it.",
        error.VpnIpMismatch => "Bound VPN tunnel exit IP drifted from its pinned static IP (fail-closed). Run `codex-auth vpn failover`.",
        error.VpnRouteUnbound => "No active VPN route is bound for this session.",
        error.VpnNoHealthyFailoverCandidate => "Failover failed: no healthy static-IP reserve profile could be verified.",
        error.VpnGatewayStartFailed => "Failed to start the local Hermetic Session Gateway daemon.",
        error.XrayRequired => "Xray core executable was not found (checked Happ.app and PATH; set CODEX_AUTH_XRAY_BIN).",
        error.HappSubscriptionNotFound => "Could not locate a Happ subscription URL in local Happ logs. Pass `--source file --path ...` or `--source url --path ...`.",
        error.LocalVpnClientConfigNotFound => "Could not locate local Happ or Hiddify VPN configs. Pass `--source file --path ...` or `--source url --path ...`.",
        error.OAuthStateMismatch => "OAuth login aborted: callback state mismatch.",
        error.OAuthCallbackPortInUse => "OAuth callback port 127.0.0.1:1455 is already in use by another process.",
        error.OAuthCallbackTimedOut => "Timed out waiting for OAuth login callback in browser.",
        error.InvalidTotpSecret => "Invalid 2FA TOTP secret (expected RFC 4648 Base32 secret or otpauth://totp/... URI).",
        error.InvalidBatchCredentialsFormat => "Invalid account credentials batch format (expected `email:password:totp_secret` lines or JSON array).",
        error.NoConfiguredAccountProfiles => "No saved account profiles found. Run `codex-auth vpn accounts import <file>` or `codex-auth vpn accounts add` first.",
        else => null,
    };
    if (msg) |text| {
        var stderr_io: io_util.Stderr = undefined;
        stderr_io.init();
        stderr_io.out().print("error: {s}\n", .{text}) catch {};
        stderr_io.out().flush() catch {};
    }
}

pub fn ensureLiveTty(target: LiveTtyTarget) !void {
    const err = liveTtyPreflightError(
        target,
        std.Io.File.stdin().isTty(app_runtime.io()) catch false,
        std.Io.File.stdout().isTty(app_runtime.io()) catch false,
    ) orelse return;

    switch (target) {
        .list => try cli.output.printListRequiresTtyError(),
        .switch_account => try cli.output.printSwitchRequiresTtyError(),
        .remove_account => try cli.output.printRemoveRequiresTtyError(),
    }
    return err;
}

pub fn apiModeUsesApi(default_enabled: bool, api_mode: cli.types.ApiMode) bool {
    return switch (api_mode) {
        .default => default_enabled,
        .force_api => true,
        .skip_api => false,
    };
}

pub fn shouldPreflightCurlForForegroundTargetWithApiEnabled(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    reg: *registry.Registry,
    target: ForegroundUsageRefreshTarget,
    usage_api_enabled: bool,
    active_only: bool,
    account_api_enabled: bool,
) !bool {
    if (shouldRefreshForegroundUsage(target) and usage_api_enabled and hasRefreshableChatGptUsageAccount(reg, active_only)) {
        return true;
    }

    const active_user_id = registry.activeChatgptUserId(reg) orelse return false;
    if (!shouldRefreshWorkspaceAccountNamesForUserScopeWithAccountApiEnabled(reg, active_user_id, account_api_enabled)) {
        return false;
    }

    var info = (try loadActiveAuthInfoForAccountRefresh(allocator, codex_home)) orelse return false;
    defer info.deinit(allocator);
    return info.access_token != null and info.chatgpt_account_id != null;
}

pub fn ensureForegroundCurlAvailableWithApiEnabled(
    allocator: std.mem.Allocator,
    codex_home: []const u8,
    reg: *registry.Registry,
    target: ForegroundUsageRefreshTarget,
    usage_api_enabled: bool,
    active_only: bool,
    account_api_enabled: bool,
) !void {
    if (!try shouldPreflightCurlForForegroundTargetWithApiEnabled(
        allocator,
        codex_home,
        reg,
        target,
        usage_api_enabled,
        active_only,
        account_api_enabled,
    )) return;

    try chatgpt_http.ensureCurlExecutableAvailable(allocator);
}

fn hasRefreshableChatGptUsageAccount(reg: *registry.Registry, active_only: bool) bool {
    if (active_only) {
        const active_account_key = reg.active_account_key orelse return false;
        const idx = registry.findAccountIndexByAccountKey(reg, active_account_key) orelse return false;
        return usage_refresh.shouldRefreshChatGptUsageForAccount(&reg.accounts.items[idx]);
    }

    for (reg.accounts.items) |*account| {
        if (usage_refresh.shouldRefreshChatGptUsageForAccount(account)) return true;
    }
    return false;
}

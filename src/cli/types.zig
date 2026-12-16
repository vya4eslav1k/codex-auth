pub const ApiMode = enum {
    default,
    force_api,
    skip_api,
};

pub const ListOptions = struct {
    live: bool = false,
    api_mode: ApiMode = .default,
    active_only: bool = false,
    json: bool = false,
};
pub const LoginOptions = struct {
    device_auth: bool = false,
    vpn_profile_id: ?[]u8 = null,
    email: ?[]u8 = null,
    password: ?[]u8 = null,
    totp_secret: ?[]u8 = null,
    creds_line: ?[]u8 = null,
    clean_browser: bool = false,
    no_clean_browser: bool = false,
    no_activate: bool = false,
    terminal: bool = false,
    no_prompt: bool = false,
};
pub const ImportSource = enum { standard, cpa };
pub const ImportOptions = struct {
    auth_path: ?[]u8,
    alias: ?[]u8,
    purge: bool,
    source: ImportSource,
};
pub const ExportFormat = enum { standard, cpa };
pub const ExportOptions = struct {
    dest_path: ?[]u8,
    format: ExportFormat,
};
pub const SwitchTarget = union(enum) {
    picker,
    query: []u8,
    previous,
};
pub const SwitchOptions = struct {
    target: SwitchTarget = .picker,
    live: bool = false,
    api_mode: ApiMode = .default,
    json: bool = false,
    no_restart_daemon: bool = false,
};
pub const RemoveOptions = struct {
    selectors: [][]const u8,
    all: bool,
    live: bool = false,
    api_mode: ApiMode = .default,
    json: bool = false,
};
pub const ResetOptions = struct {
    selector: []u8,
    credit: ?[]u8 = null,
    json: bool = false,
};
pub const AliasSetOptions = struct {
    selector: []u8,
    alias: []u8,
};
pub const AliasClearOptions = struct {
    selector: []u8,
};
pub const AliasOptions = union(enum) {
    set: AliasSetOptions,
    clear: AliasClearOptions,
};
pub const CleanTarget = enum { accounts, background };
pub const CleanOptions = struct {
    target: CleanTarget = .accounts,
};
pub const CompletionShell = enum {
    bash,
    zsh,
    fish,
    pwsh,
};
pub const CompleteRequest = struct {
    args: []const []const u8,
    descriptions: bool = true,
};
pub const LiveOptions = struct {
    interval_seconds: u16,
};
pub const ConfigOptions = union(enum) { live: LiveOptions };
pub const AppAction = enum { launch };
pub const AppPlatform = enum { win, wsl, mac };
pub const AppOptions = struct {
    action: AppAction,
    app_id: ?[]const u8 = null,
    codex_cli_path: ?[]const u8 = null,
    codex_home: ?[]const u8 = null,
    platform: ?AppPlatform = null,
    inherit_stdio: bool = false,
};
pub const VpnSyncSource = enum {
    auto,
    happ,
    hiddify,
    file,
    url,
};
pub const VpnSyncOptions = struct {
    source: VpnSyncSource = .auto,
    source_path: ?[]u8 = null,
    config_path: ?[]u8 = null,
    limit: usize = 8,
    double_check_static: bool = true,
    avoid_default_ip: bool = true,
};
pub const VpnStatusOptions = struct {
    json: bool = false,
};
pub const VpnBindOptions = struct {
    selector: []u8,
    profile_id: ?[]u8 = null,
};
pub const VpnCheckOptions = struct {
    selector: ?[]u8 = null,
};
pub const VpnFailoverOptions = struct {
    selector: ?[]u8 = null,
    force: bool = false,
};
pub const VpnGatewayAction = enum {
    run_foreground,
    start_daemon,
    stop,
    status,
};
pub const VpnGatewayOptions = struct {
    port: ?u16 = null,
    action: VpnGatewayAction = .run_foreground,
};
pub const VpnEnvOptions = struct {
    selector: ?[]u8 = null,
};
pub const VpnAccountsAddOptions = struct {
    email: []u8,
    password: []u8,
    totp_secret: []u8,
    raw_line: ?[]u8 = null,
    profile_id: ?[]u8 = null,
};
pub const VpnAccountsImportOptions = struct {
    path: []u8,
};
pub const VpnAccountsLoginOptions = struct {
    selector: ?[]u8 = null,
    creds_line: ?[]u8 = null,
    all: bool = false,
};
pub const VpnAccountsOptions = union(enum) {
    add: VpnAccountsAddOptions,
    import_batch: VpnAccountsImportOptions,
    list: void,
    login: VpnAccountsLoginOptions,
};
pub const VpnTotpOptions = struct {
    target: []u8,
    watch: bool = false,
    copy: bool = false,
};
pub const VpnOAuthBrokerOptions = struct {
    port: u16 = 1455,
};
pub const VpnOptions = union(enum) {
    sync: VpnSyncOptions,
    status: VpnStatusOptions,
    bind: VpnBindOptions,
    check: VpnCheckOptions,
    failover: VpnFailoverOptions,
    gateway: VpnGatewayOptions,
    env: VpnEnvOptions,
    toggle: bool,
    accounts: VpnAccountsOptions,
    totp: VpnTotpOptions,
    oauth_broker: VpnOAuthBrokerOptions,
};
pub const ExecOptions = struct {
    account_selector: ?[]u8 = null,
    argv: [][]const u8,
};
pub const HelpTopic = enum {
    top_level,
    list,
    login,
    import_auth,
    export_auth,
    switch_account,
    remove_account,
    reset_credits,
    alias,
    clean,
    completion,
    config,
    app,
    vpn,
    exec,
};

pub const Command = union(enum) {
    list: ListOptions,
    login: LoginOptions,
    import_auth: ImportOptions,
    export_auth: ExportOptions,
    switch_account: SwitchOptions,
    remove_account: RemoveOptions,
    reset_credits: ResetOptions,
    alias: AliasOptions,
    clean: CleanOptions,
    completion: CompletionShell,
    complete_request: CompleteRequest,
    config: ConfigOptions,
    app: AppOptions,
    vpn: VpnOptions,
    exec: ExecOptions,
    version: void,
    help: HelpTopic,
};

pub const UsageError = struct {
    topic: HelpTopic,
    message: []u8,
    json: bool = false,
};

pub const ParseResult = union(enum) {
    command: Command,
    usage_error: UsageError,
};

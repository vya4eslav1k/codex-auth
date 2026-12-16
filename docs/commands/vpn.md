# `codex-auth vpn` and `codex-auth exec`

Per-session hermetic VPN isolation binds each Codex account exclusively to a verified static-IP VPN profile pulled from the local VPN client (Happ / Hiddify) and routes only Codex session traffic through a local loopback gateway (`127.0.0.1`). Other processes on the system are never affected.

## Storage & Gitignore

- Verified VPN configs and account bindings are written locally to `vpn-configs.local.json` (gitignored, mode `0600`) or the path specified by `CODEX_AUTH_VPN_CONFIG`.
- Once created, `<CODEX_HOME>/vpn-config-path` remembers the absolute path so commands run from any directory enforce the same store.
- Runtime Xray configs, PID files, and gateway routing state live under `<CODEX_HOME>/vpn-runtime/` (mode `0700`).

## Static-IP & Hermetic Guarantees

- **Static-IP filtering**: Multi-outbound balancers, `observatory` configs, auto-select profiles, divider banners, and loopback hosts are rejected during `vpn sync`.
- **Live verification before save**: Each candidate is started in an isolated loopback-only Xray instance (with `blackhole` fallback and no `freedom` direct outbound) and probed against `https://chatgpt.com/cdn-cgi/trace` twice to verify reachability and a stable public egress IP.
- **IP immutability**: Once pinned to a profile, any egress IP drift marks the profile `ip_changed` and blocks traffic rather than silently rotating the IP.
- **Exclusive 1:1 bindings**: No two accounts can share a VPN profile or pinned egress IP.
- **Fail-closed enforcement**:
  - `codex-auth list` / `usage` / `reset` / `account_names` route each account's OpenAI API calls strictly through that account's bound local Xray proxy. Unbound or unverified accounts fail closed instead of leaking over direct internet or system proxy.
  - `codex-auth switch` verifies and activates the target account's tunnel and tells the Hermetic Session Gateway to terminate open connections from the previous account **before** updating `auth.json`.
  - The Hermetic Session Gateway verifies that live `<CODEX_HOME>/auth.json` matches the active bound route (`403 Forbidden` on mismatch, `503 Service Unavailable` on unverified/unreachable tunnel).
- **Automatic failover**: `codex-auth vpn failover` (and automatic failover on unresponsive/IP-drifted configs when `auto_failover` is enabled) swaps a dead config for a fresh verified static-IP config from the reserve pool and updates the gateway atomically.
- **Cache-free login browser**: `codex-auth login` opens a fresh incognito browser window with an ephemeral `--user-data-dir` and disabled disk cache, routed strictly through the newly allocated session VPN proxy (`--proxy-bypass-list=localhost;127.0.0.1;[::1]`).
- **Unified per-profile credentials & live 2FA TOTP**: Each VPN profile in `vpn-configs.local.json` can store `account_email`, `account_password`, and `totp_secret` (Base32 or `otpauth://totp/...`), migrated automatically on failover. During login (including multi-window batch logins routed over `127.0.0.1:1455` by OAuth `state`), each terminal displays the account credentials and automatically prints a new 6-digit 2FA code whenever the previous 30-second code expires.

## Commands

- `codex-auth vpn sync [--limit <n>] [--source auto|happ|hiddify|file|url] [--path <file|url>] [--config <path>]`
- `codex-auth vpn status [--json]`
- `codex-auth vpn bind <account-selector> [<profile-id>]`
- `codex-auth vpn check [<account-selector>|--all]`
- `codex-auth vpn failover [<account-selector>|--all] [--force]`
- `codex-auth vpn gateway [--port <port>] [--daemon|--stop|--status]`
- `codex-auth vpn env [--account <account-selector>]`
- `codex-auth vpn accounts add <email> <password> [<totp-secret>] [--profile <id>]`
- `codex-auth vpn accounts import <file|->`
- `codex-auth vpn accounts list`
- `codex-auth vpn accounts login [<email|profile-id>|--all]`
- `codex-auth vpn totp <email|profile-id|secret> [--watch] [--copy]`
- `codex-auth vpn enable | disable`
- `codex-auth exec [--account <account-selector>] -- <command> [args...]`

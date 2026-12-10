# Z-Guard Rust workspace

Cross-platform Rust monorepo for the Z-Guard client and server.

## Status

Step 2 is complete: `zguard-proto` implements the wire protocol and is covered
by unit tests.

Step 3 core services are complete: domain lists, split-routing decisions, the
local DNS proxy, Smart DNS (DoT/DoH/plain) with a bootstrap resolver, cloud list
sync, logging and metrics.

Step 4 transport is complete and live-validated against the production VPS:
`zguard-cli` completed a WireGuard handshake over `wgobfs + udp2icmp:cgnat`
and answered 3/3 ICMP probes to `10.66.66.1` (≈71–72 ms). The in-process
`tunnel_loopback` test covers the same path without touching the network.

Step 5 Windows TUN is complete: `zguard-windows` creates a Wintun adapter
(`10.66.66.2/32`, MTU 1360), adds routes through `iphlpapi`
(`CreateIpForwardEntry2`), and removes them on stop. A live elevated run
handshook through the real tunnel and pinged `10.66.66.1` at 71–72 ms.
`wintun.dll` 0.14.1 is pinned by SHA-256 and its Authenticode signature was
verified (WireGuard LLC). The CLI needs an elevated token; the desktop app will
carry a `requireAdministrator` manifest.

Step 6 Stream A DPI is implemented and live-tested:
`zguard-dpi` captures outbound 443/QUIC/Discord traffic through WinDivert,
parses TLS SNI, sends a fake ClientHello with a TCP MD5 option and
`seq - 10000`, and splits the real ClientHello at `midsld` in reverse order.
`direct-dpi.txt` gets fake + split, `autohostlist.txt` gets split-only.
Live results with the Go client disconnected:
`www.gstatic.com` was unreachable (000) without DPI and returned HTTP 404 with
DPI (TLS succeeded); `discord.com` returned 200 through fake + split.

Step 7 desktop is built: `zguard-desktop` is a native iced 0.14 app with three
tabs, import modal, tray, close-to-tray, single-instance and a
`requireAdministrator` manifest. A release build and test bundle are in
`rust/dist/`; the GUI/backend have not been run live yet.

Android and the Rust server are the remaining steps.

## Toolchains

The repository does **not** pin a Windows-only toolchain, so the same checkout
builds on Linux and Android.

- **Windows desktop:** use the MSVC toolchain. The current machine has it as a
  non-default toolchain:

  ```powershell
  rustup default stable-x86_64-pc-windows-msvc
  # or, without changing the default:
  cargo +stable-x86_64-pc-windows-msvc test --workspace
  ```

  MSVC Build Tools 2022 are required. `WinDivert`, `wintun` and the native GUI
  stack are built against MSVC. The default `cargo test` (GNU host) covers the
  cross-platform core; Windows-only crates are built explicitly with the MSVC
  toolchain.
- **Linux VPS:** native stable toolchain.
- **Android:** add the targets to the toolchain that will run the build:

  ```text
  rustup target add aarch64-linux-android x86_64-linux-android
  ```

  The NDK is intentionally not installed yet; it is needed at the Android step.

## Protocol checks

```text
cd rust
cargo test
cargo clippy --all-targets -- -D warnings
```

The `wgobfs` key derivation is cross-checked against an independent HKDF-SHA256
implementation. `udp2icmp` tests cover CGNAT identifier recovery, map lifetimes
and IPv4-prefixed raw-socket input.

## Inspect an existing profile

Never print secrets. This helper prints only non-sensitive summary fields:

```text
cargo run --example inspect_profile -- ..\bin\profile.json
```

## Headless tunnel probe

`zguard-cli` uses the real gotatun device with an in-memory TUN channel, so it
needs no `wintun.dll` and no route changes:

```text
cargo run -p zguard-cli -- --profile ..\bin\profile.json --count 4
```

Stop the production Go client (`Z-Guard-App`, `winws2`, WireGuard service)
before a live probe: its WinDivert filter captures ICMP on this machine and
will interfere. `ZGUARD_TRACE=1` prints transport send/receive sizes.

The in-process `tunnel_loopback` test validates the full gotatun + `wgobfs`
path without touching the network.

### Real Wintun TUN

```text
cargo run -p zguard-cli -- --profile ..\bin\profile.json --tun --count 3
```

This creates the `zguard` Wintun adapter, adds routes through `iphlpapi`, runs
`ping 10.66.66.1`, and removes the routes on exit. It requires an elevated
terminal (the desktop build will carry `requireAdministrator`). Stop the Go
client first, because both clients share the same VPS peer key.

### Stream A DPI

```text
cargo +stable-x86_64-pc-windows-msvc run -p zguard-cli -- \
  --profile ..\bin\profile.json --dpi --seconds 20 --lists-dir ..\bin
```

Requires MSVC and an elevated terminal. Stop the Go client first: its `winws2`
also owns WinDivert. `ZGUARD_TRACE=1` logs every captured packet.

WinDivert runtime files live in `rust/assets/windivert/` and are copied next to
the executable by `build.rs`; `WINDIVERT_PATH` is configured in
`.cargo/config.toml`. **Before a public release the user-mode `WinDivert.dll`
must be replaced with an official signed build** — the current file comes from
the existing `bin/` runtime and is not Authenticode-signed. The driver `.sys`
is signed, and the pinned `wintun.dll` is signed by WireGuard LLC.

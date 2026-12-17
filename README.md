# 👛 rahakott

An Ethereum CLI wallet with local key storage and human-readable transaction previews.

## Features

- Frame Companion support via `rahakott daemon`, with interactive approvals in `rahakott queue`.
- In-place access to Foundry and Frame keystores with `rahakott accounts` and `rahakott unlock`.
- Ledger hardware wallet support with `rahakott ledger`.
- Safe multisig integration via `rahakott safe`. Manage proposers through the Safe Transaction Service API with `rahakott safe proposer`.
- Decoded calls, simulation results and detailed previews for CoW Protocol and Privacy Pools with `rahakott queue show`.
- Local calldata decoding with Foundry's signature cache (`offline = true` in `config.toml`).
- Cross-chain address screening for prior activity with `rahakott screen`.

## Install

macOS (Apple Silicon) or Linux (x86-64, ARM64; glibc or musl):

```sh
curl -fsSL https://raw.githubusercontent.com/v1rtl/rahakott/master/install.sh | sh
```

The installer checks the release archive's SHA-256 and installs `rahakott` in `~/.local/bin`. Set `INSTALL_DIR` to change the destination.

## Use

Run `rahakott daemon` in one terminal. It serves HTTP and WebSocket JSON-RPC on `127.0.0.1:1248`.

In another terminal, unlock a keystore by name or address:

```sh
rahakott accounts
rahakott unlock my-keystore
```

Connect a dapp through Frame Companion. Run `rahakott queue list` to inspect, approve or reject requests.

Configuration: `~/.config/rahakott/config.toml`. See `rahakott --help` for all commands.

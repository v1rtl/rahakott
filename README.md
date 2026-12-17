# 👛 rahakott

An Ethereum CLI wallet with local key storage and human-readable transaction previews.

## Features

- Connect dapps through Frame Companion and approve requests in the terminal.
- Read Foundry and Frame keystores in place, or sign on a Ledger.
- Review decoded calls and simulation results before signing.
- Decode calldata locally with Foundry's signature cache (`offline = true`).
- Screen addresses for prior activity across chains before using them.
- Manage Safe multisigs.
- Preview decoded transaction details for CoW Protocol and Privacy Pools.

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

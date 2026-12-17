# 👛 rahakott

An Ethereum CLI wallet with local key storage and human-readable transaction previews.

## Features

- A system-wide wallet daemon for dapps, the Frame Companion browser extension, `cast` and other JSON-RPC clients (`rahakott daemon`).
- Interactively approve or reject connections, transactions and message signing requests with `rahakott queue`.
- Use Foundry and Frame keystores in place (`rahakott accounts`, `rahakott unlock`).
- Ledger hardware wallet support (`rahakott ledger`).
- Safe multisig integration via `rahakott safe`, including proposer management through the Safe Transaction Service API (`rahakott safe proposer`).
- Inspect decoded calls, simulation results and detailed CoW Protocol and Privacy Pools previews (`rahakott queue show`).
- Decode calldata locally using Foundry's signature cache (`offline = true` in `config.toml`).
- Screen addresses for prior activity across chains (`rahakott screen`).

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

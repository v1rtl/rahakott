# 👛 rahakott

An Ethereum CLI wallet with local key storage and human-readable transaction previews.

## Features

| Feature | Command or setting |
| --- | --- |
| Connect dapps through Frame Companion | `rahakott daemon` |
| Approve or reject requests | `rahakott queue approve`, `rahakott queue reject` |
| Use Foundry and Frame keystores in place | `rahakott accounts`, `rahakott unlock <target>` |
| Add a Ledger account for hardware signing | `rahakott ledger add` |
| Review decoded calls, simulation results and detailed CoW Protocol and Privacy Pools previews | `rahakott queue show [id]` |
| Decode calldata locally with Foundry's signature cache | `offline = true` in `config.toml` |
| Check an address for prior activity across chains | `rahakott screen <address>` |
| Create, add and manage Safe multisigs | `rahakott safe create`, `rahakott safe add`, `rahakott safe queue` |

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

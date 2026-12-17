# rahakott

An Ethereum wallet for the terminal. It works with Frame Companion, reads Foundry and Frame keystores in place, and supports Ledger and Safe accounts.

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

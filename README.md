# 👛 rahakott

An Ethereum CLI wallet with local key storage and human-readable transaction previews.

## Features

- A system-wide wallet daemon for dapps, the Frame Companion browser extension, `cast` and other JSON-RPC clients (`rahakott daemon`).
- Interactively approve or reject connections, transactions and message signing requests with `rahakott queue`.
- Batched calls support ([EIP-5792](https://eips.ethereum.org/EIPS/eip-5792)).
- Use existing Foundry and Frame keystores (`rahakott accounts`, `rahakott unlock`).
- Ledger hardware wallet support (`rahakott ledger`), with [offline clear signing](#ledger-clear-signing) on **Ledger Ethereum app 1.24.0+**.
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

Run `rahakott` to open the terminal wallet. It connects to the daemon or starts one in the
background, logging to `daemon.log` under `$RAHAKOTT_HOME` (default `~/.config/rahakott`).
`q` or Ctrl-C closes the interface. The daemon and unlocked signers stay active.

Use Tab / Shift-Tab or number keys to switch tabs, `j` / `k` to move, `/` to search and `?` for help.

| Tab | Actions |
| --- | --- |
| 1 · Accounts | Enter selects, `u` unlocks and selects, `l` locks the signer, `L` locks all, `U` filters to unlocked accounts. |
| 2 · Connections | `d` disconnects the highlighted origin and account, even if another account is selected. |
| 3 · Queue | Enter opens details, `a` previews approval, `r` rejects. Confirm with `y` or cancel with Esc. |
| 4 · Safe Queue | Appears when a Safe is loaded. `R` refreshes proposals, `s` signs, `e` reviews signing and execution. |

Queue and `rahakott queue list` show incoming dapp requests and synced Safe proposals
you can sign or execute. Fully signed proposals waiting for earlier nonces also appear
as read-only entries until their turn. Safe Queue lists all synced
proposals. Opening it fetches proposals even without `SAFE_API_KEY`. Proposals without a local
queue entry are read-only.

For headless use, run `rahakott daemon` in the foreground. It serves HTTP and WebSocket JSON-RPC on `127.0.0.1:1248`.

In another terminal, unlock a keystore by name or address:

```sh
rahakott accounts
rahakott unlock my-keystore
```

For CLI clients, select an account and connect it:

```sh
rahakott select my-keystore
rahakott connect
rahakott chain ethereum
rahakott connections
rahakott disconnect
```

Omitting the origin is shorthand for `local`. All clients that send no `Origin` header share this connection and chain. Connections are saved per account; switching accounts only exposes the new account if it also has a grant.

Connect a dapp through Frame Companion or specify its origin explicitly:

```sh
rahakott connect app.example.org
rahakott chain app.example.org base
rahakott disconnect app.example.org
```

Run `rahakott queue list` to inspect, approve or reject requests.
Use `rahakott queue list --no-pager` to print the full summaries and exit.
Use `--account` to filter by address, Safe or keystore name, Ledger label or
ENS name. Combine it with `--chain` (name or ID) to narrow the results further.

```sh
rahakott queue --account safe:treasury
rahakott queue list --account safe:treasury --chain 10 --json
rahakott queue watch --account safe:treasury
```

### Safe transactions

Refresh a Safe’s proposals, then pick one to approve:

```sh
rahakott safe queue safe:treasury --chain optimism
rahakott queue approve --execute gas-payer safe:treasury
```

`--execute` names the account that pays gas. Use `--no-execute` to sign without sending.

### Ledger clear signing

With the Ledger Ethereum app **1.24.0+**, you can review supported token
transfers and approvals offline. For unsupported messages, the device shows
raw fields and a warning.

### Configuration

Edit `~/.config/rahakott/config.toml` to change settings. Run `rahakott --help` for all commands.

`rahakott safe queue` works without an API key. To sync proposals automatically,
set `SAFE_API_KEY` and restart the daemon.

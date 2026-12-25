# 👛 rahakott

An Ethereum CLI wallet with local key storage and human-readable transaction previews.

## Features

- A system-wide wallet daemon for dapps, the Frame Companion browser extension, `cast` and other JSON-RPC clients (`rahakott daemon`).
- Interactively approve or reject connections, transactions and message signing requests with `rahakott queue`.
- Batched calls support (EIP-5792).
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

Run `rahakott daemon` in one terminal. It serves HTTP and WebSocket JSON-RPC on `127.0.0.1:1248`.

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

`show` and `approve` also accept an account in place of a numeric request ID
to open a filtered picker. Both commands below pick a request for the same
Safe and use `gas-payer` to pay for execution:

```sh
rahakott queue approve --execute gas-payer safe:treasury
rahakott queue approve --execute gas-payer --account safe:treasury
```

An explicit ID must match any filters you pass. `queue reject --all` only
rejects matching requests when filtered.

`rahakott safe queue safe:treasury --chain optimism` refreshes the approval
queue for that Safe and chain before listing proposals. Entries you can sign
or execute show their `rahakott queue` IDs. On startup the daemon checks
locally held proposals before polling the Safe Transaction Service.

For Safe transactions, the account named by `--execute` pays gas on the
request's chain. Use `--no-execute` to collect signatures without sending.
If a signer or the gas payer is locked, `queue approve` asks for its keystore
password and unlocks it for that approval only.

### Ledger clear signing

Rahakott supports offline clear signing starting with **Ledger Ethereum app
[1.24.0](https://github.com/LedgerHQ/app-ethereum/releases/tag/1.24.0)**.

For EIP-712 messages, including Safe owner signatures, Rahakott sends the
schema and values to the device. The device computes the signing hash.
Signing and descriptor lookup work offline.

Ledger's [Generic Clear Signing](https://github.com/LedgerHQ/app-ethereum/blob/1.24.0/doc/gcs.md)
requires a Ledger-signed description of the operation and each nested contract
call. The bundled snapshot covers ERC-20 transfers and approvals for USDC,
USDT, DAI and WETH on Ethereum, and USDC on Optimism, Base and Arbitrum.
It also covers on-chain `permit` calls for those USDC contracts.

For additional coverage, place Ledger Crypto Asset List JSON exports in
`~/.config/rahakott/ledger/*.json` (or `$RAHAKOTT_HOME/ledger/`). Each file
is a JSON array with production signatures. Use `descriptors_calldata_eip712`
for typed messages, `descriptors_calldata` for contract calls, and `descriptor`
for tokens. Files are read in filename order at signing time. An unsigned ABI
or ERC-7730 file alone cannot authorize a formatted review.

Without a matching signed message description, the device shows raw EIP-712
fields and a warning. Ledger requires **Raw messages** or **Blind signing**
for that review. Older apps show the domain and message hashes. Rejection
on the device ends the request.

### Configuration

Configuration: `~/.config/rahakott/config.toml`. See `rahakott --help` for all commands.

`rahakott safe queue` reads the Safe Transaction Service on demand, even without an API key. To automatically discover remote proposals in the approval queue, export `SAFE_API_KEY` or set `safe_api_key` in `config.toml` and restart the daemon. It syncs every `safe_poll_secs` seconds (default 60, minimum 10). When Safe reports zero requests left, the daemon pauses requests against that quota until the reported reset.

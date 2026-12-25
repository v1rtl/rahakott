//! EIP-5792 call batches (`wallet_sendCalls` and friends).
//!
//! A batch is one queue item. Plain EOAs execute it as consecutive transactions
//! (`atomic: unsupported`). Accounts delegated with EIP-7702 to one of the configured
//! `batch_executors` (ERC-7821) execute it atomically in a single `execute()` call to themselves
//! (`supported`). An EOA without code is `ready`: if the dapp requires atomicity, the queue item
//! includes the upgrade, an EIP-7702 authorization to the first configured executor sent in the
//! same transaction. Nothing is delegated without that approval, and an account delegated to
//! anything else is never re-delegated.

use std::{sync::Arc, time::Duration};

use alloy::{
    eips::eip7702::Authorization,
    network::{EthereumWallet, NetworkTransactionBuilder},
    primitives::{Address, B256, Bytes, TxKind, U256, b256},
    providers::{DynProvider, Provider},
    rpc::types::{
        TransactionRequest,
        state::{AccountOverride, StateOverridesBuilder},
    },
    sol,
    sol_types::{SolCall, SolValue},
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    daemon::Daemon,
    rpc::RpcError,
    signer::WalletSigner,
    tx::{self, CallView, FeeOverrides, PreparedTx, Simulation, eth},
};

sol! {
    struct ExecutorCall {
        address to;
        uint256 value;
        bytes data;
    }

    /// ERC-7821.
    function execute(bytes32 mode, bytes executionData) external payable;
}

/// ERC-7821 mode: single batch, revert on any failure.
pub const BATCH_MODE: B256 = b256!("0100000000000000000000000000000000000000000000000000000000000000");
/// EIP-7702 `PER_EMPTY_ACCOUNT_COST`, charged per authorization.
const AUTHORIZATION_GAS: u64 = 25_000;
const MAX_CALLS: usize = 32;
/// How long the sequential executor waits for a call to land before estimating the next one.
const RECEIPT_WAIT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Serialize)]
pub struct BatchCall {
    pub to: Address,
    pub value: U256,
    pub data: Bytes,
    /// Read when the batch is prepared.
    #[serde(flatten)]
    pub view: CallView,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// One `execute()` call through the account's ERC-7821 delegate; `upgrade` delegates first.
    Atomic { executor: Address, upgrade: bool },
    Sequential,
}

#[derive(Debug, Clone)]
pub struct PreparedBatch {
    pub id: String,
    _reservation: Arc<Reservation>,
    pub origin: String,
    pub from: Address,
    pub chain_id: u64,
    pub calls: Vec<BatchCall>,
    pub mode: Mode,
    /// Atomic: the `execute()` transaction. Sequential: the first call, which also carries the
    /// fee settings used for every call.
    pub tx: PreparedTx,
}

/// A submitted batch, for `wallet_getCallsStatus`.
#[derive(Debug, Clone)]
pub struct Bundle {
    pub origin: String,
    pub chain_id: u64,
    pub atomic: bool,
    pub total: usize,
    pub hashes: Vec<B256>,
    /// Why the batch stopped before every call was sent.
    pub error: Option<String>,
    /// The Safe and Safe transaction hash of a batch sent from a Safe, until it's executed.
    pub safe: Option<(Address, B256)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delegation {
    None,
    To(Address),
    /// A contract account, or code that isn't a delegation designator.
    Contract,
}

pub async fn delegation(provider: &DynProvider, account: Address) -> Result<Delegation, RpcError> {
    let code = provider.get_code_at(account).await.map_err(RpcError::from_transport)?;
    Ok(match code.as_ref() {
        [] => Delegation::None,
        [0xef, 0x01, 0x00, rest @ ..] if rest.len() == 20 => Delegation::To(Address::from_slice(rest)),
        _ => Delegation::Contract,
    })
}

/// The EIP-5792 `atomic` capability status.
pub fn atomic_status(delegation: Delegation, executors: &[Address]) -> &'static str {
    match delegation {
        Delegation::To(delegate) if executors.contains(&delegate) => "supported",
        Delegation::None if !executors.is_empty() => "ready",
        _ => "unsupported",
    }
}

fn err(code: i64, message: impl Into<String>) -> RpcError {
    RpcError::new(code, message)
}

/// Rejects capabilities that aren't marked optional; rahakott supports none beyond `atomic`.
fn check_capabilities(caps: &Value) -> Result<(), RpcError> {
    for (name, cap) in caps.as_object().into_iter().flatten() {
        if !cap["optional"].as_bool().unwrap_or(false) {
            return Err(err(5700, format!("unsupported non-optional capability `{name}`")));
        }
    }
    Ok(())
}

#[derive(Debug)]
struct Reservation {
    daemon: std::sync::Weak<Daemon>,
    id: String,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if let Some(d) = self.daemon.upgrade() {
            d.pending_bundles.lock().unwrap().remove(&self.id);
        }
    }
}

/// Retain the reservation across queue claims and retries, even if the caller disconnects.
fn reserve(d: &Arc<Daemon>, id: &str) -> Result<Arc<Reservation>, RpcError> {
    let mut pending = d.pending_bundles.lock().unwrap();
    if d.bundles.lock().unwrap().contains_key(id) || !pending.insert(id.to_owned()) {
        return Err(err(5720, format!("bundle id {id} already exists")));
    }
    Ok(Arc::new(Reservation { daemon: Arc::downgrade(d), id: id.to_owned() }))
}

/// A validated `wallet_sendCalls` request.
pub struct Request {
    pub id: String,
    reservation: Arc<Reservation>,
    pub chain_id: u64,
    pub from: Address,
    pub calls: Vec<BatchCall>,
    pub atomic_required: bool,
}

/// Validates a `wallet_sendCalls` request.
pub async fn parse(d: &Arc<Daemon>, account: Option<Address>, p: &Value) -> Result<Request, RpcError> {
    let chain_id = p["chainId"]
        .as_str()
        .and_then(|c| u64::from_str_radix(c.strip_prefix("0x")?, 16).ok())
        .ok_or_else(|| RpcError::invalid_params("chainId must be a hex string"))?;
    d.chain(chain_id).ok_or_else(|| err(5710, format!("chain {chain_id} is not configured")))?;
    let from = match p["from"].as_str() {
        Some(from) => from.parse().map_err(|_| RpcError::invalid_params("invalid `from`"))?,
        None => account.ok_or_else(|| RpcError::unauthorized("no account connected"))?,
    };
    if Some(from) != account {
        return Err(RpcError::unauthorized(format!("{from} is not the connected account")));
    }
    check_capabilities(&p["capabilities"])?;
    let raw_calls = p["calls"].as_array().filter(|c| !c.is_empty()).ok_or_else(|| RpcError::invalid_params("calls must be a non-empty array"))?;
    if raw_calls.len() > MAX_CALLS {
        return Err(err(5740, format!("at most {MAX_CALLS} calls per batch")));
    }
    let id = match p["id"].as_str() {
        Some(id) => id.to_owned(),
        None => format!("0x{}", const_hex::encode(B256::random())),
    };

    let mut calls = vec![];
    for (i, call) in raw_calls.iter().enumerate() {
        check_capabilities(&call["capabilities"])?;
        let to = call["to"]
            .as_str()
            .and_then(|t| t.parse().ok())
            .ok_or_else(|| RpcError::invalid_params(format!("call {i} has no valid `to`; deployments aren't supported in batches")))?;
        let hex = |field: &str| -> Result<Option<String>, RpcError> {
            match &call[field] {
                Value::Null => Ok(None),
                Value::String(s) if s.starts_with("0x") => Ok(Some(s.clone())),
                _ => Err(RpcError::invalid_params(format!("call {i} `{field}` must be hex"))),
            }
        };
        let value = match hex("value")? {
            Some(v) => U256::from_str_radix(v.trim_start_matches("0x"), 16).map_err(|_| RpcError::invalid_params(format!("call {i} has an invalid value")))?,
            None => U256::ZERO,
        };
        let data: Bytes = match hex("data")? {
            Some(v) => v.parse().map_err(|_| RpcError::invalid_params(format!("call {i} has invalid data")))?,
            None => Bytes::new(),
        };
        calls.push(BatchCall { to, value, data, view: CallView::default() });
    }
    let reservation = reserve(d, &id)?;
    Ok(Request { id, reservation, chain_id, from, calls, atomic_required: p["atomicRequired"].as_bool().unwrap_or(false) })
}

/// Prepares a request from an account (not a Safe) for the queue.
pub async fn prepare(d: &Arc<Daemon>, origin: &str, request: Request) -> Result<PreparedBatch, RpcError> {
    let Request { id, reservation, chain_id, from, mut calls, atomic_required } = request;
    let provider = d.provider(chain_id)?;
    let executors = &d.config.batch_executors;
    let mode = match (delegation(&provider, from).await?, atomic_required) {
        (Delegation::To(delegate), _) if executors.contains(&delegate) => Mode::Atomic { executor: delegate, upgrade: false },
        (Delegation::None, true) if !executors.is_empty() => Mode::Atomic { executor: executors[0], upgrade: true },
        (_, true) => return Err(err(5760, "this account can't execute calls atomically")),
        (_, false) => Mode::Sequential,
    };
    if matches!(mode, Mode::Atomic { .. })
        && let Some(i) = calls.iter().position(|c| c.to.is_zero())
    {
        return Err(RpcError::invalid_params(format!(
            "call {i} targets the zero address, which an atomic executor may interpret as the account itself"
        )));
    }
    for call in &mut calls {
        let contract = d.verified.contract(&provider, chain_id, call.to).await;
        call.view = tx::inspect_call(d, &provider, chain_id, call.to, call.value, &call.data, contract.as_deref()).await;
    }

    let (req, sim) = match mode {
        Mode::Atomic { executor, upgrade } => {
            let batch: Vec<ExecutorCall> = calls
                .iter()
                .map(|c| ExecutorCall { to: c.to, value: c.value, data: c.data.clone() })
                .collect();
            let input = executeCall { mode: BATCH_MODE, executionData: batch.abi_encode().into() }.abi_encode();
            let req = TransactionRequest::default().from(from).to(from).input(input.into());
            let sim = if upgrade {
                let designator = [&[0xef, 0x01, 0x00][..], executor.as_slice()].concat();
                let overrides = StateOverridesBuilder::default()
                    .append(from, AccountOverride::default().with_code(Bytes::from(designator)))
                    .build();
                Simulation { overrides: Some(overrides), extra_gas: AUTHORIZATION_GAS }
            } else {
                Simulation::default()
            };
            (req, sim)
        }
        Mode::Sequential => {
            let first = &calls[0];
            let req = TransactionRequest::default().from(from).to(first.to).value(first.value).input(first.data.clone().into());
            (req, Simulation::default())
        }
    };
    let tx = tx::prepare(d, req, chain_id, true, sim).await?;
    Ok(PreparedBatch { id, _reservation: reservation, origin: origin.to_owned(), from, chain_id, calls, mode, tx })
}

impl PreparedBatch {
    pub fn summary(&self) -> String {
        let mode = match self.mode {
            Mode::Atomic { upgrade: true, .. } => "atomic, ⚠ upgrades account",
            Mode::Atomic { .. } => "atomic",
            Mode::Sequential => "sequential",
        };
        let value: U256 = self.calls.iter().map(|c| c.value).sum();
        let mut summary = if self.tx.simulation.is_some() { "⚠ reverts · ".to_owned() } else { String::new() };
        summary.push_str(&format!("batch of {} calls ({mode})", self.calls.len()));
        if !value.is_zero() {
            summary.push_str(&format!(" · {} {}", eth(value), self.tx.symbol));
        }
        summary
    }

    pub fn details(&self) -> Vec<(String, String)> {
        let mut rows = vec![("from".to_owned(), self.from.to_string()), ("chain".into(), format!("{} ({})", self.tx.chain_name, self.chain_id))];
        match self.mode {
            Mode::Atomic { executor, upgrade: false } => {
                rows.push(("mode".into(), format!("atomic, one transaction through ERC-7821 executor {executor}")));
            }
            Mode::Atomic { executor, upgrade: true } => {
                rows.push(("mode".into(), "atomic, one transaction".into()));
                rows.push((
                    "⚠ upgrade".into(),
                    format!("delegates this account to {executor} (EIP-7702); its code runs for this account from now on"),
                ));
            }
            Mode::Sequential => {
                rows.push(("mode".into(), format!("sequential, {} transactions; not atomic", self.calls.len())));
            }
        }
        for (i, call) in self.calls.iter().enumerate() {
            rows.push((format!("call {i}"), call.to.to_string()));
            if !call.value.is_zero() {
                rows.push(("  value".into(), format!("{} {}", eth(call.value), self.tx.symbol)));
            }
            rows.extend(call.view.nested_rows(&call.data, &self.tx.symbol));
        }
        // Fee rows of the underlying transaction.
        let keep: &[&str] = match self.mode {
            Mode::Atomic { .. } => &["nonce", "type", "gas limit", "max fee", "priority fee", "gas price", "max cost", "balance", "simulation", "⚠ simulation"],
            Mode::Sequential => &["type", "max fee", "priority fee", "gas price", "balance"],
        };
        rows.extend(self.tx.details().into_iter().filter(|(label, _)| keep.contains(&label.as_str())));
        if self.mode == Mode::Sequential {
            match &self.tx.simulation {
                Some(reason) => rows.push(("⚠ call 0 simulation".into(), reason.clone())),
                None => rows.push(("call 0 simulation".into(), "ok (later calls are simulated as they're sent)".into())),
            }
        }
        rows
    }

    pub fn data(&self) -> Value {
        json!({
            "id": self.id,
            "atomic": matches!(self.mode, Mode::Atomic { .. }),
            "upgrade": matches!(self.mode, Mode::Atomic { upgrade: true, .. }),
            "calls": self.calls,
            "tx": self.tx.data(),
        })
    }
}

/// Approves a batch: signs and sends it, and registers it for status queries.
pub async fn submit(
    d: &Arc<Daemon>,
    batch: PreparedBatch,
    overrides: &FeeOverrides,
    signer: WalletSigner,
) -> Result<Value, String> {
    if batch.mode == Mode::Sequential && overrides.gas_limit.is_some() {
        return Err("--gas-limit doesn't apply to sequential batches; each call is estimated".into());
    }
    let (mut tx, _) = overrides.apply(&batch.tx)?;
    let provider = d.provider(batch.chain_id).map_err(|e| e.message)?;
    match batch.mode {
        Mode::Atomic { executor, upgrade } => {
            let _sender = d.lock_sender(batch.from, batch.chain_id).await;
            let pending = provider.get_transaction_count(batch.from).pending().await.map_err(|e| e.to_string())?;
            tx.request.nonce = Some(pending);
            if upgrade {
                // The sender's own nonce is bumped before authorizations are processed.
                let nonce = pending.checked_add(1).ok_or("authorization nonce overflow")?;
                let auth = Authorization { chain_id: U256::from(batch.chain_id), address: executor, nonce };
                let sig = signer.sign_authorization(&auth).await.map_err(|e| e.to_string())?;
                tx.request.authorization_list = Some(vec![auth.into_signed(sig)]);
            }
            let raw = tx::sign(&tx, signer).await?;
            let hash = *provider.send_raw_transaction(&raw).await.map_err(|e| format!("broadcast failed: {e}"))?.tx_hash();
            d.bundles.lock().unwrap().insert(
                batch.id.clone(),
                Bundle { origin: batch.origin, chain_id: batch.chain_id, atomic: true, total: 1, hashes: vec![hash], error: None, safe: None },
            );
            Ok(json!({ "bundle": batch.id, "hashes": [hash] }))
        }
        Mode::Sequential => {
            d.bundles.lock().unwrap().insert(
                batch.id.clone(),
                Bundle {
                    origin: batch.origin.clone(),
                    chain_id: batch.chain_id,
                    atomic: false,
                    total: batch.calls.len(),
                    hashes: vec![],
                    error: None,
                    safe: None,
                },
            );
            let id = batch.id.clone();
            tokio::spawn(run_sequential(d.clone(), batch.id, batch.calls, tx.request, signer, provider));
            Ok(json!({ "bundle": id }))
        }
    }
}

/// Only send a dependent call once the previous call has succeeded (approve, then swap).
async fn run_sequential(
    d: Arc<Daemon>,
    id: String,
    calls: Vec<BatchCall>,
    template: TransactionRequest,
    signer: WalletSigner,
    provider: DynProvider,
) {
    let wallet = EthereumWallet::from(signer);
    let mut previous: Option<B256> = None;
    for (i, call) in calls.iter().enumerate() {
        if let Some(prev) = previous && let Err(e) = wait_for_receipt(&provider, prev).await {
            if let Some(bundle) = d.bundles.lock().unwrap().get_mut(&id) {
                bundle.error = Some(format!("call {}: {e}", i - 1));
            }
            return;
        }
        let result = send_call(&d, &provider, &wallet, &template, call).await;
        let mut bundles = d.bundles.lock().unwrap();
        let Some(bundle) = bundles.get_mut(&id) else { return };
        match result {
            Ok(hash) => {
                tracing::info!(bundle = id, call = i, %hash, "batch call sent");
                bundle.hashes.push(hash);
                previous = Some(hash);
            }
            Err(e) => {
                tracing::warn!(bundle = id, call = i, error = e, "batch stopped");
                bundle.error = Some(format!("call {i}: {e}"));
                return;
            }
        }
    }
}

async fn send_call(
    d: &Daemon, provider: &DynProvider, wallet: &EthereumWallet, template: &TransactionRequest, call: &BatchCall,
) -> Result<B256, String> {
    use alloy::eips::eip2718::Encodable2718;
    let from = template.from.ok_or("missing sender")?;
    let chain_id = template.chain_id.ok_or("missing chain id")?;
    let _sender = d.lock_sender(from, chain_id).await;
    let nonce = provider.get_transaction_count(from).pending().await.map_err(|e| e.to_string())?;
    let mut req = TransactionRequest {
        from: Some(from),
        to: Some(TxKind::Call(call.to)),
        value: Some(call.value),
        input: call.data.clone().into(),
        chain_id: Some(chain_id),
        nonce: Some(nonce),
        gas_price: template.gas_price,
        max_fee_per_gas: template.max_fee_per_gas,
        max_priority_fee_per_gas: template.max_priority_fee_per_gas,
        ..Default::default()
    };
    req.gas = Some(provider.estimate_gas(req.clone()).await
        .map_err(|e| format!("estimation failed: {}", RpcError::from_transport(e).message))?);
    let envelope = req.build(wallet).await.map_err(|e| e.to_string())?;
    provider.send_raw_transaction(&envelope.encoded_2718()).await
        .map(|p| *p.tx_hash()).map_err(|e| e.to_string())
}

async fn wait_for_receipt(provider: &DynProvider, hash: B256) -> Result<(), String> {
    tokio::time::timeout(RECEIPT_WAIT, async {
        loop {
            if let Ok(Some(receipt)) = provider.get_transaction_receipt(hash).await {
                return if receipt.status() { Ok(()) } else { Err(format!("{hash} reverted")) };
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }).await.map_err(|_| format!("timed out waiting for {hash}"))?
}

/// `wallet_getCallsStatus`.
pub async fn status(d: &Daemon, origin: &str, id: &str) -> Result<Value, RpcError> {
    crate::safe::multisig::settle_bundle(d, id).await;
    let bundle = d
        .bundles
        .lock()
        .unwrap()
        .get(id)
        .filter(|b| b.origin == origin)
        .cloned()
        .ok_or_else(|| err(5730, format!("unknown bundle id {id}")))?;
    let mut receipts = vec![];
    for hash in &bundle.hashes {
        let receipt = d.raw(bundle.chain_id, "eth_getTransactionReceipt", json!([hash])).await?;
        if receipt.is_null() {
            break;
        }
        receipts.push(json!({
            "logs": receipt["logs"],
            "status": receipt["status"],
            "blockHash": receipt["blockHash"],
            "blockNumber": receipt["blockNumber"],
            "gasUsed": receipt["gasUsed"],
            "transactionHash": receipt["transactionHash"],
        }));
    }
    let all_mined = receipts.len() == bundle.hashes.len();
    let succeeded = receipts.iter().filter(|r| r["status"] == "0x1").count();
    let status = if !all_mined {
        100
    } else if bundle.error.is_some() {
        if bundle.hashes.is_empty() { 400 } else if succeeded == 0 { 500 } else { 600 }
    } else if bundle.hashes.len() < bundle.total {
        100
    } else if succeeded == receipts.len() {
        200
    } else if succeeded == 0 || bundle.atomic {
        500
    } else {
        600
    };
    let mut result = json!({
        "version": "2.0.0",
        "id": id,
        "chainId": format!("{:#x}", bundle.chain_id),
        "status": status,
        "atomic": bundle.atomic,
        "receipts": receipts,
    });
    if let Some(error) = bundle.error {
        result["capabilities"] = json!({ "rahakott": { "error": error } });
    }
    Ok(result)
}

/// `wallet_getCapabilities`: the `atomic` status per chain.
pub async fn capabilities(d: &Daemon, account: Address, chains: Option<Vec<u64>>) -> Value {
    let chains = chains.unwrap_or_else(|| d.chains().into_iter().map(|(id, _)| id).collect());
    let mut out = serde_json::Map::new();
    // A Safe batches through MultiSendCallOnly, atomically, on every chain it's on.
    if let Some(safe) = d.safe(account) {
        for chain_id in chains.into_iter().filter(|id| safe.chains.contains_key(id)) {
            out.insert(format!("{chain_id:#x}"), json!({ "atomic": { "status": "supported" } }));
        }
        return Value::Object(out);
    }
    for chain_id in chains {
        let Ok(provider) = d.provider(chain_id) else { continue };
        let status = match delegation(&provider, account).await {
            Ok(delegation) => atomic_status(delegation, &d.config.batch_executors),
            Err(_) => continue,
        };
        out.insert(format!("{chain_id:#x}"), json!({ "atomic": { "status": status } }));
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn outstanding_request_reserves_id_until_dropped() {
        let (d, _) = Daemon::mock();
        let from = Some(Address::repeat_byte(1));
        let params = json!({"chainId": "0x1", "id": "test", "calls": [{"to": Address::repeat_byte(2)}]});
        let first = parse(&d, from, &params).await.unwrap();
        assert_eq!(parse(&d, from, &params).await.err().unwrap().code, 5720);
        drop(first);
        assert!(parse(&d, from, &params).await.is_ok());
    }

    #[tokio::test]
    async fn sequential_refreshes_nonce_and_stops_on_revert() {
        let (d, rpc) = Daemon::mock();
        let key = alloy::signers::local::PrivateKeySigner::random();
        let from = key.address();
        let to = Address::repeat_byte(2);
        let call = BatchCall { to, value: U256::ZERO, data: Bytes::new(), view: CallView::default() };
        let template = TransactionRequest {
            from: Some(from), chain_id: Some(1), nonce: Some(1), gas_price: Some(10), ..Default::default()
        };
        let hash = B256::repeat_byte(3);
        d.bundles.lock().unwrap().insert("test".into(), Bundle {
            origin: "app".into(), chain_id: 1, atomic: false, total: 2, hashes: vec![], error: None, safe: None,
        });
        rpc.push_success(&"0x7");
        rpc.push_success(&"0x5208");
        rpc.push_success(&hash);
        let receipt = json!({
            "transactionHash": hash, "transactionIndex": "0x0", "blockNumber": "0x1", "blockHash": B256::ZERO,
            "from": from, "to": to, "gasUsed": "0x5208", "cumulativeGasUsed": "0x5208", "effectiveGasPrice": "0xa",
            "status": "0x0", "type": "0x0", "logs": [], "logsBloom": format!("0x{}", "00".repeat(256)),
        });
        rpc.push_success(&receipt);
        let run = run_sequential(d.clone(), "test".into(), vec![call; 2], template, WalletSigner::Local(key), d.provider(1).unwrap());
        tokio::time::timeout(Duration::from_secs(2), run).await.unwrap();
        let requests = rpc.requests();
        assert_eq!(requests.len(), 4);
        let estimate: Value = serde_json::from_str(requests[1].params().unwrap().get()).unwrap();
        assert_eq!(estimate[0]["nonce"], "0x7");
        assert_eq!(requests[3].method(), "eth_getTransactionReceipt");
        rpc.push_success(&receipt);
        let result = status(&d, "app", "test").await.unwrap();
        assert_eq!(result["status"], 500);
        assert!(result["capabilities"]["rahakott"]["error"].as_str().unwrap().contains("reverted"));
    }

    #[test]
    fn atomic_status_follows_delegation() {
        let executor = Address::repeat_byte(0x77);
        let other = Address::repeat_byte(0x99);
        assert_eq!(atomic_status(Delegation::To(executor), &[executor]), "supported");
        assert_eq!(atomic_status(Delegation::None, &[executor]), "ready");
        assert_eq!(atomic_status(Delegation::None, &[]), "unsupported");
        assert_eq!(atomic_status(Delegation::To(other), &[executor]), "unsupported");
        assert_eq!(atomic_status(Delegation::Contract, &[executor]), "unsupported");
    }

    #[test]
    fn rejects_required_capabilities() {
        assert!(check_capabilities(&json!({ "paymasterService": { "url": "x" } })).is_err());
        assert!(check_capabilities(&json!({ "paymasterService": { "url": "x", "optional": true } })).is_ok());
        assert!(check_capabilities(&Value::Null).is_ok());
    }
}

//! Preparing `eth_sendTransaction` / `eth_signTransaction` requests for the queue, applying fee
//! edits at approval time, and signing.

use alloy::{
    consensus::TxEnvelope,
    eips::{BlockNumberOrTag, eip2718::Encodable2718},
    network::{EthereumWallet, NetworkTransactionBuilder},
    primitives::{Address, Bytes, TxKind, U256, utils::format_units},
    providers::{DynProvider, Provider},
    rpc::types::{TransactionRequest, state::StateOverride},
    sol_types::SolCall,
    transports::TransportError,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    assets::IERC20,
    daemon::Daemon,
    decode::{DecodedCall, SignatureDb, contract_label},
    verified::VerifiedContract,
    privacypools::{self, PoolCall},
    rpc::RpcError,
    safe::{self, SafeExec, contracts::ISafe},
    signer::WalletSigner,
};

/// Blob gas per blob (EIP-4844).
const GAS_PER_BLOB: u64 = 131_072;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FeeModel {
    Legacy,
    Eip1559,
    Eip4844,
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenAmount {
    pub symbol: String,
    pub decimals: u8,
    pub amount: String,
}

/// What a known function's arguments mean, read by the reader its selector picks.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Reading {
    /// An ERC20 `transfer`, `approve` or `transferFrom`.
    Token(TokenAmount),
    /// What an `execTransaction` call makes the Safe do.
    Safe(Box<SafeExec>),
    /// What a Privacy Pools router call deposits or withdraws.
    Pool(Box<PoolCall>),
}

/// A call's data: the function from the signature database, and its arguments' meaning when the
/// function is one rahakott reads.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CallView {
    pub decoded: Option<DecodedCall>,
    pub reading: Option<Reading>,
}

impl CallView {
    pub fn token(&self) -> Option<&TokenAmount> {
        match &self.reading {
            Some(Reading::Token(token)) => Some(token),
            _ => None,
        }
    }

    /// The call for a one-line summary.
    pub fn summary(&self, symbol: &str) -> Option<String> {
        match (&self.reading, &self.decoded) {
            (Some(Reading::Safe(safe)), _) => Some(safe.summary(symbol)),
            (Some(Reading::Pool(pool)), _) => Some(pool.summary()),
            (_, Some(call)) => Some(call.inline()),
            (_, None) => None,
        }
    }

    /// The `function` row and what the call does.
    pub fn rows(&self, symbol: &str) -> Vec<(String, String)> {
        let mut rows = vec![];
        if let Some(call) = &self.decoded {
            let function = match &self.reading {
                Some(Reading::Safe(_)) => "execTransaction (Safe transaction)".to_owned(),
                // Its rows say what the arguments mean.
                Some(Reading::Pool(_)) => call.signature.split('(').next().unwrap_or_default().to_owned(),
                _ => call.display(),
            };
            rows.push(("function".into(), function));
            if !call.alternatives.is_empty() {
                rows.push(("⚠ ambiguous".into(), call.alternatives.join(", ")));
            }
        }
        match &self.reading {
            Some(Reading::Token(token)) => rows.push(("token amount".into(), format!("{} {}", token.amount, token.symbol))),
            Some(Reading::Safe(safe)) => rows.extend(safe.rows(symbol)),
            Some(Reading::Pool(pool)) => rows.extend(pool.rows(symbol)),
            None => {}
        }
        rows
    }

    /// Rows for one call of a batch or a Safe transaction with `data`, indented under its target.
    pub fn nested_rows(&self, data: &[u8], symbol: &str) -> Vec<(String, String)> {
        if data.is_empty() {
            return vec![];
        }
        let mut rows = vec![("  contract".to_owned(), contract_label(self.decoded.as_ref()))];
        if self.decoded.is_none() {
            let selector = Bytes::copy_from_slice(&data[..data.len().min(4)]);
            rows.push(("  data".into(), format!("{} bytes, unknown selector {selector}", data.len())));
        }
        // Warnings stay flush so they stand out.
        let nest = |label: String| if label.starts_with('⚠') { label } else { format!("  {label}") };
        rows.extend(self.rows(symbol).into_iter().map(|(label, value)| (nest(label), value)));
        rows
    }
}

/// Reads a call to `to` with `value` and `data`: its function, and the reader for its selector.
pub async fn inspect_call(
    d: &Daemon,
    provider: &DynProvider,
    chain_id: u64,
    to: Address,
    value: U256,
    data: &[u8],
    verified: Option<&VerifiedContract>,
) -> CallView {
    let Some(&selector) = data.first_chunk::<4>() else { return CallView::default() };
    let decoded = d.sigs.decode_call(data, verified).await;
    let reading = match selector {
        IERC20::transferCall::SELECTOR | IERC20::approveCall::SELECTOR | IERC20::transferFromCall::SELECTOR => {
            token_amount(provider, to, data).await.map(Reading::Token)
        }
        // Boxed, since the Safe's own call is read with this again.
        ISafe::execTransactionCall::SELECTOR => {
            Box::pin(safe::inspect(d, provider, chain_id, to, data)).await.map(|exec| Reading::Safe(Box::new(exec)))
        }
        s if privacypools::SELECTORS.contains(&s) => {
            let symbol = d.chain(chain_id).map(|c| c.symbol).unwrap_or_default();
            privacypools::inspect(provider, to, data, value, &symbol).await.map(|call| Reading::Pool(Box::new(call)))
        }
        _ => None,
    };
    CallView { decoded, reading }
}

#[derive(Debug, Clone)]
pub struct PreparedTx {
    pub request: TransactionRequest,
    pub chain_id: u64,
    pub chain_name: String,
    pub symbol: String,
    /// `eth_sendTransaction` broadcasts; `eth_signTransaction` only returns the raw tx.
    pub send: bool,
    /// Fields the caller set explicitly.
    pub caller_set: Vec<&'static str>,
    pub estimate: Option<u64>,
    /// Why simulation failed, if it did.
    pub simulation: Option<String>,
    pub call: CallView,
    pub balance: Option<U256>,
    /// Rows saying what the transaction is for, shown before the rest (the Safe a deployment
    /// creates).
    pub context: Vec<(String, String)>,
}

impl PreparedTx {
    pub fn from(&self) -> Address {
        self.request.from.unwrap_or_default()
    }

    pub fn fee_model(&self) -> FeeModel {
        let r = &self.request;
        if r.blob_versioned_hashes.as_ref().is_some_and(|h| !h.is_empty()) {
            FeeModel::Eip4844
        } else if r.gas_price.is_some() {
            FeeModel::Legacy
        } else {
            FeeModel::Eip1559
        }
    }

    pub fn max_cost(&self) -> Option<U256> {
        let r = &self.request;
        let fee_cap = r.max_fee_per_gas.or(r.gas_price)?;
        let mut cost = U256::from(r.gas?) * U256::from(fee_cap) + r.value.unwrap_or_default();
        if let (Some(hashes), Some(blob_fee)) = (&r.blob_versioned_hashes, r.max_fee_per_blob_gas) {
            cost += U256::from(hashes.len() as u64 * GAS_PER_BLOB) * U256::from(blob_fee);
        }
        Some(cost)
    }

    pub fn summary(&self) -> String {
        let value = self.request.value.unwrap_or_default();
        let mut parts = vec![];
        if self.simulation.is_some() {
            parts.push("⚠ reverts".to_owned());
        }
        parts.push(match self.request.to {
            Some(TxKind::Call(to)) if value.is_zero() => format!("call {to}"),
            Some(TxKind::Call(to)) => format!("send {} {} to {to}", eth(value), self.symbol),
            _ if value.is_zero() => "deploy contract".into(),
            _ => format!("deploy contract with {} {}", eth(value), self.symbol),
        });
        if let Some(token) = self.call.token() {
            parts.push(format!("{} {}", token.amount, token.symbol));
        }
        // Last, since a long call is cut to fit the terminal.
        parts.extend(self.call.summary(&self.symbol));
        parts.join(" · ")
    }

    pub fn details(&self) -> Vec<(String, String)> {
        let r = &self.request;
        let mut rows = self.context.clone();
        rows.push(("from".to_owned(), self.from().to_string()));
        match r.to {
            Some(TxKind::Call(to)) => rows.push(("to".into(), to.to_string())),
            _ => rows.push(("to".into(), "(contract deployment)".into())),
        }
        if let Some(value) = r.value.filter(|v| !v.is_zero()) {
            rows.push(("value".into(), format!("{} {}", eth(value), self.symbol)));
        }
        rows.push(("chain".into(), format!("{} ({})", self.chain_name, self.chain_id)));
        let mark = |field: &str| if self.caller_set.contains(&field) { " (caller-set)" } else { "" };
        rows.push(("nonce".into(), format!("{}{}", opt(r.nonce), mark("nonce"))));
        rows.push(("type".into(), format!("{:?}", self.fee_model()).to_lowercase()));
        let estimate =
            self.estimate.filter(|e| Some(*e) != r.gas).map(|e| format!(" (estimate {e})")).unwrap_or_default();
        rows.push(("gas limit".into(), format!("{}{}{estimate}", opt(r.gas), mark("gas"))));
        match self.fee_model() {
            FeeModel::Legacy => {
                rows.push(("gas price".into(), format!("{}{}", gwei_opt(r.gas_price), mark("gasPrice"))));
            }
            model => {
                rows.push(("max fee".into(), format!("{}{}", gwei_opt(r.max_fee_per_gas), mark("maxFeePerGas"))));
                rows.push((
                    "priority fee".into(),
                    format!("{}{}", gwei_opt(r.max_priority_fee_per_gas), mark("maxPriorityFeePerGas")),
                ));
                if model == FeeModel::Eip4844 {
                    rows.push((
                        "blob fee".into(),
                        format!("{}{}", gwei_opt(r.max_fee_per_blob_gas), mark("maxFeePerBlobGas")),
                    ));
                }
            }
        }
        if let Some(cost) = self.max_cost() {
            rows.push(("max cost".into(), format!("{} {}", eth(cost), self.symbol)));
        }
        if let Some(balance) = self.balance {
            rows.push(("balance".into(), format!("{} {}", eth(balance), self.symbol)));
        }
        let input = r.input.input().cloned().unwrap_or_default();
        if !input.is_empty() {
            rows.push(("contract".into(), contract_label(self.call.decoded.as_ref())));
            if self.call.decoded.is_none() {
                rows.push((
                    "function".into(),
                    format!("unknown selector {}", Bytes::copy_from_slice(&input[..input.len().min(4)])),
                ));
            }
            rows.extend(self.call.rows(&self.symbol));
        }
        match &self.simulation {
            Some(reason) => rows.push(("⚠ simulation".into(), reason.clone())),
            None => rows.push(("simulation".into(), "ok".into())),
        }
        rows
    }

    pub fn data(&self) -> serde_json::Value {
        json!({
            "request": self.request,
            "send": self.send,
            "feeModel": self.fee_model(),
            "callerSet": self.caller_set,
            "estimate": self.estimate,
            "simulation": self.simulation,
            "decoded": self.call.decoded,
            "token": self.call.token(),
            "safe": match &self.call.reading { Some(Reading::Safe(safe)) => Some(safe), _ => None },
            "pool": match &self.call.reading { Some(Reading::Pool(pool)) => Some(pool), _ => None },
            "balance": self.balance,
            "maxCost": self.max_cost(),
        })
    }
}

/// How to simulate a transaction that can't run as-is yet, e.g. one that also delegates the
/// account with EIP-7702: state overrides that stand in for the change, and gas it will add.
#[derive(Debug, Default, Clone)]
pub struct Simulation {
    pub overrides: Option<StateOverride>,
    pub extra_gas: u64,
}

/// Fills in everything the caller left out and simulates the transaction.
pub async fn prepare(
    d: &Daemon,
    mut req: TransactionRequest,
    chain_id: u64,
    send: bool,
    sim: Simulation,
) -> Result<PreparedTx, RpcError> {
    let chain = d.chain(chain_id).ok_or_else(|| RpcError::unknown_chain(chain_id))?;
    let (symbol, chain_name) = (chain.symbol, chain.name.to_lowercase());
    let provider = &d.provider(chain_id)?;
    let (sigs, verified_db) = (&d.sigs, &d.verified);
    let from = req.from.ok_or_else(|| RpcError::invalid_params("transaction has no `from`"))?;
    let mut caller_set = vec![];
    for (field, set) in [
        ("nonce", req.nonce.is_some()),
        ("gas", req.gas.is_some()),
        ("gasPrice", req.gas_price.is_some()),
        ("maxFeePerGas", req.max_fee_per_gas.is_some()),
        ("maxPriorityFeePerGas", req.max_priority_fee_per_gas.is_some()),
        ("maxFeePerBlobGas", req.max_fee_per_blob_gas.is_some()),
    ] {
        if set {
            caller_set.push(field);
        }
    }

    if let Some(id) = req.chain_id
        && id != chain_id
    {
        return Err(RpcError::invalid_params(format!(
            "transaction chainId {id} doesn't match the active chain {chain_id}"
        )));
    }
    req.chain_id = Some(chain_id);
    if req.to.is_none() {
        req.to = Some(TxKind::Create);
    }
    if req.nonce.is_none() {
        req.nonce = Some(provider.get_transaction_count(from).pending().await.map_err(upstream)?);
    }
    fill_fees(provider, &mut req).await?;

    let verified = match req.to {
        Some(TxKind::Call(to)) => verified_db.contract(provider, chain_id, to).await,
        _ => None,
    };
    let mut simulation = None;
    let estimate = match provider.estimate_gas(req.clone()).overrides_opt(sim.overrides.clone()).await {
        Ok(gas) => Some(gas + sim.extra_gas),
        Err(err) => {
            simulation = Some(describe_failure(sigs, verified.as_deref(), &err).await);
            None
        }
    };
    if req.gas.is_none() {
        req.gas = estimate;
    }
    if simulation.is_none()
        && let Err(err) = provider.call(req.clone()).overrides_opt(sim.overrides.clone()).await
    {
        simulation = Some(describe_failure(sigs, verified.as_deref(), &err).await);
    }

    let input = req.input.input().cloned().unwrap_or_default();
    let call = match req.to {
        Some(TxKind::Call(to)) => {
            inspect_call(d, provider, chain_id, to, req.value.unwrap_or_default(), &input, verified.as_deref()).await
        }
        _ => CallView::default(),
    };
    let balance = provider.get_balance(from).await.ok();

    Ok(PreparedTx {
        request: req,
        chain_id,
        chain_name,
        symbol,
        send,
        caller_set,
        estimate,
        simulation,
        call,
        balance,
        context: vec![],
    })
}

async fn fill_fees(provider: &DynProvider, req: &mut TransactionRequest) -> Result<(), RpcError> {
    if req.gas_price.is_some() {
        if req.max_fee_per_gas.is_some() || req.max_priority_fee_per_gas.is_some() {
            return Err(RpcError::invalid_params("both gasPrice and EIP-1559 fees were set"));
        }
        return Ok(());
    }
    let wants_1559 = req.max_fee_per_gas.is_some() || req.max_priority_fee_per_gas.is_some() || {
        let block = provider.get_block_by_number(BlockNumberOrTag::Latest).await.map_err(upstream)?;
        block.and_then(|b| b.header.base_fee_per_gas).is_some()
    };
    if wants_1559 {
        if req.max_fee_per_gas.is_none() || req.max_priority_fee_per_gas.is_none() {
            let estimate = provider.estimate_eip1559_fees().await.map_err(upstream)?;
            let priority = *req.max_priority_fee_per_gas.get_or_insert(estimate.max_priority_fee_per_gas);
            req.max_fee_per_gas.get_or_insert(estimate.max_fee_per_gas.max(priority));
        }
        if req.blob_versioned_hashes.as_ref().is_some_and(|h| !h.is_empty())
            && req.max_fee_per_blob_gas.is_none()
        {
            let blob_fee = provider.get_blob_base_fee().await.map_err(upstream)?;
            req.max_fee_per_blob_gas = Some(blob_fee.saturating_mul(2).max(1));
        }
    } else {
        req.gas_price = Some(provider.get_gas_price().await.map_err(upstream)?);
    }
    Ok(())
}

async fn token_amount(provider: &DynProvider, token: Address, data: &[u8]) -> Option<TokenAmount> {
    let amount = match *data.first_chunk::<4>()? {
        IERC20::transferCall::SELECTOR => IERC20::transferCall::abi_decode(data).ok()?.amount,
        IERC20::approveCall::SELECTOR => IERC20::approveCall::abi_decode(data).ok()?.amount,
        IERC20::transferFromCall::SELECTOR => IERC20::transferFromCall::abi_decode(data).ok()?.amount,
        _ => return None,
    };
    let erc20 = IERC20::new(token, provider);
    let decimals = erc20.decimals().call().await.ok()?;
    let symbol = erc20.symbol().call().await.unwrap_or_else(|_| "tokens".into());
    let amount = if amount == U256::MAX {
        "unlimited".into()
    } else {
        format_units(amount, decimals).map(trim_decimals).ok()?
    };
    Some(TokenAmount { symbol, decimals, amount })
}

pub async fn describe_failure(sigs: &SignatureDb, contract: Option<&VerifiedContract>, err: &TransportError) -> String {
    if let Some(payload) = err.as_error_resp()
        && let Some(data) = payload.as_revert_data()
    {
        return sigs.decode_revert(&data, contract).await;
    }
    match err.as_error_resp() {
        Some(payload) => payload.message.to_string(),
        None => err.to_string(),
    }
}

/// `(field, before, after)` for one edited fee field.
pub type FeeChange = (String, String, String);

/// Fee edits from `rahakott queue approve`, in wei (gas limit in gas).
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeeOverrides {
    pub max_fee: Option<U256>,
    pub priority_fee: Option<U256>,
    pub gas_price: Option<U256>,
    pub gas_limit: Option<u64>,
    pub blob_fee: Option<U256>,
}

impl FeeOverrides {
    pub fn is_empty(&self) -> bool {
        self.max_fee.is_none()
            && self.priority_fee.is_none()
            && self.gas_price.is_none()
            && self.gas_limit.is_none()
            && self.blob_fee.is_none()
    }

    /// Returns the edited transaction and `(field, before, after)` for every change.
    pub fn apply(&self, tx: &PreparedTx) -> Result<(PreparedTx, Vec<FeeChange>), String> {
        let model = tx.fee_model();
        if self.gas_price.is_some() && model != FeeModel::Legacy {
            return Err("--gas-price only applies to legacy transactions; use --max-fee/--priority-fee".into());
        }
        if (self.max_fee.is_some() || self.priority_fee.is_some()) && model == FeeModel::Legacy {
            return Err("--max-fee/--priority-fee don't apply to legacy transactions; use --gas-price".into());
        }
        if self.blob_fee.is_some() && model != FeeModel::Eip4844 {
            return Err("--blob-fee only applies to blob (EIP-4844) transactions".into());
        }

        let to_u128 = |v: U256, flag: &str| u128::try_from(v).map_err(|_| format!("{flag} is too large"));
        let mut out = tx.clone();
        let mut changes = vec![];
        let r = &mut out.request;
        if let Some(v) = self.max_fee {
            let v = to_u128(v, "--max-fee")?;
            changes.push(("max fee".into(), gwei_opt(r.max_fee_per_gas), gwei(v)));
            r.max_fee_per_gas = Some(v);
        }
        if let Some(v) = self.priority_fee {
            let v = to_u128(v, "--priority-fee")?;
            changes.push(("priority fee".into(), gwei_opt(r.max_priority_fee_per_gas), gwei(v)));
            r.max_priority_fee_per_gas = Some(v);
        }
        if let Some(v) = self.gas_price {
            let v = to_u128(v, "--gas-price")?;
            changes.push(("gas price".into(), gwei_opt(r.gas_price), gwei(v)));
            r.gas_price = Some(v);
        }
        if let Some(v) = self.blob_fee {
            let v = to_u128(v, "--blob-fee")?;
            changes.push(("blob fee".into(), gwei_opt(r.max_fee_per_blob_gas), gwei(v)));
            r.max_fee_per_blob_gas = Some(v);
        }
        if let Some(v) = self.gas_limit {
            changes.push(("gas limit".into(), opt(r.gas), v.to_string()));
            r.gas = Some(v);
        }
        if let (Some(max), Some(priority)) = (r.max_fee_per_gas, r.max_priority_fee_per_gas)
            && priority > max
        {
            return Err(format!("priority fee ({}) is above max fee ({})", gwei(priority), gwei(max)));
        }
        Ok((out, changes))
    }
}

/// Signs a complete transaction and returns the EIP-2718 encoding.
pub async fn sign(tx: &PreparedTx, signer: WalletSigner) -> Result<Bytes, String> {
    if tx.request.gas.is_none() {
        return Err("gas limit is unknown because estimation failed; pass --gas-limit".into());
    }
    let wallet = EthereumWallet::from(signer);
    let envelope: TxEnvelope = tx.request.clone().build(&wallet).await.map_err(|e| e.to_string())?;
    Ok(envelope.encoded_2718().into())
}

pub fn upstream(err: TransportError) -> RpcError {
    RpcError::from_transport(err)
}

pub fn eth(wei: U256) -> String {
    units(wei, 18)
}

/// A token amount in whole units, without trailing zeros.
pub fn units(amount: U256, decimals: u8) -> String {
    format_units(amount, decimals).map(trim_decimals).unwrap_or_else(|_| amount.to_string())
}

pub fn gwei(wei: u128) -> String {
    format!("{} gwei", format_units(U256::from(wei), 9).map(trim_decimals).unwrap_or_default())
}

fn gwei_opt(wei: Option<u128>) -> String {
    wei.map(gwei).unwrap_or_else(|| "-".into())
}

fn opt<T: ToString>(v: Option<T>) -> String {
    v.map(|v| v.to_string()).unwrap_or_else(|| "-".into())
}

fn trim_decimals(s: String) -> String {
    if s.contains('.') { s.trim_end_matches('0').trim_end_matches('.').to_owned() } else { s }
}

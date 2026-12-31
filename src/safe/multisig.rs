//! Signing for a Safe. A transaction a dapp sends from a Safe, or one waiting in the Safe's queue on
//! the Transaction Service, is a queue item like any other. Approving it signs it with the Safe's
//! owners among the keystore accounts, hands the signatures to the Transaction Service, and
//! executes it once enough owners have signed: from a keystore account, which pays the gas, or
//! through Safe's relay. A Safe that isn't deployed on the chain yet is deployed in the same go.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use alloy::{
    network::TxSigner,
    primitives::{Address, B256, Bytes, U256},
    providers::Provider,
    rpc::types::{TransactionRequest, state::StateOverridesBuilder},
    sol_types::SolCall,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    account::{self, SafeAccount},
    contracts::ISafe,
    deploy::Deployer,
    inspect::{self, SafeExec, SafeSignature},
    tx::{self as safe_tx, CALL, SafeTx},
};
use crate::{
    daemon::{ApproveParams, ControlError, Daemon},
    queue::{Kind, NewItem, Payload, Waiter},
    rpc::RpcError,
    signer::WalletSigner,
    tx,
};

/// The storage slot of a Safe's threshold (after the singleton, modules, owners and owner count).
const THRESHOLD_SLOT: u64 = 4;

/// Signatures for a Safe transaction kept by rahakott.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingSafeTx {
    pub chain_id: u64,
    pub safe: Address,
    pub tx: SafeTx,
    pub signatures: BTreeMap<Address, Bytes>,
    pub origin: String,
}

#[derive(Debug, Clone)]
pub struct PreparedSafeTx {
    pub safe: Address,
    pub label: String,
    pub chain_id: u64,
    pub chain_name: String,
    pub symbol: String,
    /// The Safe's version, which the relay asks for.
    pub version: String,
    pub tx: SafeTx,
    pub hash: B256,
    pub owners: Vec<Address>,
    pub threshold: u64,
    pub deployed: bool,
    /// Valid owner signatures so far, from the Transaction Service, rahakott, or this approval.
    pub signatures: BTreeMap<Address, Bytes>,
    /// Whether the Transaction Service has it.
    pub proposed: bool,
    /// Earlier Safe nonces must execute before this fully signed proposal.
    pub waiting_for: Option<U256>,
    pub simulation: Option<String>,
    pub view: SafeExec,
    /// The dapp that sent it, or `safe` for one from the Safe's queue.
    pub origin: String,
    /// The proposer that proposes it, for one made with `rahakott safe proposer send`.
    pub proposer: Option<Address>,
}

/// How a fully signed transaction is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Executor {
    Account(Address),
    Relay,
}

impl Executor {
    pub fn parse(s: &str) -> Result<Self, ControlError> {
        match s {
            "relay" => Ok(Self::Relay),
            s => s.parse().map(Self::Account).map_err(|_| ControlError::new(format!("execute with `relay` or an account address, not `{s}`"))),
        }
    }
}

/// Reserve the nonce until the transaction is visible to the next request.
#[allow(clippy::too_many_arguments)]
pub async fn enqueue(
    d: &Daemon,
    safe: Address,
    chain_id: u64,
    call: (Address, U256, Bytes, u8),
    nonce: Option<U256>,
    dapp: Option<&str>,
    method: &str,
    proposer: Option<Address>,
) -> Result<(Waiter, B256), RpcError> {
    let origin = dapp.unwrap_or("rahakott");
    let account = d.safe(safe).ok_or_else(|| RpcError::invalid_params(format!("{safe} isn't a known Safe")))?;
    let lock = d.safe_nonce_locks.lock().unwrap().entry((safe, chain_id)).or_default().clone();
    let _guard = lock.lock().await;
    let (owners, threshold, on_chain_nonce, deployed) = state_on(d, &account, safe, chain_id).await?;
    let nonce = match nonce {
        Some(nonce) if nonce < on_chain_nonce => {
            return Err(RpcError::invalid_params(format!("nonce {nonce} of {} is already used", account.label(safe))));
        }
        Some(nonce) => nonce,
        None => recommended_nonce(d, safe, chain_id, on_chain_nonce, deployed).await?,
    };
    let (to, value, data, operation) = call;
    let tx = SafeTx::new(to, value, data, operation, nonce);
    // A new request may already be proposed. Queue refreshes have the service snapshot
    // already and mustn't retry a rate-limited service for each local transaction.
    let hash = tx.hash(chain_id, safe);
    let mut proposed = false;
    let mut signatures = BTreeMap::new();
    if deployed
        && let Some(service) = d.safe_services.tx_service(chain_id)
        && let Ok(known) = service.transaction(hash).await
    {
        if known.safe != safe || known.safe_tx_hash != hash || known.safe_tx().hash(chain_id, safe) != hash {
            return Err(RpcError::internal("Safe Transaction Service hash mismatch"));
        }
        proposed = true;
        signatures = safe_tx::confirmations(hash, &owners, &known.confirmations);
    }
    let mut prepared = finish(d, &account, safe, chain_id, tx, (owners, threshold, deployed), signatures, proposed, origin).await?;
    prepared.proposer = proposer;
    let mut details = prepared.details();
    d.ens.annotate(d, chain_id, &mut details).await;
    let new = NewItem {
        kind: Kind::SafeTx,
        origin: origin.into(),
        method: method.into(),
        account: Some(safe),
        chain_id,
        summary: prepared.summary(),
        details,
        data: prepared.data(),
        payload: Payload::SafeTx(Box::new(prepared)),
        dedupe: dapp.is_none().then(|| format!("safe-propose:{hash}")),
    };
    let waiter = if dapp.is_some() { d.push_dapp(new).await? } else { d.push(new).await };
    Ok((waiter, hash))
}

/// Prepares the merged service and local snapshot for approval.
pub async fn from_pending(d: &Daemon, pending: &PendingSafeTx, proposed: bool) -> Result<PreparedSafeTx, RpcError> {
    let account = d.safe(pending.safe).ok_or_else(|| RpcError::invalid_params(format!("{} isn't a known Safe", pending.safe)))?;
    let (owners, threshold, _, deployed) = state_on(d, &account, pending.safe, pending.chain_id).await?;
    finish(
        d,
        &account,
        pending.safe,
        pending.chain_id,
        pending.tx.clone(),
        (owners, threshold, deployed),
        pending.signatures.clone(),
        proposed,
        &pending.origin,
    )
    .await
}

/// The Safe's owners, threshold and nonce on the chain, and whether it's deployed there.
async fn state_on(d: &Daemon, account: &SafeAccount, safe: Address, chain_id: u64) -> Result<(Vec<Address>, u64, U256, bool), RpcError> {
    let label = account.label(safe);
    match account::read(d, chain_id, safe).await.map_err(RpcError::internal)? {
        Some(on_chain) => {
            let old = on_chain.version.split('.').map(|p| p.parse::<u32>().unwrap_or(0)).collect::<Vec<_>>() < vec![1, 3, 0];
            if old {
                return Err(RpcError::invalid_params(format!("{label} is Safe {}; rahakott signs for 1.3.0 and later", on_chain.version)));
            }
            Ok((on_chain.owners, on_chain.threshold, U256::from(on_chain.nonce), true))
        }
        None if account.config.is_some() && account.chains.contains_key(&chain_id) => {
            Ok((account.owners.clone(), account.threshold, U256::ZERO, false))
        }
        None => {
            let chains: Vec<String> = account.chains.keys().map(|id| d.chain_label(*id)).collect();
            Err(RpcError::invalid_params(format!(
                "{label} isn't on {}; it's on {}",
                d.chain_label(chain_id),
                chains.join(", ")
            )))
        }
    }
}

/// The next free nonce, as Safe{Wallet} picks it: after the Safe's own, and after every
/// transaction already queued for it.
async fn recommended_nonce(d: &Daemon, safe: Address, chain_id: u64, on_chain: U256, deployed: bool) -> Result<U256, RpcError> {
    let mut last = None;
    if deployed && let Some(service) = d.safe_services.tx_service(chain_id) {
        let queued = service.queued(safe, on_chain).await.map_err(|e| {
            RpcError::internal(format!("couldn't read the Safe Transaction Service queue for {safe} to pick a nonce: {e}"))
        })?;
        last = queued.iter().map(|t| t.nonce).max();
    }
    // Read the queue first so we can't miss a transaction moving into local state.
    last = last.max(d.queue.highest_safe_nonce(safe, chain_id));
    let state = d.state.lock().unwrap();
    for pending in state.safe_txs.values().filter(|p| p.safe == safe && p.chain_id == chain_id) {
        last = last.max(Some(pending.tx.nonce));
    }
    match last {
        Some(U256::MAX) => Err(RpcError::internal("no free Safe nonce")),
        Some(n) => Ok(on_chain.max(n + U256::from(1))),
        None => Ok(on_chain),
    }
}

#[allow(clippy::too_many_arguments)]
async fn finish(
    d: &Daemon,
    account: &SafeAccount,
    safe: Address,
    chain_id: u64,
    tx: SafeTx,
    (owners, threshold, deployed): (Vec<Address>, u64, bool),
    mut signatures: BTreeMap<Address, Bytes>,
    proposed: bool,
    origin: &str,
) -> Result<PreparedSafeTx, RpcError> {
    let chain = d.chain(chain_id).ok_or_else(|| RpcError::unknown_chain(chain_id))?;
    let provider = d.provider(chain_id)?;
    let hash = tx.hash(chain_id, safe);
    if deployed {
        let on_chain = ISafe::new(safe, &provider)
            .getTransactionHash(
                tx.to,
                tx.value,
                tx.data.clone(),
                tx.operation,
                tx.safeTxGas,
                tx.baseGas,
                tx.gasPrice,
                tx.gasToken,
                tx.refundReceiver,
                tx.nonce,
            )
            .call()
            .await;
        if let Ok(on_chain) = on_chain
            && on_chain != hash
        {
            return Err(RpcError::internal(format!("the Safe hashes this transaction to {on_chain}, not {hash}")));
        }
    }
    if let Some(pending) = d.state.lock().unwrap().safe_txs.get(&hash) {
        for (owner, signature) in &pending.signatures {
            signatures.entry(*owner).or_insert(signature.clone());
        }
    }
    signatures.retain(|owner, signature| safe_tx::valid_signature(hash, &owners, *owner, signature));

    let simulation = simulate(d, safe, chain_id, &tx, &owners, deployed).await;
    let mut view = inspect::describe(d, &provider, chain_id, &tx, Some(threshold), Some(&owners)).await;
    view.hash = Some(hash);
    view.signatures = signatures.keys().map(|o| SafeSignature { signer: Some(*o), kind: "signature", owner: Some(true) }).collect();
    let version = match deployed {
        true => account::read(d, chain_id, safe).await.ok().flatten().map(|c| c.version).unwrap_or(account.version.clone()),
        false => account.version.clone(),
    };
    Ok(PreparedSafeTx {
        safe,
        label: account.label(safe),
        chain_id,
        chain_name: chain.name.to_lowercase(),
        symbol: chain.symbol,
        version,
        tx,
        hash,
        owners,
        threshold,
        deployed,
        signatures,
        proposed,
        waiting_for: None,
        simulation,
        view,
        origin: origin.to_owned(),
        proposer: None,
    })
}

/// Runs the transaction as the Safe would: `execTransaction` from an owner, with the threshold
/// overridden to 1 and that owner's approval. It hides why the call reverted (GS013), so a failing
/// call is also run on its own from the Safe for its revert reason. A Safe that isn't deployed
/// only gets the call run on its own.
async fn simulate(d: &Daemon, safe: Address, chain_id: u64, tx: &SafeTx, owners: &[Address], deployed: bool) -> Option<String> {
    let provider = d.provider(chain_id).ok()?;
    let contract = d.verified.contract(&provider, chain_id, tx.to).await;
    let inner = TransactionRequest::default().from(safe).to(tx.to).value(tx.value).input(tx.data.clone().into());
    let inner_failure = async || match provider.call(inner.clone()).await {
        Err(err) => Some(tx::describe_failure(&d.sigs, contract.as_deref(), &err).await),
        Ok(_) => None,
    };
    if !deployed {
        return if tx.operation == CALL { inner_failure().await } else { None };
    }
    let owner = *owners.first()?;
    let overrides = StateOverridesBuilder::default()
        .with_state_diff(safe, [(B256::from(U256::from(THRESHOLD_SLOT)), B256::from(U256::from(1)))])
        .build();
    let exec = TransactionRequest::default().from(owner).to(safe).input(tx.exec_call(safe_tx::prevalidated(owner)).into());
    match provider.call(exec).overrides_opt(Some(overrides)).await {
        Ok(output) => match ISafe::execTransactionCall::abi_decode_returns(&output) {
            Ok(true) => None,
            _ => Some("the Safe reports the call failed".into()),
        },
        Err(err) => {
            let reason = if tx.operation == CALL { inner_failure().await } else { None };
            Some(match reason {
                Some(reason) => reason,
                None => tx::describe_failure(&d.sigs, None, &err).await,
            })
        }
    }
}

impl PreparedSafeTx {
    pub fn signed(&self) -> usize {
        self.signatures.len()
    }

    pub fn summary(&self) -> String {
        let mut summary = if self.simulation.is_some() { "⚠ reverts · ".to_owned() } else { String::new() };
        summary.push_str(&format!("nonce {} · {}/{} signed · ", self.tx.nonce, self.signed(), self.threshold));
        if let Some(nonce) = self.waiting_for {
            summary.push_str(&format!("{} · ", super::sync::waiting_status(nonce, self.tx.nonce)));
        }
        summary.push_str(&self.view.summary(&self.symbol));
        summary
    }

    pub fn details(&self) -> Vec<(String, String)> {
        let mut rows = vec![("chain".to_owned(), format!("{} ({})", self.chain_name, self.chain_id))];
        if let Some(nonce) = self.waiting_for {
            rows.push(("read only".into(), super::sync::waiting_status(nonce, self.tx.nonce)));
        }
        if !self.deployed {
            rows.push(("⚠ not deployed".into(), "executing it deploys the Safe on this chain first".into()));
        }
        rows.extend(self.view.rows(&self.symbol));
        if self.proposed {
            rows.push(("tx service".into(), "proposed".into()));
        }
        match &self.simulation {
            Some(reason) => rows.push(("⚠ simulation".into(), reason.clone())),
            None => rows.push(("simulation".into(), "ok".into())),
        }
        rows
    }

    pub fn data(&self) -> Value {
        json!({
            "safe": self.safe,
            "safeTxHash": self.hash,
            "waitingFor": self.waiting_for.map(|n| n.to_string()),
            "tx": self.tx,
            "owners": self.owners,
            "threshold": self.threshold,
            "deployed": self.deployed,
            "signatures": self.signatures,
            "proposed": self.proposed,
            "simulation": self.simulation,
            "view": self.view,
        })
    }

    fn pending(&self) -> PendingSafeTx {
        PendingSafeTx {
            chain_id: self.chain_id,
            safe: self.safe,
            tx: self.tx.clone(),
            signatures: self.signatures.clone(),
            origin: self.origin.clone(),
        }
    }
}

/// The call a Safe makes for a batch: the call itself when there's one, else a delegatecall to
/// MultiSendCallOnly, which makes every call from the Safe and can't delegatecall anything.
pub async fn batch_call(d: &Daemon, chain_id: u64, calls: &[(Address, U256, Bytes)]) -> Result<(Address, U256, Bytes, u8), RpcError> {
    if let [(to, value, data)] = calls {
        return Ok((*to, *value, data.clone(), CALL));
    }
    let provider = d.provider(chain_id)?;
    let mut multi_send = None;
    for candidate in MULTI_SEND_CALL_ONLY {
        if provider.get_code_at(candidate).await.is_ok_and(|code| !code.is_empty()) {
            multi_send = Some(candidate);
            break;
        }
    }
    let multi_send = multi_send.ok_or_else(|| RpcError::new(5710, format!("Safe's MultiSendCallOnly isn't deployed on {}", d.chain_label(chain_id))))?;
    let packed: Vec<(u8, Address, U256, Bytes)> = calls.iter().map(|(to, value, data)| (CALL, *to, *value, data.clone())).collect();
    Ok((multi_send, U256::ZERO, safe_tx::multi_send(&packed), safe_tx::DELEGATECALL))
}

/// MultiSendCallOnly 1.4.1, then 1.3.0's for chains that only have that.
const MULTI_SEND_CALL_ONLY: [Address; 2] = [
    alloy::primitives::address!("0x9641d764fc13c8B624c04430C7356C1C7C8102e2"),
    alloy::primitives::address!("0x40A2aCCbd92BCA938b02010E17A5b8929b49130D"),
];

/// Finds the transaction that executed a bundle sent from a Safe: rahakott's own execution, or
/// the one the Transaction Service saw.
pub async fn settle_bundle(d: &Daemon, id: &str) {
    let Some((chain_id, (safe, hash))) = d
        .bundles
        .lock()
        .unwrap()
        .get(id)
        .filter(|b| b.hashes.is_empty())
        .and_then(|b| Some((b.chain_id, b.safe?)))
    else {
        return;
    };
    let mut executed = d.safe_executions.lock().unwrap().get(&hash).copied();
    if executed.is_none()
        && let Some(service) = d.safe_services.tx_service(chain_id)
        && let Ok(tx) = service.transaction(hash).await
        && tx.safe == safe
        && tx.is_executed
    {
        executed = tx.transaction_hash;
    }
    if let Some(executed) = executed
        && let Some(bundle) = d.bundles.lock().unwrap().get_mut(id)
    {
        bundle.hashes = vec![executed];
    }
}

impl Daemon {
    /// Queues a transaction from a Safe made on the command line, approved like a dapp's. It
    /// stays queued until it's approved, rejected or expires, with nobody else waiting on it.
    pub async fn safe_propose(
        self: &Arc<Self>,
        target: &str,
        chain_id: u64,
        call: (Address, U256, Bytes, u8),
        nonce: Option<U256>,
        method: &str,
        proposer: Option<Address>,
    ) -> Result<Value, ControlError> {
        let (safe, _) = self.resolve_safe(target)?;
        let (waiter, hash) = enqueue(self, safe, chain_id, call, nonce, None, method, proposer).await?;
        let id = waiter.id;
        tokio::spawn(waiter.wait());
        Ok(json!({ "id": id, "safeTxHash": hash }))
    }
}

/// Local owners who haven't signed, as many as are still needed: unlocked keys first, then
/// Ledgers, then locked keys.
pub(super) fn default_signers(d: &Daemon, owners: &[Address], signatures: &BTreeMap<Address, Bytes>, threshold: u64) -> Vec<Address> {
    let keyring = d.keyring.lock().unwrap();
    let mut local: Vec<Address> = owners.iter().copied().filter(|o| keyring.contains(*o) && !signatures.contains_key(o)).collect();
    local.sort_by_key(|o| match (keyring.needs_password(*o), keyring.ledger(*o).is_some()) {
        (false, false) => 0,
        (_, true) => 1,
        _ => 2,
    });
    local.truncate((threshold as usize).saturating_sub(signatures.len()));
    local
}

type Approval = Result<(Value, Value), (ControlError, Option<Payload>)>;

pub async fn approve(d: &Arc<Daemon>, params: &ApproveParams, mut ptx: PreparedSafeTx) -> Approval {
    let executor = params.execute.as_deref().map(Executor::parse).transpose().map_err(|e| (e, None))?;
    // The Safe simulation doesn't pay gas. Check the actual sender before asking
    // owners to sign or sharing any signatures with the Transaction Service.
    let payer_info = match executor {
        Some(Executor::Account(from)) => Some(executor_info(d, &ptx, from).await.map_err(|e| (ControlError::new(e), None))?),
        _ => None,
    };
    if executor.is_some() {
        check_nonce(d, &mut ptx, !params.dry_run).await.map_err(|e| (ControlError::new(e), None))?;
    }
    if params.dry_run {
        return Ok((Value::Null, preview(d, &ptx, payer_info).await));
    }
    let keep = |p: &PreparedSafeTx| Some(Payload::SafeTx(Box::new(p.clone())));
    let err = |message: String, p: &PreparedSafeTx| (ControlError::new(message), keep(p));

    let owners_acting = params.signers.is_some() || params.execute.is_some();
    if let Some(proposer) = params.propose_as.or(ptx.proposer.filter(|_| !owners_acting)) {
        if owners_acting {
            return Err(err("proposing as a proposer doesn't sign as owners or execute".into(), &ptx));
        }
        return propose(d, params, &ptx, proposer).await.map_err(|e| (e, keep(&ptx)));
    }

    // Resolve the payer before collecting or sharing signatures. A missing password must
    // reach the CLI as LOCKED, and a one-off decrypt covers both deployment and execution.
    let payer = match executor {
        Some(Executor::Account(from)) => {
            let password = params.passwords.get(&from).cloned().or_else(|| params.password.clone());
            Some(d.signer(from, password).await.map_err(|e| (e, None))?)
        }
        _ => None,
    };
    let signers = match &params.signers {
        Some(signers) => signers.clone(),
        None => default_signers(d, &ptx.owners, &ptx.signatures, ptx.threshold),
    };
    if let Some(executor) = executor {
        let mut available = ptx.signatures.keys().copied().collect::<std::collections::BTreeSet<_>>();
        available.extend(signers.iter().copied().filter(|o| ptx.owners.contains(o)));
        let direct = ptx.deployed || d.safe(ptx.safe).and_then(|s| s.config)
            .is_some_and(|c| matches!(c.deployer, Deployer::Createx { .. }));
        if let Executor::Account(sender) = executor && direct && ptx.owners.contains(&sender) {
            available.insert(sender);
        }
        if available.len() < ptx.threshold as usize {
            return Err(err("More owner signatures needed before execution".into(), &ptx));
        }
    }
    let mut signed = vec![];
    for owner in signers {
        if !ptx.owners.contains(&owner) {
            return Err(err(format!("{owner} isn't an owner of {}", ptx.label), &ptx));
        }
        if ptx.signatures.contains_key(&owner) {
            continue;
        }
        let signer = match &payer {
            Some(signer) if signer.address() == owner => signer.clone(),
            _ => {
                let password = params.passwords.get(&owner).cloned().or_else(|| params.password.clone());
                d.signer(owner, password).await.map_err(|e| (e, keep(&ptx)))?
            }
        };
        let signature = match signer.sign_typed_data(&ptx.tx.typed_data(ptx.chain_id, ptx.safe)).await {
            Ok(signature) => Bytes::from(signature.as_bytes().to_vec()),
            Err(e) => return Err(err(format!("signing as {owner} failed: {e}"), &ptx)),
        };
        if safe_tx::signer(ptx.hash, &signature) != Some(owner) {
            return Err(err(format!("{owner}'s signature doesn't recover to it"), &ptx));
        }
        ptx.signatures.insert(owner, signature);
        ptx.view.signatures.push(SafeSignature { signer: Some(owner), kind: "signature", owner: Some(true) });
        signed.push(owner);
    }
    if !signed.is_empty() {
        d.update_state(|state| Ok(state.safe_txs.insert(ptx.hash, ptx.pending())))
            .map_err(|e| (e, None))?;
    }

    let mut notes = vec![];
    let mut published = false;
    if !signed.is_empty()
        && ptx.deployed
        && let Some(service) = d.safe_services.tx_service(ptx.chain_id)
    {
        match share(&service, &mut ptx, &signed).await {
            Ok(()) => published = true,
            Err(e) if executor.is_some() => notes.push(format!("the Safe Transaction Service refused the signatures: {e}")),
            Err(e) => return Err(err(format!("signed, but the Safe Transaction Service refused it: {e}"), &ptx)),
        }
    }

    let Some(executor) = executor else {
        return Ok((
            json!(ptx.hash),
            json!({
                "safeTxHash": ptx.hash,
                "signed": signed,
                "signatures": ptx.signed(),
                "threshold": ptx.threshold,
                "proposed": ptx.proposed,
                "notes": notes,
            }),
        ));
    };
    let result = match check_nonce(d, &mut ptx, true).await {
        Err(e) => Err(e),
        Ok(()) => match payer {
            Some(signer) => execute_from(d, params, &mut ptx, signer).await,
            None => execute_relay(d, &mut ptx).await,
        },
    };
    match result {
        Ok(hash) => {
            // Sync retires the signatures once the Safe's nonce advances.
            d.safe_executions.lock().unwrap().insert(ptx.hash, hash);
            tracing::info!(safe = %ptx.safe, safe_tx_hash = %ptx.hash, %hash, "safe transaction submitted");
            Ok((
                json!(hash),
                json!({
                    "safeTxHash": ptx.hash,
                    "signed": signed,
                    "hash": hash,
                    "chainId": ptx.chain_id,
                    "relayed": executor == Executor::Relay,
                    "notes": notes,
                }),
            ))
        }
        Err(e) if !signed.is_empty() => {
            let shared = if !notes.is_empty() {
                format!("; {}", notes.join("; "))
            } else if published {
                "; signatures shared with the Safe Transaction Service".to_owned()
            } else {
                String::new()
            };
            Err(err(format!("Signed {}{shared}, but execution failed: {e}", ptx.hash), &ptx))
        }
        Err(e) => Err(err(e, &ptx)),
    }
}

/// Checks the transaction is the Safe's next one. The owners signed a hash with its nonce, and the
/// Safe checks them against one with its current nonce, so any other fails as GS026.
async fn check_nonce(d: &Daemon, ptx: &mut PreparedSafeTx, retire: bool) -> Result<(), String> {
    let nonce = match account::read(d, ptx.chain_id, ptx.safe).await? {
        Some(on_chain) => {
            ptx.deployed = true;
            U256::from(on_chain.nonce)
        }
        None if !ptx.deployed => U256::ZERO,
        None => return Err(format!("{} is no longer deployed on {}", ptx.label, ptx.chain_name)),
    };
    match ptx.tx.nonce.cmp(&nonce) {
        std::cmp::Ordering::Less => {
            if retire {
                d.update_state(|state| Ok(state.safe_txs.remove(&ptx.hash))).map_err(|e| e.message)?;
            }
            Err(format!("{} is already at nonce {nonce}, so nonce {} was executed or replaced", ptx.label, ptx.tx.nonce))
        }
        std::cmp::Ordering::Greater => {
            Err(format!("{} is at nonce {nonce}; the transactions before nonce {} have to execute first", ptx.label, ptx.tx.nonce))
        }
        std::cmp::Ordering::Equal => Ok(()),
    }
}

/// Proposes the transaction as a proposer: its signature shows the service who sent it, but
/// isn't an owner's, so every owner still has to sign.
async fn propose(d: &Daemon, params: &ApproveParams, ptx: &PreparedSafeTx, proposer: Address) -> Result<(Value, Value), ControlError> {
    if !ptx.deployed {
        return Err(ControlError::new(format!(
            "{} isn't deployed on {}, so the Safe Transaction Service can't take proposals for it", ptx.label, ptx.chain_name
        )));
    }
    let service = d.safe_services.tx_service(ptx.chain_id).ok_or_else(|| format!("there's no Safe Transaction Service for {}", ptx.chain_name))?;
    if ptx.proposed {
        return Err(ControlError::new(format!("{} is already proposed", ptx.hash)));
    }
    let password = params.passwords.get(&proposer).cloned().or_else(|| params.password.clone());
    let signer = d.signer(proposer, password).await?;
    let signature = signer.sign_typed_data(&ptx.tx.typed_data(ptx.chain_id, ptx.safe)).await.map_err(|e| format!("signing as {proposer} failed: {e}"))?;
    let signature = Bytes::from(signature.as_bytes().to_vec());
    service.propose(ptx.safe, &ptx.tx, ptx.hash, proposer, &signature, &format!("rahakott ({})", ptx.origin)).await?;
    // The service may not list the proposal yet when the next request arrives.
    d.update_state(|state| {
        state.safe_txs.entry(ptx.hash).or_insert_with(|| ptx.pending());
        Ok(())
    }).map_err(|e| ControlError::new(format!("proposal submitted, but {}", e.message)))?;
    tracing::info!(safe = %ptx.safe, safe_tx_hash = %ptx.hash, %proposer, "safe transaction proposed");
    Ok((json!(ptx.hash), json!({ "safeTxHash": ptx.hash, "proposedBy": proposer, "chainId": ptx.chain_id })))
}

/// Proposes the transaction with the first new signature and adds the rest as confirmations.
async fn share(service: &super::api::TxService<'_>, ptx: &mut PreparedSafeTx, signed: &[Address]) -> Result<(), String> {
    for owner in signed {
        let signature = &ptx.signatures[owner];
        if ptx.proposed {
            service.confirm(ptx.hash, signature).await?;
        } else {
            service.propose(ptx.safe, &ptx.tx, ptx.hash, *owner, signature, &format!("rahakott ({})", ptx.origin)).await?;
            ptx.proposed = true;
        }
    }
    Ok(())
}

/// Signatures for `execTransaction` sent by `sender`: an owner who hasn't signed approves by
/// sending it, when that's still needed and it calls the Safe directly.
fn exec_signatures(ptx: &PreparedSafeTx, sender: Option<Address>) -> Result<Bytes, String> {
    let mut signatures = ptx.signatures.clone();
    if let Some(sender) = sender
        && signatures.len() < ptx.threshold as usize
        && ptx.owners.contains(&sender)
    {
        signatures.entry(sender).or_insert_with(|| safe_tx::prevalidated(sender));
    }
    if signatures.len() < ptx.threshold as usize {
        let missing = ptx.threshold as usize - signatures.len();
        return Err(format!(
            "{} has {} of {} signatures; {missing} more owner{} must sign first",
            ptx.label,
            ptx.signed(),
            ptx.threshold,
            if missing == 1 { "" } else { "s" }
        ));
    }
    Ok(safe_tx::pack(&signatures))
}

async fn executor_info(d: &Daemon, ptx: &PreparedSafeTx, from: Address) -> Result<Value, String> {
    let (needs_password, ledger) = {
        let keyring = d.keyring.lock().unwrap();
        if !keyring.contains(from) {
            return Err(format!("{from} isn't in any known keystore"));
        }
        (keyring.needs_password(from), keyring.ledger(from).is_some())
    };
    let provider = d.provider(ptx.chain_id).map_err(|e| e.message)?;
    let balance = provider.get_balance(from).await.map_err(|e| {
        format!("couldn't check executor {from}'s balance on {}: {}", ptx.chain_name, RpcError::from_transport(e).message)
    })?;
    if balance.is_zero() {
        return Err(format!(
            "executor {from} has 0 {} on {}; fund it for gas, choose a funded --execute account, or use --no-execute to sign only",
            ptx.symbol, ptx.chain_name
        ));
    }
    Ok(json!({
        "address": from,
        "balance": format!("{} {}", tx::eth(balance), ptx.symbol),
        "funded": true,
        "needsPassword": needs_password,
        "ledger": ledger,
    }))
}

async fn execute_from(d: &Arc<Daemon>, params: &ApproveParams, ptx: &mut PreparedSafeTx, signer: WalletSigner) -> Result<B256, String> {
    let from = signer.address();
    if !ptx.deployed {
        let config = d.safe(ptx.safe).and_then(|s| s.config).ok_or("rahakott doesn't know this Safe's setup to deploy it")?;
        match config.deployer {
            Deployer::Factory => {
                // One transaction: MultiSendCallOnly calls the factory, then the new Safe. It's the
                // sender of both, so every owner's signature has to be there already.
                let signatures = exec_signatures(ptx, None)?;
                let multi_send = config.version.deployment().multi_send_call_only;
                let provider = d.provider(ptx.chain_id).map_err(|e| e.message)?;
                let code = provider.get_code_at(multi_send).await.map_err(|e| RpcError::from_transport(e).message)?;
                if code.is_empty() {
                    return Err(format!("MultiSendCallOnly isn't deployed at {multi_send} on {}", ptx.chain_name));
                }
                let (factory, deploy) = config.deploy_call();
                let batch = safe_tx::multi_send(&[
                    (CALL, factory, U256::ZERO, deploy),
                    (CALL, ptx.safe, U256::ZERO, ptx.tx.exec_call(signatures)),
                ]);
                let hash = send(d, params, signer, ptx.chain_id, multi_send, batch).await?;
                d.watch_deployment(ptx.safe, ptx.chain_id, hash).await;
                if account::read(d, ptx.chain_id, ptx.safe).await?.is_none() {
                    return Err(format!("couldn't confirm deployment of {} in {hash}", ptx.label));
                }
                return Ok(hash);
            }
            Deployer::Createx { deployer } => {
                if from != deployer {
                    return Err(format!("only {deployer} can deploy this Safe; execute from it"));
                }
                exec_signatures(ptx, Some(from))?;
                let (to, data) = config.deploy_call();
                let hash = send(d, params, signer.clone(), ptx.chain_id, to, data).await?;
                d.watch_deployment(ptx.safe, ptx.chain_id, hash).await;
                if account::read(d, ptx.chain_id, ptx.safe).await.ok().flatten().is_none() {
                    return Err(format!("the deployment {hash} didn't create the Safe"));
                }
                ptx.deployed = true;
            }
        }
    }
    let signatures = exec_signatures(ptx, Some(from))?;
    send(d, params, signer, ptx.chain_id, ptx.safe, ptx.tx.exec_call(signatures)).await
}

/// Prepares, signs and sends a transaction from a keystore account, with the approval's fee edits.
async fn send(d: &Daemon, params: &ApproveParams, signer: WalletSigner, chain_id: u64, to: Address, data: Bytes) -> Result<B256, String> {
    let from = signer.address();
    let _sender = d.lock_sender(from, chain_id).await;
    let request = TransactionRequest::default().from(from).to(to).input(data.into());
    let prepared = tx::prepare(d, request, chain_id, true, Default::default()).await.map_err(|e| e.message)?;
    let (prepared, _) = params.overrides.apply(&prepared)?;
    if let (Some(balance), Some(cost)) = (prepared.balance, prepared.max_cost())
        && cost > balance
    {
        return Err(format!(
            "executor {from} has {} {} on {}, but gas can cost {} {}; fund it or choose a funded --execute account",
            tx::eth(balance), prepared.symbol, prepared.chain_name, tx::eth(cost), prepared.symbol
        ));
    }
    if let Some(reason) = &prepared.simulation
        && !params.force
    {
        if reason.contains("gas required exceeds allowance") || reason.contains("insufficient funds") {
            let balance = prepared.balance.map(|b| format!(" ({} {})", tx::eth(b), prepared.symbol)).unwrap_or_default();
            return Err(format!(
                "gas estimation failed for executor {from}{balance} on {}: {reason}; check the executor's gas funds or choose a funded --execute account",
                prepared.chain_name
            ));
        }
        return Err(format!("sending it fails to simulate ({reason}); approve with --force to send anyway"));
    }
    let raw = tx::sign(&prepared, signer).await?;
    let provider = d.provider(chain_id).map_err(|e| e.message)?;
    let pending = provider
        .send_raw_transaction(&raw)
        .await
        .map_err(|e| format!("broadcast failed: {}", RpcError::from_transport(e).message))?;
    tracing::info!(hash = %pending.tx_hash(), "transaction sent");
    Ok(*pending.tx_hash())
}

async fn execute_relay(d: &Daemon, ptx: &mut PreparedSafeTx) -> Result<B256, String> {
    let relay = d.safe_services.relay(ptx.chain_id).ok_or("Safe's services are off")?;
    let relayer = relay.relayer().await?.ok_or_else(|| format!("Safe doesn't relay on {}", ptx.chain_name))?;
    let signatures = exec_signatures(ptx, None)?;
    let just_deployed = !ptx.deployed;
    if !ptx.deployed {
        let config = d.safe(ptx.safe).and_then(|s| s.config).ok_or("rahakott doesn't know this Safe's setup to deploy it")?;
        if config.deployer != Deployer::Factory || !relayer.safe_creation_sponsored {
            return Err(format!("Safe doesn't sponsor deploying this Safe on {}; execute from an account", ptx.chain_name));
        }
        let (to, data) = config.deploy_call();
        let task = relay.relay(to, &data, config.version.as_str(), None).await?;
        let hash = relay.wait(&task).await?;
        d.watch_deployment(ptx.safe, ptx.chain_id, hash).await;
        ptx.deployed = true;
    }
    if !relayer.free() {
        return Err(format!("Safe doesn't relay transactions for free on {}", ptx.chain_name));
    }
    let data = ptx.tx.exec_call(signatures);
    // The relay looks the Safe up on the Transaction Service, which takes a moment to index a new one.
    let mut attempts = if just_deployed { 6 } else { 1 };
    let task = loop {
        attempts -= 1;
        match relay.relay(ptx.safe, &data, &ptx.version, Some(ptx.hash)).await {
            Ok(task) => break task,
            Err(e) if attempts == 0 => return Err(e),
            Err(e) => {
                tracing::debug!(error = e, "relay refused a new Safe, retrying");
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }
    };
    relay.wait(&task).await
}

/// The dry run: the transaction, who has signed, which keystore owners can, and how it can be
/// executed.
async fn preview(d: &Daemon, ptx: &PreparedSafeTx, payer: Option<Value>) -> Value {
    let signers = default_signers(d, &ptx.owners, &ptx.signatures, ptx.threshold);
    let local: Vec<Value> = {
        let keyring = d.keyring.lock().unwrap();
        ptx.owners
            .iter()
            .filter(|o| keyring.contains(**o))
            .map(|o| {
                json!({
                    "address": o,
                    "signed": ptx.signatures.contains_key(o),
                    "needsPassword": keyring.needs_password(*o),
                    "ledger": keyring.ledger(*o).is_some(),
                })
            })
            .collect()
    };
    let config = d.safe(ptx.safe).and_then(|s| s.config);
    let createx_deployer = match config.as_ref().map(|c| c.deployer) {
        Some(Deployer::Createx { deployer }) if !ptx.deployed => Some(deployer),
        _ => None,
    };
    // Who can pay for executing it: the CreateX deployer when it has to deploy, else the local
    // owners, signers first, with a balance.
    let candidates: Vec<Address> = match createx_deployer {
        Some(deployer) => vec![deployer],
        None => {
            let mut c = signers.clone();
            c.extend(local.iter().filter_map(|l| l["address"].as_str()?.parse::<Address>().ok()).filter(|a| !signers.contains(a)));
            c
        }
    };
    let mut executors = vec![];
    if let Some(payer) = payer {
        executors.push(payer);
    } else {
        for candidate in candidates {
            if let Ok(info) = executor_info(d, ptx, candidate).await {
                executors.push(info);
            }
        }
    }
    let mut relay = Value::Null;
    if let Some(r) = d.safe_services.relay(ptx.chain_id)
        && let Ok(Some(relayer)) = r.relayer().await
    {
        let creation = ptx.deployed || (relayer.safe_creation_sponsored && matches!(config.as_ref().map(|c| c.deployer), Some(Deployer::Factory)));
        if relayer.free() && creation {
            relay = match r.remaining(ptx.safe).await {
                Ok(left) => json!({ "remaining": left.remaining, "limit": left.limit }),
                Err(_) => json!({}),
            };
        }
    }
    let service = ptx.deployed && d.safe_services.tx_service(ptx.chain_id).is_some();
    let registered = if service { d.local_proposers(ptx.safe, ptx.chain_id, &ptx.owners).await } else { vec![] };
    let proposer_info = |a: Address| {
        let keyring = d.keyring.lock().unwrap();
        json!({
            "address": a,
            "registered": registered.contains(&a) || ptx.owners.contains(&a),
            "needsPassword": keyring.needs_password(a),
            "ledger": keyring.ledger(a).is_some(),
        })
    };
    let proposers: Vec<Value> = registered.iter().map(|a| proposer_info(*a)).collect();
    let proposer = ptx.proposer.map(proposer_info);
    let mut details = ptx.details();
    if let Some(p) = ptx.proposer {
        details.insert(0, ("proposer".into(), p.to_string()));
    }
    d.ens.annotate(d, ptx.chain_id, &mut details).await;
    let mut warnings = vec![];
    if let Some(reason) = &ptx.simulation {
        warnings.push(format!("simulation failed: {reason}"));
    }
    json!({
        "details": details,
        "changes": [],
        "warnings": warnings,
        "simulationFailed": ptx.simulation.is_some(),
        "needsPassword": false,
        "safe": {
            "address": ptx.safe,
            "safeTxHash": ptx.hash,
            "threshold": ptx.threshold,
            "signed": ptx.signatures.keys().collect::<Vec<_>>(),
            "local": local,
            "signers": signers,
            "enough": ptx.signed() + signers.len() >= ptx.threshold as usize,
            "executors": executors,
            "relay": relay,
            "deployed": ptx.deployed,
            "service": service,
            "proposers": proposers,
            "proposer": proposer,
        },
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{
        config::{Config, Paths},
        safe::{account::ChainState, contracts::Version, deploy::SafeConfig},
    };

    pub(in crate::safe) async fn test_daemon(owner: Address) -> Arc<Daemon> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rpc = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new().route("/", axum::routing::post(|axum::Json(req): axum::Json<Value>| async move {
            let result = match req["method"].as_str() {
                Some("eth_getBalance") if req["params"][0] == json!(Address::repeat_byte(3)) => "0x1",
                Some("eth_getBalance") => "0x0",
                _ => "0x",
            };
            axum::Json(json!({ "jsonrpc": "2.0", "id": req["id"], "result": result }))
        }));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("target/safe-{}", uuid::Uuid::new_v4()));
        let mut config = Config {
            offline: true,
            foundry_keystores: vec![],
            frame_signers: Some(home.join("frame")),
            ..Default::default()
        };
        for chain in config.chains.values_mut() {
            chain.rpc = rpc.clone();
        }
        let d = Daemon::new(config, Paths::new(Some(home)).unwrap()).unwrap();
        let setup = SafeConfig {
            owners: vec![owner],
            threshold: 1,
            version: Version::V1_4_1,
            salt_nonce: U256::ZERO,
            deployer: Deployer::Factory,
        };
        let safe = setup.address();
        d.state.lock().unwrap().safes.insert(safe, SafeAccount {
            name: Some("test".into()),
            owners: setup.owners.clone(),
            threshold: 1,
            version: setup.version.as_str().into(),
            config: Some(setup),
            chains: BTreeMap::from([(1, ChainState::Counterfactual), (10, ChainState::Counterfactual)]),
        });
        d
    }

    #[tokio::test]
    async fn locked_non_owner_executor_requests_password_before_signing() {
        let signer = alloy::signers::local::PrivateKeySigner::random();
        let owner = signer.address();
        let d = test_daemon(owner).await;
        let payer = Address::repeat_byte(3);
        let dir = d.paths.state.parent().unwrap().join("keystores");
        std::fs::create_dir_all(&dir).unwrap();
        let keystore = json!({ "version": 3, "address": payer, "crypto": {} });
        std::fs::write(dir.join("deployer"), keystore.to_string()).unwrap();
        d.keyring.lock().unwrap().rescan(&[dir], None, &BTreeMap::new(), &[]);
        d.keyring.lock().unwrap().insert(vec![signer]);

        let call = (Address::repeat_byte(4), U256::ZERO, Bytes::new(), CALL);
        let queued = d.safe_propose("test", 10, call, None, "safe send", None).await.unwrap();
        let id = queued["id"].as_u64().unwrap();
        let params = |dry_run: bool| serde_json::from_value(json!({
            "id": id, "signers": [owner], "execute": payer, "dryRun": dry_run,
        })).unwrap();
        let preview = d.approve(params(true)).await.unwrap();
        assert_eq!(preview["safe"]["executors"][0]["needsPassword"], true);
        let err = d.approve(params(false)).await.unwrap_err();
        assert_eq!(err.code, ControlError::LOCKED);
        let (item, _) = d.queue.get(id).unwrap();
        assert!(item.history.is_empty());
        assert!(d.state.lock().unwrap().safe_txs.is_empty());
        std::fs::remove_dir_all(d.paths.state.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn executor_and_nonce_checked_before_signing() {
        let signer = alloy::signers::local::PrivateKeySigner::random();
        let owner = signer.address();
        let d = test_daemon(owner).await;
        let empty = Address::repeat_byte(2);
        let funded = Address::repeat_byte(3);
        let accounts = [empty, funded].map(|address| crate::ledger::LedgerAccount { address, path: String::new() });
        d.keyring.lock().unwrap().rescan(&[], None, &BTreeMap::new(), &accounts);
        d.keyring.lock().unwrap().insert(vec![signer]);

        // A future nonce can be signed separately, but cannot be executed yet.
        let call = (Address::repeat_byte(4), U256::ZERO, Bytes::new(), CALL);
        let queued = d.safe_propose("test", 10, call, Some(U256::from(1)), "safe send", None).await.unwrap();
        let id = queued["id"].as_u64().unwrap();
        let params = |from: Address, dry_run: bool| serde_json::from_value(json!({
            "id": id, "signers": [owner], "execute": from, "dryRun": dry_run,
        })).unwrap();
        for dry_run in [true, false] {
            let err = d.approve(params(empty, dry_run)).await.unwrap_err();
            assert!(err.message.contains("0 ETH on optimism"), "{}", err.message);
            assert!(d.state.lock().unwrap().safe_txs.is_empty());
        }
        for dry_run in [true, false] {
            let err = d.approve(params(funded, dry_run)).await.unwrap_err();
            assert!(err.message.contains("before nonce 1"), "{}", err.message);
            assert!(d.state.lock().unwrap().safe_txs.is_empty());
        }
        let (item, _) = d.queue.get(id).unwrap();
        assert!(item.data["signatures"].as_object().unwrap().is_empty());
        let signed = d.approve(serde_json::from_value(json!({"id":id, "signers":[owner]})).unwrap()).await.unwrap();
        assert_eq!(signed["signed"], json!([owner]));
        std::fs::remove_dir_all(d.paths.state.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn failed_execution_reports_and_retains_new_signatures() {
        let signer = alloy::signers::local::PrivateKeySigner::random();
        let owner = signer.address();
        let d = test_daemon(owner).await;
        let payer = Address::repeat_byte(3);
        let account = crate::ledger::LedgerAccount { address: payer, path: String::new() };
        d.keyring.lock().unwrap().rescan(&[], None, &BTreeMap::new(), &[account]);
        d.keyring.lock().unwrap().insert(vec![signer]);
        let call = (Address::repeat_byte(4), U256::ZERO, Bytes::new(), CALL);
        let queued = d.safe_propose("test", 10, call, Some(U256::ZERO), "safe send", None).await.unwrap();
        let id = queued["id"].as_u64().unwrap();
        let params = serde_json::from_value(json!({"id":id, "signers":[owner], "execute":payer})).unwrap();
        let err = d.approve(params).await.unwrap_err();
        assert!(err.message.contains("Signed") && err.message.contains("MultiSendCallOnly"), "{}", err.message);
        let (item, _) = d.queue.get(id).unwrap();
        assert!(item.summary.contains("1/1 signed"));
        assert!(item.details.contains(&("signed by".into(), owner.to_string())));
        assert_eq!(item.data["signatures"].as_object().unwrap().len(), 1);
        let retry = d.approve(serde_json::from_value(json!({"id":id, "dryRun":true})).unwrap()).await.unwrap();
        assert_eq!(retry["safe"]["signed"], json!([owner]));
        assert_eq!(retry["details"], json!(item.details));
        std::fs::remove_dir_all(d.paths.state.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn concurrent_proposals_reserve_nonces_per_chain() {
        let d = test_daemon(Address::repeat_byte(1)).await;
        let submit = |chain, nonce, to| d.safe_propose(
            "test", chain, (Address::repeat_byte(to), U256::ZERO, Bytes::new(), CALL), nonce, "safe send", None,
        );
        let (a, b) = tokio::join!(submit(1, None, 2), submit(1, None, 3));
        let nonce = |result: &Value| {
            let (_, Payload::SafeTx(tx)) = d.queue.get(result["id"].as_u64().unwrap()).unwrap() else { panic!() };
            tx.tx.nonce
        };
        let mut pair = [nonce(&a.unwrap()), nonce(&b.unwrap())];
        pair.sort();
        assert_eq!(pair, [U256::ZERO, U256::from(1)]);
        assert_eq!(nonce(&submit(10, None, 4).await.unwrap()), U256::ZERO);
        assert_eq!(nonce(&submit(1, Some(U256::ZERO), 5).await.unwrap()), U256::ZERO);
        let next = submit(1, None, 6).await.unwrap();
        assert_eq!(nonce(&next), U256::from(2));
        assert!(d.reject(next["id"].as_u64().unwrap()));
        assert_eq!(nonce(&submit(1, None, 7).await.unwrap()), U256::from(2));
    }
}

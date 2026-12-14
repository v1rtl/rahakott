//! Keeps the approval queue in step with the Safes' own queues: a transaction on the Transaction
//! Service, or one rahakott holds signatures for, becomes a queue item when a keystore owner can
//! sign it or it's ready to execute, and leaves the queue once it's executed or replaced.
//! `safe_queue` lists every waiting transaction, signable here or not.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::Arc,
    time::Duration,
};

use alloy::primitives::{Address, B256, U256};
use futures::future::join_all;
use serde_json::{Value, json};

use super::{
    account::{self, ChainState, SafeAccount},
    inspect::{self, SafeSignature},
    multisig::{self, PreparedSafeTx},
    tx::{self as safe_tx, SafeTx},
};
use crate::{
    daemon::{ControlError, Daemon},
    queue::{Kind, NewItem, Payload},
    rpc::RpcError,
};

pub async fn track(d: Arc<Daemon>) {
    let interval = Duration::from_secs(d.config.safe_poll_secs.max(10));
    loop {
        sync(&d).await;
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = d.safe_refresh.notified() => {}
        }
    }
}

/// A Safe transaction as the sync sees it before preparing it for the queue.
struct Candidate {
    hash: B256,
    nonce: U256,
    signed: BTreeSet<Address>,
}

async fn sync(d: &Arc<Daemon>) {
    // Safe transactions still waiting somewhere; queue items for any other are done.
    let mut live: HashSet<B256> = HashSet::new();
    let mut unknown: HashSet<(Address, u64)> = HashSet::new();
    for (safe, account) in d.safes() {
        for (&chain_id, &state) in &account.chains {
            let on_chain = match account::read(d, chain_id, safe).await {
                Ok(on_chain) => on_chain,
                Err(err) => {
                    tracing::debug!(%safe, chain_id, err, "safe sync");
                    unknown.insert((safe, chain_id));
                    continue;
                }
            };
            let (nonce, threshold, owners) = match &on_chain {
                Some(c) => (U256::from(c.nonce), c.threshold, c.owners.clone()),
                None => (U256::ZERO, account.threshold, account.owners.clone()),
            };
            if on_chain.is_some() && state == ChainState::Counterfactual {
                d.mark_deployed(safe, chain_id);
            }

            let mut queued = vec![];
            if on_chain.is_some()
                && let Some(service) = d.safe_services.tx_service(chain_id)
            {
                match service.queued(safe, nonce).await {
                    Ok(txs) => queued = txs,
                    Err(err) => {
                        tracing::debug!(%safe, chain_id, err, "safe queue");
                        unknown.insert((safe, chain_id));
                    }
                }
            }
            let pending: Vec<_> = {
                let mut state = d.state.lock().unwrap();
                let before = state.safe_txs.len();
                // Below the Safe's nonce, a transaction was executed or replaced.
                state.safe_txs.retain(|_, p| !(p.safe == safe && p.chain_id == chain_id && p.tx.nonce < nonce));
                let pruned = state.safe_txs.len() != before;
                let pending = state.safe_txs.values().filter(|p| p.safe == safe && p.chain_id == chain_id).cloned().collect();
                drop(state);
                if pruned {
                    d.save_state();
                }
                pending
            };

            let mut candidates: BTreeMap<B256, (Candidate, Source)> = BTreeMap::new();
            for t in queued {
                let hash = t.safe_tx().hash(chain_id, safe);
                let signed = safe_tx::confirmations(hash, &owners, &t.confirmations).into_keys().collect();
                candidates.insert(hash, (Candidate { hash, nonce: t.nonce, signed }, Source::Service(t)));
            }
            for p in pending {
                let hash = p.tx.hash(chain_id, safe);
                let signed = local_signatures(&p, hash, &owners);
                match candidates.get_mut(&hash) {
                    Some((c, _)) => c.signed.extend(signed),
                    None => {
                        candidates.insert(hash, (Candidate { hash, nonce: p.tx.nonce, signed }, Source::Local(p)));
                    }
                }
            }

            let local: Vec<Address> = {
                let keyring = d.keyring.lock().unwrap();
                owners.iter().copied().filter(|o| keyring.contains(*o)).collect()
            };
            for (hash, (candidate, source)) in candidates {
                if execution_pending(d, chain_id, hash).await {
                    continue;
                }
                let can_sign = candidate.signed.len() < threshold as usize
                    && local.iter().any(|o| !candidate.signed.contains(o));
                let ready = candidate.signed.len() >= threshold as usize && candidate.nonce == nonce;
                if !(can_sign || ready) || still_dismissed(d, hash, &candidate.signed, ready) {
                    continue;
                }
                live.insert(hash);
                if let Err(err) = offer(d, safe, chain_id, &candidate, source).await {
                    tracing::debug!(%safe, chain_id, %hash, error = err.message, "safe transaction not queued");
                }
            }
        }
    }

    for item in d.queue.list().into_iter().filter(|i| i.kind == Kind::SafeQueued) {
        let hash = item.data["safeTxHash"].as_str().and_then(|h| h.parse::<B256>().ok());
        let safe = item.account.unwrap_or_default();
        if unknown.contains(&(safe, item.chain_id)) || hash.is_some_and(|h| live.contains(&h)) {
            continue;
        }
        d.queue.resolve(item.id, Err(RpcError::rejected("executed or replaced")), "executed or replaced");
    }
}

/// The Safe still has this nonce. Offer the transaction again if the submission
/// reverted or disappeared from the node's mempool.
async fn execution_pending(d: &Daemon, chain_id: u64, hash: B256) -> bool {
    let Some(sent) = d.safe_executions.lock().unwrap().get(&hash).copied() else { return false };
    match d.raw(chain_id, "eth_getTransactionReceipt", json!([sent])).await {
        Ok(receipt) if receipt.is_null() => {
            match d.raw(chain_id, "eth_getTransactionByHash", json!([sent])).await {
                Ok(tx) if tx.is_null() => {}
                _ => return true,
            }
        }
        Ok(receipt) if receipt["status"] == "0x0" => {}
        _ => return true,
    }
    let mut submissions = d.safe_executions.lock().unwrap();
    if submissions.get(&hash) == Some(&sent) {
        submissions.remove(&hash);
    }
    submissions.contains_key(&hash)
}

fn local_signatures(p: &multisig::PendingSafeTx, hash: B256, owners: &[Address]) -> BTreeSet<Address> {
    p.signatures.iter().filter_map(|(&owner, sig)| safe_tx::valid_signature(hash, owners, owner, sig).then_some(owner)).collect()
}

enum Source {
    Service(super::api::MultisigTx),
    Local(multisig::PendingSafeTx),
}

/// Whether a transaction rejected from the queue stays hidden: it does until it's ready to
/// execute or signed by an owner who hadn't signed it yet when it was rejected.
fn still_dismissed(d: &Daemon, hash: B256, signed: &BTreeSet<Address>, ready: bool) -> bool {
    let mut dismissed = d.safe_dismissed.lock().unwrap();
    let Some(at_dismissal) = dismissed.get(&hash) else { return false };
    if ready || signed.iter().any(|o| !at_dismissal.contains(o)) {
        dismissed.remove(&hash);
        return false;
    }
    true
}

/// A Safe transaction waiting on one chain, from the Transaction Service or held by rahakott.
struct Waiting {
    tx: SafeTx,
    signed: BTreeSet<Address>,
    proposed: bool,
    held: bool,
    /// The hash the Transaction Service gave, when it isn't the one the fields hash to.
    claimed: Option<B256>,
}

impl Daemon {
    /// Every transaction waiting in a Safe's queue on its chains (or `chains`), whether or not a
    /// keystore owner can sign it: what `rahakott safe queue` shows to sign on another device.
    pub async fn safe_queue(&self, target: &str, chains: Vec<u64>) -> Result<Value, ControlError> {
        let (address, safe) = self.resolve_safe(target)?;
        let chains = if chains.is_empty() { safe.chains.keys().copied().collect() } else { chains };
        let results = join_all(chains.iter().map(|&chain_id| {
            let safe = &safe;
            async move { self.chain_queue(address, safe, chain_id).await }
        }))
        .await;
        let mut queues = vec![];
        let mut errors = vec![];
        for (chain_id, result) in chains.iter().zip(results) {
            match result {
                Ok((queue, error)) => {
                    queues.push(queue);
                    errors.extend(error.map(|e| format!("{}: {e}", self.chain_label(*chain_id))));
                }
                Err(err) => errors.push(format!("{}: {}", self.chain_label(*chain_id), err.message)),
            }
        }
        Ok(json!({ "address": address, "label": safe.label(address), "chains": queues, "errors": errors }))
    }

    /// One chain's queue, and why the Transaction Service couldn't be read if it couldn't.
    async fn chain_queue(&self, safe: Address, account: &SafeAccount, chain_id: u64) -> Result<(Value, Option<String>), ControlError> {
        let chain = self.chain(chain_id).ok_or_else(|| RpcError::unknown_chain(chain_id))?;
        let provider = self.provider(chain_id)?;
        let on_chain = account::read(self, chain_id, safe).await?;
        let (nonce, threshold, owners) = match &on_chain {
            Some(c) => (U256::from(c.nonce), c.threshold, c.owners.clone()),
            None => (U256::ZERO, account.threshold, account.owners.clone()),
        };

        let mut waiting: BTreeMap<B256, Waiting> = BTreeMap::new();
        let mut error = None;
        if on_chain.is_some()
            && let Some(service) = self.safe_services.tx_service(chain_id)
        {
            match service.queued(safe, nonce).await {
                Ok(txs) => {
                    for t in txs {
                        let tx = t.safe_tx();
                        let hash = tx.hash(chain_id, safe);
                        let signed = safe_tx::confirmations(hash, &owners, &t.confirmations).into_keys().collect();
                        let claimed = (hash != t.safe_tx_hash).then_some(t.safe_tx_hash);
                        waiting.insert(hash, Waiting { tx, signed, proposed: true, held: false, claimed });
                    }
                }
                Err(err) => error = Some(err),
            }
        }
        let held: Vec<_> = self
            .state
            .lock()
            .unwrap()
            .safe_txs
            .values()
            .filter(|p| p.safe == safe && p.chain_id == chain_id && p.tx.nonce >= nonce)
            .cloned()
            .collect();
        for p in held {
            let hash = p.tx.hash(chain_id, safe);
            let entry = waiting.entry(hash).or_insert_with(|| Waiting {
                tx: p.tx.clone(),
                signed: BTreeSet::new(),
                proposed: false,
                held: true,
                claimed: None,
            });
            entry.held = true;
            entry.signed.extend(local_signatures(&p, hash, &owners));
        }

        let queued = self.queue.list();
        let mut txs = vec![];
        for (hash, w) in waiting {
            let signed: Vec<Address> = owners.iter().copied().filter(|o| w.signed.contains(o)).collect();
            let missing: Vec<Address> = owners.iter().copied().filter(|o| !signed.contains(o)).collect();
            let local: Vec<Address> = {
                let keyring = self.keyring.lock().unwrap();
                missing.iter().copied().filter(|o| keyring.contains(*o)).collect()
            };
            let ready = signed.len() >= threshold as usize && w.tx.nonce == nonce;
            let queue_id = queued
                .iter()
                .find(|i| {
                    matches!(i.kind, Kind::SafeQueued | Kind::SafeTx)
                        && i.data["safeTxHash"].as_str().and_then(|h| h.parse::<B256>().ok()) == Some(hash)
                })
                .map(|i| i.id);

            let mut view = inspect::describe(self, &provider, chain_id, &w.tx, Some(threshold), Some(&owners)).await;
            view.hash = Some(hash);
            view.signatures = signed.iter().map(|o| SafeSignature { signer: Some(*o), kind: "signature", owner: Some(true) }).collect();
            let mut details = view.rows(&chain.symbol);
            if let Some(claimed) = w.claimed {
                details.push(("⚠ tx service".into(), format!("says its hash is {claimed}; don't sign it")));
            }
            let first_missing = details.len();
            details.extend(missing.iter().map(|o| ("waiting on".to_owned(), o.to_string())));
            self.ens.annotate(self, chain_id, &mut details).await;
            for (row, owner) in details[first_missing..].iter_mut().zip(&missing) {
                if local.contains(owner) {
                    row.1.push_str("  (yours)");
                }
            }
            let status = match () {
                _ if ready => "ready to execute".to_owned(),
                _ if signed.len() >= threshold as usize => format!("signed; executes after nonce {nonce}"),
                _ => format!("needs {} more", threshold as usize - signed.len()),
            };

            txs.push(json!({
                "nonce": w.tx.nonce.to_string(),
                "safeTxHash": hash,
                "tx": w.tx,
                "signed": signed,
                "missing": missing,
                "canSign": local,
                "ready": ready,
                "status": status,
                "proposed": w.proposed,
                "held": w.held,
                "queueId": queue_id,
                "summary": view.summary(&chain.symbol),
                "details": details,
            }));
        }
        txs.sort_by_key(|t| t["nonce"].as_str().and_then(|n| n.parse::<U256>().ok()).unwrap_or_default());

        let queue = json!({
            "chainId": chain_id,
            "chain": self.chain_label(chain_id),
            "deployed": on_chain.is_some(),
            "nonce": nonce.to_string(),
            "threshold": threshold,
            "owners": owners.len(),
            "txs": txs,
        });
        Ok((queue, error))
    }
}

/// Queues a Safe transaction, unless it's already queued with the same signatures. A dapp's
/// request for the same transaction already stands for it.
async fn offer(d: &Arc<Daemon>, safe: Address, chain_id: u64, candidate: &Candidate, source: Source) -> Result<(), RpcError> {
    let hash = candidate.hash;
    let existing = d.queue.list().into_iter().find(|i| {
        matches!(i.kind, Kind::SafeQueued | Kind::SafeTx) && i.data["safeTxHash"].as_str().and_then(|h| h.parse::<B256>().ok()) == Some(hash)
    });
    if let Some(item) = &existing {
        if item.kind == Kind::SafeTx {
            return Ok(());
        }
        if let Some((_, Payload::SafeTx(tx))) = d.queue.get(item.id) {
            if tx.signatures.keys().eq(candidate.signed.iter()) {
                return Ok(());
            }
            // A partial local snapshot mustn't replace confirmations during a service outage.
            if tx.proposed && matches!(source, Source::Local(_)) {
                return Ok(());
            }
        }
    }
    let prepared: PreparedSafeTx = match source {
        Source::Service(t) => multisig::from_queued(d, safe, chain_id, &t).await?,
        Source::Local(p) => multisig::from_pending(d, &p).await?,
    };
    if let Some(item) = existing
        && !d.queue.resolve(item.id, Err(RpcError::rejected("replaced by a newer copy")), "updated")
    {
        return Ok(());
    }
    let mut details = prepared.details();
    d.ens.annotate(d, chain_id, &mut details).await;
    let origin = if prepared.origin == "safe" { prepared.label.clone() } else { prepared.origin.clone() };
    let waiter = d
        .push(NewItem {
            kind: Kind::SafeQueued,
            origin,
            method: "safe queue".into(),
            account: Some(safe),
            chain_id,
            summary: prepared.summary(),
            details,
            data: json!(prepared.data()),
            payload: Payload::SafeTx(Box::new(prepared)),
            dedupe: Some(format!("safe-queued:{hash}")),
        })
        .await;
    // Nobody waits on these; the item stays until it's approved, rejected, or done elsewhere.
    drop(waiter);
    Ok(())
}

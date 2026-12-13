//! Keeps the approval queue in step with the Safes' own queues: a transaction on the Transaction
//! Service, or one rahakott holds signatures for, becomes a queue item when a keystore owner can
//! sign it or it's ready to execute, and leaves the queue once it's executed or replaced.

use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
    time::Duration,
};

use alloy::primitives::{Address, B256, U256};
use serde_json::json;

use super::{
    account::{self, ChainState},
    multisig::{self, PreparedSafeTx},
};
use crate::{
    daemon::Daemon,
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
    signed: Vec<Address>,
}

async fn sync(d: &Arc<Daemon>) {
    // Safe transactions still waiting somewhere; queue items for any other are done.
    let mut live: HashSet<B256> = HashSet::new();
    let mut unknown: HashSet<(Address, u64)> = HashSet::new();
    for (safe, account) in d.safes() {
        let local: Vec<Address> = {
            let keyring = d.keyring.lock().unwrap();
            account.owners.iter().copied().filter(|o| keyring.contains(*o)).collect()
        };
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
            for t in &queued {
                let signed = t.confirmations.iter().map(|c| c.owner).collect();
                candidates.insert(t.safe_tx_hash, (Candidate { hash: t.safe_tx_hash, nonce: t.nonce, signed }, Source::Service(t.clone())));
            }
            for p in pending {
                let hash = p.tx.hash(chain_id, safe);
                match candidates.get_mut(&hash) {
                    Some((c, _)) => {
                        let more: Vec<Address> = p.signatures.keys().copied().filter(|o| !c.signed.contains(o)).collect();
                        c.signed.extend(more);
                    }
                    None => {
                        let signed = p.signatures.keys().copied().collect();
                        candidates.insert(hash, (Candidate { hash, nonce: p.tx.nonce, signed }, Source::Local(p)));
                    }
                }
            }

            for (hash, (candidate, source)) in candidates {
                live.insert(hash);
                let can_sign = candidate.signed.len() < threshold as usize
                    && local.iter().any(|o| owners.contains(o) && !candidate.signed.contains(o));
                let ready = candidate.signed.len() >= threshold as usize && candidate.nonce == nonce;
                if !(can_sign || ready) || d.safe_dismissed.lock().unwrap().contains(&hash) {
                    continue;
                }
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

enum Source {
    Service(super::api::MultisigTx),
    Local(multisig::PendingSafeTx),
}

/// Queues a Safe transaction, unless it's already queued with the same signatures. A dapp's
/// request for the same transaction already stands for it.
async fn offer(d: &Arc<Daemon>, safe: Address, chain_id: u64, candidate: &Candidate, source: Source) -> Result<(), RpcError> {
    let hash = candidate.hash;
    let existing = d.queue.list().into_iter().find(|i| {
        matches!(i.kind, Kind::SafeQueued | Kind::SafeTx) && i.data["safeTxHash"].as_str().and_then(|h| h.parse::<B256>().ok()) == Some(hash)
    });
    if let Some(item) = &existing {
        let count = item.data["signatures"].as_object().map_or(0, |s| s.len());
        if item.kind == Kind::SafeTx || count >= candidate.signed.len() {
            return Ok(());
        }
    }
    let prepared: PreparedSafeTx = match source {
        Source::Service(t) => multisig::from_queued(d, safe, chain_id, &t).await?,
        Source::Local(p) => multisig::from_pending(d, &p).await?,
    };
    if let Some(item) = existing {
        d.queue.resolve(item.id, Err(RpcError::rejected("replaced by a newer copy")), "updated");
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

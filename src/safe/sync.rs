//! Keeps the approval queue in step with the Safes' own queues: a transaction on the Transaction
//! Service, or one rahakott holds signatures for, becomes a queue item when a keystore owner can
//! sign it or it's fully signed, and leaves the queue once it's executed or replaced.
//! `safe_queue` lists every waiting transaction, signable here or not.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use alloy::primitives::{Address, B256, U256};
use futures::future::join_all;
use serde_json::{Value, json};

use super::{
    account::{self, ChainState, SafeAccount},
    api::TxService,
    inspect::{self, SafeSignature},
    multisig::{self, PendingSafeTx, PreparedSafeTx},
    tx as safe_tx,
};
use crate::{
    daemon::{ControlError, Daemon},
    queue::{Kind, NewItem, Payload},
    rpc::RpcError,
};

pub async fn track(d: Arc<Daemon>) {
    let interval = Duration::from_secs(d.config.safe_poll_secs.max(10));
    // Restore actionable local transactions before any service requests or retries.
    let held: BTreeSet<_> = d.state.lock().unwrap().safe_txs.values().map(|p| (p.safe, p.chain_id)).collect();
    for (safe, chain_id) in held {
        if let Some(account) = d.safe(safe)
            && account.chains.contains_key(&chain_id)
            && let Err(err) = d.refresh_chain(safe, &account, chain_id, None).await
        {
            tracing::debug!(%safe, chain_id, error = err.message, "restoring local Safe queue");
        }
    }
    loop {
        sync(&d).await;
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = d.safe_refresh.notified() => {}
        }
    }
}

struct Snapshot {
    nonce: U256,
    threshold: u64,
    owners: Vec<Address>,
    deployed: bool,
    waiting: BTreeMap<B256, Waiting>,
    queue_unavailable: bool,
    errors: Vec<String>,
}

async fn sync(d: &Daemon) {
    let safes = d.safes();
    let known = |safe: Address, chain_id: u64| safes.get(&safe).is_some_and(|s| s.chains.contains_key(&chain_id));
    for (id, tx) in d.queue.safe_queued() {
        if !known(tx.safe, tx.chain_id) {
            retire(d, id, "Safe or chain removed");
        }
    }
    d.safe_sync_locks.lock().unwrap().retain(|&(safe, chain), lock| known(safe, chain) || Arc::strong_count(lock) > 1);
    for (safe, account) in safes {
        for &chain_id in account.chains.keys() {
            let service = d.safe_services.background_tx_service(chain_id);
            match d.refresh_chain(safe, &account, chain_id, service).await {
                Ok(snapshot) => for err in snapshot.errors {
                    tracing::debug!(%safe, chain_id, err, "safe queue");
                },
                Err(err) => tracing::debug!(%safe, chain_id, error = err.message, "safe sync"),
            }
        }
    }
}

fn retire(d: &Daemon, id: u64, reason: &str) {
    d.queue.resolve(id, Err(RpcError::rejected(reason)), reason);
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
    pending: PendingSafeTx,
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
                Ok((queue, issues)) => {
                    queues.push(queue);
                    errors.extend(issues.into_iter().map(|e| format!("{}: {e}", self.chain_label(*chain_id))));
                }
                Err(err) => errors.push(format!("{}: {}", self.chain_label(*chain_id), err.message)),
            }
        }
        Ok(json!({ "address": address, "label": safe.label(address), "chains": queues, "errors": errors }))
    }

    /// Polling and `safe queue` reconcile the same snapshot before exposing approval IDs.
    async fn refresh_chain(
        &self, safe: Address, account: &SafeAccount, chain_id: u64, service: Option<TxService<'_>>,
    ) -> Result<Snapshot, ControlError> {
        let lock = self.safe_sync_locks.lock().unwrap().entry((safe, chain_id)).or_default().clone();
        let mut missing = lock.lock().await;
        // Only reconcile IDs present before polling. A nonce can have competing proposals.
        let mut existing: BTreeMap<_, _> = self.queue.safe_queued().into_iter()
            .filter(|(_, tx)| tx.safe == safe && tx.chain_id == chain_id)
            .map(|(id, tx)| (tx.hash, (id, tx))).collect();
        let on_chain = account::read(self, chain_id, safe).await?;
        // An RPC behind the deployment isn't evidence the queue is empty.
        if on_chain.is_none() && account.chains.get(&chain_id) == Some(&ChainState::Deployed) {
            return Err(ControlError::new(format!("RPC returned no code for deployed Safe {safe}")));
        }
        if on_chain.is_some() && account.chains.get(&chain_id) == Some(&ChainState::Counterfactual) {
            self.mark_deployed(safe, chain_id)?;
        }
        let (nonce, threshold, owners) = match &on_chain {
            Some(c) => (U256::from(c.nonce), c.threshold, c.owners.clone()),
            None => (U256::ZERO, account.threshold, account.owners.clone()),
        };

        let mut waiting: BTreeMap<B256, Waiting> = BTreeMap::new();
        let mut errors = vec![];
        if on_chain.is_some()
            && let Some(service) = &service
        {
            match service.queued(safe, nonce).await {
                Ok(txs) => {
                    for t in txs {
                        if t.safe != safe || t.is_executed || t.nonce < nonce {
                            continue;
                        }
                        let tx = t.safe_tx();
                        let hash = tx.hash(chain_id, safe);
                        let signatures = safe_tx::confirmations(hash, &owners, &t.confirmations);
                        let claimed = (hash != t.safe_tx_hash).then_some(t.safe_tx_hash);
                        let pending = PendingSafeTx { safe, chain_id, tx, signatures, origin: "safe".into() };
                        if !waiting.get(&hash).is_some_and(|w| w.claimed.is_some()) {
                            waiting.insert(hash, Waiting { pending, proposed: true, held: false, claimed });
                        }
                    }
                }
                Err(err) => errors.push(err),
            }
        }
        let queue_unavailable = !errors.is_empty();
        let complete = on_chain.is_none() || (service.is_some() && !queue_unavailable);
        let held: Vec<_> = self.state.lock().unwrap().safe_txs.values()
            .filter(|p| p.safe == safe && p.chain_id == chain_id).cloned().collect();
        if held.iter().any(|p| p.tx.nonce < nonce) {
            self.update_state(|state| {
                state.safe_txs.retain(|_, p| !(p.safe == safe && p.chain_id == chain_id && p.tx.nonce < nonce));
                Ok(())
            })?;
        }
        for mut p in held.into_iter().filter(|p| p.tx.nonce >= nonce) {
            let hash = p.tx.hash(chain_id, safe);
            p.signatures.retain(|owner, sig| safe_tx::valid_signature(hash, &owners, *owner, sig));
            if let Some(entry) = waiting.get_mut(&hash) {
                entry.held = true;
                entry.pending.signatures.extend(p.signatures);
            } else {
                waiting.insert(hash, Waiting { pending: p, proposed: false, held: true, claimed: None });
            }
        }

        // Local-only refreshes don't count as reads of the service queue.
        let last_missing = complete.then(|| std::mem::take(&mut *missing));
        let local: Vec<Address> = {
            let keyring = self.keyring.lock().unwrap();
            owners.iter().copied().filter(|o| keyring.contains(*o)).collect()
        };
        for (&hash, w) in &waiting {
            let old = existing.remove(&hash);
            if !w.check_hash(self, old.as_ref().map(|(id, _)| *id)) {
                continue;
            }
            if execution_pending(self, chain_id, hash).await {
                if let Some((id, _)) = old {
                    retire(self, id, "execution pending");
                }
                continue;
            }
            let signed: BTreeSet<_> = w.pending.signatures.keys().copied().collect();
            let can_sign = signed.len() < threshold as usize && local.iter().any(|o| !signed.contains(o));
            let signed_enough = signed.len() >= threshold as usize;
            let ready = signed_enough && w.pending.tx.nonce == nonce;
            if !(can_sign || signed_enough) || still_dismissed(self, hash, &signed, ready) {
                if complete && let Some((id, _)) = old {
                    retire(self, id, "no longer signable or ready to execute");
                }
                continue;
            }
            let waiting_for = (signed_enough && !ready).then_some(nonce);
            if let Err(err) = offer(self, hash, w, old, waiting_for).await {
                errors.push(format!("couldn't queue {hash}: {}", err.message));
            }
        }
        for (id, tx) in existing.into_values() {
            if tx.tx.nonce < nonce {
                retire(self, id, "executed or replaced");
            } else if let Some(last_missing) = &last_missing {
                // Allow the service to omit a proposal for one poll while indexing it.
                if tx.proposed && !last_missing.contains(&id) {
                    missing.insert(id);
                } else {
                    retire(self, id, "no longer in the Safe queue");
                }
            }
        }
        Ok(Snapshot { nonce, threshold, owners, deployed: on_chain.is_some(), waiting, queue_unavailable, errors })
    }

    async fn chain_queue(&self, safe: Address, account: &SafeAccount, chain_id: u64) -> Result<(Value, Vec<String>), ControlError> {
        let chain = self.chain(chain_id).ok_or_else(|| RpcError::unknown_chain(chain_id))?;
        let provider = self.provider(chain_id)?;
        let service = self.safe_services.tx_service(chain_id);
        let Snapshot { nonce, threshold, owners, deployed, waiting, queue_unavailable, errors } =
            self.refresh_chain(safe, account, chain_id, service).await?;
        let queued = self.queue.list();
        let mut txs = vec![];
        for (hash, w) in waiting {
            let tx = &w.pending.tx;
            let signed: Vec<Address> = owners.iter().copied().filter(|o| w.pending.signatures.contains_key(o)).collect();
            let missing: Vec<Address> = owners.iter().copied().filter(|o| !signed.contains(o)).collect();
            let local: Vec<Address> = {
                let keyring = self.keyring.lock().unwrap();
                missing.iter().copied().filter(|o| keyring.contains(*o)).collect()
            };
            let ready = w.claimed.is_none() && signed.len() >= threshold as usize && tx.nonce == nonce;
            let queue_id = queued
                .iter()
                .find(|i| {
                    w.claimed.is_none() && i.waiting_for().is_none() && matches!(i.kind, Kind::SafeQueued | Kind::SafeTx)
                        && i.data["safeTxHash"].as_str().and_then(|h| h.parse::<B256>().ok()) == Some(hash)
                })
                .map(|i| i.id);

            let mut view = inspect::describe(self, &provider, chain_id, tx, Some(threshold), Some(&owners)).await;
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
                _ if w.claimed.is_some() => "⚠ hash mismatch — don't sign".to_owned(),
                _ if ready => "ready to execute".to_owned(),
                _ if signed.len() >= threshold as usize => waiting_status(nonce, tx.nonce),
                _ => format!("needs {} more", threshold as usize - signed.len()),
            };

            txs.push(json!({
                "nonce": tx.nonce.to_string(),
                "safeTxHash": hash,
                "tx": tx,
                "signed": signed,
                "missing": missing,
                "hashMismatch": w.claimed.is_some(),
                "canSign": if w.claimed.is_some() { vec![] } else { local },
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
            "deployed": deployed,
            "nonce": nonce.to_string(),
            "threshold": threshold,
            "owners": owners.len(),
            "queueUnavailable": queue_unavailable,
            "txs": txs,
        });
        Ok((queue, errors))
    }
}

pub(super) fn waiting_status(nonce: U256, target: U256) -> String {
    let last = target.saturating_sub(U256::ONE);
    if last == nonce { format!("waiting for nonce {nonce}") } else { format!("waiting for nonces {nonce}–{last}") }
}

impl Waiting {
    fn check_hash(&self, d: &Daemon, existing: Option<u64>) -> bool {
        if self.claimed.is_none() {
            return true;
        }
        if let Some(id) = existing {
            let reason = "Safe Transaction Service hash mismatch";
            d.queue.invalidate(|item| item.id == id, RpcError::rejected(reason), reason);
        }
        false
    }
}

/// Queues a Safe transaction, unless it's already queued with the same signatures. A dapp's
/// request for the same transaction already stands for it.
async fn offer(
    d: &Daemon,
    hash: B256,
    w: &Waiting,
    existing: Option<(u64, Box<PreparedSafeTx>)>,
    waiting_for: Option<U256>,
) -> Result<(), RpcError> {
    if let Some((_, tx)) = &existing {
        if tx.waiting_for == waiting_for && tx.signatures.keys().eq(w.pending.signatures.keys()) && (tx.proposed || !w.proposed) {
            return Ok(());
        }
        // A partial local snapshot mustn't replace confirmations during a service outage.
        if tx.proposed && !w.proposed && !tx.signatures.keys().eq(w.pending.signatures.keys()) {
            return Ok(());
        }
    } else if d.queue.list().iter().any(|i| {
        i.kind == Kind::SafeTx && i.data["safeTxHash"].as_str().and_then(|h| h.parse::<B256>().ok()) == Some(hash)
    }) {
        return Ok(());
    }
    let proposed = w.proposed || existing.as_ref().is_some_and(|(_, tx)| tx.proposed);
    let mut prepared = multisig::from_pending(d, &w.pending, proposed).await?;
    prepared.waiting_for = waiting_for;
    let mut details = prepared.details();
    d.ens.annotate(d, prepared.chain_id, &mut details).await;
    let origin = if prepared.origin == "safe" { prepared.label.clone() } else { prepared.origin.clone() };
    let new = NewItem {
        kind: Kind::SafeQueued,
        origin,
        method: "safe queue".into(),
        account: Some(w.pending.safe),
        chain_id: w.pending.chain_id,
        summary: prepared.summary(),
        details,
        data: prepared.data(),
        payload: Payload::SafeTx(Box::new(prepared)),
        dedupe: Some(format!("safe-queued:{hash}")),
    };
    if let Some((id, previous)) = existing {
        d.queue.refresh_safe(id, &previous, new);
    } else {
        // No caller waits on a synced transaction.
        drop(d.push(new).await);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::{primitives::Bytes, signers::{SignerSync, local::PrivateKeySigner}};
    use crate::{ledger::LedgerAccount, queue::QueueEvent, safe::{multisig::tests::test_daemon, tx::SafeTx}};

    #[tokio::test]
    async fn signed_proposals_show_all_blocking_nonces() {
        let signer = PrivateKeySigner::random();
        let owner = signer.address();
        let d = test_daemon(owner).await;
        let safe = d.resolve_safe("test").unwrap().0;
        for nonce in [0u64, 1, 4] {
            let tx = SafeTx::new(Address::repeat_byte(4), U256::ONE, Bytes::new(), safe_tx::CALL, U256::from(nonce));
            let hash = tx.hash(10, safe);
            let signature = signer.sign_hash_sync(&hash).unwrap();
            d.state.lock().unwrap().safe_txs.insert(hash, PendingSafeTx {
                safe, chain_id: 10, tx, origin: "safe".into(),
                signatures: BTreeMap::from([(owner, signature.as_bytes().to_vec().into())]),
            });
        }
        let queue = d.safe_queue("test", vec![10]).await.unwrap();
        let txs = &queue["chains"][0]["txs"];
        assert_eq!(txs[0]["status"], "ready to execute");
        assert_eq!(txs[1]["status"], "waiting for nonce 0");
        assert_eq!(txs[2]["status"], "waiting for nonces 0–3");
        let id = txs[0]["queueId"].as_u64().unwrap();
        assert_eq!(d.queue.list().len(), 3);
        assert_eq!(d.queue.get(id).unwrap().0.data["safeTxHash"], txs[0]["safeTxHash"]);
        assert!(txs[1]["queueId"].is_null() && txs[2]["queueId"].is_null());
        for tx in [&txs[1], &txs[2]] {
            let item = d.queue.list().into_iter().find(|i| i.data["safeTxHash"] == tx["safeTxHash"]).unwrap();
            assert!(item.summary.contains(tx["status"].as_str().unwrap()));
            assert!(d.queue.claim(item.id, None).is_err());
            assert!(!d.reject(item.id));
            let old = d.queue.safe_queued().into_iter().find(|(id, _)| *id == item.id).unwrap();
            let waiting = Waiting { pending: d.state.lock().unwrap().safe_txs[&old.1.hash].clone(),
                proposed: false, held: true, claimed: None };
            offer(&d, old.1.hash, &waiting, Some(old), None).await.unwrap();
            let updated = d.queue.get(item.id).unwrap().0;
            assert!(updated.waiting_for().is_none());
            assert!(updated.revision > item.revision);
            assert!(d.queue.claim(item.id, Some(item.revision)).is_err());
            assert!(d.queue.claim(item.id, Some(updated.revision)).is_ok());
        }
    }

    #[tokio::test]
    async fn signature_refresh_preserves_the_selection_and_an_in_flight_approval() {
        let signer = PrivateKeySigner::random();
        let owner = signer.address();
        let d = test_daemon(owner).await;
        let safe = d.resolve_safe("test").unwrap().0;
        let local = LedgerAccount { address: owner, path: String::new() };
        d.keyring.lock().unwrap().rescan(&[], None, &BTreeMap::new(), &[local]);
        let proposal = |amount: u64| PendingSafeTx {
            safe,
            chain_id: 10,
            tx: SafeTx::new(Address::repeat_byte(4), U256::from(amount), Bytes::new(), safe_tx::CALL, U256::ZERO),
            signatures: BTreeMap::new(),
            origin: "safe".into(),
        };
        let a = proposal(500);
        let b = proposal(100);
        let hash = a.tx.hash(10, safe);
        let other = b.tx.hash(10, safe);
        d.state.lock().unwrap().safe_txs.extend([(hash, a), (other, b)]);
        let (first, second) = tokio::join!(d.safe_queue("test", vec![10]), d.safe_queue("test", vec![10]));
        assert_eq!(first.unwrap(), second.unwrap());
        let ids = d.queue.ids(Default::default());
        assert_eq!(ids.len(), 2);
        let id = d.queue.safe_queued().into_iter().find(|(_, tx)| tx.hash == hash).unwrap().0;
        let (before, _) = d.queue.claim(id, None).unwrap();
        let mut events = d.queue.events.subscribe();
        let signature = signer.sign_hash_sync(&hash).unwrap();
        d.state.lock().unwrap().safe_txs.get_mut(&hash).unwrap().signatures.insert(owner, signature.as_bytes().to_vec().into());
        sync(&d).await;
        assert!(d.queue.get(id).unwrap().0.summary.contains("0/1 signed"));
        assert!(d.queue.claim(id, None).is_err());
        d.queue.note(id, "first attempt".into());
        d.queue.release(before.clone(), None, None);

        let refreshed = d.safe_queue("test", vec![10]).await.unwrap();
        assert!(refreshed["chains"][0]["txs"].as_array().unwrap().iter()
            .any(|t| t["queueId"] == id && t["signed"] == json!([owner])));
        assert_eq!(d.queue.ids(Default::default()), ids);
        let QueueEvent::Updated { item } = events.try_recv().unwrap() else { panic!("expected in-place refresh") };
        assert!(events.try_recv().is_err());
        assert_eq!(item.id, id);
        assert_eq!(item.created_at, before.created_at);
        assert_eq!(item.history, ["first attempt"]);
        assert_eq!(item.data["safeTxHash"], json!(hash));
        assert!(item.summary.contains("1/1 signed"));
        let preview = d.approve(serde_json::from_value(json!({"id": id, "dryRun": true})).unwrap()).await.unwrap();
        assert_eq!(preview["safe"]["signed"], json!([owner]));
        assert_eq!(preview["details"], json!(item.details));
        let (other_id, _) = d.queue.safe_queued().into_iter().find(|(_, tx)| tx.hash == other).unwrap();
        assert!(d.queue.get(other_id).unwrap().0.summary.contains("0/1 signed"));
    }

    #[tokio::test]
    async fn mismatched_service_hash_retires_an_existing_offer_and_cannot_requeue() {
        let d = test_daemon(Address::repeat_byte(1)).await;
        let safe = d.resolve_safe("test").unwrap().0;
        let tx = SafeTx::new(Address::repeat_byte(4), U256::ONE, Bytes::new(), safe_tx::CALL, U256::ZERO);
        let hash = tx.hash(10, safe);
        let mut waiting = Waiting {
            pending: PendingSafeTx { safe, chain_id: 10, tx, signatures: BTreeMap::new(), origin: "safe".into() },
            proposed: true, held: false, claimed: None,
        };
        offer(&d, hash, &waiting, None, None).await.unwrap();
        let old = d.queue.safe_queued().pop().unwrap();
        let id = old.0;
        let (claimed, _) = d.queue.claim(id, None).unwrap();
        waiting.claimed = Some(B256::ZERO);
        assert!(!waiting.check_hash(&d, Some(id)));
        d.queue.release(claimed, None, None);
        assert!(d.queue.claim(id, None).is_err());
        assert!(!waiting.check_hash(&d, None));
        assert!(d.queue.list().is_empty());
    }

    #[tokio::test]
    async fn one_missing_service_snapshot_does_not_remove_a_proposal() {
        let d = test_daemon(Address::repeat_byte(1)).await;
        let safe = d.resolve_safe("test").unwrap().0;
        let mut tx: super::super::api::MultisigTx = serde_json::from_str(include_str!("testdata/optimism-queued.json")).unwrap();
        tx.safe = safe;
        tx.safe_tx_hash = tx.safe_tx().hash(10, safe);
        let waiting = Waiting {
            pending: PendingSafeTx { safe, chain_id: 10, tx: tx.safe_tx(), signatures: BTreeMap::new(), origin: "safe".into() },
            proposed: true, held: false, claimed: None,
        };
        offer(&d, tx.safe_tx_hash, &waiting, None, None).await.unwrap();
        let id = d.queue.ids(Default::default())[0];
        d.safe_queue("test", vec![10]).await.unwrap();
        assert_eq!(d.queue.ids(Default::default()), [id]);
        sync(&d).await;
        assert!(d.queue.ids(Default::default()).is_empty());
        assert_eq!(d.queue.claim(id, None).unwrap_err().code, ControlError::NOT_QUEUED);
    }
}

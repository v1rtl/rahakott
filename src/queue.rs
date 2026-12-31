//! Requests waiting for approval. The RPC call that created an item stays open until the item is
//! approved, rejected or expires. If the caller goes away first, the item is dropped, except for
//! Frame Companion connect requests.

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use alloy::{
    dyn_abi::TypedData,
    primitives::{Address, Bytes, U256},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{broadcast, watch};
use tokio::time::Instant;

use crate::{
    assets::Token, batch::PreparedBatch, config::ChainConfig, daemon::ControlError, rpc::RpcError,
    safe::{message::PreparedSafeMessage, multisig::PreparedSafeTx}, tx::PreparedTx,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Transaction,
    Sign,
    TypedData,
    Access,
    AddChain,
    AddToken,
    Calls,
    Extension,
    /// A transaction a dapp sent from a Safe.
    SafeTx,
    /// A synced Safe proposal, including fully signed ones waiting for their nonce.
    SafeQueued,
}

/// What approving an item has to act on.
#[derive(Debug, Clone)]
pub enum Payload {
    Transaction(Box<PreparedTx>),
    Calls(Box<PreparedBatch>),
    SafeTx(Box<PreparedSafeTx>),
    SafeMessage(Box<PreparedSafeMessage>),
    Sign { address: Address, message: Bytes },
    TypedData { address: Address, data: Box<TypedData> },
    Access { address: Address, origin: String },
    AddChain { origin: String, chain_id: u64, chain: ChainConfig },
    Extension { id: String },
    AddToken { chain_id: u64, address: Address, token: Token },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    pub id: u64,
    /// Set only by the protected RPC path. A local Safe request can have the same origin label.
    #[serde(skip)]
    pub requires_grant: bool,
    /// A preview is only valid for this version of the approval payload.
    #[serde(default)]
    pub revision: u64,
    pub kind: Kind,
    pub origin: String,
    pub method: String,
    pub account: Option<Address>,
    pub chain_id: u64,
    /// The chain as shown, e.g. `ethereum`.
    #[serde(default)]
    pub chain: String,
    /// The account's primary ENS name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_name: Option<String>,
    pub created_at: u64,
    pub expires_at: u64,
    pub summary: String,
    /// `[label, value]` rows for display.
    pub details: Vec<(String, String)>,
    /// Kind-specific machine-readable data (decoded call, typed data, fee fields…).
    pub data: Value,
    pub history: Vec<String>,
}

impl Item {
    pub fn waiting_for(&self) -> Option<&str> {
        if self.kind == Kind::SafeQueued { self.data["waitingFor"].as_str() } else { None }
    }

    pub fn ensure_actionable(&self) -> Result<(), ControlError> {
        if let Some(nonce) = self.waiting_for() {
            return Err(ControlError::new(format!("request #{} is read only: waiting for Safe nonce {nonce}", self.id)));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QueueFilter {
    pub account: Option<Address>,
    pub chain_id: Option<u64>,
}

impl QueueFilter {
    pub fn is_empty(&self) -> bool {
        self.account.is_none() && self.chain_id.is_none()
    }

    pub fn matches(&self, item: &Item) -> bool {
        self.account.is_none_or(|account| item.account == Some(account))
            && self.chain_id.is_none_or(|chain| item.chain_id == chain)
    }
}

pub type Outcome = Result<Value, RpcError>;

struct Entry {
    item: Item,
    payload: Payload,
    dedupe: Option<String>,
    busy: bool,
    deadline: Option<Instant>,
    outcome: watch::Sender<Option<Outcome>>,
}

impl Entry {
    fn expired(&self) -> bool {
        !self.busy && self.deadline.is_some_and(|deadline| deadline <= Instant::now())
    }

    fn notify_expired(&self, events: &broadcast::Sender<QueueEvent>) {
        let _ = self.outcome.send(Some(Err(RpcError::rejected("Request expired"))));
        let _ = events.send(QueueEvent::Removed { id: self.item.id, reason: "expired".into() });
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum QueueEvent {
    Added { item: Item },
    Updated { item: Item },
    Removed { id: u64, reason: String },
}

pub struct Queue {
    entries: Mutex<BTreeMap<u64, Entry>>,
    next_id: AtomicU64,
    timeout: Duration,
    pub events: broadcast::Sender<QueueEvent>,
}

pub struct NewItem {
    pub kind: Kind,
    pub origin: String,
    pub method: String,
    pub account: Option<Address>,
    pub chain_id: u64,
    pub summary: String,
    pub details: Vec<(String, String)>,
    pub data: Value,
    pub payload: Payload,
    /// Requests with the same key share one item, like Frame's pending permission checks.
    pub dedupe: Option<String>,
}

impl Queue {
    pub fn new(timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            entries: Mutex::default(),
            next_id: AtomicU64::new(1),
            timeout,
            events: broadcast::channel(256).0,
        })
    }

    pub fn find_dedupe(self: &Arc<Self>, key: &str) -> Option<Waiter> {
        let entries = self.entries.lock().unwrap();
        let (id, entry) = entries.iter().find(|(_, e)| e.dedupe.as_deref() == Some(key))?;
        Some(Waiter { queue: self.clone(), id: *id, deadline: entry.deadline, rx: Some(entry.outcome.subscribe()) })
    }

    /// Adds an item, or joins a pending one with the same dedupe key.
    pub fn push(self: &Arc<Self>, new: NewItem, chain: String, account_name: Option<String>) -> Waiter {
        self.push_scoped(new, chain, account_name, false)
    }

    pub fn push_scoped(self: &Arc<Self>, new: NewItem, chain: String, account_name: Option<String>, requires_grant: bool) -> Waiter {
        self.prune_expired();
        if let Some(key) = &new.dedupe
            && let Some(waiter) = self.find_dedupe(key)
        {
            return waiter;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let now = now_secs();
        let item = Item {
            id,
            requires_grant,
            revision: 0,
            kind: new.kind,
            origin: new.origin,
            method: new.method,
            account: new.account,
            chain_id: new.chain_id,
            chain,
            account_name,
            created_at: now,
            // A Safe's queue has no caller to time out on; the sync removes what's done.
            expires_at: if new.kind == Kind::SafeQueued { u64::MAX } else { now + self.timeout.as_secs() },
            summary: new.summary,
            details: new.details,
            data: new.data,
            history: vec![],
        };
        let (tx, rx) = watch::channel(None);
        let deadline = (new.kind != Kind::SafeQueued).then(|| Instant::now() + self.timeout);
        let event = QueueEvent::Added { item: item.clone() };
        let mut entries = self.entries.lock().unwrap();
        entries.insert(
            id,
            Entry { item, payload: new.payload, dedupe: new.dedupe, busy: false, deadline, outcome: tx },
        );
        let _ = self.events.send(event);
        drop(entries);
        Waiter { queue: self.clone(), id, deadline, rx: Some(rx) }
    }

    pub fn list(&self) -> Vec<Item> {
        self.prune_expired();
        self.entries.lock().unwrap().values().map(|e| e.item.clone()).collect()
    }

    pub fn revoke(&self, account: Address, origin: &str) {
        self.invalidate(
            |item| item.requires_grant && item.account == Some(account) && item.origin == origin,
            RpcError::unauthorized("Account disconnected"),
            "disconnected",
        );
    }

    /// Unlike an ordinary rejection, invalidation must also prevent retries after a busy claim fails.
    pub fn invalidate(&self, matches: impl Fn(&Item) -> bool, error: RpcError, reason: &str) {
        self.entries.lock().unwrap().retain(|&id, entry| {
            if !matches(&entry.item) {
                return true;
            }
            let _ = entry.outcome.send(Some(Err(error.clone())));
            let _ = self.events.send(QueueEvent::Removed { id, reason: reason.into() });
            false
        });
    }

    pub fn get(&self, id: u64) -> Option<(Item, Payload)> {
        self.entries.lock().unwrap().get(&id).map(|e| (e.item.clone(), e.payload.clone()))
    }

    /// Only the entries owned by Safe sync, never a dapp waiting for approval.
    pub fn safe_queued(&self) -> Vec<(u64, Box<PreparedSafeTx>)> {
        self.entries.lock().unwrap().values().filter_map(|entry| match &entry.payload {
            Payload::SafeTx(tx) if entry.item.kind == Kind::SafeQueued => Some((entry.item.id, tx.clone())),
            _ => None,
        }).collect()
    }

    /// Publish a new snapshot without invalidating a selection, history or waiters.
    /// An approval may have claimed, changed or removed it while sync was doing I/O.
    pub fn refresh_safe(&self, id: u64, previous: &PreparedSafeTx, new: NewItem) {
        let mut entries = self.entries.lock().unwrap();
        let Some(entry) = entries.get_mut(&id) else { return };
        let (Payload::SafeTx(current), Payload::SafeTx(next)) = (&entry.payload, &new.payload) else { return };
        if entry.busy || entry.item.kind != Kind::SafeQueued || new.kind != Kind::SafeQueued
            || current.hash != previous.hash || current.hash != next.hash || current.signatures != previous.signatures
        {
            return;
        }
        if entry.item.data != new.data || entry.item.details != new.details || entry.item.origin != new.origin
            || entry.item.summary != new.summary
        {
            entry.item.revision += 1;
        }
        entry.item.origin = new.origin;
        entry.item.summary = new.summary;
        entry.item.details = new.details;
        entry.item.data = new.data;
        entry.payload = new.payload;
        let _ = self.events.send(QueueEvent::Updated { item: entry.item.clone() });
    }

    /// Claims an item for approval so two approvals can't run at once.
    pub fn claim(&self, id: u64, revision: Option<u64>) -> Result<(Item, Payload), ControlError> {
        let mut entries = self.entries.lock().unwrap();
        self.expire(&mut entries, id);
        let entry = entries.get_mut(&id).ok_or_else(|| ControlError::not_queued(id))?;
        entry.item.ensure_actionable()?;
        if revision.is_some_and(|r| r != entry.item.revision) {
            return Err(ControlError::new(format!("request #{id} changed; review it again")));
        }
        if entry.busy {
            return Err(ControlError::new(format!("request #{id} is already being approved")));
        }
        entry.busy = true;
        Ok((entry.item.clone(), entry.payload.clone()))
    }

    /// Releases a claim after a failed approval, recording why.
    pub fn release(&self, item: Item, note: Option<String>, payload: Option<Payload>) {
        let id = item.id;
        let mut entries = self.entries.lock().unwrap();
        if let Some(entry) = entries.get_mut(&id) {
            entry.busy = false;
            if entry.expired() {
                entry.notify_expired(&self.events);
                entries.remove(&id);
                return;
            }
            let replaced = payload.is_some();
            if let Some(payload) = payload {
                entry.item.revision += 1;
                // Keep any history recorded while the approval held the claim.
                entry.item.summary = item.summary;
                entry.item.details = item.details;
                entry.item.data = item.data;
                entry.payload = payload;
            }
            let notify = replaced || note.is_some();
            if let Some(note) = note {
                entry.item.history.push(note);
            }
            if notify {
                let _ = self.events.send(QueueEvent::Updated { item: entry.item.clone() });
            }
        }
    }

    pub fn note(&self, id: u64, note: String) {
        if let Some(entry) = self.entries.lock().unwrap().get_mut(&id) {
            entry.item.history.push(note);
        }
    }

    /// Answers everyone waiting on the item and removes it.
    pub fn resolve(&self, id: u64, outcome: Outcome, reason: &str) -> bool {
        let mut entries = self.entries.lock().unwrap();
        if outcome.is_err() && entries.get(&id).is_some_and(|e| e.busy) {
            return false;
        }
        let Some(entry) = entries.remove(&id) else { return false };
        let _ = entry.outcome.send(Some(outcome));
        let _ = self.events.send(QueueEvent::Removed { id, reason: reason.into() });
        true
    }

    pub fn highest_safe_nonce(&self, safe: Address, chain_id: u64) -> Option<U256> {
        self.prune_expired();
        self.entries.lock().unwrap().values().filter_map(|entry| match &entry.payload {
            Payload::SafeTx(p) if p.safe == safe && p.chain_id == chain_id => Some(p.tx.nonce),
            _ => None,
        }).max()
    }

    pub fn ids(&self, filter: QueueFilter) -> Vec<u64> {
        self.entries.lock().unwrap().values()
            .filter(|entry| filter.matches(&entry.item))
            .map(|entry| entry.item.id)
            .collect()
    }

    /// A claim owns the outcome until approval succeeds or releases the item.
    fn expire(&self, entries: &mut BTreeMap<u64, Entry>, id: u64) {
        if let Some(entry) = entries.get(&id) && entry.expired() {
            entry.notify_expired(&self.events);
            entries.remove(&id);
        }
    }

    fn prune_expired(&self) {
        self.entries.lock().unwrap().retain(|_, entry| {
            if entry.expired() {
                entry.notify_expired(&self.events);
                return false;
            }
            true
        });
    }

    fn abandon(&self, id: u64) {
        let mut entries = self.entries.lock().unwrap();
        if let Some(entry) = entries.get(&id)
            && entry.outcome.receiver_count() == 0
            && !entry.busy
            && !(outlives_caller(entry.item.kind) && entry.item.expires_at > now_secs())
        {
            entries.remove(&id);
            drop(entries);
            let _ = self.events.send(QueueEvent::Removed { id, reason: "caller disconnected".into() });
        }
    }
}

/// Held by the RPC call that's waiting on an item. Dropping it (caller gone, request cancelled)
/// removes the item unless someone else is still waiting on it.
pub struct Waiter {
    queue: Arc<Queue>,
    pub id: u64,
    deadline: Option<Instant>,
    rx: Option<watch::Receiver<Option<Outcome>>>,
}

impl Waiter {
    pub async fn wait(mut self) -> Outcome {
        // The receiver stays in `self` so that `Drop` sees it released if this future is cancelled.
        let rx = self.rx.as_mut().unwrap();
        let outcome = async {
            rx.wait_for(|o| o.is_some()).await.map(|o| o.clone().unwrap())
                .unwrap_or_else(|_| Err(RpcError::rejected("Request was dropped")))
        };
        tokio::pin!(outcome);
        if let Some(deadline) = self.deadline {
            match tokio::time::timeout_at(deadline, &mut outcome).await {
                Ok(result) => return result,
                Err(_) => self.queue.expire(&mut self.queue.entries.lock().unwrap(), self.id),
            }
        }
        outcome.await
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        drop(self.rx.take());
        self.queue.abandon(self.id);
    }
}

/// Firefox unloads the Frame Companion's background page when idle, closing its socket long
/// before anyone can approve it from the CLI. Its connect request stays queued until it expires;
/// the next connection joins it through the dedupe key. Transactions from a Safe's queue have no
/// caller at all.
fn outlives_caller(kind: Kind) -> bool {
    matches!(kind, Kind::Extension | Kind::SafeQueued)
}

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(kind: Kind, dedupe: &str) -> NewItem {
        NewItem {
            kind,
            origin: "example.com".into(),
            method: "connect".into(),
            account: None,
            chain_id: 1,
            summary: String::new(),
            details: vec![],
            data: Value::Null,
            payload: Payload::Extension { id: "x".into() },
            dedupe: Some(dedupe.into()),
        }
    }

    #[test]
    fn replacing_a_payload_invalidates_the_preview_even_without_a_history_note() {
        let queue = Queue::new(Duration::from_secs(60));
        let waiter = queue.push(item(Kind::Extension, "test"), String::new(), None);
        let mut events = queue.events.subscribe();
        let (original, payload) = queue.claim(waiter.id, Some(0)).unwrap();
        queue.release(original, None, Some(payload));
        let QueueEvent::Updated { item } = events.try_recv().unwrap() else { panic!("missing revision update") };
        assert_eq!(item.revision, 1);
        assert!(queue.claim(waiter.id, Some(0)).is_err());
        assert!(queue.claim(waiter.id, Some(1)).is_ok());
    }

    #[test]
    fn dropped_caller_removes_item() {
        let queue = Queue::new(Duration::from_secs(60));
        drop(queue.push(item(Kind::Access, "a"), String::new(), None));
        assert!(queue.list().is_empty());
    }

    #[tokio::test]
    async fn claimed_request_survives_timeout_until_approval_finishes() {
        for success in [true, false] {
            let queue = Queue::new(Duration::from_millis(20));
            let waiter = queue.push(item(Kind::Access, "a"), String::new(), None);
            let id = waiter.id;
            let (item, _) = queue.claim(id, None).unwrap();
            let mut result = tokio::spawn(waiter.wait());
            assert!(tokio::time::timeout(Duration::from_millis(40), &mut result).await.is_err());
            assert_eq!(queue.list().len(), 1);
            if success {
                assert!(queue.resolve(id, Ok(Value::Bool(true)), "approved"));
                assert_eq!(result.await.unwrap().unwrap(), Value::Bool(true));
            } else {
                queue.release(item, None, None);
                assert_eq!(result.await.unwrap().unwrap_err().message, "Request expired");
            }
            assert!(queue.list().is_empty());
        }
    }

    #[test]
    fn extension_request_outlives_caller_until_expiry() {
        let queue = Queue::new(Duration::from_secs(60));
        let first = queue.push(item(Kind::Extension, "ext"), String::new(), None);
        let id = first.id;
        drop(first);
        assert_eq!(queue.ids(QueueFilter::default()), vec![id]);
        assert_eq!(queue.push(item(Kind::Extension, "ext"), String::new(), None).id, id);

        let expired = Queue::new(Duration::ZERO);
        drop(expired.push(item(Kind::Extension, "ext"), String::new(), None));
        assert!(expired.list().is_empty());
    }
}

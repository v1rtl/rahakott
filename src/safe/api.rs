//! Safe's hosted services: the Transaction Service, which collects owners' signatures for
//! transactions and messages, and the Client Gateway's relay, which pays the gas of some
//! transactions on some chains.

use std::time::Duration;

use alloy::primitives::{Address, B256, Bytes, U256};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::http::{self, Gate};

pub const SAFE_API: &str = "https://api.safe.global/tx-service";

/// Safe's Client Gateway lists an owner's Safes on every chain in one request, where the
/// Transaction Service takes one per chain at about two a second. Its firewall turns away
/// clients that don't look like a browser.
pub const SAFE_GATEWAY: &str = "https://safe-client.safe.global";
pub const BROWSER_USER_AGENT: &str =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

// About two a second get through; at exactly that, some still come back 429.
pub static SAFE_GATE: Gate = Gate::with_monthly_quota(
    Duration::from_millis(600),
    "; set SAFE_API_KEY or safe_api_key and restart the daemon",
);
static KEYED_GATE: Gate = Gate::with_monthly_quota(Duration::from_millis(600), "");
pub static SAFE_GATEWAY_GATE: Gate = Gate::new(Duration::from_millis(200));

/// Safe Transaction Service slugs (`{SAFE_API}/<slug>`), from Safe's config service.
pub const SAFE_SERVICES: &[(u64, &str)] = &[
    (1, "eth"),
    (10, "oeth"),
    (50, "xdc"),
    (56, "bnb"),
    (100, "gno"),
    (130, "unichain"),
    (137, "pol"),
    (143, "monad"),
    (146, "sonic"),
    (196, "okb"),
    (204, "opbnb"),
    (324, "zksync"),
    (480, "wc"),
    (677, "bot"),
    (988, "stable"),
    (999, "hyper"),
    (1001, "kairos"),
    (1672, "pharos"),
    (1874, "wch-sepolia"),
    (1875, "wch"),
    (2818, "morph"),
    (3338, "peaq"),
    (4217, "tempo"),
    (4221, "bradbury"),
    (4326, "mega"),
    (4663, "robinhood"),
    (5000, "mantle"),
    (5003, "mnt-sep"),
    (5042, "arc"),
    (8217, "kaia"),
    (8453, "base"),
    (9745, "plasma"),
    (10143, "monad-testnet"),
    (10200, "chi"),
    (16661, "0g"),
    (20994, "fluent-testnet"),
    (25363, "fluent"),
    (33002, "zero"),
    (36900, "adi"),
    (42161, "arb1"),
    (42220, "celo"),
    (42431, "tempo-moderato"),
    (43111, "hemi"),
    (43114, "avax"),
    (46630, "robinhood-testnet"),
    (57073, "ink"),
    (59144, "linea"),
    (80069, "bep"),
    (80094, "berachain"),
    (84532, "basesep"),
    (102030, "ctc"),
    (534352, "scr"),
    (747474, "katana"),
    (936485, "zenith-testnet"),
    (5042002, "arc-testnet"),
    (11142220, "celo-sep"),
    (11155111, "sep"),
    (42424242, "genlayer"),
    (1313161554, "aurora"),
];

const API_TIMEOUT: Duration = Duration::from_secs(20);

/// The daemon's client for Safe's services.
pub struct Services {
    http: reqwest::Client,
    /// Sent as a bearer token; the Transaction Service lets keyless clients through more slowly.
    api_key: Option<String>,
    enabled: bool,
}

impl Services {
    pub fn new(api_key: Option<String>, enabled: bool) -> Self {
        let http = reqwest::Client::builder()
            .timeout(API_TIMEOUT)
            .user_agent(concat!("rahakott/", env!("CARGO_PKG_VERSION")))
            // A redirect to another host would take the request along.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client");
        Self { http, api_key, enabled }
    }

    /// The chain's Transaction Service, unless Safe runs none there or the services are off.
    pub fn tx_service(&self, chain_id: u64) -> Option<TxService<'_>> {
        let slug = SAFE_SERVICES.iter().find(|(id, _)| *id == chain_id)?.1;
        self.enabled.then(|| TxService { services: self, base: format!("{SAFE_API}/{slug}/api") })
    }

    pub fn relay(&self, chain_id: u64) -> Option<Relay<'_>> {
        self.enabled.then_some(Relay { services: self, chain_id })
    }

    pub fn background_tx_service(&self, chain_id: u64) -> Option<TxService<'_>> {
        self.api_key.as_ref()?;
        self.tx_service(chain_id)
    }

    fn gate(&self) -> &'static Gate {
        if self.api_key.is_some() { &KEYED_GATE } else { &SAFE_GATE }
    }

    fn with_key(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.api_key {
            Some(key) => request.bearer_auth(key),
            None => request,
        }
    }
}

pub struct TxService<'a> {
    services: &'a Services,
    base: String,
}

/// A transaction in a Safe's queue or history.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultisigTx {
    pub safe: Address,
    pub to: Address,
    #[serde(deserialize_with = "uint")]
    pub value: U256,
    #[serde(default)]
    pub data: Option<Bytes>,
    pub operation: u8,
    #[serde(deserialize_with = "uint")]
    pub safe_tx_gas: U256,
    #[serde(deserialize_with = "uint")]
    pub base_gas: U256,
    #[serde(deserialize_with = "uint")]
    pub gas_price: U256,
    // The service stores the zero address as null.
    #[serde(default, deserialize_with = "null_as_default")]
    pub gas_token: Address,
    #[serde(default, deserialize_with = "null_as_default")]
    pub refund_receiver: Address,
    #[serde(deserialize_with = "uint")]
    pub nonce: U256,
    pub safe_tx_hash: B256,
    #[serde(default)]
    pub proposer: Option<Address>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub confirmations: Vec<Confirmation>,
    #[serde(default)]
    pub is_executed: bool,
    #[serde(default)]
    pub transaction_hash: Option<B256>,
}

impl MultisigTx {
    pub fn safe_tx(&self) -> super::tx::SafeTx {
        super::tx::SafeTx {
            to: self.to,
            value: self.value,
            data: self.data.clone().unwrap_or_default(),
            operation: self.operation,
            safeTxGas: self.safe_tx_gas,
            baseGas: self.base_gas,
            gasPrice: self.gas_price,
            gasToken: self.gas_token,
            refundReceiver: self.refund_receiver,
            nonce: self.nonce,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Confirmation {
    pub owner: Address,
    #[serde(default)]
    pub signature: Option<Bytes>,
}

/// A proposer ("delegate" in the service's API).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Delegate {
    /// `None` when it's a proposer for every Safe of the delegator.
    #[serde(default)]
    pub safe: Option<Address>,
    pub delegate: Address,
    pub delegator: Address,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub expiry_date: Option<String>,
}

#[derive(Deserialize)]
struct Page<T> {
    results: Vec<T>,
    next: Option<String>,
}

/// Pages of a Safe's queue read before giving up; a queue this long is abandoned proposals.
const QUEUE_PAGES: usize = 5;

impl TxService<'_> {
    async fn get<T: DeserializeOwned>(&self, url: &str) -> Result<T, String> {
        let s = self.services;
        http::request(s.gate(), "Safe Transaction Service", || s.with_key(s.http.get(url))).await
    }

    async fn post(&self, url: &str, body: Value) -> Result<(), String> {
        self.send(reqwest::Method::POST, url, body).await
    }

    async fn send(&self, method: reqwest::Method, url: &str, body: Value) -> Result<(), String> {
        let s = self.services;
        let request = || s.with_key(s.http.request(method.clone(), url).json(&body));
        http::send(s.gate(), "Safe Transaction Service", request, true).await?;
        Ok(())
    }

    /// Proposers registered for `safe`, and for every Safe of `delegator`.
    pub async fn delegates(&self, safe: Option<Address>, delegator: Option<Address>) -> Result<Vec<Delegate>, String> {
        let mut query = vec!["limit=100".to_owned()];
        if let Some(safe) = safe {
            query.push(format!("safe={}", safe.to_checksum(None)));
        }
        if let Some(delegator) = delegator {
            query.push(format!("delegator={}", delegator.to_checksum(None)));
        }
        let mut url = Some(format!("{}/v2/delegates/?{}", self.base, query.join("&")));
        let mut delegates = vec![];
        for _ in 0..QUEUE_PAGES {
            let Some(page_url) = url.take() else { break };
            let page: Page<Delegate> = self.get(&page_url).await?;
            delegates.extend(page.results);
            url = page.next.filter(|next| next.starts_with(SAFE_API));
        }
        Ok(delegates)
    }

    /// Registers `delegate` as a proposer for `safe` (every Safe of `delegator` without one), with
    /// the delegator's signature of the service's `Delegate` message.
    pub async fn add_delegate(
        &self,
        safe: Option<Address>,
        delegate: Address,
        delegator: Address,
        signature: &Bytes,
        label: &str,
        expiry: Option<&str>,
    ) -> Result<(), String> {
        let body = json!({
            "safe": safe.map(|s| s.to_checksum(None)),
            "delegate": delegate.to_checksum(None),
            "delegator": delegator.to_checksum(None),
            "signature": signature,
            "label": label,
            "expiryDate": expiry,
        });
        self.post(&format!("{}/v2/delegates/", self.base), body).await
    }

    /// Removes a proposer, with the delegator's or the proposer's own signature.
    pub async fn remove_delegate(&self, safe: Option<Address>, delegate: Address, delegator: Address, signature: &Bytes) -> Result<(), String> {
        let url = format!("{}/v2/delegates/{}/", self.base, delegate.to_checksum(None));
        let body = json!({
            "safe": safe.map(|s| s.to_checksum(None)),
            "delegator": delegator.to_checksum(None),
            "signature": signature,
        });
        self.send(reqwest::Method::DELETE, &url, body).await
    }

    /// Unexecuted transactions from `nonce` up, lowest nonce first.
    pub async fn queued(&self, safe: Address, nonce: U256) -> Result<Vec<MultisigTx>, String> {
        let mut url = Some(format!(
            "{}/v2/safes/{}/multisig-transactions/?executed=false&nonce__gte={nonce}&ordering=nonce&limit=100",
            self.base,
            safe.to_checksum(None)
        ));
        let mut txs = vec![];
        for _ in 0..QUEUE_PAGES {
            let Some(page_url) = url.take() else { break };
            let page: Page<MultisigTx> = self.get(&page_url).await?;
            txs.extend(page.results);
            url = page.next;
            if url.as_ref().is_some_and(|next| !next.starts_with(&self.base)) {
                return Err("unexpected next page in Safe transaction queue".into());
            }
        }
        if url.is_some() {
            return Err("Safe transaction queue exceeds the page limit".into());
        }
        Ok(txs)
    }

    pub async fn transaction(&self, safe_tx_hash: B256) -> Result<MultisigTx, String> {
        self.get(&format!("{}/v2/multisig-transactions/{safe_tx_hash}/", self.base)).await
    }

    /// Proposes a transaction with its first owner signature.
    pub async fn propose(
        &self,
        safe: Address,
        tx: &super::tx::SafeTx,
        safe_tx_hash: B256,
        sender: Address,
        signature: &Bytes,
        origin: &str,
    ) -> Result<(), String> {
        let body = json!({
            "to": tx.to.to_checksum(None),
            "value": tx.value.to_string(),
            "data": (!tx.data.is_empty()).then(|| tx.data.clone()),
            "operation": tx.operation,
            "safeTxGas": tx.safeTxGas.to_string(),
            "baseGas": tx.baseGas.to_string(),
            "gasPrice": tx.gasPrice.to_string(),
            "gasToken": tx.gasToken.to_checksum(None),
            "refundReceiver": tx.refundReceiver.to_checksum(None),
            "nonce": tx.nonce.to_string(),
            "contractTransactionHash": safe_tx_hash,
            "sender": sender.to_checksum(None),
            "signature": signature,
            "origin": origin,
        });
        self.post(&format!("{}/v2/safes/{}/multisig-transactions/", self.base, safe.to_checksum(None)), body).await
    }

    /// Proposes a message (text, or EIP-712 typed data) with its first owner signature.
    pub async fn propose_message(&self, safe: Address, message: &Value, signature: &Bytes) -> Result<(), String> {
        let url = format!("{}/v1/safes/{}/messages/", self.base, safe.to_checksum(None));
        self.post(&url, json!({ "message": message, "safeAppId": null, "signature": signature })).await
    }

    /// Adds an owner's signature to a proposed message.
    pub async fn confirm_message(&self, message_hash: B256, signature: &Bytes) -> Result<(), String> {
        let url = format!("{}/v1/messages/{message_hash}/signatures/", self.base);
        self.post(&url, json!({ "signature": signature })).await
    }

    pub async fn message<T: DeserializeOwned>(&self, message_hash: B256) -> Result<T, String> {
        self.get(&format!("{}/v1/messages/{message_hash}/", self.base)).await
    }

    /// Adds an owner's signature to a proposed transaction.
    pub async fn confirm(&self, safe_tx_hash: B256, signature: &Bytes) -> Result<(), String> {
        let url = format!("{}/v1/multisig-transactions/{safe_tx_hash}/confirmations/", self.base);
        self.post(&url, json!({ "signature": signature })).await
    }
}

/// The relay of Safe's Client Gateway on one chain.
pub struct Relay<'a> {
    services: &'a Services,
    chain_id: u64,
}

/// Who pays for relayed transactions on a chain, from its Client Gateway config.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Relayer {
    #[serde(default)]
    pub gas_payment_options: Vec<String>,
    #[serde(default)]
    pub safe_creation_sponsored: bool,
}

impl Relayer {
    /// Whether ordinary Safe transactions are relayed for free (up to a limit).
    pub fn free(&self) -> bool {
        self.gas_payment_options.iter().any(|o| o == "FREE_DAILY_LIMIT" || o == "NO_FEE_CAMPAIGN")
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RelaysRemaining {
    pub remaining: u64,
    pub limit: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct RelayTask {
    #[serde(rename = "taskId")]
    task_id: String,
}

#[derive(Debug, Clone, Deserialize)]
struct RelayTaskStatus {
    status: u64,
    #[serde(default)]
    receipt: Option<RelayReceipt>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayReceipt {
    transaction_hash: B256,
}

/// Where a relayed transaction is, by the Client Gateway's status codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayState {
    /// Queued (100) or submitted (110).
    Pending,
    Included(B256),
    Rejected,
    Reverted(Option<B256>),
}

impl Relay<'_> {
    fn url(&self, path: &str) -> String {
        format!("{SAFE_GATEWAY}/v1/chains/{}{path}", self.chain_id)
    }

    fn get(&self, url: String) -> impl Fn() -> reqwest::RequestBuilder + '_ {
        move || self.services.http.get(&url).header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
    }

    /// The chain's relayer, or `None` where Safe relays nothing.
    pub async fn relayer(&self) -> Result<Option<Relayer>, String> {
        #[derive(Deserialize)]
        struct Chain {
            #[serde(default)]
            relayer: Option<Relayer>,
        }
        let chain: Chain = http::request(&SAFE_GATEWAY_GATE, "Safe Client Gateway", self.get(self.url(""))).await?;
        Ok(chain.relayer)
    }

    /// Free relays left for a Safe, or for an owner of Safes being created.
    pub async fn remaining(&self, address: Address) -> Result<RelaysRemaining, String> {
        let url = self.url(&format!("/relay/{}", address.to_checksum(None)));
        http::request(&SAFE_GATEWAY_GATE, "Safe relay", self.get(url)).await
    }

    /// Submits a call (a Safe's `execTransaction` or a factory's `createProxyWithNonce`) and
    /// returns the relay task.
    pub async fn relay(&self, to: Address, data: &Bytes, version: &str, safe_tx_hash: Option<B256>) -> Result<String, String> {
        let mut body = json!({ "to": to.to_checksum(None), "data": data, "version": version });
        if let Some(hash) = safe_tx_hash {
            body["safeTxHash"] = json!(hash);
        }
        let url = self.url("/relay");
        let request = || {
            self.services.http.post(&url).header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT).json(&body)
        };
        let text = http::send(&SAFE_GATEWAY_GATE, "Safe relay", request, true).await?;
        let task: RelayTask = serde_json::from_str(&text).map_err(|e| format!("Safe relay: unexpected response ({e})"))?;
        Ok(task.task_id)
    }

    pub async fn status(&self, task_id: &str) -> Result<RelayState, String> {
        let url = self.url(&format!("/relay/status/{task_id}"));
        let status: RelayTaskStatus = http::request(&SAFE_GATEWAY_GATE, "Safe relay", self.get(url)).await?;
        let hash = status.receipt.map(|r| r.transaction_hash);
        Ok(match (status.status, hash) {
            (200, Some(hash)) => RelayState::Included(hash),
            (400, _) => RelayState::Rejected,
            (500, hash) => RelayState::Reverted(hash),
            _ => RelayState::Pending,
        })
    }

    /// Polls a relay task until it's on-chain or failed, for up to three minutes, as Safe{Wallet}
    /// does.
    pub async fn wait(&self, task_id: &str) -> Result<B256, String> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
        loop {
            match self.status(task_id).await {
                Ok(RelayState::Included(hash)) => return Ok(hash),
                Ok(RelayState::Rejected) => return Err(format!("the relay rejected task {task_id}")),
                Ok(RelayState::Reverted(Some(hash))) => return Err(format!("the relayed transaction {hash} reverted")),
                Ok(RelayState::Reverted(None)) => return Err(format!("relay task {task_id} reverted")),
                Ok(RelayState::Pending) => {}
                Err(err) => tracing::debug!(%err, task_id, "relay status"),
            }
            if tokio::time::Instant::now() > deadline {
                return Err(format!("relay task {task_id} wasn't included within three minutes"));
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}

/// An unsigned integer the services send as a JSON number or a decimal string.
fn uint<'de, D: Deserializer<'de>>(de: D) -> Result<U256, D::Error> {
    match Value::deserialize(de)? {
        Value::Number(n) => n.as_u64().map(U256::from).ok_or_else(|| serde::de::Error::custom("not an unsigned integer")),
        Value::String(s) => s.parse().map_err(serde::de::Error::custom),
        Value::Null => Ok(U256::ZERO),
        other => Err(serde::de::Error::custom(format!("expected an integer, got {other}"))),
    }
}

fn null_as_default<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(de: D) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(de)?.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyless_queue_reads_are_on_demand_only() {
        let anonymous = Services::new(None, true);
        assert!(anonymous.tx_service(42161).is_some());
        assert!(anonymous.background_tx_service(42161).is_none());
        assert!(Services::new(Some("key".into()), true).background_tx_service(42161).is_some());
    }

    #[test]
    fn reads_a_queued_transaction() {
        let tx: MultisigTx = serde_json::from_value(json!({
            "safe": "0x5555555555555555555555555555555555555555",
            "to": "0x6B175474E89094C44Da98b954EedeAC495271d0F",
            "value": "1000000000000000000",
            "data": null,
            "operation": 0,
            "gasToken": "0x0000000000000000000000000000000000000000",
            "safeTxGas": 0,
            "baseGas": "0",
            "gasPrice": "0",
            "refundReceiver": "0x0000000000000000000000000000000000000000",
            "nonce": "116",
            "safeTxHash": "0x4444444444444444444444444444444444444444444444444444444444444444",
            "confirmations": null,
            "isExecuted": false,
            "transactionHash": null,
        }))
        .unwrap();
        assert_eq!(tx.value, U256::from(10u64.pow(18)));
        assert_eq!(tx.nonce, U256::from(116));
        assert!(tx.confirmations.is_empty() && tx.data.is_none());
    }

    #[test]
    fn reads_a_null_gas_token_and_refund_receiver() {
        let tx: MultisigTx = serde_json::from_value(json!({
            "safe": "0x6666666666666666666666666666666666666666",
            "to": "0x9641d764fc13c8B624c04430C7356C1C7C8102e2",
            "value": "0",
            "data": "0x",
            "operation": 1,
            "gasToken": null,
            "safeTxGas": "0",
            "baseGas": "0",
            "gasPrice": "0",
            "refundReceiver": null,
            "nonce": "0",
            "safeTxHash": "0x2222222222222222222222222222222222222222222222222222222222222222",
            "confirmations": [],
        }))
        .unwrap();
        assert_eq!((tx.gas_token, tx.refund_receiver), (Address::ZERO, Address::ZERO));
    }
}

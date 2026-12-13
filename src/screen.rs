//! `rahakott screen`: has an address been used on-chain? Plain RPC reads on every configured
//! chain: the nonce (transactions and EIP-7702 authorizations), the code (delegations), the native
//! balance, and the permit nonces of a few tokens (permits someone else submitted). When those
//! don't already show use, Safe's APIs are asked for off-chain signatures (confirmations,
//! proposals, messages and delegate registrations), and CoW, UniswapX and Across for orders,
//! deposits and fills.
//!
//! A chain only counts as clean when every read answered, so a failing RPC or API can make the
//! verdict inconclusive but never fresh.

use std::{
    collections::HashMap,
    fmt::Display,
    future::IntoFuture,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use alloy::{
    primitives::{Address, Bytes, U256, address},
    providers::{DynProvider, Provider},
    sol,
};
use futures::future::join_all;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    config::NO_NATIVE_BALANCE,
    daemon::Daemon,
    http::{self, Gate},
    safe::api::{BROWSER_USER_AGENT, SAFE_API, SAFE_GATE, SAFE_GATEWAY, SAFE_GATEWAY_GATE, SAFE_SERVICES},
};

sol! {
    #[sol(rpc)]
    interface IPermit {
        function nonces(address owner) external view returns (uint256);
    }
}

const SCREEN_TIMEOUT: Duration = Duration::from_secs(10);

/// Tokens whose `nonces(owner)` answers (EIP-2612, or DAI's own permit), checked besides the
/// tracked tokens: (chain id, symbol, address).
const PERMIT_TOKENS: &[(u64, &str, Address)] = &[
    (1, "USDC", address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")),
    (1, "DAI", address!("0x6B175474E89094C44Da98b954EedeAC495271d0F")),
    (10, "USDC", address!("0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85")),
    (10, "DAI", address!("0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1")),
    (100, "USDC.e", address!("0x2a22f9c3b484c3629090FeED35F17Ff8F88f76F0")),
    (100, "USDC", address!("0xDDAfbb505ad214D7b80b1f830fcCc89B60fb7A83")),
    (100, "sDAI", address!("0xaf204776c7245bF4147c2612BF6e5972Ee483701")),
    (130, "USDC", address!("0x078D782b760474a361dDA0AF3839290b0EF57AD6")),
    (137, "USDC", address!("0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359")),
    (137, "USDC.e", address!("0x2791Bca1f2de4661ED88A30C99A7a9449Aa84174")),
    (324, "USDC", address!("0x1d17CBcF0D6D143135aE902365D2E5e2A16538D4")),
    (8453, "USDC", address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")),
    (42161, "USDC", address!("0xaf88d065e77c8cC2239327C5EDb3A432268e5831")),
    (42161, "DAI", address!("0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1")),
    (43114, "USDC", address!("0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E")),
    (59144, "USDC", address!("0x176211869cA2b568f2A7D4EE941E073a821EE1ff")),
    (534352, "USDC", address!("0x06eFdBFf2a14a7c8E15944D1F4A48F9F95F663A4")),
    (84532, "USDC", address!("0x036CbD53842c5426634e7929541eC2318f3dCF7e")),
    (421614, "USDC", address!("0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d")),
    (11155111, "USDC", address!("0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238")),
    (11155420, "USDC", address!("0x5fd84259d66Cd46123540766Be93DFE6D43130D7")),
];

/// Safe Transaction Service requests a screen spends looking for a signature among the Safes the
/// address owns, across all chains, before calling the scan incomplete. Some addresses (0x…dEaD)
/// own many Safes and can't have signed for any.
const SAFE_SCAN_REQUESTS: usize = 20;
const SAFE_PAGE_SIZE: usize = 100;

/// CoW orderbook networks (`https://api.cow.fi/<network>`).
const COW_NETWORKS: &[(u64, &str)] = &[
    (1, "mainnet"),
    (56, "bnb"),
    (100, "xdai"),
    (137, "polygon"),
    (8453, "base"),
    (42161, "arbitrum_one"),
    (43114, "avalanche"),
    (9745, "plasma"),
    (57073, "ink"),
    (59144, "linea"),
    (11155111, "sepolia"),
];

static COW_GATE: Gate = Gate::new(Duration::from_millis(150));
static UNISWAPX_GATE: Gate = Gate::new(Duration::from_millis(200));
static ACROSS_GATE: Gate = Gate::new(Duration::from_millis(200));

/// What one chain says about the address, strongest evidence first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Outcome {
    /// Code that isn't an EIP-7702 delegation: the address is a contract.
    Contract,
    /// The key sent transactions or signed a 7702 authorization. `nonce` is missing when only the
    /// delegation answered.
    Signed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nonce: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delegate: Option<Address>,
    },
    /// Nonce 0, but permits signed by the key were submitted for these tokens.
    Permit { tokens: Vec<String> },
    Unreachable { error: String },
    /// Holds native currency without having signed anything.
    Received { balance: U256, symbol: String },
    Clean,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainResult {
    pub chain_id: u64,
    pub name: String,
    /// Answered by the chain's built-in public RPC rather than a configured one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub public_rpc: bool,
    pub outcome: Outcome,
    /// What the Safe Transaction Service knows. Missing where it doesn't serve the chain, or when
    /// the RPC reads already decided the verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe: Option<SafeOutcome>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum SafeOutcome {
    /// Signed for a Safe; `safe` is missing for a delegate registered for every Safe.
    Signed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        safe: Option<Address>,
        signature: SafeSignature,
    },
    /// Owns Safes without a signature found. `incomplete` when the scan ran out of
    /// `SAFE_SCAN_REQUESTS`, so a signature could be in the rest.
    Owner {
        safes: Vec<Address>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        incomplete: bool,
    },
    Clean,
    Unreachable { error: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SafeSignature {
    Confirmation,
    Proposal,
    Message,
    Delegate,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Relayer {
    Cow,
    UniswapX,
    Across,
}

impl Display for Relayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Cow => "CoW",
            Self::UniswapX => "UniswapX",
            Self::Across => "Across",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayerResult {
    pub relayer: Relayer,
    pub outcome: RelayerOutcome,
}

/// What a relayer's API knows about the address. `reference` is the order uid or hash, or the
/// deposit or fill transaction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum RelayerOutcome {
    /// Signed an order.
    Signed { chain_id: u64, reference: String },
    /// Named as the depositor of a bridge deposit. The SpokePool lets the caller name anyone (people
    /// deposit "from" 0x…dEaD), so this links the address without proving it signed.
    Deposited { chain_id: u64, reference: String },
    /// Got a bridge fill without signing anything.
    Received { chain_id: u64, reference: String },
    Clean,
    Unreachable { error: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "camelCase")]
pub enum Verdict {
    Fresh { checked: usize },
    /// Some chains weren't fully checked and none of the others showed use.
    Inconclusive { unchecked: Vec<String> },
    /// Holds funds or owns Safes but hasn't signed; any `unchecked` chain could still hide a
    /// signature.
    Traced { unchecked: Vec<String> },
    Used,
    Contract,
}

impl Verdict {
    /// 0 fresh, 2 used or traced, 3 inconclusive, 4 not an EOA (1 is left to errors).
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Fresh { .. } => 0,
            Self::Used | Self::Traced { .. } => 2,
            Self::Inconclusive { .. } => 3,
            Self::Contract => 4,
        }
    }

    /// Orders verdicts so that screening several addresses exits with the worst one.
    pub fn severity(&self) -> u8 {
        match self {
            Self::Fresh { .. } => 0,
            Self::Inconclusive { .. } => 1,
            Self::Contract => 2,
            Self::Traced { .. } => 3,
            Self::Used => 4,
        }
    }
}

/// What a screen is doing, for a progress bar.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "camelCase")]
pub enum Progress {
    /// More tasks to wait for.
    Planned { tasks: usize },
    Started { task: String },
    Finished { task: String },
}

/// Where a screen reports its progress; the default tells nobody.
#[derive(Clone, Default)]
pub struct Reporter(Option<tokio::sync::mpsc::UnboundedSender<Progress>>);

impl Reporter {
    pub fn new(sender: tokio::sync::mpsc::UnboundedSender<Progress>) -> Self {
        Self(Some(sender))
    }

    fn send(&self, progress: Progress) {
        if let Some(sender) = &self.0 {
            let _ = sender.send(progress);
        }
    }

    fn planned(&self, tasks: usize) {
        self.send(Progress::Planned { tasks });
    }

    /// Runs `work` as `task`.
    async fn step<F: Future>(&self, task: String, work: F) -> F::Output {
        self.send(Progress::Started { task: task.clone() });
        let output = work.await;
        self.send(Progress::Finished { task });
        output
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub address: Address,
    #[serde(flatten)]
    pub verdict: Verdict,
    pub chains: Vec<ChainResult>,
    /// Missing when the chains already decided the verdict.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relayers: Vec<RelayerResult>,
}

pub fn verdict(results: &[ChainResult], relayers: &[RelayerResult]) -> Verdict {
    let any = |f: fn(&ChainResult) -> bool| results.iter().any(f);
    let any_relayer = |f: fn(&RelayerOutcome) -> bool| relayers.iter().any(|r| f(&r.outcome));
    if any(|r| matches!(r.outcome, Outcome::Contract)) {
        return Verdict::Contract;
    }
    if any(|r| {
        matches!(r.outcome, Outcome::Signed { .. } | Outcome::Permit { .. })
            || matches!(r.safe, Some(SafeOutcome::Signed { .. }))
    }) || any_relayer(|o| matches!(o, RelayerOutcome::Signed { .. }))
    {
        return Verdict::Used;
    }
    let unchecked: Vec<String> = results
        .iter()
        .filter(|r| {
            matches!(r.outcome, Outcome::Unreachable { .. })
                || matches!(r.safe, Some(SafeOutcome::Unreachable { .. } | SafeOutcome::Owner { incomplete: true, .. }))
        })
        .map(|r| r.name.clone())
        .chain(
            relayers
                .iter()
                .filter(|r| matches!(r.outcome, RelayerOutcome::Unreachable { .. }))
                .map(|r| r.relayer.to_string()),
        )
        .collect();
    if any(|r| matches!(r.outcome, Outcome::Received { .. }) || matches!(r.safe, Some(SafeOutcome::Owner { .. })))
        || any_relayer(|o| matches!(o, RelayerOutcome::Deposited { .. } | RelayerOutcome::Received { .. }))
    {
        return Verdict::Traced { unchecked };
    }
    if !unchecked.is_empty() || results.is_empty() {
        return Verdict::Inconclusive { unchecked };
    }
    Verdict::Fresh { checked: results.len() }
}

/// The delegate of EIP-7702 delegation code (`0xef0100 ++ address`).
pub fn delegation(code: &[u8]) -> Option<Address> {
    match code {
        [0xef, 0x01, 0x00, delegate @ ..] if delegate.len() == 20 => Some(Address::from_slice(delegate)),
        _ => None,
    }
}

/// Screens `account` on every configured chain. Chains dapps added aren't asked: their RPCs are
/// the dapp's choice, both for who learns the address and for whether the answer can be trusted.
pub async fn screen(d: &Daemon, account: Address, report: &Reporter) -> Report {
    let tracked = d.state.lock().unwrap().tokens.clone();
    let chains: Vec<_> = d
        .config
        .chains()
        .map(|(id, c)| (id, c.name.clone(), c.symbol.clone(), d.config.uses_public_rpc(id)))
        .collect();
    report.planned(chains.len());
    let mut results = join_all(chains.into_iter().map(|(chain_id, name, symbol, public_rpc)| {
        let mut tokens: Vec<(String, Address)> = PERMIT_TOKENS
            .iter()
            .filter(|(id, ..)| *id == chain_id)
            .map(|(_, symbol, address)| (symbol.to_string(), *address))
            .collect();
        for (address, token) in tracked.get(&chain_id).into_iter().flatten() {
            if !tokens.iter().any(|(_, known)| known == address) {
                tokens.push((token.symbol.clone(), *address));
            }
        }
        async move {
            let outcome = report.step(name.clone(), async {
                match d.provider(chain_id) {
                    Ok(provider) => check(&provider, account, symbol, &tokens, chain_id).await,
                    Err(err) => Outcome::Unreachable { error: err.message },
                }
            });
            ChainResult { chain_id, name, public_rpc, outcome: outcome.await, safe: None }
        }
    }))
    .await;
    // Off-chain signatures can only change a verdict the chains haven't already decided.
    let mut relayers = vec![];
    if !matches!(verdict(&results, &[]), Verdict::Used | Verdict::Contract) {
        let safe_chains = results.iter().filter(|r| SAFE_SERVICES.iter().any(|(id, _)| *id == r.chain_id)).count();
        // The gateway, each chain's Safe Transaction Service, and the three relayers.
        report.planned(1 + safe_chains + 3);
        let http = reqwest::Client::builder()
            .timeout(SCREEN_TIMEOUT)
            .user_agent(concat!("rahakott/", env!("CARGO_PKG_VERSION")))
            // A redirect to another host would take the address along.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client");
        let budget = AtomicUsize::new(SAFE_SCAN_REQUESTS);
        let safes = async {
            // Without the gateway, each chain's Transaction Service is asked who owns what.
            let owned = report
                .step("Safe Client Gateway".into(), gateway_safes(&http, account))
                .await
                .inspect_err(|err| tracing::debug!(%err, "asking each Safe Transaction Service instead"))
                .ok();
            join_all(results.iter().map(|r| {
                let service = SAFE_SERVICES.iter().find(|(id, _)| *id == r.chain_id).map(|(_, slug)| *slug);
                let owned = owned.as_ref().and_then(|owned| owned.get(&r.chain_id)).cloned();
                let (http, budget) = (&http, &budget);
                async move {
                    let base = format!("{SAFE_API}/{}/api", service?);
                    let check = safe_check(http, &base, account, owned, budget);
                    let outcome = report.step(format!("Safe on {}", r.name), check).await;
                    Some(outcome.unwrap_or_else(|error| SafeOutcome::Unreachable { error }))
                }
            }))
            .await
        };
        let chain_ids: Vec<u64> = results.iter().map(|r| r.chain_id).collect();
        let (safes, cow, uniswapx, across) = tokio::join!(
            safes,
            report.step("CoW".into(), cow_check(&http, account, &chain_ids)),
            report.step("UniswapX".into(), uniswapx_check(&http, account)),
            report.step("Across".into(), across_check(&http, account)),
        );
        for (result, safe) in results.iter_mut().zip(safes) {
            result.safe = safe;
        }
        let outcome = |r: Result<RelayerOutcome, String>| r.unwrap_or_else(|error| RelayerOutcome::Unreachable { error });
        relayers = vec![
            RelayerResult { relayer: Relayer::Cow, outcome: outcome(cow) },
            RelayerResult { relayer: Relayer::UniswapX, outcome: outcome(uniswapx) },
            RelayerResult { relayer: Relayer::Across, outcome: outcome(across) },
        ];
    }
    Report { address: account, verdict: verdict(&results, &relayers), chains: results, relayers }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CowOrder {
    uid: String,
    signing_scheme: String,
}

/// The orderbook's page limit.
const COW_PAGE_SIZE: usize = 1000;
/// Pages read per network before giving up on finding a signed order among presigned ones.
const COW_PAGES: usize = 5;

/// Orders the account signed on the CoW orderbooks of the configured chains. Presigned orders
/// don't count: anyone can post one for any owner (0x…dEaD has dozens), and it only becomes valid
/// once the owner sends `setPreSignature`, which the nonce already shows.
async fn cow_check(http: &reqwest::Client, account: Address, chain_ids: &[u64]) -> Result<RelayerOutcome, String> {
    let mut error = None;
    'networks: for (chain_id, network) in COW_NETWORKS.iter().filter(|(id, _)| chain_ids.contains(id)) {
        for page in 0..COW_PAGES {
            let offset = page * COW_PAGE_SIZE;
            let url = format!(
                "https://api.cow.fi/{network}/api/v1/account/{account}/orders?limit={COW_PAGE_SIZE}&offset={offset}"
            );
            let orders = match http::get::<Vec<CowOrder>>(http, &COW_GATE, "CoW API", &url).await {
                Ok(orders) => orders,
                // An order on another network still settles it.
                Err(err) => {
                    error = error.or(Some(err));
                    continue 'networks;
                }
            };
            let full = orders.len() == COW_PAGE_SIZE;
            if let Some(order) = orders.into_iter().find(|o| o.signing_scheme != "presign") {
                return Ok(RelayerOutcome::Signed { chain_id: *chain_id, reference: order.uid });
            }
            if !full {
                continue 'networks;
            }
        }
        error = error.or(Some(format!("CoW API: more than {} presigned orders on {network}", COW_PAGES * COW_PAGE_SIZE)));
    }
    error.map_or(Ok(RelayerOutcome::Clean), Err)
}

#[derive(Deserialize)]
struct UniswapXOrders {
    orders: Vec<UniswapXOrder>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UniswapXOrder {
    chain_id: u64,
    order_hash: String,
}

/// UniswapX orders signed by the account, on every chain: the API refuses `swapper` with
/// `chainId`, and without it answers for all of them.
async fn uniswapx_check(http: &reqwest::Client, account: Address) -> Result<RelayerOutcome, String> {
    let url = format!("https://api.uniswap.org/v2/orders?swapper={account}&limit=1");
    let page: UniswapXOrders = http::get(http, &UNISWAPX_GATE, "UniswapX API", &url).await?;
    Ok(match page.orders.into_iter().next() {
        Some(order) => RelayerOutcome::Signed { chain_id: order.chain_id, reference: order.order_hash },
        None => RelayerOutcome::Clean,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcrossDeposit {
    origin_chain_id: u64,
    destination_chain_id: u64,
    deposit_tx_hash: Option<String>,
    fill_tx: Option<String>,
}

/// Across deposits by the account, then fills to it, on every chain. Asks the indexer directly:
/// `app.across.to/api/deposits` proxies it behind Cloudflare, which rate-limits bursts with 1015s.
async fn across_check(http: &reqwest::Client, account: Address) -> Result<RelayerOutcome, String> {
    let url = format!("https://indexer.api.across.to/deposits?depositor={account}&limit=1");
    let deposits: Vec<AcrossDeposit> = http::get(http, &ACROSS_GATE, "Across API", &url).await?;
    if let Some(d) = deposits.into_iter().next() {
        return Ok(RelayerOutcome::Deposited {
            chain_id: d.origin_chain_id,
            reference: d.deposit_tx_hash.unwrap_or_default(),
        });
    }
    let url = format!("https://indexer.api.across.to/deposits?recipient={account}&limit=1");
    let fills: Vec<AcrossDeposit> = http::get(http, &ACROSS_GATE, "Across API", &url).await?;
    Ok(match fills.into_iter().next() {
        Some(d) => RelayerOutcome::Received { chain_id: d.destination_chain_id, reference: d.fill_tx.unwrap_or_default() },
        None => RelayerOutcome::Clean,
    })
}

#[derive(Deserialize)]
struct Page<T> {
    results: Vec<T>,
    next: Option<String>,
}

#[derive(Deserialize)]
struct OwnedSafe {
    address: Address,
}

#[derive(Deserialize)]
struct Delegation {
    safe: Option<Address>,
}

/// A Safe transaction or message: who proposed it and who confirmed it.
#[derive(Deserialize)]
struct SafeItem {
    #[serde(default, alias = "proposedBy")]
    proposer: Option<Address>,
    #[serde(default)]
    confirmations: Option<Vec<SafeConfirmation>>,
}

#[derive(Deserialize)]
struct SafeConfirmation {
    owner: Address,
}

impl SafeItem {
    fn signed_by(&self, account: Address, message: bool) -> Option<SafeSignature> {
        let confirmed = self.confirmations.iter().flatten().any(|c| c.owner == account);
        match () {
            _ if message && (confirmed || self.proposer == Some(account)) => Some(SafeSignature::Message),
            _ if confirmed => Some(SafeSignature::Confirmation),
            _ if self.proposer == Some(account) => Some(SafeSignature::Proposal),
            _ => None,
        }
    }
}

async fn safe_get<T: DeserializeOwned>(http: &reqwest::Client, url: &str) -> Result<T, String> {
    http::get(http, &SAFE_GATE, "Safe API", url).await
}

/// Follows a page's `next` link, as long as it stays on the Safe API.
fn next_page(next: Option<String>) -> Option<String> {
    next.filter(|url| url.starts_with(SAFE_API))
}

/// The Safes `account` owns on every chain the Client Gateway serves, by chain id.
async fn gateway_safes(http: &reqwest::Client, account: Address) -> Result<HashMap<u64, Vec<Address>>, String> {
    let url = format!("{SAFE_GATEWAY}/v2/owners/{account}/safes");
    let request = || http.get(&url).header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT);
    let safes: HashMap<String, Vec<Address>> = http::request(&SAFE_GATEWAY_GATE, "Safe Client Gateway", request).await?;
    Ok(safes.into_iter().filter_map(|(chain_id, safes)| Some((chain_id.parse().ok()?, safes))).collect())
}

/// Safes the account owns (`owned`, when the Client Gateway already said), then its delegate
/// registrations and the Safes' transactions and messages. Only owners can register delegates, so
/// they're only asked about for owners. Every request after the ownership lookup comes out of
/// `budget`, shared by all chains.
async fn safe_check(
    http: &reqwest::Client,
    base: &str,
    account: Address,
    owned: Option<Vec<Address>>,
    budget: &AtomicUsize,
) -> Result<SafeOutcome, String> {
    // The service only takes checksummed addresses.
    let owner = account.to_checksum(None);
    let safes = match owned {
        Some(safes) => safes,
        None => {
            let mut safes = vec![];
            let mut url = Some(format!("{base}/v2/owners/{owner}/safes/?limit={SAFE_PAGE_SIZE}"));
            while let Some(page_url) = url {
                let page: Page<OwnedSafe> = safe_get(http, &page_url).await?;
                safes.extend(page.results.into_iter().map(|s| s.address));
                url = next_page(page.next);
            }
            safes
        }
    };
    if safes.is_empty() {
        return Ok(SafeOutcome::Clean);
    }
    // Takes one request from the screen's budget, or says the scan stopped short.
    let spend = || budget.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| left.checked_sub(1)).is_ok();
    if !spend() {
        return Ok(SafeOutcome::Owner { safes, incomplete: true });
    }
    let delegations: Page<Delegation> = safe_get(http, &format!("{base}/v2/delegates/?delegator={owner}&limit=1")).await?;
    if let Some(d) = delegations.results.first() {
        return Ok(SafeOutcome::Signed { safe: d.safe, signature: SafeSignature::Delegate });
    }
    for &safe in &safes {
        let safe_cs = safe.to_checksum(None);
        for (path, message) in [("v2/safes/{}/multisig-transactions/", false), ("v1/safes/{}/messages/", true)] {
            let mut url = Some(format!("{base}/{}?limit={SAFE_PAGE_SIZE}", path.replace("{}", &safe_cs)));
            while let Some(page_url) = url {
                if !spend() {
                    return Ok(SafeOutcome::Owner { safes, incomplete: true });
                }
                let page: Page<SafeItem> = safe_get(http, &page_url).await?;
                if let Some(signature) = page.results.iter().find_map(|item| item.signed_by(account, message)) {
                    return Ok(SafeOutcome::Signed { safe: Some(safe), signature });
                }
                url = next_page(page.next);
            }
        }
    }
    Ok(SafeOutcome::Owner { safes, incomplete: false })
}

async fn check(provider: &DynProvider, account: Address, symbol: String, tokens: &[(String, Address)], chain_id: u64) -> Outcome {
    let permits = join_all(tokens.iter().map(|(symbol, token)| async move {
        (symbol.clone(), permit_nonce(provider, *token, account).await)
    }));
    // A chain without a native currency answers the same placeholder balance for everyone.
    let balance = async {
        match NO_NATIVE_BALANCE.contains(&chain_id) {
            true => Ok(U256::ZERO),
            false => timed("eth_getBalance", provider.get_balance(account)).await,
        }
    };
    let (nonce, code, balance, permits) = tokio::join!(
        timed("eth_getTransactionCount", provider.get_transaction_count(account)),
        timed("eth_getCode", provider.get_code_at(account)),
        balance,
        permits,
    );
    classify(Reads { nonce, code, balance, symbol, permits })
}

/// RPC reads in flight across every screen. Each takes a connection, and a screen has a few
/// hundred to make.
static RPC_READS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(48);

async fn timed<T, E: std::error::Error + 'static>(
    method: &str,
    call: impl IntoFuture<Output = Result<T, E>>,
) -> Result<T, String> {
    let _read = RPC_READS.acquire().await;
    match tokio::time::timeout(SCREEN_TIMEOUT, call).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => Err(format!("{method}: {}", describe(&err))),
        Err(_) => Err(format!("{method}: timed out")),
    }
}

/// An error's first line and its innermost cause (reqwest's "error sending request" doesn't say
/// why), without URLs: a configured RPC URL can carry an API key.
fn describe(err: &(dyn std::error::Error + 'static)) -> String {
    let top = without_url(err.to_string().lines().next().unwrap_or_default());
    let mut root = err;
    while let Some(source) = root.source() {
        root = source;
    }
    let cause = without_url(&root.to_string());
    if top.contains(&cause) { top } else { format!("{top}: {cause}") }
}

/// Drops reqwest's ` for url (…)`.
fn without_url(message: &str) -> String {
    let Some(start) = message.find(" for url (") else { return message.to_owned() };
    let end = message[start..].find(')').map_or(message.len(), |end| start + end + 1);
    format!("{}{}", &message[..start], &message[end..])
}

/// The token's permit nonce for `owner`, or `None` when the token has no `nonces` to ask.
async fn permit_nonce(provider: &DynProvider, token: Address, owner: Address) -> Result<Option<U256>, String> {
    let contract = IPermit::new(token, provider);
    let call = contract.nonces(owner);
    let _read = RPC_READS.acquire().await;
    match tokio::time::timeout(SCREEN_TIMEOUT, call.call()).await {
        Ok(Ok(nonce)) => Ok(Some(nonce)),
        Ok(Err(err)) if no_permit(&err) => Ok(None),
        Ok(Err(err)) => Err(format!("nonces on {token}: {}", describe(&err))),
        Err(_) => Err(format!("nonces on {token}: timed out")),
    }
}

/// A revert or an undecodable answer means the token has no `nonces(address)`; anything else is
/// the RPC failing.
fn no_permit(err: &alloy::contract::Error) -> bool {
    use alloy::contract::Error;
    match err {
        Error::ZeroData(..) | Error::AbiError(_) => true,
        Error::TransportError(err) => err.as_error_resp().is_some_and(|resp| resp.message.contains("revert")),
        _ => false,
    }
}

struct Reads {
    nonce: Result<u64, String>,
    code: Result<Bytes, String>,
    balance: Result<U256, String>,
    symbol: String,
    permits: Vec<(String, Result<Option<U256>, String>)>,
}

/// Evidence of use counts even when other reads failed; clean needs every read to answer.
fn classify(reads: Reads) -> Outcome {
    let delegate = match &reads.code {
        Ok(code) if !code.is_empty() => match delegation(code) {
            Some(delegate) => Some(delegate),
            None => return Outcome::Contract,
        },
        _ => None,
    };
    let nonce = reads.nonce.as_ref().ok().copied();
    if nonce.is_some_and(|n| n > 0) || delegate.is_some() {
        return Outcome::Signed { nonce, delegate };
    }
    let permitted: Vec<String> = reads
        .permits
        .iter()
        .filter(|(_, n)| matches!(n, Ok(Some(n)) if !n.is_zero()))
        .map(|(symbol, _)| symbol.clone())
        .collect();
    if !permitted.is_empty() {
        return Outcome::Permit { tokens: permitted };
    }
    let mut errors = [reads.nonce.err(), reads.code.err(), reads.balance.as_ref().err().cloned()]
        .into_iter()
        .flatten()
        .chain(reads.permits.into_iter().filter_map(|(_, n)| n.err()));
    if let Some(error) = errors.next() {
        return Outcome::Unreachable { error };
    }
    match reads.balance {
        Ok(balance) if !balance.is_zero() => Outcome::Received { balance, symbol: reads.symbol },
        _ => Outcome::Clean,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(name: &str, outcome: Outcome) -> ChainResult {
        ChainResult { chain_id: 1, name: name.into(), public_rpc: false, outcome, safe: None }
    }

    fn signed() -> Outcome {
        Outcome::Signed { nonce: Some(3), delegate: None }
    }

    fn unreachable() -> Outcome {
        Outcome::Unreachable { error: "eth_getBalance: timed out".into() }
    }

    fn received() -> Outcome {
        Outcome::Received { balance: U256::from(1), symbol: "ETH".into() }
    }

    fn reads() -> Reads {
        Reads {
            nonce: Ok(0),
            code: Ok(Bytes::new()),
            balance: Ok(U256::ZERO),
            symbol: "ETH".into(),
            permits: vec![("USDC".into(), Ok(Some(U256::ZERO))), ("WXDAI".into(), Ok(None))],
        }
    }

    #[test]
    fn all_clean_is_fresh() {
        let results = [chain("Ethereum", Outcome::Clean), chain("Gnosis", Outcome::Clean)];
        assert_eq!(verdict(&results, &[]), Verdict::Fresh { checked: 2 });
    }

    #[test]
    fn unreachable_is_never_fresh() {
        let results = [chain("Ethereum", Outcome::Clean), chain("Base", unreachable())];
        assert_eq!(verdict(&results, &[]), Verdict::Inconclusive { unchecked: vec!["Base".into()] });
    }

    #[test]
    fn no_chains_is_inconclusive() {
        assert_eq!(verdict(&[], &[]), Verdict::Inconclusive { unchecked: vec![] });
    }

    #[test]
    fn signed_or_permit_is_used_even_with_unreachable_chains() {
        let results = [chain("Ethereum", signed()), chain("Base", unreachable()), chain("Gnosis", received())];
        assert_eq!(verdict(&results, &[]), Verdict::Used);
        let results = [chain("Gnosis", Outcome::Permit { tokens: vec!["sDAI".into()] }), chain("Base", unreachable())];
        assert_eq!(verdict(&results, &[]), Verdict::Used);
    }

    #[test]
    fn received_is_traced_and_keeps_unreachable_chains() {
        let results = [chain("Gnosis", received()), chain("Ethereum", Outcome::Clean)];
        assert_eq!(verdict(&results, &[]), Verdict::Traced { unchecked: vec![] });
        let results = [chain("Gnosis", received()), chain("Base", unreachable())];
        assert_eq!(verdict(&results, &[]), Verdict::Traced { unchecked: vec!["Base".into()] });
    }

    #[test]
    fn contract_wins() {
        let results = [chain("Ethereum", signed()), chain("Gnosis", Outcome::Contract)];
        assert_eq!(verdict(&results, &[]), Verdict::Contract);
    }

    #[tokio::test]
    async fn reporter_brackets_each_step() {
        let (sender, mut events) = tokio::sync::mpsc::unbounded_channel();
        let report = Reporter::new(sender);
        report.planned(2);
        assert_eq!(report.step("Gnosis".into(), async { 7 }).await, 7);
        drop(report);
        let mut seen = vec![];
        while let Some(event) = events.recv().await {
            seen.push(serde_json::to_value(event).unwrap());
        }
        assert_eq!(
            seen,
            [
                serde_json::json!({ "event": "planned", "tasks": 2 }),
                serde_json::json!({ "event": "started", "task": "Gnosis" }),
                serde_json::json!({ "event": "finished", "task": "Gnosis" }),
            ]
        );
        // Nobody listening is fine.
        assert_eq!(Reporter::default().step("Base".into(), async { 1 }).await, 1);
    }

    #[test]
    fn errors_drop_urls() {
        assert_eq!(
            without_url("error sending request for url (https://lb.drpc.live/ethereum/SECRET)"),
            "error sending request"
        );
        assert_eq!(without_url("HTTP error 403 with body: <!DOCTYPE html>"), "HTTP error 403 with body: <!DOCTYPE html>");
        assert_eq!(without_url("x for url (https://a.b/c) after"), "x after");
    }

    #[test]
    fn parses_delegation_code() {
        let delegate = address!("0x63c0c19a282a1B52b07dD5a65b58948A07DAE32B");
        let mut code = vec![0xef, 0x01, 0x00];
        code.extend_from_slice(delegate.as_slice());
        assert_eq!(delegation(&code), Some(delegate));
        assert_eq!(delegation(&code[..22]), None);
        code[2] = 0x01;
        assert_eq!(delegation(&code), None);
        assert_eq!(delegation(&[0x60, 0x80, 0x60, 0x40]), None);
        assert_eq!(delegation(&[]), None);
    }

    #[test]
    fn classifies_clean_and_received() {
        assert_eq!(classify(reads()), Outcome::Clean);
        let r = Reads { balance: Ok(U256::from(5)), ..reads() };
        assert_eq!(classify(r), Outcome::Received { balance: U256::from(5), symbol: "ETH".into() });
    }

    #[test]
    fn nonce_counts_even_when_other_reads_fail() {
        let r = Reads { nonce: Ok(2), balance: Err("eth_getBalance: timed out".into()), ..reads() };
        assert_eq!(classify(r), Outcome::Signed { nonce: Some(2), delegate: None });
    }

    #[test]
    fn delegation_counts_even_when_the_nonce_fails() {
        let delegate = address!("0x63c0c19a282a1B52b07dD5a65b58948A07DAE32B");
        let mut code = vec![0xef, 0x01, 0x00];
        code.extend_from_slice(delegate.as_slice());
        let r = Reads { nonce: Err("eth_getTransactionCount: timed out".into()), code: Ok(code.into()), ..reads() };
        assert_eq!(classify(r), Outcome::Signed { nonce: None, delegate: Some(delegate) });
    }

    #[test]
    fn other_code_is_a_contract() {
        let r = Reads { nonce: Ok(1), code: Ok(Bytes::from_static(&[0x60, 0x80])), ..reads() };
        assert_eq!(classify(r), Outcome::Contract);
    }

    #[test]
    fn used_permit_is_detected_at_nonce_zero() {
        let mut r = reads();
        r.permits[0].1 = Ok(Some(U256::from(1)));
        assert_eq!(classify(r), Outcome::Permit { tokens: vec!["USDC".into()] });
    }

    #[test]
    fn any_failed_read_blocks_clean() {
        for r in [
            Reads { nonce: Err("eth_getTransactionCount: timed out".into()), ..reads() },
            Reads { code: Err("eth_getCode: timed out".into()), ..reads() },
            Reads { balance: Err("eth_getBalance: timed out".into()), ..reads() },
            Reads { permits: vec![("USDC".into(), Err("nonces: timed out".into()))], ..reads() },
        ] {
            assert!(matches!(classify(r), Outcome::Unreachable { .. }));
        }
    }

    fn with_safe(name: &str, outcome: Outcome, safe: SafeOutcome) -> ChainResult {
        ChainResult { safe: Some(safe), ..chain(name, outcome) }
    }

    const ME: Address = address!("0x2222222222222222222222222222222222222222");
    const SAFE: Address = address!("0x3333333333333333333333333333333333333333");

    #[test]
    fn safe_signature_is_used() {
        let signed = SafeOutcome::Signed { safe: Some(SAFE), signature: SafeSignature::Confirmation };
        let results = [with_safe("Gnosis", Outcome::Clean, signed), chain("Base", unreachable())];
        assert_eq!(verdict(&results, &[]), Verdict::Used);
    }

    #[test]
    fn safe_owner_is_traced() {
        let owner = SafeOutcome::Owner { safes: vec![SAFE], incomplete: false };
        let results = [with_safe("Ethereum", Outcome::Clean, owner), chain("Gnosis", Outcome::Clean)];
        assert_eq!(verdict(&results, &[]), Verdict::Traced { unchecked: vec![] });
    }

    #[test]
    fn incomplete_safe_scan_is_unchecked() {
        let owner = SafeOutcome::Owner { safes: vec![SAFE], incomplete: true };
        let results = [with_safe("Ethereum", Outcome::Clean, owner)];
        assert_eq!(verdict(&results, &[]), Verdict::Traced { unchecked: vec!["Ethereum".into()] });
    }

    #[test]
    fn safe_api_failure_is_never_fresh() {
        let failed = SafeOutcome::Unreachable { error: "Safe API: HTTP 503".into() };
        let results = [with_safe("Ethereum", Outcome::Clean, failed), with_safe("Gnosis", Outcome::Clean, SafeOutcome::Clean)];
        assert_eq!(verdict(&results, &[]), Verdict::Inconclusive { unchecked: vec!["Ethereum".into()] });
    }

    fn relayer(relayer: Relayer, outcome: RelayerOutcome) -> RelayerResult {
        RelayerResult { relayer, outcome }
    }

    #[test]
    fn relayer_order_is_used() {
        let results = [chain("Ethereum", Outcome::Clean)];
        let relayers = [
            relayer(Relayer::Cow, RelayerOutcome::Clean),
            relayer(Relayer::UniswapX, RelayerOutcome::Signed { chain_id: 8453, reference: "0xabc".into() }),
            relayer(Relayer::Across, RelayerOutcome::Unreachable { error: "Across API: HTTP 500".into() }),
        ];
        assert_eq!(verdict(&results, &relayers), Verdict::Used);
    }

    #[test]
    fn bridge_deposit_or_fill_is_traced() {
        let results = [chain("Ethereum", Outcome::Clean)];
        for outcome in [
            RelayerOutcome::Received { chain_id: 100, reference: "0xabc".into() },
            RelayerOutcome::Deposited { chain_id: 137, reference: "0x2c24".into() },
        ] {
            let relayers = [relayer(Relayer::Across, outcome)];
            assert_eq!(verdict(&results, &relayers), Verdict::Traced { unchecked: vec![] });
        }
    }

    #[test]
    fn relayer_failure_is_never_fresh() {
        let results = [chain("Ethereum", Outcome::Clean)];
        let relayers = [
            relayer(Relayer::Cow, RelayerOutcome::Unreachable { error: "CoW API: HTTP 503".into() }),
            relayer(Relayer::UniswapX, RelayerOutcome::Clean),
        ];
        assert_eq!(verdict(&results, &relayers), Verdict::Inconclusive { unchecked: vec!["CoW".into()] });
    }

    #[test]
    fn parses_relayer_responses() {
        let orders: Vec<CowOrder> = serde_json::from_value(serde_json::json!([
            { "uid": "0x330f", "owner": "0xd8da6bf26964af9d7eed9e03e53415d37aa96045", "signingScheme": "presign" },
            { "uid": "0x4410", "owner": "0xd8da6bf26964af9d7eed9e03e53415d37aa96045", "signingScheme": "eip712" },
        ]))
        .unwrap();
        assert_eq!(orders.iter().find(|o| o.signing_scheme != "presign").map(|o| o.uid.as_str()), Some("0x4410"));
        let page: UniswapXOrders = serde_json::from_value(serde_json::json!({
            "orders": [{ "chainId": 1, "orderHash": "0x5dd5", "swapper": "0xd8da", "type": "Dutch_V2" }],
            "cursor": null,
        }))
        .unwrap();
        assert_eq!((page.orders[0].chain_id, page.orders[0].order_hash.as_str()), (1, "0x5dd5"));
        let deposits: Vec<AcrossDeposit> = serde_json::from_value(serde_json::json!([{
            "originChainId": 8453, "destinationChainId": 1, "depositTxHash": "0x9e8c", "fillTx": null, "status": "pending"
        }]))
        .unwrap();
        assert_eq!(deposits[0].origin_chain_id, 8453);
    }

    #[test]
    fn finds_signatures_in_safe_items() {
        let tx: SafeItem = serde_json::from_value(serde_json::json!({
            "nonce": "1",
            "proposer": "0x4444444444444444444444444444444444444444",
            "confirmations": [{ "owner": ME, "signatureType": "EOA" }],
        }))
        .unwrap();
        assert_eq!(tx.signed_by(ME, false), Some(SafeSignature::Confirmation));
        assert_eq!(tx.signed_by(SAFE, false), None);

        let proposed: SafeItem =
            serde_json::from_value(serde_json::json!({ "proposer": ME, "confirmations": null })).unwrap();
        assert_eq!(proposed.signed_by(ME, false), Some(SafeSignature::Proposal));

        let message: SafeItem = serde_json::from_value(serde_json::json!({
            "safe": SAFE,
            "proposedBy": ME,
            "confirmations": [{ "owner": "0x4444444444444444444444444444444444444444" }],
        }))
        .unwrap();
        assert_eq!(message.signed_by(ME, true), Some(SafeSignature::Message));
    }

    #[test]
    fn report_round_trips_through_json() {
        let chains = vec![
            chain("Gnosis", received()),
            with_safe("Base", unreachable(), SafeOutcome::Owner { safes: vec![SAFE], incomplete: true }),
            with_safe("Ethereum", Outcome::Clean, SafeOutcome::Signed { safe: None, signature: SafeSignature::Delegate }),
        ];
        let relayers = vec![
            relayer(Relayer::Cow, RelayerOutcome::Signed { chain_id: 1, reference: "0x330f".into() }),
            relayer(Relayer::UniswapX, RelayerOutcome::Clean),
            relayer(Relayer::Across, RelayerOutcome::Received { chain_id: 100, reference: "0xabc".into() }),
        ];
        for verdict in [
            Verdict::Fresh { checked: 3 },
            Verdict::Inconclusive { unchecked: vec!["Base".into()] },
            Verdict::Traced { unchecked: vec!["Base".into()] },
            Verdict::Used,
            Verdict::Contract,
        ] {
            let report = Report { address: Address::ZERO, verdict, chains: chains.clone(), relayers: relayers.clone() };
            let back: Report = serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
            assert_eq!(back.verdict, report.verdict);
            assert_eq!(back.chains, report.chains);
            assert_eq!(back.relayers, report.relayers);
        }
    }

    #[test]
    fn failed_read_hides_a_balance() {
        let r = Reads { balance: Ok(U256::from(5)), code: Err("eth_getCode: timed out".into()), ..reads() };
        assert_eq!(classify(r), Outcome::Unreachable { error: "eth_getCode: timed out".into() });
    }
}

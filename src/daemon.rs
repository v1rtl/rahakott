use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use alloy::{
    primitives::{Address, Bytes},
    providers::{DynProvider, Provider, ProviderBuilder, WsConnect},
    signers::local::PrivateKeySigner,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use tokio::sync::broadcast;

use crate::{
    assets::{self, Token},
    batch::{self, Bundle, PreparedBatch},
    config::{ChainConfig, Config, Paths},
    decode::SignatureDb,
    ens::Ens,
    verified::{Etherscan, Sourcify, Verified},
    keyring::{AccountView, Keyring, Unit},
    keystore::frame::{self, SignerKind},
    ledger::{self, LedgerAccount, LedgerProxy},
    queue::{NewItem, Payload, Queue, Waiter},
    rpc::{self, RpcError},
    safe,
    signer::WalletSigner,
    state::{OriginState, State},
    tokenlist,
    tx::{self, FeeOverrides, eth},
};

/// Wallet changes that dapps subscribe to.
#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone)]
pub enum WalletEvent {
    AccountsChanged,
    /// Local clients only: locking a key doesn't change a dapp's account permissions.
    SignersChanged,
    ChainChanged { origin: String },
    ChainsChanged,
    AssetsChanged { account: Address, assets: Value },
}

/// Error returned over the control socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlError {
    pub code: i64,
    pub message: String,
}

impl ControlError {
    pub const LOCKED: i64 = -32001;
    /// Approved here, but waiting for other owners of a Safe to sign elsewhere.
    pub const PENDING: i64 = -32002;
    /// The selection disappeared before the daemon could act on it.
    pub const NOT_QUEUED: i64 = -32003;
    /// No authoritative response arrived on the local control socket.
    pub const TRANSPORT: i64 = -32004;

    pub fn transport(message: impl Into<String>) -> Self {
        Self { code: Self::TRANSPORT, message: message.into() }
    }

    pub fn not_queued(id: u64) -> Self {
        Self { code: Self::NOT_QUEUED, message: format!("no queued request #{id}") }
    }

    pub fn new(message: impl Into<String>) -> Self {
        Self { code: -32000, message: message.into() }
    }
}

impl std::fmt::Display for ControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ControlError {}

impl From<anyhow::Error> for ControlError {
    fn from(err: anyhow::Error) -> Self {
        Self::new(format!("{err:#}"))
    }
}

impl From<RpcError> for ControlError {
    fn from(err: RpcError) -> Self {
        Self::new(err.message)
    }
}

impl From<String> for ControlError {
    fn from(message: String) -> Self {
        Self::new(message)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApproveParams {
    pub id: u64,
    pub revision: Option<u64>,
    pub password: Option<String>,
    #[serde(default)]
    pub overrides: FeeOverrides,
    #[serde(default)]
    pub dry_run: bool,
    /// Sign even though simulation failed.
    #[serde(default)]
    pub force: bool,
    /// Safe transactions: the owners who sign (by default the keystore owners still needed).
    #[serde(default)]
    pub signers: Option<Vec<Address>>,
    /// Passwords of locked accounts, for approvals that use more than one.
    #[serde(default)]
    pub passwords: HashMap<Address, String>,
    /// Safe transactions: execute once enough owners have signed, from this account or with
    /// `relay`. Without it, the signatures are only collected.
    #[serde(default)]
    pub execute: Option<String>,
    /// Safe transactions: propose it to the Transaction Service as this proposer, without signing
    /// as an owner.
    #[serde(default)]
    pub propose_as: Option<Address>,
}

type NonceLocks = HashMap<(Address, u64), Arc<tokio::sync::Mutex<()>>>;
type SafeSyncLocks = HashMap<(Address, u64), Arc<tokio::sync::Mutex<std::collections::HashSet<u64>>>>;

pub struct Daemon {
    pub config: Config,
    pub paths: Paths,
    pub state: Mutex<State>,
    pub keyring: Mutex<Keyring>,
    pub queue: Arc<Queue>,
    pub sigs: SignatureDb,
    pub verified: Verified,
    pub ens: Ens,
    /// Submitted `wallet_sendCalls` batches by id.
    pub bundles: Mutex<HashMap<String, Bundle>>,
    pub pending_bundles: Mutex<std::collections::HashSet<String>>,
    pub events: broadcast::Sender<WalletEvent>,
    pub wallet_snapshots: Mutex<Option<tokio::sync::watch::Sender<Value>>>,
    /// Wakes the balance tracker early (token added, account switched).
    pub assets_refresh: tokio::sync::Notify,
    pub token_list: Mutex<Arc<tokenlist::Tokens>>,
    pub safe_services: safe::api::Services,
    /// Serialize nonce selection through queue insertion for each Safe on each chain.
    pub safe_nonce_locks: Mutex<NonceLocks>,
    send_locks: Mutex<NonceLocks>,
    /// Serialize polling and manual refreshes per Safe/chain; remember proposals missing for one poll.
    pub safe_sync_locks: Mutex<SafeSyncLocks>,
    /// Wakes the Safe queue sync early (a Safe transaction was signed or executed).
    pub safe_refresh: tokio::sync::Notify,
    /// Safe transactions rejected from the queue, by Safe transaction hash, with who'd signed
    /// at the time: the sync doesn't offer one again until it's ready to execute or signed by
    /// someone who hadn't.
    pub safe_dismissed: Mutex<HashMap<alloy::primitives::B256, std::collections::HashSet<Address>>>,
    /// Transactions that executed Safe transactions approved here, by Safe transaction hash.
    pub safe_executions: Mutex<HashMap<alloy::primitives::B256, alloy::primitives::B256>>,
    /// Keystore accounts that are proposers of a Safe on a chain, and when that was read.
    pub safe_proposers: Mutex<safe::proposer::Cache>,
    providers: Mutex<HashMap<u64, DynProvider>>,
    ws_providers: tokio::sync::Mutex<HashMap<u64, DynProvider>>,
}

impl Daemon {
    #[cfg(test)]
    pub fn mock() -> (Arc<Self>, alloy::transports::mock::Asserter) {
        let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("target/mock-{}", uuid::Uuid::new_v4()));
        let config = Config {
            offline: true,
            foundry_keystores: vec![],
            frame_signers: Some(home.join("frame")),
            poll_interval_ms: 5,
            ..Default::default()
        };
        let d = Self::new(config, Paths::new(Some(home)).unwrap()).unwrap();
        let rpc = alloy::transports::mock::Asserter::new();
        let provider = ProviderBuilder::new().disable_recommended_fillers().connect_mocked_client(rpc.clone());
        d.providers.lock().unwrap().insert(1, provider.erased());
        (d, rpc)
    }

    pub fn new(config: Config, paths: Paths) -> anyhow::Result<Arc<Self>> {
        let state = State::load(&paths.state)?;
        let daemon = Self {
            queue: Queue::new(Duration::from_secs(config.request_timeout_secs)),
            sigs: SignatureDb::new(config.signature_cache(), config.offline),
            ens: Ens::default(),
            bundles: Mutex::default(),
            pending_bundles: Mutex::default(),
            send_locks: Mutex::default(),
            verified: Verified::new(
                (config.sourcify && !config.offline).then(|| Sourcify::new(&config.sourcify_url)),
                config
                    .etherscan_api_key()
                    .filter(|_| !config.offline)
                    .map(|key| Etherscan::new(key, config.etherscan_cache(), config.etherscan_api_url.clone())),
            ),
            state: Mutex::new(state),
            keyring: Mutex::default(),
            events: broadcast::channel(64).0,
            wallet_snapshots: Mutex::default(),
            assets_refresh: Default::default(),
            token_list: Mutex::new(Arc::new(tokenlist::load(&paths.token_list))),
            safe_services: safe::api::Services::new(config.safe_api_key(), config.safe_services && !config.offline),
            safe_nonce_locks: Mutex::default(),
            safe_sync_locks: Mutex::default(),
            safe_refresh: Default::default(),
            safe_dismissed: Mutex::default(),
            safe_executions: Mutex::default(),
            safe_proposers: Mutex::default(),
            providers: Mutex::default(),
            ws_providers: Default::default(),
            config,
            paths,
        };
        daemon.rescan();
        Ok(Arc::new(daemon))
    }

    pub fn rescan(&self) {
        let (foundry_addresses, ledger_accounts) = {
            let state = self.state.lock().unwrap();
            (state.foundry_addresses.clone(), state.ledger_accounts.clone())
        };
        self.keyring.lock().unwrap().rescan(
            &self.config.foundry_dirs(),
            self.config.frame_dir().as_ref(),
            &foundry_addresses,
            &ledger_accounts,
        );
    }

    /// Keep nonce selection and broadcast together for all local senders on this chain.
    pub async fn lock_sender(&self, from: Address, chain: u64) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = self.send_locks.lock().unwrap().entry((from, chain)).or_default().clone();
        lock.lock_owned().await
    }

    /// Publish changes to readers only once the replacement file is in place.
    pub fn update_state<T>(&self, edit: impl FnOnce(&mut State) -> Result<T, ControlError>) -> Result<T, ControlError> {
        let mut state = self.state.lock().unwrap();
        let mut next = state.clone();
        let result = edit(&mut next)?;
        next.save(&self.paths.state).map_err(|e| ControlError::new(format!("failed to save state: {e}")))?;
        *state = next;
        Ok(result)
    }

    pub fn emit(&self, event: WalletEvent) {
        let _ = self.events.send(event);
    }

    // ---- chains ----

    pub fn chains(&self) -> Vec<(u64, ChainConfig)> {
        let mut chains: Vec<(u64, ChainConfig)> =
            self.config.chains().map(|(id, c)| (id, c.clone())).collect();
        for (id, chain) in &self.state.lock().unwrap().custom_chains {
            if !chains.iter().any(|(known, _)| known == id) {
                chains.push((*id, chain.clone()));
            }
        }
        chains.sort_by_key(|(id, _)| *id);
        chains
    }

    pub fn chain(&self, id: u64) -> Option<ChainConfig> {
        self.chains().into_iter().find(|(known, _)| *known == id).map(|(_, c)| c)
    }

    /// How a chain is shown: `ethereum`, or `chain 12345` when it isn't configured.
    pub fn chain_label(&self, id: u64) -> String {
        self.chain(id).map_or_else(|| format!("chain {id}"), |c| c.name.to_lowercase())
    }

    /// Queues a request, labelled with its chain's name and the account's primary name.
    pub async fn push(&self, new: NewItem) -> Waiter {
        let chain = self.chain_label(new.chain_id);
        let account_name = match new.account {
            Some(account) => self.ens.name(self, account, new.chain_id).await,
            None => None,
        };
        self.queue.push(new, chain, account_name)
    }

    pub async fn push_dapp(&self, new: NewItem) -> Result<Waiter, RpcError> {
        let account = new.account.ok_or_else(|| RpcError::unauthorized("Missing account"))?;
        let chain = self.chain_label(new.chain_id);
        let name = self.ens.name(self, account, new.chain_id).await;
        // Preparation can outlive a connection. Serialize this last check and insertion with revocation.
        let state = self.state.lock().unwrap();
        if !state.is_permitted(account, &new.origin) {
            return Err(RpcError::unauthorized("Account disconnected"));
        }
        Ok(self.queue.push_scoped(new, chain, name, true))
    }

    pub fn provider(&self, chain_id: u64) -> Result<DynProvider, RpcError> {
        if let Some(provider) = self.providers.lock().unwrap().get(&chain_id) {
            return Ok(provider.clone());
        }
        let chain = self.chain(chain_id).ok_or_else(|| RpcError::unknown_chain(chain_id))?;
        let url = chain
            .rpc
            .parse()
            .map_err(|_| RpcError::internal(format!("invalid RPC URL for chain {chain_id}")))?;
        // Some public RPCs (XDC's) turn away requests without a user agent.
        let http = alloy::transports::http::reqwest::Client::builder()
            .user_agent(concat!("rahakott/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            // Concurrent reads open several connections; keeping them all would hold a few
            // hundred sockets across the chains.
            .pool_max_idle_per_host(1)
            .build()
            .map_err(|e| RpcError::internal(e.to_string()))?;
        let client = alloy::rpc::client::ClientBuilder::default().http_with_client(http, url);
        let provider = ProviderBuilder::new().disable_recommended_fillers().connect_client(client).erased();
        self.providers.lock().unwrap().insert(chain_id, provider.clone());
        Ok(provider)
    }

    /// A WebSocket provider for the chain's `ws` URL, connected on first use.
    pub async fn ws_provider(&self, chain_id: u64) -> Result<DynProvider, RpcError> {
        let mut providers = self.ws_providers.lock().await;
        if let Some(provider) = providers.get(&chain_id) {
            return Ok(provider.clone());
        }
        let chain = self.chain(chain_id).ok_or_else(|| RpcError::unknown_chain(chain_id))?;
        let url = chain.ws.ok_or_else(|| RpcError::internal(format!("chain {chain_id} has no `ws` URL")))?;
        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_ws(WsConnect::new(url))
            .await
            .map_err(RpcError::from_transport)?
            .erased();
        providers.insert(chain_id, provider.clone());
        Ok(provider)
    }

    /// Sends a raw JSON-RPC request to the chain's upstream.
    pub async fn raw(&self, chain_id: u64, method: &str, params: Value) -> Result<Value, RpcError> {
        let provider = self.provider(chain_id)?;
        let params = RawValue::from_string(params.to_string()).map_err(|e| RpcError::internal(e.to_string()))?;
        let result = provider
            .raw_request_dyn(method.to_owned().into(), &params)
            .await
            .map_err(RpcError::from_transport)?;
        serde_json::from_str(result.get()).map_err(|e| RpcError::internal(e.to_string()))
    }

    // ---- origins ----

    /// Records the origin (unless this is the extension's connection probe) and returns its chain.
    pub fn touch_origin(&self, origin: &str, connecting: bool) -> Result<u64, ControlError> {
        if let Some(existing) = self.state.lock().unwrap().origins.get(origin) {
            return Ok(existing.chain_id);
        }
        let chain_id = self.config.default_chain;
        if connecting {
            return Ok(chain_id);
        }
        self.update_state(|state| Ok(state.origins.entry(origin.to_owned()).or_insert(OriginState { chain_id }).chain_id))
    }

    pub fn set_origin_chain(&self, origin: &str, chain_id: u64) -> Result<(), ControlError> {
        let changed = self.update_state(|state| {
            let entry = state.origins.entry(origin.to_owned()).or_insert(OriginState { chain_id });
            let changed = entry.chain_id != chain_id;
            entry.chain_id = chain_id;
            Ok(changed)
        })?;
        if changed {
            self.emit(WalletEvent::ChainChanged { origin: origin.to_owned() });
        }
        Ok(())
    }

    pub fn origin_chain(&self, origin: &str) -> u64 {
        let state = self.state.lock().unwrap();
        state.origins.get(origin).map(|o| o.chain_id).unwrap_or(self.config.default_chain)
    }

    // ---- accounts ----

    pub fn selected(&self) -> Option<Address> {
        self.state.lock().unwrap().selected
    }

    /// What `eth_accounts` returns for an origin.
    pub fn accounts_for(&self, origin: &str) -> Vec<Address> {
        let state = self.state.lock().unwrap();
        match state.selected {
            Some(account) if state.is_permitted(account, origin) => vec![account],
            _ => vec![],
        }
    }

    pub fn account_views(&self) -> Vec<AccountView> {
        self.rescan();
        let selected = self.selected();
        let mut views = self.keyring.lock().unwrap().views(selected);
        for (address, safe) in self.safes() {
            views.push(AccountView {
                address: Some(address),
                unit: safe.label(address),
                source: "safe",
                index: None,
                unlocked: false,
                selected: Some(address) == selected,
                threshold: Some(format!("{} of {}", safe.threshold, safe.owners.len())),
            });
        }
        views
    }

    pub async fn unlock(&self, target: &str, password: String, lock_epoch: Option<u64>) -> Result<Value, ControlError> {
        // Independent TUI sockets can deliver a later lock before this unlock.
        let current = self.keyring.lock().unwrap().lock_epoch();
        let started = lock_epoch.unwrap_or(current).min(current);
        self.rescan();
        let unit = self.keyring.lock().unwrap().resolve(target)?;
        let signers = decrypt(unit.clone(), password).await?;
        let addresses: Vec<Address> = signers.iter().map(|s| s.address()).collect();
        if let Unit::Foundry(k) = &unit {
            self.update_state(|state| Ok(state.foundry_addresses.insert(k.path.clone(), addresses[0])))?;
            self.rescan();
        }
        self.keyring.lock().unwrap().finish_unlock(&unit, started, signers)?;
        self.emit(WalletEvent::SignersChanged);
        tracing::info!(unit = unit.label(), ?addresses, "unlocked");
        Ok(json!({ "unit": unit.label(), "source": unit.source(), "addresses": addresses }))
    }

    pub fn lock(&self, target: Option<&str>) -> Result<Vec<Address>, ControlError> {
        let mut keyring = self.keyring.lock().unwrap();
        let unit = target.map(|t| keyring.resolve(t)).transpose()?;
        let locked = keyring.lock(unit.as_ref());
        drop(keyring);
        self.emit(WalletEvent::SignersChanged);
        Ok(locked)
    }

    pub fn select(&self, target: &str) -> Result<Address, ControlError> {
        self.rescan();
        let address = match (self.resolve_safe(target).ok(), target.parse::<Address>()) {
            (Some((address, _)), _) => address,
            (None, Ok(address)) => {
                if !self.keyring.lock().unwrap().contains(address) {
                    return Err(ControlError::new(format!("{address} isn't in any known keystore")));
                }
                address
            }
            (None, Err(_)) => {
                let unit = self.keyring.lock().unwrap().resolve(target)?;
                match &unit {
                    Unit::Foundry(k) => k.address.ok_or_else(|| {
                        ControlError::new(format!(
                            "the address of {} is unknown until it's unlocked once",
                            unit.label()
                        ))
                    })?,
                    Unit::Frame(s) => s.addresses[0],
                    Unit::Ledger(a) => a.address,
                }
            }
        };
        self.update_state(|state| {
            state.selected = Some(address);
            Ok(())
        })?;
        self.emit(WalletEvent::AccountsChanged);
        self.assets_refresh.notify_one();
        Ok(address)
    }

    /// Connects an origin to the selected account without a dapp asking first. Tools that send
    /// no `Origin` header share the origin `Unknown`.
    pub fn connect(&self, origin: &str) -> Result<(String, Address), ControlError> {
        let origin = rpc::parse_origin(Some(origin));
        if rpc::invalid_origin(&origin) {
            return Err(ControlError::new(format!("{origin} isn't a valid origin")));
        }
        let account = self.selected().ok_or_else(|| ControlError::new("no account selected"))?;
        self.grant(account, &origin)?;
        Ok((origin, account))
    }

    pub fn connections(&self) -> Result<Vec<(String, u64)>, ControlError> {
        let state = self.state.lock().unwrap();
        let account = state.selected.ok_or_else(|| ControlError::new("no account selected"))?;
        Ok(state.permissions.get(&account).into_iter().flat_map(|permissions| permissions.keys())
            .map(|origin| {
                let chain = state.origins.get(origin).map_or(self.config.default_chain, |o| o.chain_id);
                (origin.clone(), chain)
            })
            .collect())
    }

    pub fn disconnect(&self, origin: &str) -> Result<String, ControlError> {
        self.disconnect_account(None, &rpc::parse_origin(Some(origin)))
    }

    pub fn disconnect_account(&self, account: Option<Address>, origin: &str) -> Result<String, ControlError> {
        let account = self.update_state(|state| {
            let account = account.or(state.selected).ok_or_else(|| ControlError::new("no account selected"))?;
            if state.permissions.get_mut(&account).and_then(|p| p.remove(origin)).is_none() {
                return Err(ControlError::new(format!("{} is not connected", rpc::origin_label(origin))));
            }
            Ok(account)
        })?;
        self.queue.revoke(account, origin);
        self.emit(WalletEvent::AccountsChanged);
        Ok(origin.to_owned())
    }

    /// Switches an origin's chain, given by ID or name, without a dapp asking first.
    pub fn switch_chain(&self, origin: &str, chain: &str) -> Result<(String, u64), ControlError> {
        let origin = rpc::parse_origin(Some(origin));
        if rpc::invalid_origin(&origin) {
            return Err(ControlError::new(format!("{origin} isn't a valid origin")));
        }
        let chain_id = self.resolve_chain(chain)?;
        self.set_origin_chain(&origin, chain_id)?;
        Ok((origin, chain_id))
    }

    /// A chain given by ID or name, e.g. `8453` or `base`.
    pub fn resolve_chain(&self, chain: &str) -> Result<u64, ControlError> {
        match chain.parse::<u64>() {
            Ok(id) if self.chain(id).is_some() => Ok(id),
            Ok(id) => Err(RpcError::unknown_chain(id).into()),
            Err(_) => self
                .chains()
                .into_iter()
                .find(|(_, c)| chain_key(&c.name) == chain_key(chain))
                .map(|(id, _)| id)
                .ok_or_else(|| ControlError::new(format!("no chain is named {chain}"))),
        }
    }

    fn grant(&self, account: Address, origin: &str) -> Result<(), ControlError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        self.update_state(|state| Ok(state.permissions.entry(account).or_default().insert(origin.to_owned(), now)))?;
        self.emit(WalletEvent::AccountsChanged);
        Ok(())
    }

    /// The signer for an account: its Ledger, the unlocked key, or a one-off decrypt with
    /// `password`.
    pub(crate) async fn signer(&self, address: Address, password: Option<String>) -> Result<WalletSigner, ControlError> {
        {
            let keyring = self.keyring.lock().unwrap();
            if let Some(account) = keyring.ledger(address) {
                return Ok(WalletSigner::Ledger(LedgerProxy { account, descriptors: self.paths.ledger.clone() }));
            }
            if let Some(signer) = keyring.signer(address) {
                return Ok(WalletSigner::Local(signer));
            }
        }
        let Some(password) = password else {
            return Err(ControlError { code: ControlError::LOCKED, message: format!("{address} is locked") });
        };
        let unit = self
            .keyring
            .lock()
            .unwrap()
            .unit_for(address)
            .cloned()
            .ok_or_else(|| ControlError::new(format!("no keystore holds {address}")))?;
        decrypt(unit, password)
            .await?
            .into_iter()
            .find(|s| s.address() == address)
            .map(WalletSigner::Local)
            .ok_or_else(|| ControlError::new(format!("keystore doesn't hold {address}")))
    }

    // ---- export and remove ----

    /// Reveals keys: an address's private key, every key in a Foundry keystore or Frame ring, or
    /// a Frame seed signer's seed and root xprv.
    pub async fn export(&self, target: &str, password: String) -> Result<Value, ControlError> {
        self.rescan();
        let unit = self.keyring.lock().unwrap().resolve(target)?;
        let only = target.parse::<Address>().ok();
        if let (Unit::Frame(s), None) = (&unit, only)
            && s.kind == SignerKind::Seed
        {
            let signer = s.clone();
            let password = zeroize::Zeroizing::new(password);
            let (seed, xprv) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                let seed = signer.seed(&password)?;
                Ok((const_hex::encode_prefixed(&*seed), frame::root_xprv(&seed)?.to_string()))
            })
            .await
            .map_err(|e| ControlError::new(e.to_string()))??;
            return Ok(json!({ "unit": unit.label(), "seed": seed, "xprv": xprv, "derivation": "m/44'/60'/0'/0/<index>" }));
        }
        let keys: Vec<Value> = decrypt(unit.clone(), password)
            .await?
            .into_iter()
            .filter(|k| only.is_none_or(|a| a == k.address()))
            .map(|k| json!({ "address": k.address(), "privateKey": const_hex::encode_prefixed(k.to_bytes()) }))
            .collect();
        Ok(json!({ "unit": unit.label(), "keys": keys }))
    }

    /// Deletes the keystore file behind `target` (or forgets a Ledger account) after checking the
    /// password. A dry run only says what would go.
    pub async fn remove(&self, target: &str, password: Option<String>, dry_run: bool) -> Result<Value, ControlError> {
        self.rescan();
        let unit = {
            let keyring = self.keyring.lock().unwrap();
            if let Ok(address) = target.parse::<Address>() {
                let holders: Vec<String> = keyring.units_for(address).map(Unit::label).collect();
                if holders.len() > 1 {
                    return Err(ControlError::new(format!(
                        "{address} is in {}; name the one to remove",
                        holders.join(" and ")
                    )));
                }
            }
            keyring.resolve(target)?
        };
        let path = unit.path().map(|p| p.to_path_buf());
        let mut summary = json!({
            "unit": unit.label(),
            "path": path,
            "addresses": unit.addresses(),
            "needsPassword": path.is_some(),
        });
        if dry_run {
            return Ok(summary);
        }
        let Some(path) = path else {
            self.ledger_remove(target)?;
            return Ok(summary);
        };
        let password = password.ok_or_else(|| ControlError::new(format!("removing {} needs its password", unit.label())))?;
        let addresses: Vec<Address> = decrypt(unit.clone(), password).await?.iter().map(|k| k.address()).collect();
        summary["addresses"] = json!(addresses);
        std::fs::remove_file(&path).map_err(|e| ControlError::new(format!("can't delete {}: {e}", path.display())))?;
        self.state.lock().unwrap().foundry_addresses.remove(&path);
        self.rescan();
        // Keys another keystore still holds stay unlocked.
        let mut keyring = self.keyring.lock().unwrap();
        let gone: Vec<Address> = addresses.into_iter().filter(|a| !keyring.contains(*a)).collect();
        keyring.forget(&gone);
        drop(keyring);
        let orphaned = self.selected().is_some_and(|a| !self.keyring.lock().unwrap().contains(a));
        if orphaned {
            self.state.lock().unwrap().selected = None;
            self.emit(WalletEvent::AccountsChanged);
        }
        // The keystore is already gone, so keep the in-memory cleanup even on error.
        self.state.lock().unwrap().save(&self.paths.state)
            .map_err(|e| ControlError::new(format!("keystore removed, but failed to save state: {e}")))?;
        tracing::info!(unit = unit.label(), path = %path.display(), "removed");
        Ok(summary)
    }

    // ---- ledger ----

    /// The addresses the connected Ledger derives at `paths`, with whether each is added.
    pub async fn ledger_addresses(&self, paths: Vec<String>) -> Result<Vec<(LedgerAccount, bool)>, ControlError> {
        for path in &paths {
            ledger::validate_path(path)?;
        }
        let addresses = ledger::addresses(paths.clone()).await?;
        let state = self.state.lock().unwrap();
        Ok(paths
            .into_iter()
            .zip(addresses)
            .map(|(path, address)| {
                let added = state.ledger_accounts.iter().any(|a| a.path == path);
                (LedgerAccount { address, path }, added)
            })
            .collect())
    }

    /// Reads the addresses at `paths` from the connected Ledger and remembers them.
    pub async fn ledger_add(&self, paths: Vec<String>) -> Result<Vec<LedgerAccount>, ControlError> {
        let accounts: Vec<LedgerAccount> = self.ledger_addresses(paths).await?.into_iter().map(|(a, _)| a).collect();
        self.update_state(|state| {
            for account in &accounts {
                if !state.ledger_accounts.iter().any(|a| a.path == account.path) {
                    state.ledger_accounts.push(account.clone());
                }
            }
            Ok(())
        })?;
        self.rescan();
        Ok(accounts)
    }

    /// Forgets a Ledger account, given by address or label.
    pub fn ledger_remove(&self, target: &str) -> Result<LedgerAccount, ControlError> {
        self.rescan();
        let Unit::Ledger(account) = self.keyring.lock().unwrap().resolve(target)? else {
            return Err(ControlError::new(format!("{target} isn't a Ledger account")));
        };
        self.update_state(|state| {
            state.ledger_accounts.retain(|a| a.path != account.path);
            Ok(())
        })?;
        self.rescan();
        Ok(account)
    }

    // ---- tokens ----

    pub fn add_token(&self, chain_id: u64, address: Address, token: Token) -> Result<(), ControlError> {
        self.update_state(|state| Ok(state.tokens.entry(chain_id).or_default().insert(address, token)))?;
        self.assets_refresh.notify_one();
        Ok(())
    }

    pub fn remove_token(&self, chain_id: u64, address: Address) -> Result<bool, ControlError> {
        let removed = self.update_state(|state| {
            let removed = state.tokens.get_mut(&chain_id).is_some_and(|t| t.remove(&address).is_some());
            state.tokens.retain(|_, tokens| !tokens.is_empty());
            Ok(removed)
        })?;
        if removed {
            self.assets_refresh.notify_one();
        }
        Ok(removed)
    }

    /// Reads the token's metadata on-chain and starts tracking it.
    pub async fn track_token(&self, chain_id: u64, address: Address) -> Result<Token, ControlError> {
        let provider = self.provider(chain_id)?;
        let token = assets::metadata(&provider, address)
            .await
            .ok_or_else(|| ControlError::new(format!("{address} on chain {chain_id} doesn't look like an ERC-20")))?;
        self.add_token(chain_id, address, token.clone())?;
        Ok(token)
    }

    // ---- queue ----

    pub fn reject(&self, id: u64) -> bool {
        let queued = self.queue.get(id);
        if queued.as_ref().is_some_and(|(item, _)| item.waiting_for().is_some()) {
            return false;
        }
        if !self.queue.resolve(id, Err(RpcError::rejected("User rejected the request")), "rejected") {
            return false;
        }
        if let Some((item, Payload::SafeTx(ptx))) = queued
            && item.kind == crate::queue::Kind::SafeQueued
        {
            self.safe_dismissed.lock().unwrap().insert(ptx.hash, ptx.signatures.keys().copied().collect());
        }
        true
    }

    pub async fn approve(self: &Arc<Self>, params: ApproveParams) -> Result<Value, ControlError> {
        let (mut item, payload) = if params.dry_run {
            let pair = self.queue.get(params.id).ok_or_else(|| ControlError::not_queued(params.id))?;
            pair.0.ensure_actionable()?;
            if params.revision.is_some_and(|r| r != pair.0.revision) {
                return Err(ControlError::new(format!("request #{} changed; review it again", params.id)));
            }
            pair
        } else {
            self.queue.claim(params.id, params.revision)?
        };
        if item.requires_grant && !item.account.is_some_and(|a| self.state.lock().unwrap().is_permitted(a, &item.origin)) {
            if let Some(account) = item.account {
                self.queue.revoke(account, &item.origin);
            }
            return Err(ControlError::new("Account disconnected"));
        }
        let mut result = self.approve_inner(&params, payload).await;
        if params.dry_run
            && let Ok((_, preview)) = &mut result
            && item.account.is_some_and(|a| self.keyring.lock().unwrap().ledger(a).is_some())
        {
            preview["ledger"] = json!(true);
        }
        if !params.dry_run {
            match &result {
                Ok((value, _)) => {
                    self.queue.resolve(item.id, Ok(value.clone()), "approved");
                    if matches!(item.kind, crate::queue::Kind::SafeTx | crate::queue::Kind::SafeQueued) {
                        self.safe_refresh.notify_one();
                    }
                }
                Err((err, payload)) => {
                    let note = match err.code {
                        ControlError::LOCKED => None,
                        ControlError::PENDING => Some(err.message.clone()),
                        _ => Some(format!("approval failed: {}", err.message)),
                    };
                    // Fee edits, refreshed nonces and Safe signatures can survive a failed attempt.
                    let display = match payload {
                        // The original summary may identify a Safe deployment. Fee and nonce edits don't change it.
                        Some(Payload::Transaction(tx)) => Some((item.summary.clone(), tx.details(), tx.data())),
                        Some(Payload::SafeTx(tx)) => Some((tx.summary(), tx.details(), tx.data())),
                        _ => None,
                    };
                    if let Some(display) = display {
                        (item.summary, item.details, item.data) = display;
                        self.ens.annotate(self, item.chain_id, &mut item.details).await;
                    }
                    self.queue.release(item, note, payload.clone());
                }
            }
        }
        result.map(|(_, response)| response).map_err(|(err, _)| err)
    }

    /// Returns `(value for the dapp, response for the CLI)`, or the error plus an updated payload
    /// to keep (e.g. a refreshed nonce or applied fee edits).
    async fn approve_inner(
        self: &Arc<Self>,
        params: &ApproveParams,
        payload: Payload,
    ) -> Result<(Value, Value), (ControlError, Option<Payload>)> {
        if !params.overrides.is_empty() && !matches!(payload, Payload::Transaction(_) | Payload::Calls(_) | Payload::SafeTx(_)) {
            return Err((ControlError::new("fee flags only apply to transactions"), None));
        }
        if params.signers.is_some() && !matches!(payload, Payload::SafeTx(_) | Payload::SafeMessage(_)) {
            return Err((ControlError::new("signers only apply to Safe transactions and messages"), None));
        }
        if (params.execute.is_some() || params.propose_as.is_some()) && !matches!(payload, Payload::SafeTx(_)) {
            return Err((ControlError::new("executing and proposing only apply to Safe transactions"), None));
        }
        let err = |e: ControlError| (e, None);
        match payload {
            Payload::Transaction(tx) => self.approve_tx(params, *tx).await,
            Payload::Calls(batch) => self.approve_batch(params, *batch).await,
            Payload::SafeTx(ptx) => safe::multisig::approve(self, params, *ptx).await,
            Payload::SafeMessage(pm) => safe::message::approve(self, params, *pm).await,
            Payload::Sign { address, message } => {
                let needs_password = self.keyring.lock().unwrap().needs_password(address);
                if params.dry_run {
                    return Ok((Value::Null, json!({ "needsPassword": needs_password })));
                }
                let signer = self.signer(address, params.password.clone()).await.map_err(err)?;
                let sig = signer.sign_message(&message).await.map_err(|e| err(ControlError::new(e.to_string())))?;
                let sig = Bytes::from(sig.as_bytes().to_vec());
                Ok((json!(sig), json!({ "signature": sig })))
            }
            Payload::TypedData { address, data } => {
                let needs_password = self.keyring.lock().unwrap().needs_password(address);
                if params.dry_run {
                    return Ok((Value::Null, json!({ "needsPassword": needs_password })));
                }
                let signer = self.signer(address, params.password.clone()).await.map_err(err)?;
                let sig = signer
                    .sign_typed_data(&data)
                    .await
                    .map_err(|e| err(ControlError::new(e.to_string())))?;
                let sig = Bytes::from(sig.as_bytes().to_vec());
                Ok((json!(sig), json!({ "signature": sig })))
            }
            Payload::Access { address, origin } => {
                if params.dry_run {
                    return Ok((Value::Null, json!({ "needsPassword": false })));
                }
                self.grant(address, &origin).map_err(err)?;
                Ok((json!(true), json!({ "granted": origin, "account": address })))
            }
            Payload::AddChain { origin, chain_id, chain } => {
                if params.dry_run {
                    return Ok((Value::Null, json!({ "needsPassword": false })));
                }
                let changed = self.update_state(|state| {
                    state.custom_chains.insert(chain_id, chain);
                    Ok(state.origins.insert(origin.clone(), OriginState { chain_id }).is_some_and(|o| o.chain_id != chain_id))
                }).map_err(err)?;
                self.emit(WalletEvent::ChainsChanged);
                if changed {
                    self.emit(WalletEvent::ChainChanged { origin });
                }
                Ok((Value::Null, json!({ "added": chain_id })))
            }
            Payload::AddToken { chain_id, address, token } => {
                if params.dry_run {
                    return Ok((Value::Null, json!({ "needsPassword": false })));
                }
                self.add_token(chain_id, address, token).map_err(err)?;
                Ok((json!(true), json!({ "token": address, "chainId": chain_id })))
            }
            Payload::Extension { id } => {
                if params.dry_run {
                    return Ok((Value::Null, json!({ "needsPassword": false })));
                }
                self.update_state(|state| Ok(state.known_extensions.insert(id.clone(), true))).map_err(err)?;
                Ok((json!(true), json!({ "extension": id })))
            }
        }
    }

    async fn approve_batch(
        self: &Arc<Self>,
        params: &ApproveParams,
        batch: PreparedBatch,
    ) -> Result<(Value, Value), (ControlError, Option<Payload>)> {
        let (edited, changes) = params.overrides.apply(&batch.tx).map_err(|e| (ControlError::new(e), None))?;
        let mut warnings = vec![];
        if let (Some(cost), Some(balance)) = (edited.max_cost(), edited.balance)
            && batch.mode != batch::Mode::Sequential
            && balance < cost
        {
            warnings.push(format!("balance {} is below the max cost {}", eth(balance), eth(cost)));
        }
        if let Some(reason) = &edited.simulation {
            warnings.push(format!("simulation failed: {reason}"));
        }
        if let batch::Mode::Atomic { executor, upgrade: true } = batch.mode {
            warnings.push(format!("approving delegates {} to {executor} with EIP-7702", batch.from));
        }
        if params.dry_run {
            let mut preview_batch = batch.clone();
            preview_batch.tx = edited;
            let mut details = preview_batch.details();
            self.ens.annotate(self, batch.chain_id, &mut details).await;
            let needs_password = self.keyring.lock().unwrap().needs_password(batch.from);
            return Ok((Value::Null, json!({
                "changes": changes,
                "warnings": warnings,
                "simulationFailed": preview_batch.tx.simulation.is_some(),
                "needsPassword": needs_password,
                "details": details,
            })));
        }
        if let Some(reason) = &edited.simulation
            && !params.force
        {
            return Err((ControlError::new(unsimulated(reason)), None));
        }
        let keep = Some(Payload::Calls(Box::new(batch.clone())));
        let signer = match self.signer(batch.from, params.password.clone()).await {
            Ok(signer) => signer,
            Err(e) => return Err((e, keep)),
        };
        let id = batch.id.clone();
        match batch::submit(self, batch, &params.overrides, signer).await {
            Ok(response) => Ok((json!({ "id": id }), response)),
            Err(e) => Err((ControlError::new(e), keep)),
        }
    }

    async fn approve_tx(
        &self,
        params: &ApproveParams,
        original: tx::PreparedTx,
    ) -> Result<(Value, Value), (ControlError, Option<Payload>)> {
        let (mut tx, changes) =
            params.overrides.apply(&original).map_err(|e| (ControlError::new(e), None))?;
        let provider = self.provider(tx.chain_id).map_err(|e| (e.into(), None))?;
        let from = tx.from();

        let mut notes = vec![];
        let _sender = if params.dry_run { None } else { Some(self.lock_sender(from, tx.chain_id).await) };
        if !params.dry_run && !tx.caller_set.contains(&"nonce") {
            let pending = provider.get_transaction_count(from).pending().await
                .map_err(|e| (ControlError::from(RpcError::from_transport(e)), None))?;
            if let Some(old) = tx.request.nonce && pending != old {
                notes.push(format!("nonce updated {old} → {pending}"));
            }
            tx.request.nonce = Some(pending);
        }
        if let Ok(balance) = provider.get_balance(from).await {
            tx.balance = Some(balance);
        }

        let mut warnings = vec![];
        if let (Some(gas), Some(estimate)) = (tx.request.gas, tx.estimate)
            && gas < estimate
        {
            warnings.push(format!("gas limit {gas} is below the estimate {estimate}"));
        }
        if let (Some(cost), Some(balance)) = (tx.max_cost(), tx.balance)
            && balance < cost
        {
            warnings.push(format!(
                "balance {} {sym} is below the max cost {} {sym}",
                eth(balance),
                eth(cost),
                sym = tx.symbol
            ));
        }
        if let Some(reason) = &tx.simulation {
            warnings.push(format!("simulation failed: {reason}"));
        }
        let mut details = tx.details();
        self.ens.annotate(self, tx.chain_id, &mut details).await;
        let needs_password = self.keyring.lock().unwrap().needs_password(from);
        let preview = json!({
            "changes": changes,
            "notes": notes,
            "warnings": warnings,
            "simulationFailed": tx.simulation.is_some(),
            "maxCost": tx.max_cost().map(|c| format!("{} {}", eth(c), tx.symbol)),
            "balance": tx.balance.map(|b| format!("{} {}", eth(b), tx.symbol)),
            "needsPassword": needs_password,
            "details": details,
        });
        if params.dry_run {
            return Ok((Value::Null, preview));
        }
        if let Some(reason) = &tx.simulation
            && !params.force
        {
            return Err((ControlError::new(unsimulated(reason)), None));
        }

        for (field, before, after) in &changes {
            self.queue.note(params.id, format!("{field}: {before} → {after}"));
        }
        for note in notes {
            self.queue.note(params.id, note);
        }
        let keep = Some(Payload::Transaction(Box::new(tx.clone())));
        let signer = match self.signer(from, params.password.clone()).await {
            Ok(signer) => signer,
            Err(e) => return Err((e, keep)),
        };
        let raw = match tx::sign(&tx, signer).await {
            Ok(raw) => raw,
            Err(e) => return Err((ControlError::new(e), keep)),
        };
        if !tx.send {
            return Ok((json!(raw), json!({ "raw": raw })));
        }
        match provider.send_raw_transaction(&raw).await {
            Ok(pending) => {
                let hash = *pending.tx_hash();
                tracing::info!(%hash, "transaction sent");
                Ok((json!(hash), json!({ "hash": hash, "chainId": tx.chain_id })))
            }
            Err(e) => Err((ControlError::new(format!("broadcast failed: {}", RpcError::from_transport(e).message)), keep)),
        }
    }
}

async fn decrypt(unit: Unit, password: String) -> Result<Vec<PrivateKeySigner>, ControlError> {
    let password = zeroize::Zeroizing::new(password);
    tokio::task::spawn_blocking(move || unit.unlock(&password))
        .await
        .map_err(|e| ControlError::new(e.to_string()))?
        .map_err(Into::into)
}

/// A chain name as typed on the command line: `Base Sepolia`, `base-sepolia` and `base_sepolia` match.
fn chain_key(name: &str) -> String {
    name.to_lowercase().replace(['-', '_'], " ")
}

fn unsimulated(reason: &str) -> String {
    format!("simulation failed ({reason}); approve with --force to sign anyway")
}

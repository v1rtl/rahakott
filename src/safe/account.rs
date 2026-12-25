//! Safes rahakott knows: created here or imported. A Safe is an account dapps can be connected
//! to; its owners among the keystore accounts sign for it.

use std::{collections::BTreeMap, future::IntoFuture, sync::Arc, time::Duration};

use alloy::{
    primitives::{Address, B256},
    providers::Provider,
    rpc::types::TransactionRequest,
};
use futures::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    api::SAFE_SERVICES,
    contracts::{CREATEX, ISafe, UNSUPPORTED_CHAINS},
    deploy::{Deployer, SafeConfig},
};
use crate::{
    daemon::{ControlError, Daemon},
    queue::{Kind, NewItem, Payload},
    rpc::RpcError,
    tx,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeAccount {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The owners and threshold when last read, or as created.
    pub owners: Vec<Address>,
    pub threshold: u64,
    pub version: String,
    /// How rahakott created it. Imported Safes have none, so they can't be deployed to more
    /// chains from here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<SafeConfig>,
    pub chains: BTreeMap<u64, ChainState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChainState {
    Deployed,
    /// Not deployed yet; it will be with its first transaction, or by `rahakott safe deploy`.
    Counterfactual,
}

impl SafeAccount {
    /// `safe:treasury`, or `safe:0x1234…abcd` without a name.
    pub fn label(&self, address: Address) -> String {
        match &self.name {
            Some(name) => format!("safe:{name}"),
            None => {
                let hex = address.to_checksum(None);
                format!("safe:{}…{}", &hex[..6], &hex[hex.len() - 4..])
            }
        }
    }

    fn matches(&self, address: Address, target: &str) -> bool {
        let name = target.strip_prefix("safe:").unwrap_or(target);
        target.parse::<Address>().ok() == Some(address) || self.name.as_deref() == Some(name)
    }
}

/// What a Safe's contract says on one chain.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OnChain {
    pub owners: Vec<Address>,
    pub threshold: u64,
    pub nonce: u64,
    pub version: String,
}

/// Reads a Safe's owners, threshold, nonce and version; `None` when there's no contract.
pub async fn read(d: &Daemon, chain_id: u64, safe: Address) -> Result<Option<OnChain>, String> {
    let provider = d.provider(chain_id).map_err(|e| e.message)?;
    let code = provider.get_code_at(safe).await.map_err(|e| RpcError::from_transport(e).message)?;
    if code.is_empty() {
        return Ok(None);
    }
    let contract = ISafe::new(safe, &provider);
    let (owners, threshold, nonce, version) = (contract.getOwners(), contract.getThreshold(), contract.nonce(), contract.VERSION());
    let (owners, threshold, nonce, version) = tokio::join!(owners.call(), threshold.call(), nonce.call(), version.call());
    let not_safe = |e: alloy::contract::Error| format!("{safe} doesn't answer like a Safe on chain {chain_id}: {e}");
    Ok(Some(OnChain {
        owners: owners.map_err(not_safe)?,
        threshold: threshold.map_err(not_safe)?.saturating_to(),
        nonce: nonce.map_err(not_safe)?.saturating_to(),
        version: version.map_err(not_safe)?,
    }))
}

impl Daemon {
    pub fn safes(&self) -> BTreeMap<Address, SafeAccount> {
        self.state.lock().unwrap().safes.clone()
    }

    pub fn safe(&self, address: Address) -> Option<SafeAccount> {
        self.state.lock().unwrap().safes.get(&address).cloned()
    }

    /// The Safe a CLI target names: its address, its name, or `safe:<name>`.
    pub fn resolve_safe(&self, target: &str) -> Result<(Address, SafeAccount), ControlError> {
        self.safes()
            .into_iter()
            .find(|(address, safe)| safe.matches(*address, target))
            .ok_or_else(|| ControlError::new(format!("no Safe matches `{target}`; add it with `rahakott safe add`")))
    }

    fn store_safe(&self, address: Address, safe: SafeAccount) -> Result<(), ControlError> {
        self.update_state(|state| Ok(state.safes.insert(address, safe)))?;
        self.emit(crate::daemon::WalletEvent::AccountsChanged);
        Ok(())
    }

    /// Chains Safe runs a Transaction Service on, among the configured ones.
    pub fn safe_chains(&self) -> Vec<u64> {
        self.chains().into_iter().map(|(id, _)| id).filter(|id| SAFE_SERVICES.iter().any(|(s, _)| s == id)).collect()
    }

    /// Imports a deployed Safe, looking for it on `chains` (every chain with a Safe Transaction
    /// Service when empty).
    pub async fn safe_add(&self, address: Address, name: Option<String>, chains: Vec<u64>) -> Result<Value, ControlError> {
        if self.keyring.lock().unwrap().contains(address) {
            return Err(ControlError::new(format!("{address} is a keystore account, not a Safe")));
        }
        self.check_safe_name(name.as_deref(), Some(address))?;
        let chains = if chains.is_empty() { self.safe_chains() } else { chains };
        let found = join_all(chains.iter().map(|&chain_id| async move { (chain_id, read(self, chain_id, address).await) })).await;
        let mut deployed: Vec<(u64, OnChain)> = vec![];
        let mut errors = vec![];
        for (chain_id, result) in found {
            match result {
                Ok(Some(on_chain)) => deployed.push((chain_id, on_chain)),
                Ok(None) => {}
                Err(err) => errors.push(format!("{}: {err}", self.chain_label(chain_id))),
            }
        }
        let Some((_, first)) = deployed.first() else {
            let checked = if errors.is_empty() { String::new() } else { format!(" ({})", errors.join("; ")) };
            return Err(ControlError::new(format!("no Safe at {address} on the chains checked{checked}")));
        };
        let mut safe = self.safe(address).unwrap_or(SafeAccount {
            name: None,
            owners: first.owners.clone(),
            threshold: first.threshold,
            version: first.version.clone(),
            config: None,
            chains: BTreeMap::new(),
        });
        safe.name = name.or(safe.name);
        for (chain_id, _) in &deployed {
            safe.chains.insert(*chain_id, ChainState::Deployed);
        }
        // Owners can differ between chains once they've been changed on one.
        let differing: Vec<String> = deployed
            .iter()
            .filter(|(_, c)| c.owners != first.owners || c.threshold != first.threshold)
            .map(|(id, _)| self.chain_label(*id))
            .collect();
        self.store_safe(address, safe.clone())?;
        Ok(json!({
            "address": address,
            "label": safe.label(address),
            "chains": deployed.iter().map(|(id, _)| json!({ "chainId": id, "chain": self.chain_label(*id) })).collect::<Vec<_>>(),
            "owners": first.owners,
            "threshold": first.threshold,
            "version": first.version,
            "differing": differing,
            "errors": errors,
        }))
    }

    fn check_safe_name(&self, name: Option<&str>, except: Option<Address>) -> Result<(), ControlError> {
        let Some(name) = name else { return Ok(()) };
        if name.is_empty() || name.parse::<Address>().is_ok() || name.contains(char::is_whitespace) || name.contains(':') {
            return Err(ControlError::new(format!("`{name}` can't be a Safe name; use letters, digits and dashes")));
        }
        if self.safes().iter().any(|(a, s)| Some(*a) != except && s.name.as_deref() == Some(name)) {
            return Err(ControlError::new(format!("another Safe is already named {name}")));
        }
        Ok(())
    }

    /// Checks a new Safe's setup and every chain it's meant for: its predicted address, whether
    /// the contracts it needs are there, and whether Safe sponsors creating it.
    pub async fn safe_plan(&self, config: &SafeConfig, chains: &[u64]) -> Result<Value, ControlError> {
        config.validate().map_err(ControlError::new)?;
        if chains.is_empty() {
            return Err(ControlError::new("pick at least one chain"));
        }
        let address = config.address();
        let checks = join_all(chains.iter().map(|&chain_id| async move { (chain_id, self.check_chain(config, address, chain_id).await) })).await;
        let chains: Vec<Value> = checks
            .into_iter()
            .map(|(chain_id, check)| {
                let mut v = check;
                v["chainId"] = json!(chain_id);
                v["chain"] = json!(self.chain_label(chain_id));
                v
            })
            .collect();
        Ok(json!({
            "address": address,
            "deployer": config.deployer_label(),
            "requiredSender": config.required_sender(),
            "known": self.safe(address).is_some(),
            "chains": chains,
        }))
    }

    async fn check_chain(&self, config: &SafeConfig, address: Address, chain_id: u64) -> Value {
        match self.has_safe_code(address, chain_id).await {
            Ok(true) => json!({ "deployed": true, "sponsored": false }),
            Ok(false) => self.deployment_requirements(config, chain_id).await,
            Err(err) => json!({ "problem": err }),
        }
    }

    async fn has_safe_code(&self, address: Address, chain_id: u64) -> Result<bool, String> {
        let provider = self.provider(chain_id).map_err(|e| e.message)?;
        provider.get_code_at(address).await.map(|code| !code.is_empty()).map_err(|e| RpcError::from_transport(e).message)
    }

    async fn deployment_requirements(&self, config: &SafeConfig, chain_id: u64) -> Value {
        if UNSUPPORTED_CHAINS.contains(&chain_id) {
            return json!({ "problem": "Safe's contracts aren't at their usual addresses on this chain" });
        }
        let provider = match self.provider(chain_id) {
            Ok(p) => p,
            Err(e) => return json!({ "problem": e.message }),
        };
        let deployment = config.version.deployment();
        let mut needed: Vec<(&str, Address)> = deployment.contracts().to_vec();
        if matches!(config.deployer, Deployer::Createx { .. }) {
            needed[0] = ("CreateX", CREATEX);
        } else {
            needed.push(("MultiSendCallOnly", deployment.multi_send_call_only));
        }
        let codes = join_all(needed.iter().map(|(_, a)| provider.get_code_at(*a).into_future())).await;
        let mut missing = vec![];
        for ((name, _), code) in needed.iter().zip(codes) {
            match code {
                Ok(code) if code.is_empty() => missing.push(*name),
                Ok(_) => {}
                Err(e) => return json!({ "problem": RpcError::from_transport(e).message }),
            }
        }
        if !missing.is_empty() {
            return json!({ "problem": format!("{} not deployed here", missing.join(", ")) });
        }
        // Safe only sponsors creation through its own factory.
        let sponsored = match (config.deployer, self.safe_services.relay(chain_id)) {
            (Deployer::Factory, Some(relay)) => relay.relayer().await.ok().flatten().is_some_and(|r| r.safe_creation_sponsored),
            _ => false,
        };
        json!({ "deployed": false, "sponsored": sponsored })
    }

    /// Records a new Safe, counterfactual on every chain until it's deployed.
    pub async fn safe_create(&self, config: SafeConfig, chains: Vec<u64>, name: Option<String>) -> Result<Value, ControlError> {
        let plan = self.safe_plan(&config, &chains).await?;
        let address = config.address();
        self.check_safe_name(name.as_deref(), Some(address))?;
        let problems: Vec<String> = plan["chains"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| Some(format!("{}: {}", c["chain"].as_str()?, c["problem"].as_str()?)))
            .collect();
        if !problems.is_empty() {
            return Err(ControlError::new(format!("can't create the Safe on {}", problems.join("; "))));
        }
        let mut safe = self.safe(address).unwrap_or(SafeAccount {
            name: None,
            owners: config.owners.clone(),
            threshold: config.threshold,
            version: config.version.as_str().to_owned(),
            config: Some(config.clone()),
            chains: BTreeMap::new(),
        });
        safe.name = name.or(safe.name);
        for c in plan["chains"].as_array().into_iter().flatten() {
            let chain_id = c["chainId"].as_u64().unwrap_or_default();
            let state = if c["deployed"].as_bool().unwrap_or(false) { ChainState::Deployed } else { ChainState::Counterfactual };
            safe.chains.insert(chain_id, state);
        }
        self.store_safe(address, safe.clone())?;
        tracing::info!(%address, label = safe.label(address), "safe created");
        Ok(json!({ "address": address, "label": safe.label(address), "plan": plan }))
    }

    pub fn safe_remove(&self, target: &str) -> Result<Value, ControlError> {
        let (address, safe) = self.resolve_safe(target)?;
        let selected = self.update_state(|state| {
            state.safes.remove(&address);
            let selected = state.selected == Some(address);
            if selected {
                state.selected = None;
            }
            Ok(selected)
        })?;
        self.emit(crate::daemon::WalletEvent::AccountsChanged);
        Ok(json!({ "address": address, "label": safe.label(address), "deselected": selected }))
    }

    /// A Safe and what each of its chains says now. Chains it was counterfactual on are marked
    /// deployed once it's there, whoever deployed it.
    pub async fn safe_show(&self, target: &str) -> Result<Value, ControlError> {
        let (address, mut safe) = self.resolve_safe(target)?;
        let chain_ids: Vec<u64> = safe.chains.keys().copied().collect();
        let reads = join_all(chain_ids.iter().map(|&id| async move { (id, read(self, id, address).await) })).await;
        let mut chains = vec![];
        let mut changed = false;
        for (chain_id, read) in reads {
            let mut entry = json!({ "chainId": chain_id, "chain": self.chain_label(chain_id) });
            match read {
                Ok(Some(on_chain)) => {
                    if safe.chains.get(&chain_id) != Some(&ChainState::Deployed) {
                        safe.chains.insert(chain_id, ChainState::Deployed);
                        changed = true;
                    }
                    entry["state"] = json!("deployed");
                    entry["onChain"] = json!(on_chain);
                }
                Ok(None) => entry["state"] = json!("counterfactual"),
                Err(error) => {
                    entry["state"] = json!(safe.chains.get(&chain_id));
                    entry["error"] = json!(error);
                }
            }
            if let Ok(provider) = self.provider(chain_id)
                && let Ok(balance) = provider.get_balance(address).await
            {
                entry["balance"] = json!(format!("{} {}", tx::eth(balance), self.chain(chain_id).map(|c| c.symbol).unwrap_or_default()));
            }
            chains.push(entry);
        }
        if changed {
            self.store_safe(address, safe.clone())?;
        }
        let keyring = self.keyring.lock().unwrap();
        let owners: Vec<Value> =
            safe.owners.iter().map(|o| json!({ "address": o, "local": keyring.contains(*o) })).collect();
        drop(keyring);
        Ok(json!({
            "address": address,
            "label": safe.label(address),
            "name": safe.name,
            "owners": owners,
            "threshold": safe.threshold,
            "version": safe.version,
            "deployer": safe.config.as_ref().map(SafeConfig::deployer_label),
            "selected": self.selected() == Some(address),
            "chains": chains,
        }))
    }

    /// Deploys a Safe on one chain. Paid by `from`, the deployment is an ordinary transaction in
    /// the queue, approved like any other; relayed, Safe pays and this waits for it to land.
    pub async fn safe_deploy(
        self: &Arc<Self>,
        target: &str,
        chain_id: u64,
        from: Option<Address>,
        relay: bool,
        progress: impl Fn(String),
    ) -> Result<Value, ControlError> {
        let (address, safe) = self.resolve_safe(target)?;
        if self.has_safe_code(address, chain_id).await? {
            self.mark_deployed(address, chain_id)?;
            return Ok(json!({ "address": address, "chainId": chain_id, "alreadyDeployed": true }));
        }
        let config = safe.config.clone().ok_or_else(|| {
            ControlError::new(format!("{} was imported, so rahakott doesn't know its setup to deploy it", safe.label(address)))
        })?;
        config.validate().map_err(ControlError::new)?;
        let check = self.deployment_requirements(&config, chain_id).await;
        if let Some(problem) = check["problem"].as_str() {
            return Err(ControlError::new(format!("can't deploy on {}: {problem}", self.chain_label(chain_id))));
        }
        let (to, data) = config.deploy_call();
        if relay {
            if !check["sponsored"].as_bool().unwrap_or(false) {
                return Err(ControlError::new(match config.deployer {
                    Deployer::Createx { .. } => "Safe only sponsors Safes created through its own factory".to_owned(),
                    Deployer::Factory => format!("Safe doesn't sponsor creating Safes on {}", self.chain_label(chain_id)),
                }));
            }
            let relay = self.safe_services.relay(chain_id).ok_or_else(|| ControlError::new("Safe's services are off"))?;
            progress(format!("submitting deployment of {address} to Safe's relay…"));
            let task = relay.relay(to, &data, config.version.as_str(), None).await?;
            progress(format!("relay task {task} submitted · checking for contract code on {}…", self.chain_label(chain_id)));
            tracing::info!(%address, chain_id, task, "safe creation relayed");
            // The relay can keep reporting pending after the factory has deployed the Safe.
            let included = relay.wait(&task);
            tokio::pin!(included);
            let mut hash = None;
            let mut failure = None;
            let start = tokio::time::Instant::now();
            loop {
                tokio::select! {
                    result = &mut included, if hash.is_none() => match result {
                        Ok(tx) => {
                            progress(format!("relay reported transaction {tx}"));
                            hash = Some(tx);
                        }
                        Err(err) => failure = Some(err),
                    },
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
                match self.has_safe_code(address, chain_id).await {
                    Ok(true) => {
                        self.mark_deployed(address, chain_id)?;
                        return Ok(json!({ "address": address, "chainId": chain_id, "hash": hash, "relayed": true, "task": task }));
                    }
                    Ok(_) => progress(format!("{}s · no contract code at {address} yet", start.elapsed().as_secs())),
                    Err(err) => progress(format!("{}s · deployment check failed: {err}", start.elapsed().as_secs())),
                }
                if let Some(err) = failure {
                    return Err(ControlError::new(err));
                }
                if start.elapsed() >= Duration::from_secs(180) {
                    return Err(ControlError::new(format!(
                        "couldn't confirm deployment for relay task {task} within three minutes; check `rahakott safe show {address}` before retrying"
                    )));
                }
            }
        }
        let from = from.or(config.required_sender()).ok_or_else(|| ControlError::new("pass the account that pays for the deployment"))?;
        if let Some(required) = config.required_sender()
            && required != from
        {
            return Err(ControlError::new(format!("this Safe's CreateX salt only lets {required} deploy it")));
        }
        if !self.keyring.lock().unwrap().contains(from) {
            return Err(ControlError::new(format!("{from} isn't in any known keystore")));
        }
        let request = TransactionRequest::default().from(from).to(to).input(data.into());
        let mut prepared = tx::prepare(self, request, chain_id, true, Default::default()).await?;
        prepared.context = vec![
            ("safe".to_owned(), address.to_string()),
            ("owners".into(), config.owners.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n")),
            ("threshold".into(), format!("{} of {}", config.threshold, config.owners.len())),
            ("deployer".into(), config.deployer_label()),
        ];
        let mut details = prepared.details();
        self.ens.annotate(self, chain_id, &mut details).await;
        let waiter = self
            .push(NewItem {
                kind: Kind::Transaction,
                origin: "rahakott".into(),
                method: "safe_deploy".into(),
                account: Some(from),
                chain_id,
                summary: format!(
                    "{}deploy Safe {address} ({} of {})",
                    if prepared.simulation.is_some() { "⚠ reverts · " } else { "" },
                    config.threshold,
                    config.owners.len()
                ),
                details,
                data: prepared.data(),
                payload: Payload::Transaction(Box::new(prepared)),
                dedupe: Some(format!("safe-deploy:{chain_id}:{address}")),
            })
            .await;
        let id = waiter.id;
        let d = self.clone();
        tokio::spawn(async move {
            if let Ok(hash) = waiter.wait().await
                && let Ok(hash) = serde_json::from_value::<B256>(hash)
            {
                d.watch_deployment(address, chain_id, hash).await;
            }
        });
        Ok(json!({ "address": address, "chainId": chain_id, "id": id }))
    }

    /// Waits for a deployment transaction and marks the Safe deployed once its code is there.
    pub(crate) async fn watch_deployment(&self, address: Address, chain_id: u64, hash: B256) {
        let Ok(provider) = self.provider(chain_id) else { return };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(_)) = provider.get_transaction_receipt(hash).await {
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if provider.get_code_at(address).await.is_ok_and(|code| !code.is_empty()) {
            tracing::info!(%address, chain_id, %hash, "safe deployed");
            if let Err(e) = self.mark_deployed(address, chain_id) {
                tracing::error!(%address, chain_id, %e, "could not record Safe deployment");
            }
        } else {
            tracing::warn!(%address, chain_id, %hash, "safe deployment didn't leave code at the address");
        }
    }

    pub(crate) fn mark_deployed(&self, address: Address, chain_id: u64) -> Result<(), ControlError> {
        self.update_state(|state| {
            if let Some(safe) = state.safes.get_mut(&address) {
                safe.chains.insert(chain_id, ChainState::Deployed);
            }
            Ok(())
        })
    }
}

//! Proposers ("delegates" in Safe's API): accounts the Transaction Service takes transactions from
//! for a Safe without them being owners. An owner registers one by signing the service's
//! `Delegate` message. A proposer's transactions still need the owners' signatures.

use std::{
    borrow::Cow,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use alloy::{
    dyn_abi::TypedData,
    primitives::{Address, Bytes, U256},
    sol,
    sol_types::Eip712Domain,
};
use futures::future::join_all;
use serde_json::{Value, json};

use super::{
    account::{self, ChainState, SafeAccount},
    api::Delegate as Registration,
};
use crate::daemon::{ControlError, Daemon};

sol! {
    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    struct Delegate {
        address delegateAddress;
        uint256 totp;
    }
}

/// How long a Safe's proposers are remembered for showing who can propose.
const CACHE: Duration = Duration::from_secs(300);

/// Keystore proposers by Safe and chain, with when they were read.
pub type Cache = std::collections::HashMap<(Address, u64), (Instant, Vec<Address>)>;

/// The service's `Delegate` message: the proposer and the current hour, which the service takes
/// for that hour and the next. Without a chain, one signature serves every chain's service.
pub fn typed_data(delegate: Address, chain_id: Option<u64>) -> TypedData {
    let hour = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() / 3600;
    typed_data_at(delegate, chain_id, hour)
}

fn typed_data_at(delegate: Address, chain_id: Option<u64>, hour: u64) -> TypedData {
    let domain = Eip712Domain::new(
        Some(Cow::Borrowed("Safe Transaction Service")),
        Some(Cow::Borrowed("1.0")),
        chain_id.map(U256::from),
        None,
        None,
    );
    TypedData::from_struct(&Delegate { delegateAddress: delegate, totp: U256::from(hour) }, Some(domain))
}

impl Daemon {
    /// The chains a Safe's proposers are managed on: `chains`, or every chain it's deployed on
    /// with a Transaction Service.
    fn proposer_chains(&self, address: Address, safe: &SafeAccount, chains: Vec<u64>) -> Result<Vec<u64>, ControlError> {
        let chains: Vec<u64> = if chains.is_empty() {
            safe.chains
                .iter()
                .filter(|(id, state)| **state == ChainState::Deployed && self.safe_services.tx_service(**id).is_some())
                .map(|(id, _)| *id)
                .collect()
        } else {
            chains
        };
        if chains.is_empty() {
            return Err(ControlError::new(format!(
                "{} isn't deployed on any chain with a Safe Transaction Service",
                safe.label(address)
            )));
        }
        for chain_id in &chains {
            if self.safe_services.tx_service(*chain_id).is_none() {
                return Err(ControlError::new(format!("there's no Safe Transaction Service for {}", self.chain_label(*chain_id))));
            }
        }
        Ok(chains)
    }

    /// The Safe's owners on a chain, which must be deployed there.
    async fn deployed_owners(&self, address: Address, safe: &SafeAccount, chain_id: u64) -> Result<Vec<Address>, String> {
        match account::read(self, chain_id, address).await? {
            Some(on_chain) => Ok(on_chain.owners),
            None => Err(format!("{} isn't deployed on {}", safe.label(address), self.chain_label(chain_id))),
        }
    }

    /// A Safe's proposers on one chain: registered for it, or for every Safe of one of its owners.
    pub async fn proposers(&self, safe: Address, chain_id: u64, owners: &[Address]) -> Result<Vec<Registration>, String> {
        let service = self.safe_services.tx_service(chain_id).ok_or("Safe's services are off")?;
        let mut all = service.delegates(Some(safe), None).await?;
        for owner in owners {
            for d in service.delegates(None, Some(*owner)).await? {
                if d.safe.is_none() && !all.iter().any(|known| known.delegate == d.delegate && known.delegator == d.delegator) {
                    all.push(d);
                }
            }
        }
        let local: Vec<Address> = {
            let keyring = self.keyring.lock().unwrap();
            all.iter().map(|d| d.delegate).filter(|d| keyring.contains(*d)).collect()
        };
        self.safe_proposers.lock().unwrap().insert((safe, chain_id), (Instant::now(), local));
        Ok(all)
    }

    /// Keystore accounts that may propose for a Safe on a chain, remembered for a few minutes.
    pub async fn local_proposers(&self, safe: Address, chain_id: u64, owners: &[Address]) -> Vec<Address> {
        if let Some((at, local)) = self.safe_proposers.lock().unwrap().get(&(safe, chain_id))
            && at.elapsed() < CACHE
        {
            return local.clone();
        }
        match self.proposers(safe, chain_id, owners).await {
            Ok(_) => self.safe_proposers.lock().unwrap().get(&(safe, chain_id)).map(|(_, l)| l.clone()).unwrap_or_default(),
            Err(err) => {
                tracing::debug!(%safe, chain_id, err, "safe proposers");
                vec![]
            }
        }
    }

    pub async fn safe_proposer_list(&self, target: &str, chains: Vec<u64>) -> Result<Value, ControlError> {
        let (address, safe) = self.resolve_safe(target)?;
        let chains = self.proposer_chains(address, &safe, chains)?;
        let results = join_all(chains.iter().map(|&chain_id| {
            let safe = &safe;
            async move {
                let owners = self.deployed_owners(address, safe, chain_id).await?;
                self.proposers(address, chain_id, &owners).await
            }
        }))
        .await;
        let mut proposers = vec![];
        let mut errors = vec![];
        for (chain_id, result) in chains.iter().zip(results) {
            match result {
                Ok(list) => {
                    for d in list {
                        let local = self.keyring.lock().unwrap().contains(d.delegate);
                        proposers.push(json!({
                            "chainId": chain_id,
                            "chain": self.chain_label(*chain_id),
                            "proposer": d.delegate,
                            "addedBy": d.delegator,
                            "label": d.label,
                            "expires": d.expiry_date,
                            "allSafes": d.safe.is_none(),
                            "local": local,
                        }));
                    }
                }
                Err(err) => errors.push(format!("{}: {err}", self.chain_label(*chain_id))),
            }
        }
        Ok(json!({ "address": address, "label": safe.label(address), "proposers": proposers, "errors": errors }))
    }

    /// Lets `proposer` propose transactions for a Safe, signed by a keystore owner (`by`, or the
    /// first one that needs no password). One signature, without a chain, serves every chain.
    #[allow(clippy::too_many_arguments)]
    pub async fn safe_proposer_add(
        &self,
        target: &str,
        proposer: Address,
        chains: Vec<u64>,
        by: Option<Address>,
        label: String,
        expiry: Option<String>,
        all_safes: bool,
        password: Option<String>,
        dry_run: bool,
    ) -> Result<Value, ControlError> {
        let (address, safe) = self.resolve_safe(target)?;
        let chains = self.proposer_chains(address, &safe, chains)?;
        if label.trim().is_empty() || label.chars().count() > 50 {
            return Err(ControlError::new("the label must be 1 to 50 characters"));
        }
        let owners = self.deployed_owners(address, &safe, chains[0]).await?;
        let by = match by {
            Some(by) if !owners.contains(&by) => {
                return Err(ControlError::new(format!("{by} isn't an owner of {}", safe.label(address))));
            }
            Some(by) => by,
            None => super::multisig::default_signers(self, &owners, &Default::default(), owners.len() as u64)
                .first()
                .copied()
                .ok_or_else(|| ControlError::new(format!("none of {}'s owners is a keystore account", safe.label(address))))?,
        };
        if !self.keyring.lock().unwrap().contains(by) {
            return Err(ControlError::new(format!("{by} isn't in any known keystore")));
        }
        let chain_labels: Vec<String> = chains.iter().map(|id| self.chain_label(*id)).collect();
        if dry_run {
            let keyring = self.keyring.lock().unwrap();
            return Ok(json!({
                "by": by,
                "needsPassword": keyring.needs_password(by),
                "ledger": keyring.ledger(by).is_some(),
                "chains": chain_labels,
            }));
        }
        let signature = self.sign_delegate(by, proposer, password).await?;
        let safe_param = (!all_safes).then_some(address);
        let mut added = vec![];
        let mut errors = vec![];
        for chain_id in &chains {
            let service = self.safe_services.tx_service(*chain_id).expect("checked above");
            match service.add_delegate(safe_param, proposer, by, &signature, &label, expiry.as_deref()).await {
                Ok(()) => added.push(self.chain_label(*chain_id)),
                Err(err) => errors.push(format!("{}: {err}", self.chain_label(*chain_id))),
            }
            self.safe_proposers.lock().unwrap().remove(&(address, *chain_id));
        }
        if added.is_empty() {
            return Err(ControlError::new(errors.join("; ")));
        }
        tracing::info!(safe = %address, %proposer, %by, ?added, "proposer added");
        Ok(json!({ "label": safe.label(address), "proposer": proposer, "by": by, "added": added, "errors": errors }))
    }

    /// Removes a proposer, signed by the owner who added it or by the proposer itself.
    pub async fn safe_proposer_remove(
        &self,
        target: &str,
        proposer: Address,
        chains: Vec<u64>,
        by: Option<Address>,
        password: Option<String>,
        dry_run: bool,
    ) -> Result<Value, ControlError> {
        let (address, safe) = self.resolve_safe(target)?;
        let chains = self.proposer_chains(address, &safe, chains)?;
        let mut registrations: Vec<(u64, Registration)> = vec![];
        let mut errors = vec![];
        for chain_id in &chains {
            let found = match self.deployed_owners(address, &safe, *chain_id).await {
                Ok(owners) => self.proposers(address, *chain_id, &owners).await,
                Err(err) => Err(err),
            };
            match found {
                Ok(list) => registrations.extend(list.into_iter().filter(|d| d.delegate == proposer).map(|d| (*chain_id, d))),
                Err(err) => errors.push(format!("{}: {err}", self.chain_label(*chain_id))),
            }
        }
        if registrations.is_empty() {
            let checked = if errors.is_empty() { String::new() } else { format!(" ({})", errors.join("; ")) };
            return Err(ControlError::new(format!("{proposer} isn't a proposer of {}{checked}", safe.label(address))));
        }
        let by = match by {
            Some(by) => by,
            None => {
                let keyring = self.keyring.lock().unwrap();
                registrations
                    .iter()
                    .map(|(_, d)| d.delegator)
                    .chain([proposer])
                    .find(|a| keyring.contains(*a))
                    .ok_or_else(|| ControlError::new("neither the owner who added it nor the proposer is a keystore account"))?
            }
        };
        if registrations.iter().any(|(_, d)| by != d.delegator && by != proposer) {
            return Err(ControlError::new(format!("only the owner who added {proposer} or the proposer itself can remove it")));
        }
        if !self.keyring.lock().unwrap().contains(by) {
            return Err(ControlError::new(format!("{by} isn't in any known keystore")));
        }
        if dry_run {
            let keyring = self.keyring.lock().unwrap();
            let chains: Vec<String> = registrations.iter().map(|(id, _)| self.chain_label(*id)).collect();
            return Ok(json!({
                "by": by,
                "needsPassword": keyring.needs_password(by),
                "ledger": keyring.ledger(by).is_some(),
                "chains": chains,
            }));
        }
        let signature = self.sign_delegate(by, proposer, password).await?;
        let mut removed = vec![];
        for (chain_id, registration) in &registrations {
            let service = self.safe_services.tx_service(*chain_id).expect("checked above");
            match service.remove_delegate(registration.safe, proposer, registration.delegator, &signature).await {
                Ok(()) => removed.push(self.chain_label(*chain_id)),
                Err(err) => errors.push(format!("{}: {err}", self.chain_label(*chain_id))),
            }
            self.safe_proposers.lock().unwrap().remove(&(address, *chain_id));
        }
        if removed.is_empty() {
            return Err(ControlError::new(errors.join("; ")));
        }
        tracing::info!(safe = %address, %proposer, %by, ?removed, "proposer removed");
        Ok(json!({ "label": safe.label(address), "proposer": proposer, "by": by, "removed": removed, "errors": errors }))
    }

    async fn sign_delegate(&self, by: Address, proposer: Address, password: Option<String>) -> Result<Bytes, ControlError> {
        let signer = self.signer(by, password).await?;
        let signature = signer
            .sign_typed_data(&typed_data(proposer, None))
            .await
            .map_err(|e| ControlError::new(format!("signing as {by} failed: {e}")))?;
        Ok(Bytes::from(signature.as_bytes().to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use alloy::primitives::address;

    use super::*;

    /// The message as the Transaction Service builds it (`DelegateSignatureHelperV2`).
    #[test]
    fn matches_the_services_message() {
        let delegate = address!("0x70997970C51812dc3A010C7d01b50e0d17dc79C8");
        for chain_id in [None, Some(11155111u64)] {
            let mut payload = json!({
                "types": {
                    "EIP712Domain": [{ "name": "name", "type": "string" }, { "name": "version", "type": "string" }],
                    "Delegate": [{ "name": "delegateAddress", "type": "address" }, { "name": "totp", "type": "uint256" }],
                },
                "primaryType": "Delegate",
                "domain": { "name": "Safe Transaction Service", "version": "1.0" },
                "message": { "delegateAddress": delegate, "totp": 493_000 },
            });
            if let Some(chain_id) = chain_id {
                payload["types"]["EIP712Domain"].as_array_mut().unwrap().push(json!({ "name": "chainId", "type": "uint256" }));
                payload["domain"]["chainId"] = json!(chain_id);
            }
            let service: TypedData = serde_json::from_value(payload).unwrap();
            assert_eq!(
                typed_data_at(delegate, chain_id, 493_000).eip712_signing_hash().unwrap(),
                service.eip712_signing_hash().unwrap()
            );
        }
    }
}

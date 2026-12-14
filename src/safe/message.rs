//! Messages signed by a Safe (EIP-1271). A dapp's `personal_sign` or `eth_signTypedData_v4` from a
//! Safe is signed by its owners as a `SafeMessage` over the message's hash, which the Safe's
//! fallback handler checks in `isValidSignature`. When the keystore owners alone meet the
//! threshold, the dapp gets the signature at once; otherwise the message goes to the Transaction
//! Service and the dapp waits until enough owners have signed there. A Safe that isn't deployed
//! yet signs with ERC-6492, which tells verifiers how to deploy it first.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use alloy::{
    dyn_abi::TypedData,
    primitives::{Address, B256, Bytes, b256},
    sol,
    sol_types::{SolStruct, SolValue},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    account,
    deploy::Deployer,
    multisig::default_signers,
    tx::{self as safe_tx, domain},
};
use crate::{
    daemon::{ApproveParams, ControlError, Daemon},
    queue::Payload,
    rpc::RpcError,
};

sol! {
    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    struct SafeMessage {
        bytes message;
    }
}

/// ERC-6492's suffix for signatures of contracts that aren't deployed yet.
const ERC6492_SUFFIX: B256 = b256!("0x6492649264926492649264926492649264926492649264926492649264926492");

#[derive(Debug, Clone)]
pub struct PreparedSafeMessage {
    pub safe: Address,
    pub label: String,
    pub chain_id: u64,
    pub owners: Vec<Address>,
    pub threshold: u64,
    pub deployed: bool,
    /// The hash the dapp verifies: the EIP-191 hash of a message, or the EIP-712 hash of typed data.
    pub data_hash: B256,
    /// The hash owners sign: `SafeMessage` over `data_hash`, in the Safe's domain.
    pub hash: B256,
    /// The message as the Transaction Service takes it: the text, or the typed data.
    pub message: Value,
    pub signatures: BTreeMap<Address, Bytes>,
    pub proposed: bool,
    /// Local signatures still to upload, including any from a failed approval.
    unshared: BTreeSet<Address>,
    waiting: bool,
}

impl PreparedSafeMessage {
    fn safe_message(&self) -> SafeMessage {
        SafeMessage { message: self.data_hash.abi_encode().into() }
    }

    fn typed_data(&self) -> TypedData {
        TypedData::from_struct(&self.safe_message(), Some(domain(self.chain_id, self.safe)))
    }

    /// Rows for the queue, after the message itself.
    pub fn rows(&self) -> Vec<(String, String)> {
        let mut rows = vec![
            ("safe".to_owned(), format!("{} ({} of {} owners must sign)", self.safe, self.threshold, self.owners.len())),
            ("safe message".into(), self.hash.to_string()),
            ("signatures".into(), format!("{} of {} needed", self.signatures.len(), self.threshold)),
        ];
        for owner in self.signatures.keys() {
            rows.push(("signed by".into(), owner.to_string()));
        }
        if !self.deployed {
            rows.push(("⚠ not deployed".into(), "the signature carries the Safe's deployment (ERC-6492) for verifiers".into()));
        }
        rows
    }
}

/// Prepares a message from `safe` for the queue, with the signatures the Transaction Service
/// already holds.
pub async fn prepare(d: &Daemon, safe: Address, chain_id: u64, data_hash: B256, message: Value) -> Result<PreparedSafeMessage, RpcError> {
    let account = d.safe(safe).ok_or_else(|| RpcError::invalid_params(format!("{safe} isn't a known Safe")))?;
    let label = account.label(safe);
    let (owners, threshold, deployed) = match account::read(d, chain_id, safe).await.map_err(RpcError::internal)? {
        Some(on_chain) => (on_chain.owners, on_chain.threshold, true),
        None => match &account.config {
            Some(config) if account.chains.contains_key(&chain_id) && config.deployer == Deployer::Factory => {
                (account.owners.clone(), account.threshold, false)
            }
            Some(_) if account.chains.contains_key(&chain_id) => {
                return Err(RpcError::invalid_params(format!(
                    "{label} isn't deployed on {}, and only a Safe from Safe's factory can sign before it is; deploy it first",
                    d.chain_label(chain_id)
                )));
            }
            _ => return Err(RpcError::invalid_params(format!("{label} isn't on {}", d.chain_label(chain_id)))),
        },
    };
    let mut prepared = PreparedSafeMessage {
        safe,
        label,
        chain_id,
        owners,
        threshold,
        deployed,
        data_hash,
        hash: B256::ZERO,
        message,
        signatures: BTreeMap::new(),
        proposed: false,
        unshared: BTreeSet::new(),
        waiting: false,
    };
    prepared.hash = prepared.safe_message().eip712_signing_hash(&domain(chain_id, safe));
    if deployed
        && let Some(service) = d.safe_services.tx_service(chain_id)
        && let Ok(known) = message_status(&service, prepared.hash).await
    {
        prepared.proposed = true;
        prepared.signatures = known.signatures(&prepared);
    }
    Ok(prepared)
}

type Approval = Result<(Value, Value), (ControlError, Option<Payload>)>;

pub async fn approve(d: &Arc<Daemon>, params: &ApproveParams, mut pm: PreparedSafeMessage) -> Approval {
    let keep = |p: &PreparedSafeMessage| Some(Payload::SafeMessage(Box::new(p.clone())));
    let err = |message: String, p: &PreparedSafeMessage| (ControlError::new(message), keep(p));
    // A previous upload may have reached the service even if its response didn't reach us.
    if !params.dry_run && !pm.unshared.is_empty() && pm.deployed
        && let Some(service) = d.safe_services.tx_service(pm.chain_id)
        && let Ok(status) = message_status(&service, pm.hash).await
    {
        pm.proposed = true;
        for (owner, signature) in status.signatures(&pm) {
            pm.signatures.insert(owner, signature);
            pm.unshared.remove(&owner);
        }
    }
    let signers = match &params.signers {
        Some(signers) => signers.clone(),
        None => default_signers(d, &pm.owners, &pm.signatures, pm.threshold),
    };
    if params.dry_run {
        return Ok((Value::Null, preview(d, &pm, &signers)));
    }
    let mut signed = vec![];
    for owner in signers {
        if !pm.owners.contains(&owner) {
            return Err(err(format!("{owner} isn't an owner of {}", pm.label), &pm));
        }
        if pm.signatures.contains_key(&owner) {
            continue;
        }
        let password = params.passwords.get(&owner).cloned().or_else(|| params.password.clone());
        let signer = match d.signer(owner, password).await {
            Ok(signer) => signer,
            Err(e) => return Err((e, keep(&pm))),
        };
        let signature = match signer.sign_typed_data(&pm.typed_data()).await {
            Ok(signature) => Bytes::from(signature.as_bytes().to_vec()),
            Err(e) => return Err(err(format!("signing as {owner} failed: {e}"), &pm)),
        };
        if safe_tx::signer(pm.hash, &signature) != Some(owner) {
            return Err(err(format!("{owner}'s signature doesn't recover to it"), &pm));
        }
        pm.signatures.insert(owner, signature);
        pm.unshared.insert(owner);
        signed.push(owner);
    }

    if pm.signatures.len() >= pm.threshold as usize {
        let signature = signature(d, &pm).map_err(|e| err(e, &pm))?;
        return Ok((json!(signature), json!({ "signed": signed, "signature": signature })));
    }

    // Not enough owners here: the others sign on the Transaction Service.
    let Some(service) = d.safe_services.tx_service(pm.chain_id).filter(|_| pm.deployed) else {
        return Err(err(
            format!("{} needs {} signatures and only {} owners can sign here", pm.label, pm.threshold, pm.signatures.len()),
            &pm,
        ));
    };
    while let Some(&owner) = pm.unshared.first() {
        let result = if pm.proposed {
            service.confirm_message(pm.hash, &pm.signatures[&owner]).await
        } else {
            service.propose_message(pm.safe, &pm.message, &pm.signatures[&owner]).await
        };
        if let Err(e) = result {
            return Err(err(format!("signed, but the Safe Transaction Service refused it: {e}"), &pm));
        }
        pm.proposed = true;
        pm.unshared.remove(&owner);
    }
    if !pm.waiting {
        pm.waiting = true;
        tokio::spawn(wait_for_owners(d.clone(), params.id, pm.clone()));
    }
    let missing = pm.threshold as usize - pm.signatures.len();
    Err((
        ControlError {
            code: ControlError::PENDING,
            message: format!(
                "signed; waiting for {missing} more owner{} to sign Safe message {} on the Safe Transaction Service",
                if missing == 1 { "" } else { "s" },
                pm.hash
            ),
        },
        keep(&pm),
    ))
}

/// The owners' signatures as the Safe checks them, wrapped with the deployment for a Safe that
/// isn't deployed yet.
fn signature(d: &Daemon, pm: &PreparedSafeMessage) -> Result<Bytes, String> {
    let packed = safe_tx::pack(&pm.signatures);
    if pm.deployed {
        return Ok(packed);
    }
    let config = d.safe(pm.safe).and_then(|s| s.config).ok_or("rahakott doesn't know this Safe's setup")?;
    let (factory, calldata) = config.deploy_call();
    let mut wrapped = (factory, calldata, packed).abi_encode_params();
    wrapped.extend_from_slice(ERC6492_SUFFIX.as_slice());
    Ok(wrapped.into())
}

/// Answers the dapp once the other owners have signed on the Transaction Service, while its
/// request is still queued.
async fn wait_for_owners(d: Arc<Daemon>, id: u64, pm: PreparedSafeMessage) {
    let Some(service) = d.safe_services.tx_service(pm.chain_id) else { return };
    loop {
        tokio::time::sleep(Duration::from_secs(10)).await;
        if d.queue.get(id).is_none() {
            return;
        }
        let Ok(status) = message_status(&service, pm.hash).await else { continue };
        let mut done = pm.clone();
        done.signatures = status.signatures(&pm);
        if done.signatures.len() >= pm.threshold as usize {
            let signature = safe_tx::pack(&done.signatures);
            tracing::info!(safe = %pm.safe, hash = %pm.hash, "safe message signed by its owners");
            d.queue.resolve(id, Ok(json!(signature)), "signed by the Safe's owners");
            return;
        }
    }
}

#[derive(Deserialize)]
struct MessageStatus {
    #[serde(default)]
    confirmations: Vec<super::api::Confirmation>,
}

impl MessageStatus {
    /// The valid owner signatures.
    fn signatures(&self, pm: &PreparedSafeMessage) -> BTreeMap<Address, Bytes> {
        self.confirmations
            .iter()
            .filter_map(|c| Some((c.owner, c.signature.clone()?)))
            .filter(|(owner, signature)| pm.owners.contains(owner) && safe_tx::signer(pm.hash, signature) == Some(*owner))
            .collect()
    }
}

async fn message_status(service: &super::api::TxService<'_>, hash: B256) -> Result<MessageStatus, String> {
    service.message(hash).await
}

fn preview(d: &Daemon, pm: &PreparedSafeMessage, signers: &[Address]) -> Value {
    let keyring = d.keyring.lock().unwrap();
    let local: Vec<Value> = pm
        .owners
        .iter()
        .filter(|o| keyring.contains(**o))
        .map(|o| {
            json!({
                "address": o,
                "signed": pm.signatures.contains_key(o),
                "needsPassword": keyring.needs_password(*o),
                "ledger": keyring.ledger(*o).is_some(),
            })
        })
        .collect();
    json!({
        "needsPassword": false,
        "safe": {
            "address": pm.safe,
            "message": true,
            "threshold": pm.threshold,
            "signed": pm.signatures.keys().collect::<Vec<_>>(),
            "local": local,
            "signers": signers,
            "enough": pm.signatures.len() + signers.len() >= pm.threshold as usize,
            "executors": [],
            "relay": null,
            "deployed": pm.deployed,
            "service": pm.deployed && d.safe_services.tx_service(pm.chain_id).is_some(),
        },
    })
}

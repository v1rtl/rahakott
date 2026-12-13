//! Safe transactions. An `execTransaction` call is unpacked into the call the Safe will make (a
//! MultiSend batch into each of its calls), and its signatures into the owners who gave them,
//! recovered from the Safe's hash of this transaction at its current nonce.

use alloy::{
    primitives::{Address, B256, Bytes, Signature, U256, address},
    providers::DynProvider,
    sol_types::SolCall,
};
use serde::Serialize;

use super::{
    contracts::{IMultiSend, ISafe},
    tx::{DELEGATECALL, SafeTx},
};
use crate::{
    daemon::Daemon,
    decode::{DecodedCall, contract_label},
    tx::{TokenAmount, eth, token_amount},
};

/// Safe's own MultiSend deployments (safe-global/safe-deployments v1.3.0 canonical and EIP-155,
/// v1.4.1, v1.5.0). Delegatecalling these is how a Safe batches calls.
const MULTI_SEND: [(Address, &str); 8] = [
    (address!("0xA238CBeb142c10Ef7Ad8442C6D1f9E89e07e7761"), "MultiSend"),
    (address!("0x998739BFdAAdde7C933B942a68053933098f9EDa"), "MultiSend"),
    (address!("0x38869bf66a61cF6bDB996A6aE40D5853Fd43B526"), "MultiSend"),
    (address!("0x218543288004CD07832472D464648173c77D7eB7"), "MultiSend"),
    (address!("0x40A2aCCbd92BCA938b02010E17A5b8929b49130D"), "MultiSendCallOnly"),
    (address!("0xA1dabEF33b3B82c7814B6D82A79e50F4AC44102B"), "MultiSendCallOnly"),
    (address!("0x9641d764fc13c8B624c04430C7356C1C7C8102e2"), "MultiSendCallOnly"),
    (address!("0xA83c336B20401Af773B6219BA5027174338D1836"), "MultiSendCallOnly"),
];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeCall {
    /// 0 for a call, 1 for a delegatecall.
    pub operation: u8,
    pub to: Address,
    pub value: U256,
    pub data: Bytes,
    pub decoded: Option<DecodedCall>,
    pub token: Option<TokenAmount>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeSignature {
    /// `None` when it couldn't be recovered.
    pub signer: Option<Address>,
    pub kind: &'static str,
    /// Whether the signer is one of the Safe's owners, if those are known.
    pub owner: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeExec {
    pub nonce: Option<U256>,
    pub hash: Option<B256>,
    pub threshold: Option<u64>,
    pub owners: Option<usize>,
    pub call: SafeCall,
    /// The MultiSend contract's name and the calls in the batch, when `call` is one.
    pub multi_send: Option<(&'static str, Vec<SafeCall>)>,
    /// Gas refund paid by the Safe: `(gas price, token, receiver)`, when the price isn't zero.
    pub refund: Option<(U256, Address, Address)>,
    pub signatures: Vec<SafeSignature>,
}

/// Unpacks `input` when it's an `execTransaction` call to the Safe at `safe`.
pub async fn inspect(d: &Daemon, provider: &DynProvider, chain_id: u64, safe: Address, input: &[u8]) -> Option<SafeExec> {
    let exec = ISafe::execTransactionCall::abi_decode(input).ok()?;
    let contract = ISafe::new(safe, provider);
    let (nonce, threshold, owners) = (contract.nonce(), contract.getThreshold(), contract.getOwners());
    let (nonce, threshold, owners) = tokio::join!(nonce.call(), threshold.call(), owners.call());
    let (nonce, threshold, owners) = (nonce.ok(), threshold.ok().map(|t| t.saturating_to::<u64>()), owners.ok());
    let hash = match nonce {
        Some(nonce) => contract
            .getTransactionHash(
                exec.to,
                exec.value,
                exec.data.clone(),
                exec.operation,
                exec.safeTxGas,
                exec.baseGas,
                exec.gasPrice,
                exec.gasToken,
                exec.refundReceiver,
                nonce,
            )
            .call()
            .await
            .ok(),
        None => None,
    };
    let tx = SafeTx {
        to: exec.to,
        value: exec.value,
        data: exec.data,
        operation: exec.operation,
        safeTxGas: exec.safeTxGas,
        baseGas: exec.baseGas,
        gasPrice: exec.gasPrice,
        gasToken: exec.gasToken,
        refundReceiver: exec.refundReceiver,
        nonce: nonce.unwrap_or_default(),
    };
    let mut view = describe(d, provider, chain_id, &tx, threshold, owners.as_deref()).await;
    view.nonce = nonce;
    view.hash = hash;
    view.signatures = parse_signatures(&exec.signatures, threshold, hash, owners.as_deref());
    Some(view)
}

/// What a Safe transaction does, before anyone has signed it: the call, each call of a MultiSend
/// batch, and any gas refund.
pub async fn describe(
    d: &Daemon,
    provider: &DynProvider,
    chain_id: u64,
    tx: &SafeTx,
    threshold: Option<u64>,
    owners: Option<&[Address]>,
) -> SafeExec {
    let call = safe_call(d, provider, chain_id, tx.operation, tx.to, tx.value, tx.data.clone()).await;
    let multi_send = match MULTI_SEND.iter().find(|(a, _)| *a == call.to) {
        Some((_, name)) if call.operation == DELEGATECALL => {
            match IMultiSend::multiSendCall::abi_decode(&call.data).ok().and_then(|c| unpack_multi_send(&c.transactions)) {
                Some(items) => {
                    let mut calls = vec![];
                    for (operation, to, value, data) in items {
                        calls.push(safe_call(d, provider, chain_id, operation, to, value, data).await);
                    }
                    Some((*name, calls))
                }
                None => None,
            }
        }
        _ => None,
    };
    let refund = (!tx.gasPrice.is_zero()).then_some((tx.gasPrice, tx.gasToken, tx.refundReceiver));
    SafeExec {
        nonce: Some(tx.nonce),
        hash: None,
        threshold,
        owners: owners.map(|o| o.len()),
        call,
        multi_send,
        refund,
        signatures: vec![],
    }
}

async fn safe_call(
    d: &Daemon,
    provider: &DynProvider,
    chain_id: u64,
    operation: u8,
    to: Address,
    value: U256,
    data: Bytes,
) -> SafeCall {
    let (decoded, token) = if data.len() >= 4 {
        let contract = d.verified.contract(chain_id, to).await;
        let decoded = d.sigs.decode_call(&data, contract.as_deref()).await;
        let token = match &decoded {
            Some(call) if operation != DELEGATECALL => token_amount(provider, to, call).await,
            _ => None,
        };
        (decoded, token)
    } else {
        (None, None)
    };
    SafeCall { operation, to, value, data, decoded, token }
}

/// MultiSend's packed encoding: per call, operation (1 byte), to (20), value (32), data length
/// (32), data.
fn unpack_multi_send(mut packed: &[u8]) -> Option<Vec<(u8, Address, U256, Bytes)>> {
    let mut calls = vec![];
    while !packed.is_empty() {
        let head = packed.get(..85)?;
        let operation = head[0];
        let to = Address::from_slice(&head[1..21]);
        let value = U256::from_be_slice(&head[21..53]);
        let len = usize::try_from(U256::from_be_slice(&head[53..85])).ok()?;
        let data = packed.get(85..85usize.checked_add(len)?)?;
        calls.push((operation, to, value, Bytes::copy_from_slice(data)));
        packed = &packed[85 + len..];
    }
    Some(calls)
}

/// The signatures the Safe will check: the first `threshold` 65-byte entries, as in
/// `checkNSignatures`. `v` tells the kind: 0 a contract (EIP-1271) signature and 1 an approved
/// hash, both with the owner in `r`; above 30 an `eth_sign` signature; otherwise ECDSA.
fn parse_signatures(signatures: &[u8], threshold: Option<u64>, hash: Option<B256>, owners: Option<&[Address]>) -> Vec<SafeSignature> {
    let present = signatures.len() / 65;
    let count = threshold.map_or(present, |t| present.min(t as usize));
    (0..count)
        .map(|i| {
            let entry: &[u8; 65] = signatures[i * 65..(i + 1) * 65].try_into().unwrap();
            let in_r = Address::from_slice(&entry[12..32]);
            let (signer, kind) = match entry[64] {
                0 => (Some(in_r), "contract signature"),
                1 => (Some(in_r), "approved hash"),
                v if v > 30 => {
                    let mut adjusted = *entry;
                    adjusted[64] = v - 4;
                    let signer = hash.and_then(|h| Signature::from_raw_array(&adjusted).ok()?.recover_address_from_msg(h).ok());
                    (signer, "eth_sign signature")
                }
                _ => {
                    let signer =
                        hash.and_then(|h| Signature::from_raw_array(entry).ok()?.recover_address_from_prehash(&h).ok());
                    (signer, "signature")
                }
            };
            let owner = owners.zip(signer).map(|(owners, signer)| owners.contains(&signer));
            SafeSignature { signer, kind, owner }
        })
        .collect()
}

impl SafeExec {
    /// What the Safe will do, for the queue's one-line summary.
    pub fn summary(&self, symbol: &str) -> String {
        match &self.multi_send {
            Some((_, calls)) => format!("Safe batch of {} calls", calls.len()),
            None => {
                let call = &self.call;
                let verb = if call.operation == DELEGATECALL { "⚠ Safe delegatecall" } else { "Safe call" };
                let mut summary = format!("{verb} {}", call.to);
                if !call.value.is_zero() {
                    summary.push_str(&format!(" with {} {symbol}", eth(call.value)));
                }
                if let Some(token) = &call.token {
                    summary.push_str(&format!(" · {} {}", token.amount, token.symbol));
                }
                if let Some(decoded) = &call.decoded {
                    summary.push_str(&format!(" · {}", decoded.inline()));
                }
                summary
            }
        }
    }

    pub fn rows(&self, symbol: &str) -> Vec<(String, String)> {
        let mut rows = vec![];
        let mut safe = vec![];
        if let Some(nonce) = self.nonce {
            safe.push(format!("nonce {nonce}"));
        }
        match (self.threshold, self.owners) {
            (Some(t), Some(o)) => safe.push(format!("{t} of {o} owners must sign")),
            (Some(t), None) => safe.push(format!("threshold {t}")),
            _ => {}
        }
        if !safe.is_empty() {
            rows.push(("safe".to_owned(), safe.join(", ")));
        }
        if let Some(hash) = self.hash {
            rows.push(("safe tx hash".into(), hash.to_string()));
        }

        match &self.multi_send {
            Some((name, calls)) => {
                rows.push(("safe batch".into(), format!("{} calls through Safe's {name}", calls.len())));
                for (i, call) in calls.iter().enumerate() {
                    call_rows(&mut rows, format!("call {i}"), call, symbol);
                }
            }
            None => call_rows(&mut rows, "safe call".into(), &self.call, symbol),
        }

        if let Some((price, token, receiver)) = self.refund {
            let token = if token.is_zero() { symbol.to_owned() } else { format!("token {token}") };
            let receiver = if receiver.is_zero() { "whoever executes it".to_owned() } else { receiver.to_string() };
            rows.push(("⚠ refund".into(), format!("the Safe pays gas at {price} per unit in {token} to {receiver}")));
        }

        let needed = self.threshold.map(|t| format!(" of {t} needed")).unwrap_or_default();
        rows.push(("signatures".into(), format!("{}{needed}", self.signatures.len())));
        for sig in &self.signatures {
            let label = match (sig.owner, sig.kind) {
                (Some(false), _) => "⚠ not an owner",
                (_, "approved hash") => "approved by",
                (_, "contract signature") => "contract signer",
                _ => "signed by",
            };
            let value = match sig.signer {
                // Kept to the bare address so it gets the primary name appended.
                Some(signer) if sig.owner != Some(false) && matches!(sig.kind, "signature" | "approved hash") => signer.to_string(),
                Some(signer) => format!("{signer} ({})", sig.kind),
                None => format!("unknown ({}; the signer couldn't be recovered)", sig.kind),
            };
            rows.push((label.into(), value));
        }
        rows
    }
}

fn call_rows(rows: &mut Vec<(String, String)>, label: String, call: &SafeCall, symbol: &str) {
    rows.push((label, call.to.to_string()));
    if call.operation == DELEGATECALL {
        rows.push((
            "⚠ delegatecall".into(),
            "runs this contract's code as the Safe itself: it can change owners or move all funds".into(),
        ));
    }
    if !call.value.is_zero() {
        rows.push(("  value".into(), format!("{} {symbol}", eth(call.value))));
    }
    if !call.data.is_empty() {
        rows.push(("  contract".into(), contract_label(call.decoded.as_ref())));
    }
    match &call.decoded {
        Some(decoded) => {
            rows.push(("  function".into(), decoded.display()));
            if !decoded.alternatives.is_empty() {
                rows.push(("⚠ ambiguous".into(), decoded.alternatives.join(", ")));
            }
        }
        None if call.data.is_empty() => {}
        None => rows.push(("  data".into(), format!("{} bytes, unknown selector {}", call.data.len(), Bytes::copy_from_slice(&call.data[..call.data.len().min(4)])))),
    }
    if let Some(token) = &call.token {
        rows.push(("  token amount".into(), format!("{} {}", token.amount, token.symbol)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::{primitives::keccak256, signers::{SignerSync, local::PrivateKeySigner}};

    #[test]
    fn unpacks_multi_send() {
        let to = Address::repeat_byte(0x11);
        let mut packed = vec![0u8];
        packed.extend_from_slice(to.as_slice());
        packed.extend_from_slice(&U256::from(5).to_be_bytes::<32>());
        packed.extend_from_slice(&U256::from(2).to_be_bytes::<32>());
        packed.extend_from_slice(&[0xab, 0xcd]);
        packed.push(1);
        packed.extend_from_slice(to.as_slice());
        packed.extend_from_slice(&[0; 64]);

        let calls = unpack_multi_send(&packed).unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0], (0, to, U256::from(5), Bytes::from_static(&[0xab, 0xcd])));
        assert_eq!(calls[1], (1, to, U256::ZERO, Bytes::new()));
        assert!(unpack_multi_send(&packed[..packed.len() - 1]).is_none());
    }

    #[test]
    fn recovers_safe_signers() {
        let hash = keccak256(b"safe tx");
        let (alice, bob) = (PrivateKeySigner::random(), PrivateKeySigner::random());
        let stranger = PrivateKeySigner::random();
        let executor = Address::repeat_byte(0x22);

        let mut signatures = alice.sign_hash_sync(&hash).unwrap().as_bytes().to_vec();
        let mut eth_sign = bob.sign_message_sync(hash.as_slice()).unwrap().as_bytes();
        eth_sign[64] += 4;
        signatures.extend_from_slice(&eth_sign);
        let mut approved = [0u8; 65];
        approved[12..32].copy_from_slice(executor.as_slice());
        approved[64] = 1;
        signatures.extend_from_slice(&approved);
        signatures.extend_from_slice(&stranger.sign_hash_sync(&hash).unwrap().as_bytes());

        let owners = [alice.address(), bob.address(), executor];
        let sigs = parse_signatures(&signatures, Some(4), Some(hash), Some(&owners));
        let found: Vec<_> = sigs.iter().map(|s| (s.signer.unwrap(), s.kind, s.owner)).collect();
        assert_eq!(
            found,
            [
                (alice.address(), "signature", Some(true)),
                (bob.address(), "eth_sign signature", Some(true)),
                (executor, "approved hash", Some(true)),
                (stranger.address(), "signature", Some(false)),
            ]
        );
        // Only the first `threshold` entries count.
        assert_eq!(parse_signatures(&signatures, Some(1), Some(hash), Some(&owners)).len(), 1);
    }

    /// Safe 0x0Fd2…D262 at nonce 115, from mainnet transaction 0x7730…9b3c.
    #[test]
    fn recovers_a_mainnet_signature() {
        let hash: B256 = "0x56b8fdf00e1a39598634a863d8ab338748d3a87b61dba4097f87682002993345".parse().unwrap();
        let signature = alloy::primitives::hex::decode("722f4480bdba2e4ada39b0e67dd2cb51ffe2783de138a7e6dc3b5b122b5212f07ae142783de625f39890966783f2bb94988612fb6051fb218230ec7f4aa16dc11c").unwrap();
        let owner = address!("0xD3B282e9880cDcB1142830731cD83f7ac0e1043f");
        let sigs = parse_signatures(&signature, Some(1), Some(hash), Some(&[owner]));
        assert_eq!((sigs[0].signer, sigs[0].owner), (Some(owner), Some(true)));
    }
}

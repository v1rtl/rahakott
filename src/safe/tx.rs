//! Safe transactions: what owners sign (EIP-712 `SafeTx`), and how their signatures are packed
//! for `execTransaction`.

use std::collections::BTreeMap;

use alloy::{
    dyn_abi::TypedData,
    primitives::{Address, B256, Bytes, Signature, U256},
    sol,
    sol_types::{Eip712Domain, SolCall, SolStruct},
};

use super::contracts::{IMultiSend, ISafe};

pub const CALL: u8 = 0;
pub const DELEGATECALL: u8 = 1;

sol! {
    #[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    struct SafeTx {
        address to;
        uint256 value;
        bytes data;
        uint8 operation;
        uint256 safeTxGas;
        uint256 baseGas;
        uint256 gasPrice;
        address gasToken;
        address refundReceiver;
        uint256 nonce;
    }
}

/// The domain Safes sign in from 1.3.0: just the chain and the Safe.
pub fn domain(chain_id: u64, safe: Address) -> Eip712Domain {
    Eip712Domain::new(None, None, Some(U256::from(chain_id)), Some(safe), None)
}

impl SafeTx {
    /// A transaction with no gas refund, as every Safe interface makes them.
    pub fn new(to: Address, value: U256, data: Bytes, operation: u8, nonce: U256) -> Self {
        Self {
            to,
            value,
            data,
            operation,
            safeTxGas: U256::ZERO,
            baseGas: U256::ZERO,
            gasPrice: U256::ZERO,
            gasToken: Address::ZERO,
            refundReceiver: Address::ZERO,
            nonce,
        }
    }

    /// The Safe's `getTransactionHash`.
    pub fn hash(&self, chain_id: u64, safe: Address) -> B256 {
        self.eip712_signing_hash(&domain(chain_id, safe))
    }

    /// The typed data owners sign, which a Ledger can show.
    pub fn typed_data(&self, chain_id: u64, safe: Address) -> TypedData {
        TypedData::from_struct(self, Some(domain(chain_id, safe)))
    }

    /// `execTransaction` with packed signatures.
    pub fn exec_call(&self, signatures: Bytes) -> Bytes {
        ISafe::execTransactionCall {
            to: self.to,
            value: self.value,
            data: self.data.clone(),
            operation: self.operation,
            safeTxGas: self.safeTxGas,
            baseGas: self.baseGas,
            gasPrice: self.gasPrice,
            gasToken: self.gasToken,
            refundReceiver: self.refundReceiver,
            signatures,
        }
        .abi_encode()
        .into()
    }
}

/// Packs signatures as `checkNSignatures` reads them: ascending by owner, 65 bytes each.
/// `BTreeMap` orders addresses by their bytes, which is the order of their numeric value.
pub fn pack(signatures: &BTreeMap<Address, Bytes>) -> Bytes {
    signatures.values().flat_map(|s| s.iter().copied()).collect::<Vec<u8>>().into()
}

/// The signature an owner gives by sending `execTransaction` itself: `v = 1` with the owner in
/// `r`, which the Safe accepts when `msg.sender` is that owner.
pub fn prevalidated(owner: Address) -> Bytes {
    let mut sig = [0u8; 65];
    sig[12..32].copy_from_slice(owner.as_slice());
    sig[64] = 1;
    Bytes::copy_from_slice(&sig)
}

/// The owner an ECDSA or `eth_sign` signature of `hash` is from, as the Safe recovers it. Approved
/// hash and contract signatures name their owner instead and aren't checked here.
pub fn signer(hash: B256, signature: &[u8]) -> Option<Address> {
    let raw: [u8; 65] = signature.try_into().ok()?;
    match raw[64] {
        0 | 1 => Some(Address::from_slice(&raw[12..32])),
        v if v > 30 => {
            let mut adjusted = raw;
            adjusted[64] = v - 4;
            Signature::from_raw_array(&adjusted).ok()?.recover_address_from_msg(hash).ok()
        }
        _ => Signature::from_raw_array(&raw).ok()?.recover_address_from_prehash(&hash).ok(),
    }
}

/// Only count signatures we can verify locally. A contract or approved-hash
/// header names an owner but doesn't prove that the owner signed.
pub fn valid_signature(hash: B256, owners: &[Address], owner: Address, signature: &Bytes) -> bool {
    owners.contains(&owner) && matches!(signature.get(64), Some(27 | 28 | 31 | 32)) && signer(hash, signature) == Some(owner)
}

pub fn confirmations(hash: B256, owners: &[Address], entries: &[super::api::Confirmation]) -> BTreeMap<Address, Bytes> {
    entries.iter().filter_map(|c| {
        let signature = c.signature.as_ref()?;
        valid_signature(hash, owners, c.owner, signature).then(|| (c.owner, signature.clone()))
    }).collect()
}

/// MultiSend's packed encoding of calls: per call, operation (1 byte), to (20), value (32), data
/// length (32), data.
pub fn multi_send(calls: &[(u8, Address, U256, Bytes)]) -> Bytes {
    let mut packed = vec![];
    for (operation, to, value, data) in calls {
        packed.push(*operation);
        packed.extend_from_slice(to.as_slice());
        packed.extend_from_slice(&value.to_be_bytes::<32>());
        packed.extend_from_slice(&U256::from(data.len()).to_be_bytes::<32>());
        packed.extend_from_slice(data);
    }
    IMultiSend::multiSendCall { transactions: packed.into() }.abi_encode().into()
}

#[cfg(test)]
mod tests {
    use alloy::{
        primitives::address,
        signers::{SignerSync, local::PrivateKeySigner},
    };

    use super::*;

    /// A synthetic Optimism MultiSend batch with an independently computed
    /// hash and its proposer's signature.
    #[test]
    fn hashes_like_the_safe() {
        let queued: crate::safe::api::MultisigTx =
            serde_json::from_str(include_str!("testdata/optimism-queued.json")).unwrap();
        let tx = queued.safe_tx();
        let hash = tx.hash(10, queued.safe);
        assert_eq!(hash, queued.safe_tx_hash);
        assert_eq!(tx.typed_data(10, queued.safe).eip712_signing_hash().unwrap(), hash);
        let confirmation = &queued.confirmations[0];
        assert_eq!(signer(hash, confirmation.signature.as_ref().unwrap()), Some(confirmation.owner));
        assert_eq!(queued.safe, address!("0x8888888888888888888888888888888888888888"));
    }

    #[test]
    fn confirmations_require_distinct_current_owners_and_valid_signatures() {
        use crate::safe::api::{Confirmation, MultisigTx};
        let queued: MultisigTx = serde_json::from_str(include_str!("testdata/optimism-queued.json")).unwrap();
        let valid = queued.confirmations[0].clone();
        let other = Address::repeat_byte(3);
        let entries = [
            valid.clone(), valid.clone(),
            Confirmation { owner: other, signature: valid.signature.clone() },
            Confirmation { owner: other, signature: None },
            Confirmation { owner: other, signature: Some(prevalidated(other)) },
        ];
        let hash = queued.safe_tx_hash;
        assert_eq!(confirmations(hash, &[valid.owner, other], &entries).len(), 1);
        assert!(confirmations(hash, &[other], &entries).is_empty());
        assert!(confirmations(B256::ZERO, &[valid.owner, other], &entries).is_empty());
    }

    #[test]
    fn packs_signatures_by_owner() {
        let hash = B256::repeat_byte(7);
        let mut keys = [PrivateKeySigner::random(), PrivateKeySigner::random(), PrivateKeySigner::random()];
        keys.sort_by_key(|k| std::cmp::Reverse(k.address()));
        let signatures: BTreeMap<Address, Bytes> = keys
            .iter()
            .map(|k| (k.address(), Bytes::from(k.sign_hash_sync(&hash).unwrap().as_bytes().to_vec())))
            .collect();
        let packed = pack(&signatures);
        let signers: Vec<Address> = packed.chunks(65).map(|s| signer(hash, s).unwrap()).collect();
        let mut expected: Vec<Address> = keys.iter().map(|k| k.address()).collect();
        expected.sort();
        assert_eq!(signers, expected);
        assert_eq!(signer(hash, &prevalidated(expected[0])), Some(expected[0]));
    }
}

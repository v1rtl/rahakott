//! Generic clear signing on the Ethereum app. Build the whole review before starting a
//! device session: a missing descriptor after OPERATION_INFO would leave it incomplete.
//! https://github.com/LedgerHQ/app-ethereum/blob/1.24.0/doc/gcs.md

use std::path::Path;

use alloy::{
    consensus::{Transaction, TypedTransaction},
    dyn_abi::TypedData,
    primitives::{Address, B256, Signature, keccak256},
    signers::Signer,
};
use alloy_signer_ledger::{
    LedgerSigner,
    coins_ledger::{
        common::{APDUCommand, APDUData, APDUResponseCodes as Code},
        errors::LedgerError as DeviceError,
        transports::{Ledger, LedgerAsync, native::hid::HIDAPI},
    },
};
use anyhow::{Result, ensure};
use coins_bip32::path::DerivationPath;
use futures::lock::Mutex;

use super::{cal::Registry, describe, describe_signer, eip712};

const SIGN_TX: u8 = 0x04;
const SIGN_TYPED: u8 = 0x0c;
const SCHEMA: u8 = 0x1a;
const VALUES: u8 = 0x1c;
pub(super) const V2: u8 = 2;

// PKI certificates are device-specific. Match the first HID device selected by coins-ledger.
fn model() -> Option<&'static str> {
    let device = HIDAPI.device_list().find(|d| {
        d.vendor_id() == 0x2c97 && (cfg!(target_os = "linux") || d.usage_page() == 0xffa0)
    })?;
    match device.product_id() >> 8 {
        0x40 => Some("nanox"),
        0x50 => Some("nanosp"),
        0x60 => Some("stax"),
        0x70 => Some("flex"),
        0x80 => Some("apexp"),
        _ => None,
    }
}

fn path_bytes(path: &str) -> Result<Vec<u8>> {
    let path = path.parse::<DerivationPath>()?;
    ensure!((1..=10).contains(&path.len()), "Ledger requires 1 to 10 derivation indices");
    Ok(path.iter().flat_map(|i| i.to_be_bytes()).collect())
}

pub(super) fn command(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Result<APDUCommand> {
    // APDUData::new silently truncates longer slices.
    ensure!(data.len() <= 255, "Ledger APDU too long");
    // coins-ledger otherwise omits the fifth byte entirely on the two bare SIGN commands.
    let response_len = data.is_empty().then_some(0);
    Ok(APDUCommand { cla, ins, p1, p2, data: APDUData::new(data), response_len })
}

pub(super) fn send_tlv(plan: &mut Vec<APDUCommand>, ins: u8, p2: u8, payload: &[u8]) -> Result<()> {
    let mut framed = u16::try_from(payload.len())?.to_be_bytes().to_vec();
    framed.extend(payload);
    for (i, chunk) in framed.chunks(255).enumerate() {
        plan.push(command(0xe0, ins, u8::from(i == 0), p2, chunk)?);
    }
    Ok(())
}

fn typed_plan(data: &TypedData, path: &str, registry: &Registry) -> Result<Vec<APDUCommand>> {
    let message = data.coerce()?;
    let (schema, values) = eip712::encode(data, &message, &path_bytes(path)?)?;
    let mut plan = vec![];
    send_tlv(&mut plan, SCHEMA, V2, &schema)?;
    send_tlv(&mut plan, VALUES, V2, &values)?;
    // Without an attested description V2 still reviews the actual fields, with a warning.
    plan.extend(registry.message(data, &message)?);
    plan.push(command(0xe0, SIGN_TYPED, 0, V2, &[])?);
    Ok(plan)
}

fn transaction_plan(payload: &[u8], path: &str, metadata: Vec<APDUCommand>) -> Result<Vec<APDUCommand>> {
    let path = path_bytes(path)?;
    let mut stored = vec![(path.len() / 4) as u8];
    stored.extend(path);
    stored.extend(payload);
    let mut plan = vec![];
    // As in alloy-signer-ledger, don't split off a final three-byte legacy EIP-155 suffix.
    let size = if stored.len() % 255 == 3 { 254 } else { 255 };
    for (i, chunk) in stored.chunks(size).enumerate() {
        plan.push(command(0xe0, SIGN_TX, if i == 0 { 0 } else { 0x80 }, 1, chunk)?);
    }
    plan.extend(metadata);
    plan.push(command(0xe0, SIGN_TX, 0, 2, &[])?);
    Ok(plan)
}

async fn review(
    device: &impl LedgerAsync,
    plan: &[APDUCommand],
    address: Address,
    hash: B256,
    legacy: bool,
) -> Result<Signature, String> {
    // Never retry with a less informative flow after sending a command, including on rejection.
    let mut answer = None;
    let described = plan.iter().any(|cmd| cmd.ins == 0x26);
    for cmd in plan {
        let response = device.exchange(cmd).await.and_then(|a| match a.response_status() {
            Some(Code::NoError) => Ok(a),
            Some(code) => Err(DeviceError::BadRetcode(code)),
            None => Err(DeviceError::UnknownAPDUCode(a.retcode())),
        }).map_err(|e| match e {
            DeviceError::BadRetcode(Code::InvalidData) if cmd.ins == SIGN_TYPED && !described => {
                "Ledger refused raw EIP-712 review; without signed descriptors the Ethereum app needs Raw messages or Blind signing enabled".into()
            }
            DeviceError::BadRetcode(Code::InvalidData) => format!("Ledger refused clear-signing data (instruction {:#04x})", cmd.ins),
            DeviceError::UnknownAPDUCode(0x6a88) => "Ledger is missing a nested call description".into(),
            _ => describe(e.into()),
        })?;
        answer = Some(response);
    }
    let raw = answer.as_ref().and_then(|a| a.data()).filter(|b| b.len() == 65)
        .ok_or("invalid Ledger signature response")?;
    // Legacy v is (2 * chain_id + 35 + parity) truncated to one byte.
    let parity = match raw[0] {
        v if legacy => v.is_multiple_of(2),
        0 | 27 => false,
        1 | 28 => true,
        _ => return Err("invalid Ledger signature parity".into()),
    };
    let sig = Signature::from_bytes_and_parity(&raw[1..], parity);
    if sig.recover_address_from_prehash(&hash).ok() != Some(address) {
        return Err("Ledger signature doesn't match the requested account and signing hash".into());
    }
    Ok(sig)
}

async fn supports_v2(signer: &LedgerSigner) -> Result<bool, String> {
    let v = signer.version().await.map_err(describe)?;
    Ok((v.major, v.minor) >= (1, 24))
}

pub(super) async fn sign_typed_data(
    signer: &LedgerSigner,
    transport: &Mutex<Ledger>,
    path: &str,
    data: &TypedData,
    descriptors: Option<&Path>,
) -> Result<Signature, String> {
    if !supports_v2(signer).await? {
        return signer.sign_dynamic_typed_data(data).await.map_err(describe_signer);
    }
    let hash = data.eip712_signing_hash().map_err(|e| e.to_string())?;
    let plan = Registry::load(model(), descriptors).and_then(|registry| typed_plan(data, path, &registry))
        .map_err(|e| format!("Ledger EIP-712: {e:#}"))?;
    review(&*transport.lock().await, &plan, signer.address(), hash, false).await
}

pub(super) async fn sign_transaction(
    signer: &LedgerSigner,
    transport: &Mutex<Ledger>,
    path: &str,
    payload: &[u8],
    descriptors: Option<&Path>,
) -> Result<Signature, String> {
    if let Ok(tx) = TypedTransaction::decode_unsigned(&mut &payload[..])
        && let (Some(chain), Some(to)) = (tx.chain_id(), tx.to())
        && tx.input().len() >= 4
        && supports_v2(signer).await?
    {
        let metadata = Registry::load(model(), descriptors)
            .and_then(|registry| registry.transaction(chain, to, tx.input()))
            .map_err(|e| format!("Ledger transaction: {e:#}"))?;
        if !metadata.is_empty() {
            let plan = transaction_plan(payload, path, metadata).map_err(|e| e.to_string())?;
            return review(&*transport.lock().await, &plan, signer.address(), keccak256(payload), payload[0] >= 0xc0).await;
        }
    }
    signer.sign_tx_rlp(payload).await.map_err(describe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::{
        primitives::hex,
        signers::{SignerSync, local::PrivateKeySigner},
    };
    use alloy_signer_ledger::coins_ledger::common::APDUAnswer;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const PATH: &str = "m/44'/60'/0'/0/0";

    #[test]
    fn raw_review_sends_full_data_and_only_one_bare_sign() {
        let data: TypedData = serde_json::from_value(serde_json::json!({
            "primaryType":"Mail", "types":{"Mail":[{"name":"body","type":"string"}]},
            "message":{"body":"x".repeat(512)}
        })).unwrap();
        let plan = typed_plan(&data, PATH, &Registry::default()).unwrap();
        assert_eq!(plan.iter().map(|c| (c.ins, c.p1, c.p2)).collect::<Vec<_>>(), [
            (0x1a, 1, 2), (0x1c, 1, 2), (0x1c, 0, 2), (0x1c, 0, 2), (0x0c, 0, 2),
        ]);
        let values: Vec<_> = plan[1..4].iter().flat_map(|c| c.data.iter().copied()).collect();
        assert_eq!(u16::from_be_bytes([values[0], values[1]]) as usize, values.len() - 2);
        assert!(values[2..].starts_with(&hex!("00010101044d61696c02148000002c8000003c800000000000000000000000")));
        assert!(values.ends_with(&[b'x'; 512]));
        assert_eq!(plan.last().unwrap().serialize(), hex!("e00c000200"));
    }

    #[test]
    fn transaction_store_then_describe_then_review() {
        let metadata = command(0xe0, 0x26, 1, 0, &[1, 2]).unwrap();
        let payload = vec![0x42; 500];
        let plan = transaction_plan(&payload, PATH, vec![metadata.clone()]).unwrap();
        assert_eq!(plan[0].serialize()[..5], hex!("e0040001ff"));
        assert_eq!(plan[1].serialize()[..5], hex!("e0048001ff"));
        let stored: Vec<_> = plan[..3].iter().flat_map(|c| c.data.iter().copied()).collect();
        assert_eq!(stored[..21], hex!("058000002c8000003c800000000000000000000000"));
        assert_eq!(stored[21..], payload);
        assert_eq!(plan[3], metadata);
        assert_eq!(plan[4].serialize(), hex!("e004000200"));
    }

    struct Mock {
        exchanges: AtomicUsize,
        response: Vec<u8>,
    }

    #[async_trait::async_trait]
    impl LedgerAsync for Mock {
        async fn init() -> Result<Self, DeviceError> {
            unreachable!()
        }

        async fn exchange(&self, _: &APDUCommand) -> Result<APDUAnswer, DeviceError> {
            self.exchanges.fetch_add(1, Ordering::Relaxed);
            APDUAnswer::from_answer(self.response.clone())
        }
    }

    #[tokio::test]
    async fn review_stops_on_rejection_and_verifies_the_signed_digest() {
        let key = PrivateKeySigner::random();
        let hash = keccak256(b"requested payload");
        let mut device = Mock { exchanges: AtomicUsize::new(0), response: vec![0x69, 0x85] };
        let sign = command(0xe0, SIGN_TYPED, 0, V2, &[]).unwrap();
        let plan = [command(0xe0, SCHEMA, 1, V2, &[1]).unwrap(), sign];
        assert_eq!(review(&device, &plan, key.address(), hash, false).await.unwrap_err(), "rejected on the Ledger");
        assert_eq!(device.exchanges.load(Ordering::Relaxed), 1);
        let signature = key.sign_hash_sync(&hash).unwrap();
        let mut bytes = signature.as_bytes();
        bytes.rotate_right(1); // Ledger returns v, r, s
        device.response = [bytes.as_slice(), &[0x90, 0]].concat();
        assert_eq!(review(&device, &plan[1..], key.address(), hash, false).await.unwrap(), signature);
        assert!(review(&device, &plan[1..], key.address(), B256::ZERO, false).await.is_err());
        assert!(review(&device, &plan[1..], Address::ZERO, hash, false).await.is_err());
        device.response = vec![0x90, 0];
        assert!(review(&device, &plan[1..], key.address(), hash, false).await.is_err());
    }
}

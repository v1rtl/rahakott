//! Offline snapshots of Ledger's Crypto Asset List (CAL). Only the signed blobs and the
//! ordered field bytes go to the device. CAL's path hints help find accompanying metadata;
//! the device independently evaluates the descriptors, checks their hash and verifies the
//! operation, token and certificate signatures.

use std::{collections::{HashMap, HashSet}, fs, path::Path};

use alloy::{
    dyn_abi::{DynSolValue, TypedData},
    primitives::{Address, B256, Selector, U256, hex},
};
use alloy_signer_ledger::coins_ledger::common::APDUCommand;
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

use super::{clear::{V2, command, send_tlv}, eip712};

const CALLDATA: u8 = 0x0b;
const COIN_META: u8 = 0x08;

#[derive(Deserialize)]
struct Signed {
    data: String,
    signatures: Signatures,
}

#[derive(Deserialize)]
struct Signatures {
    prod: String,
}

impl Signed {
    fn payload(&self, tag: &[u8]) -> Result<Vec<u8>> {
        let mut bytes = hex::decode(&self.data)?;
        let signature = hex::decode(&self.signatures.prod)?;
        ensure!(!bytes.is_empty() && (1..128).contains(&signature.len()), "invalid signed Ledger metadata");
        if !tag.is_empty() {
            bytes.extend(tag);
            bytes.push(signature.len() as u8);
        }
        bytes.extend(signature);
        Ok(bytes)
    }
}

#[derive(Deserialize)]
struct Entry {
    descriptor: Option<Signed>,
    target_device: Option<String>,
    public_key_usage: Option<String>,
    #[serde(default)]
    descriptors_calldata: HashMap<Address, HashMap<Selector, Operation>>,
    #[serde(default)]
    descriptors_calldata_eip712: HashMap<B256, HashMap<B256, Operation>>,
}

#[derive(Deserialize)]
struct Operation {
    chain_id: u64,
    address: Address,
    #[serde(alias = "transaction_info", alias = "message_info")]
    info: Info,
    fields: Vec<Field>,
    #[serde(default)]
    enums: HashMap<u8, HashMap<u8, Signed>>,
}

#[derive(Deserialize)]
struct Info {
    descriptor: Signed,
}

#[derive(Deserialize)]
struct Field {
    descriptor: String,
    param: Param,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
enum Param {
    Token { value: Reference },
    TokenAmount { token: Option<Reference> },
    Enum { id: u8, value: Reference },
    Calldata {
        value: Reference,
        callee: Reference,
        selector: Option<Reference>,
        #[serde(alias = "chainId")]
        chain_id: Option<Reference>,
    },
    // Raw values, amounts, dates, etc. are formatted by the device itself. A trusted
    // name field without a supplied name shows the address.
    #[serde(other)]
    Plain,
}

#[derive(Default)]
pub(super) struct Registry {
    certificates: HashMap<u8, Vec<u8>>,
    tokens: HashMap<(u64, Address), Vec<u8>>,
    calls: HashMap<(u64, Address, Selector), Operation>,
    messages: HashMap<(B256, B256), Operation>,
}

impl Registry {
    pub(super) fn load(model: Option<&str>, dir: Option<&Path>) -> Result<Self> {
        let mut registry = Self::default();
        let Some(model) = model else { return Ok(registry) };
        registry.add(model, include_bytes!("cal.json"))?;
        if let Some(dir) = dir.filter(|d| d.exists()) {
            let mut paths = fs::read_dir(dir)?.map(|e| e.map(|e| e.path())).collect::<Result<Vec<_>, _>>()?;
            paths.sort();
            for path in paths.into_iter().filter(|p| p.extension().is_some_and(|ext| ext == "json")) {
                registry.add(model, &fs::read(&path)?).with_context(|| format!("invalid {}", path.display()))?;
            }
        }
        Ok(registry)
    }

    fn add(&mut self, model: &str, json: &[u8]) -> Result<()> {
        for entry in serde_json::from_slice::<Vec<Entry>>(json)? {
            if let Some(signed) = entry.descriptor {
                if let Some(target) = entry.target_device {
                    if target.eq_ignore_ascii_case(model) {
                        let usage = match entry.public_key_usage.as_deref() {
                            Some("calldata") => CALLDATA,
                            Some("coin_meta") => COIN_META,
                            _ => continue,
                        };
                        self.certificates.insert(usage, signed.payload(&[0x15])?);
                    }
                } else {
                    // Legacy ERC-20 payload: ticker || address || decimals (4) || chain (4).
                    let data = hex::decode(&signed.data)?;
                    ensure!(data.len() > 28, "invalid Ledger token");
                    let n = data.len() - 28;
                    let address = Address::from_slice(&data[n..n + 20]);
                    let chain = u32::from_be_bytes(data[n + 24..].try_into()?);
                    let mut payload = vec![u8::try_from(n)?];
                    payload.extend(signed.payload(&[])?);
                    self.tokens.insert((chain.into(), address), payload);
                }
            }
            for (to, selectors) in entry.descriptors_calldata {
                for (selector, op) in selectors {
                    ensure!(to == op.address, "mismatched Ledger contract");
                    self.calls.insert((op.chain_id, to, selector), op);
                }
            }
            for (domain, types) in entry.descriptors_calldata_eip712 {
                for (hash, op) in types {
                    self.messages.insert((domain, hash), op);
                }
            }
        }
        Ok(())
    }

    pub(super) fn message(&self, data: &TypedData, value: &DynSolValue) -> Result<Vec<APDUCommand>> {
        let key = (data.domain.separator(), data.type_hash()?);
        let Some(op) = self.messages.get(&key) else { return Ok(vec![]) };
        ensure!(data.domain.chain_id == Some(U256::from(op.chain_id))
            && data.domain.verifying_contract == Some(op.address), "mismatched Ledger message domain");
        self.plan(op, Input::Message(value))
    }

    pub(super) fn transaction(&self, chain: u64, to: Address, input: &[u8]) -> Result<Vec<APDUCommand>> {
        let Some((selector, args)) = input.split_first_chunk::<4>() else { return Ok(vec![]) };
        let Some(op) = self.calls.get(&(chain, to, Selector::from(*selector))) else { return Ok(vec![]) };
        self.plan(op, Input::Call(args))
    }

    fn plan(&self, op: &Operation, input: Input<'_>) -> Result<Vec<APDUCommand>> {
        let mut review = Review { registry: self, commands: vec![], tokens: HashSet::new() };
        // No partial reviews. For example, a SafeTx can have a description while the
        // particular contract it calls doesn't. Decide this before contacting the device.
        if !review.describe(op, input, 0)? {
            return Ok(vec![]);
        }
        Ok(review.commands)
    }
}

struct Review<'a> {
    registry: &'a Registry,
    commands: Vec<APDUCommand>,
    tokens: HashSet<(u64, Address)>,
}

impl Review<'_> {
    fn certificate(&mut self, usage: u8) -> Result<()> {
        let cert = self.registry.certificates.get(&usage).context("missing Ledger certificate")?;
        self.commands.push(command(0xb0, 0x06, usage, 0, cert)?);
        Ok(())
    }

    fn describe(&mut self, op: &Operation, input: Input<'_>, depth: usize) -> Result<bool> {
        ensure!(depth <= 16 && self.commands.len() < 1024, "Ledger description too complex");
        let p2 = match input {
            Input::Message(_) if op.fields.is_empty() => return Ok(false),
            Input::Message(_) => V2,
            Input::Call(_) => 0,
        };
        self.certificate(CALLDATA)?;
        send_tlv(&mut self.commands, 0x26, p2, &op.info.descriptor.payload(&[0x81, 0xff])?)?;
        let mut enums = HashSet::new();
        for field in &op.fields {
            match &field.param {
                Param::Token { value } | Param::TokenAmount { token: Some(value) } => {
                    for bytes in value.resolve(op, input)? {
                        let key = (op.chain_id, address(&bytes)?);
                        if let Some(payload) = self.registry.tokens.get(&key)
                            && self.tokens.insert(key)
                        {
                            self.certificate(COIN_META)?;
                            self.commands.push(command(0xe0, 0x0a, 0, 0, payload)?);
                        }
                    }
                }
                Param::Enum { id, value } => {
                    for bytes in value.resolve(op, input)? {
                        let n = u8::try_from(number(&bytes)?)?;
                        let Some(entry) = op.enums.get(id).and_then(|e| e.get(&n)) else { return Ok(false) };
                        if enums.insert((*id, n)) {
                            self.certificate(CALLDATA)?;
                            send_tlv(&mut self.commands, 0x24, 0, &entry.payload(&[0x81, 0xff])?)?;
                        }
                    }
                }
                _ => {}
            }
            send_tlv(&mut self.commands, 0x28, p2, &hex::decode(&field.descriptor)?)?;
            if let Param::Calldata { value, callee, selector, chain_id } = &field.param {
                let calls = value.resolve(op, input)?;
                let destinations = callee.resolve(op, input)?;
                let selectors = selector.as_ref().map(|s| s.resolve(op, input)).transpose()?;
                let chains = chain_id.as_ref().map(|c| c.resolve(op, input)).transpose()?;
                for (i, call) in calls.iter().enumerate() {
                    let (selector, args) = if let Some(ids) = &selectors {
                        (Selector::try_from(broadcast(ids, calls.len(), i)?)?, call.as_slice())
                    } else if call.is_empty() {
                        continue; // the device renders native transfers from the parent field
                    } else {
                        let (id, args) = call.split_first_chunk::<4>().context("short nested calldata")?;
                        (Selector::from(*id), args)
                    };
                    let to = address(broadcast(&destinations, calls.len(), i)?)?;
                    let chain = match &chains {
                        Some(ids) => number(broadcast(ids, calls.len(), i)?)?,
                        None => op.chain_id,
                    };
                    let Some(child) = self.registry.calls.get(&(chain, to, selector)) else { return Ok(false) };
                    if !self.describe(child, Input::Call(args), depth + 1)? {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }
}

fn broadcast(values: &[Vec<u8>], count: usize, i: usize) -> Result<&[u8]> {
    ensure!(values.len() == 1 || values.len() == count, "mismatched Ledger calldata arrays");
    Ok(&values[if values.len() == 1 { 0 } else { i }])
}

fn number(bytes: &[u8]) -> Result<u64> {
    Ok(u64::try_from(U256::try_from_be_slice(bytes).context("invalid Ledger integer")?)?)
}

fn address(bytes: &[u8]) -> Result<Address> {
    let (padding, addr) = bytes.split_last_chunk::<20>().context("short Ledger address")?;
    ensure!(padding.iter().all(|&b| b == 0), "invalid Ledger address");
    Ok(Address::from(*addr))
}

#[derive(Clone, Copy)]
enum Input<'a> {
    Message(&'a DynSolValue),
    Call(&'a [u8]),
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Reference {
    Constant { value: String },
    Path { binary_path: BinaryPath },
    #[serde(other)]
    Unsupported,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "UPPERCASE")]
enum BinaryPath {
    Container { value: String },
    Eip712 { elements: Vec<Step> },
    Data { elements: Vec<Step> },
}

#[derive(Deserialize)]
#[serde(tag = "type")]
enum Step {
    #[serde(rename = "struct_field")]
    Field { index: usize },
    #[serde(rename = "array_slice")]
    Array { start: Option<i16>, end: Option<i16> },
    #[serde(rename = "leaf_slice", alias = "SLICE")]
    Slice { start: Option<i16>, end: Option<i16> },
    #[serde(rename = "TUPLE")]
    Tuple { offset: u16 },
    #[serde(rename = "ARRAY")]
    AbiArray { weight: u8, start: Option<i16>, end: Option<i16> },
    #[serde(rename = "REF")]
    Ref,
    #[serde(rename = "LEAF")]
    Leaf { leaf_type: String },
    #[serde(other)]
    Unsupported,
}

impl Reference {
    fn resolve(&self, op: &Operation, input: Input<'_>) -> Result<Vec<Vec<u8>>> {
        match self {
            Self::Constant { value } => Ok(vec![hex::decode(value)?]),
            Self::Path { binary_path } => match (binary_path, input) {
                (BinaryPath::Container { value }, _) if value == "TO" => Ok(vec![op.address.to_vec()]),
                (BinaryPath::Container { value }, _) if value == "CHAIN_ID" => Ok(vec![op.chain_id.to_be_bytes().to_vec()]),
                (BinaryPath::Eip712 { elements }, Input::Message(root)) => message_path(root, elements),
                (BinaryPath::Data { elements }, Input::Call(args)) => data_path(args, elements),
                _ => bail!("unsupported Ledger metadata path"),
            },
            Self::Unsupported => bail!("unsupported Ledger metadata reference"),
        }
    }
}

fn range(len: usize, start: Option<i16>, end: Option<i16>) -> Result<std::ops::Range<usize>> {
    let bound = |n: i16| if n < 0 { len.checked_add_signed(n.into()) } else { Some(n as usize) };
    let from = bound(start.unwrap_or(0)).context("invalid slice start")?;
    let to = match end {
        Some(n) => bound(n).context("invalid slice end")?,
        None => len,
    };
    ensure!(from <= len && to <= len, "Ledger slice out of range");
    Ok(from..to)
}

fn message_path(root: &DynSolValue, steps: &[Step]) -> Result<Vec<Vec<u8>>> {
    let mut nodes = vec![root];
    for (i, step) in steps.iter().enumerate() {
        if let Step::Slice { start, end } = step {
            ensure!(i + 1 == steps.len(), "non-terminal Ledger leaf slice");
            return nodes.iter().map(|n| {
                let bytes = eip712::leaf(n)?;
                let bounds = range(bytes.len(), *start, *end)?;
                ensure!(!bounds.is_empty(), "empty Ledger leaf slice");
                Ok(bytes[bounds].to_vec())
            }).collect();
        }
        let mut next = vec![];
        for node in &nodes {
            match (step, node) {
                (Step::Field { index }, DynSolValue::CustomStruct { tuple, .. }) => {
                    next.push(tuple.get(*index).context("missing Ledger message field")?);
                }
                (Step::Array { start, end }, DynSolValue::Array(items) | DynSolValue::FixedArray(items)) => {
                    next.extend(range(items.len(), *start, *end)?.map(|i| &items[i]));
                }
                _ => bail!("invalid Ledger EIP-712 path"),
            }
            ensure!(next.len() <= 16, "Ledger path selects too many values");
        }
        nodes = next;
    }
    nodes.into_iter().map(eip712::leaf).collect()
}

fn data_path(args: &[u8], steps: &[Step]) -> Result<Vec<Vec<u8>>> {
    // ABI references are relative to the enclosing tuple, or to the first array item.
    let mut nodes = vec![(args, args)];
    for step in steps {
        let mut next = vec![];
        for (base, bytes) in nodes {
            let word = || bytes.get(..32).context("short Ledger ABI word");
            let size = || -> Result<usize> { Ok(u16::try_from(number(word()?)?)?.into()) };
            match step {
                Step::Tuple { offset } => {
                    next.push((bytes, bytes.get(usize::from(*offset) * 32..).context("invalid ABI tuple offset")?));
                }
                Step::Ref => {
                    let offset = size()?;
                    ensure!(offset % 32 == 0, "unaligned ABI reference");
                    next.push((base, base.get(offset..).context("invalid ABI reference")?));
                }
                Step::AbiArray { weight, start, end } => {
                    let bounds = range(size()?, *start, *end)?;
                    ensure!(*weight > 0 && !bounds.is_empty() && bounds.len() <= 16, "invalid Ledger array");
                    let items = &bytes[32..];
                    for i in bounds {
                        let offset = 32 * i * usize::from(*weight);
                        next.push((items, items.get(offset..).context("invalid ABI array offset")?));
                    }
                }
                Step::Leaf { leaf_type } if leaf_type == "STATIC_LEAF" => next.push((base, word()?)),
                Step::Leaf { leaf_type } if leaf_type == "DYNAMIC_LEAF" => {
                    let len = size()?;
                    next.push((base, bytes[32..].get(..len).context("short Ledger ABI bytes")?));
                }
                Step::Slice { start, end } => {
                    let bounds = range(bytes.len(), *start, *end)?;
                    next.push((base, bytes.get(bounds).context("invalid ABI slice")?));
                }
                _ => bail!("unsupported Ledger calldata path"),
            }
            ensure!(next.len() <= 16, "Ledger path selects too many values");
        }
        nodes = next;
    }
    Ok(nodes.into_iter().map(|(_, bytes)| bytes.to_vec()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safe::tx::{CALL, SafeTx};
    use alloy::primitives::{Bytes, address};
    use serde_json::json;

    const USDC: Address = address!("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48");

    #[test]
    fn bundled_operations_require_exact_chain_contract_and_selector() {
        let transfer = hex!("a9059cbb");
        for model in ["nanox", "nanosp", "stax", "flex", "apexp"] {
            let registry = Registry::load(Some(model), None).unwrap();
            let commands = registry.transaction(1, USDC, &transfer).unwrap();
            assert_eq!(commands.iter().map(|a| (a.cla, a.ins, a.p1, a.p2)).collect::<Vec<_>>(), [
                (0xb0, 6, CALLDATA, 0), (0xe0, 0x26, 1, 0),
                (0xb0, 6, COIN_META, 0), (0xe0, 0x0a, 0, 0),
                (0xe0, 0x28, 1, 0), (0xe0, 0x28, 1, 0),
            ]);
            assert!(commands[3].data.starts_with(b"\x04USDC"));
            assert!(registry.transaction(10, USDC, &transfer).unwrap().is_empty());
            assert!(registry.transaction(1, Address::ZERO, &transfer).unwrap().is_empty());
            assert!(registry.transaction(1, USDC, &[1, 2, 3, 4]).unwrap().is_empty());
        }
    }

    #[test]
    fn nested_safe_call_is_described_between_message_fields_or_not_at_all() {
        let mut registry = Registry::load(Some("flex"), None).unwrap();
        let safe = Address::repeat_byte(0x55);
        let tx = |to| {
            let mut input = hex!("a9059cbb").to_vec();
            input.extend([0; 64]);
            SafeTx::new(to, U256::ZERO, Bytes::from(input), CALL, U256::ZERO).typed_data(1, safe)
        };
        let data = tx(USDC);
        let path = |index: usize| json!({"type":"path","binary_path":{
            "type":"EIP712","elements":[{"type":"struct_field","index":index}]
        }});
        // Synthetic descriptor bytes exercise the host's scheduling only.
        let entry = json!([{"descriptors_calldata_eip712": {
            (data.domain.separator().to_string()): {(data.type_hash().unwrap().to_string()): {
                "chain_id":1, "address":safe,
                "message_info":{"descriptor":{"data":"000101","signatures":{"prod":"aa"}}},
                "fields":[
                    {"descriptor":"01","param":{"type":"CALLDATA","value":path(2),"callee":path(0)}},
                    {"descriptor":"02","param":{"type":"RAW"}}
                ]
            }}
        }}]);
        registry.add("flex", &serde_json::to_vec(&entry).unwrap()).unwrap();
        let commands = registry.message(&data, &data.coerce().unwrap()).unwrap();
        assert_eq!(commands.iter().map(|a| (a.ins, a.p2)).collect::<Vec<_>>(), [
            (6, 0), (0x26, 2), (0x28, 2), (6, 0), (0x26, 0), (6, 0), (0x0a, 0),
            (0x28, 0), (0x28, 0), (0x28, 2),
        ]);
        assert_eq!(commands[1].data.as_slice(), hex!("0007 000101 81ff01aa"));
        let unknown = tx(Address::ZERO);
        assert!(registry.message(&unknown, &unknown.coerce().unwrap()).unwrap().is_empty());
        let mut other_domain = data.clone();
        other_domain.domain.chain_id = Some(U256::from(10));
        assert!(registry.message(&other_domain, &other_domain.coerce().unwrap()).unwrap().is_empty());
    }
}

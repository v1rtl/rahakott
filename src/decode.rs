//! Calldata and revert decoding, the way Foundry does it: signatures come from Foundry's own cache
//! (`~/.foundry/cache/signatures`, shared with `cast`) or from the Sourcify signature database
//! that `cast 4byte` / `cast decode-calldata` query, and candidates are kept only if the data
//! ABI-decodes against them.

use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::Mutex,
    time::Duration,
};

use alloy::{
    dyn_abi::{DynSolValue, JsonAbiExt},
    json_abi::Function,
    primitives::{Selector, U256, hex},
};
use serde::{Deserialize, Serialize};

use crate::verified::VerifiedContract;

const SELECTOR_LOOKUP_URL: &str = "https://api.4byte.sourcify.dev/signature-database/v1/lookup";

#[derive(Debug, Clone, Serialize)]
pub struct Arg {
    /// Empty when the signature came from the signature database.
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedCall {
    pub signature: String,
    pub args: Vec<Arg>,
    /// Verified contract that defines the function, when the ABI came from Etherscan.
    pub contract: Option<String>,
    /// Other signatures that also decode this calldata.
    pub alternatives: Vec<String>,
    #[serde(skip)]
    pub values: Vec<DynSolValue>,
}

/// Foundry's on-disk cache format (`SignaturesDiskCache` in `foundry-evm-traces`).
#[derive(Default, Serialize, Deserialize)]
struct DiskCache {
    #[serde(default)]
    functions: BTreeMap<Selector, String>,
    #[serde(default)]
    errors: BTreeMap<Selector, String>,
    #[serde(default)]
    events: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct LookupResponse {
    ok: bool,
    result: LookupResult,
}

#[derive(Deserialize)]
struct LookupResult {
    #[serde(default)]
    function: HashMap<String, Option<Vec<LookupSignature>>>,
}

#[derive(Deserialize)]
struct LookupSignature {
    name: String,
    #[serde(default)]
    filtered: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Function,
    Error,
}

pub struct SignatureDb {
    cache_path: Option<PathBuf>,
    offline: bool,
    client: reqwest::Client,
    /// Lookups made this session, including misses, so they aren't repeated.
    seen: Mutex<HashMap<(Kind, Selector), Vec<String>>>,
}

impl SignatureDb {
    pub fn new(cache_path: Option<PathBuf>, offline: bool) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent(concat!("rahakott/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("reqwest client");
        Self { cache_path, offline, client, seen: Mutex::default() }
    }

    /// Decodes a call with the contract's verified ABI, then the signature database. The items of
    /// `multicall(bytes[])` and its variants are calls to the same contract and are decoded too.
    pub async fn decode_call(&self, data: &[u8], contract: Option<&VerifiedContract>) -> Option<DecodedCall> {
        let mut call = self.decode_one(data, contract).await?;
        if !call.signature.starts_with("multicall") {
            return Some(call);
        }
        for (arg, value) in call.args.iter_mut().zip(&call.values) {
            let DynSolValue::Array(items) = value else { continue };
            let mut inner = Vec::with_capacity(items.len());
            for item in items {
                let DynSolValue::Bytes(data) = item else { break };
                inner.push(match self.decode_one(data, contract).await {
                    Some(call) => call.display(),
                    None => format!("0x{}", hex::encode(data)),
                });
            }
            if inner.len() == items.len() && !inner.is_empty() {
                arg.value = format!("[\n  {}\n]", inner.join(",\n").replace('\n', "\n  "));
            }
        }
        Some(call)
    }

    async fn decode_one(&self, data: &[u8], contract: Option<&VerifiedContract>) -> Option<DecodedCall> {
        let selector = Selector::from_slice(data.get(..4)?);
        let verified = contract.and_then(|c| c.function(selector)).and_then(|(func, label)| decode_function(func, data, Some(label)));
        let mut call = match verified {
            Some(call) => call,
            None => self.decode_calldata(data).await?,
        };
        // An ENS contenthash, shown as the URI it points to.
        if call.signature == "setContenthash(bytes32,bytes)"
            && let Some(DynSolValue::Bytes(hash)) = call.values.get(1)
            && let Some(uri) = crate::contenthash::decode(hash)
        {
            call.args[1].value = uri;
        }
        Some(call)
    }

    pub async fn decode_calldata(&self, data: &[u8]) -> Option<DecodedCall> {
        let selector = Selector::from_slice(data.get(..4)?);
        let candidates = self.lookup(Kind::Function, selector).await;
        decode_with(&candidates, data)
    }

    /// Decodes revert data: `Error(string)`, `Panic(uint256)`, or a custom error.
    /// Decodes revert data: a custom error from the verified ABI, `Error(string)`,
    /// `Panic(uint256)`, or a custom error from the signature database.
    pub async fn decode_revert(&self, data: &[u8], contract: Option<&VerifiedContract>) -> String {
        if data.is_empty() {
            return "reverted without data".into();
        }
        let Some(selector) = data.get(..4).map(Selector::from_slice) else {
            return format!("reverted with 0x{}", hex::encode(data));
        };
        if let Some(error) = contract.and_then(|c| c.error(selector))
            && let Ok(values) = error.abi_decode_input(&data[4..])
        {
            let args: Vec<String> = error
                .inputs
                .iter()
                .zip(&values)
                .map(|(p, v)| if p.name.is_empty() { format_value(v) } else { format!("{} = {}", p.name, format_value(v)) })
                .collect();
            return format!("{}({})", error.name, args.join(", "));
        }
        let builtin = match selector.0 {
            [0x08, 0xc3, 0x79, 0xa0] => Some("Error(string)".to_owned()),
            [0x4e, 0x48, 0x7b, 0x71] => Some("Panic(uint256)".to_owned()),
            _ => None,
        };
        let candidates = match builtin {
            Some(sig) => vec![sig],
            None => self.lookup(Kind::Error, selector).await,
        };
        if selector.0 == [0x4e, 0x48, 0x7b, 0x71]
            && let Some(code) = data.get(4..36).map(U256::from_be_slice)
        {
            return format!("Panic({code:#x}: {})", panic_reason(code));
        }
        match decode_with(&candidates, data) {
            Some(call) => format!(
                "{}({})",
                call.signature.split('(').next().unwrap_or_default(),
                call.args.iter().map(|a| a.value.as_str()).collect::<Vec<_>>().join(", ")
            ),
            None => format!("reverted with 0x{}", hex::encode(data)),
        }
    }

    async fn lookup(&self, kind: Kind, selector: Selector) -> Vec<String> {
        if let Some(hit) = self.seen.lock().unwrap().get(&(kind, selector)) {
            return hit.clone();
        }
        let mut found = self.cached(kind, selector).into_iter().collect::<Vec<_>>();
        if found.is_empty() && !self.offline {
            match self.fetch(selector).await {
                Ok(sigs) => {
                    found = sigs;
                    if let Some(first) = found.first() {
                        self.store(kind, selector, first);
                    }
                }
                Err(err) => tracing::warn!(%selector, %err, "signature lookup failed"),
            }
        }
        self.seen.lock().unwrap().insert((kind, selector), found.clone());
        found
    }

    fn cached(&self, kind: Kind, selector: Selector) -> Option<String> {
        let cache = self.read_cache()?;
        match kind {
            Kind::Function => cache.functions.get(&selector).cloned(),
            Kind::Error => cache.errors.get(&selector).cloned(),
        }
    }

    fn read_cache(&self) -> Option<DiskCache> {
        let raw = std::fs::read(self.cache_path.as_ref()?).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    /// Adds one resolved signature to Foundry's cache, re-reading it first so concurrent `cast`
    /// writes aren't lost.
    fn store(&self, kind: Kind, selector: Selector, signature: &str) {
        let Some(path) = &self.cache_path else { return };
        let mut cache = self.read_cache().unwrap_or_default();
        let map = match kind {
            Kind::Function => &mut cache.functions,
            Kind::Error => &mut cache.errors,
        };
        map.insert(selector, signature.to_owned());
        let tmp = path.with_extension("rahakott-tmp");
        let result = std::fs::create_dir_all(path.parent().unwrap())
            .and_then(|_| std::fs::write(&tmp, serde_json::to_vec(&cache)?))
            .and_then(|_| std::fs::rename(&tmp, path));
        if let Err(err) = result {
            tracing::warn!(%err, "failed to update signature cache");
        }
    }

    async fn fetch(&self, selector: Selector) -> anyhow::Result<Vec<String>> {
        // Errors share the function selector namespace in the database, as in Foundry.
        let key = selector.to_string();
        let res: LookupResponse = self
            .client
            .get(SELECTOR_LOOKUP_URL)
            .query(&[("function", key.as_str())])
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        anyhow::ensure!(res.ok, "signature database returned an error");
        let mut sigs: Vec<LookupSignature> =
            res.result.function.into_iter().find(|(k, _)| k.eq_ignore_ascii_case(&key)).and_then(|(_, v)| v).unwrap_or_default();
        sigs.sort_by_key(|s| s.filtered);
        Ok(sigs.into_iter().map(|s| s.name).collect())
    }
}

/// Decodes calldata against a known function, e.g. from a verified ABI.
pub fn decode_function(func: &Function, data: &[u8], contract: Option<String>) -> Option<DecodedCall> {
    let values = func.abi_decode_input(data.get(4..)?).ok()?;
    // Same rule as Foundry: a decode that yields nothing only counts for a bare selector.
    if values.is_empty() && data.len() > 4 {
        return None;
    }
    let args = func
        .inputs
        .iter()
        .zip(&values)
        .map(|(param, value)| Arg {
            name: param.name.clone(),
            ty: param.selector_type().into_owned(),
            value: format_value(value),
        })
        .collect();
    Some(DecodedCall { signature: func.signature(), args, contract, alternatives: vec![], values })
}

fn decode_with(candidates: &[String], data: &[u8]) -> Option<DecodedCall> {
    let mut decoded =
        candidates.iter().filter_map(|sig| decode_function(&Function::parse(sig).ok()?, data, None));
    let mut first = decoded.next()?;
    first.alternatives = decoded.map(|d| d.signature).collect();
    Some(first)
}

impl DecodedCall {
    /// `renew(rd = RenewData(label = "alice", …), paymentToken = 0x…)`, one argument per line
    /// when that's long. Arguments without a name in the ABI show their type instead.
    pub fn display(&self) -> String {
        let (name, args) = self.parts();
        let line = format!("{name}({})", args.join(", "));
        if line.chars().count() <= 80 && !line.contains('\n') {
            line
        } else {
            format!("{name}(\n  {}\n)", args.join(",\n").replace('\n', "\n  "))
        }
    }

    /// The call on one line, nested multicall items included.
    pub fn inline(&self) -> String {
        let (name, args) = self.parts();
        let args: Vec<String> = args.iter().map(|a| one_line(a)).collect();
        format!("{name}({})", args.join(", "))
    }

    fn parts(&self) -> (&str, Vec<String>) {
        let name = self.signature.split('(').next().unwrap_or_default();
        let args = self
            .args
            .iter()
            .map(|a| if a.name.is_empty() { format!("{} {}", a.ty, a.value) } else { format!("{} = {}", a.name, a.value) })
            .collect();
        (name, args)
    }
}

/// The verified contract that defines the call, as `Name ✅`, or `❓ unverified`.
pub fn contract_label(call: Option<&DecodedCall>) -> String {
    call.and_then(|c| c.contract.clone()).unwrap_or_else(|| "❓ unverified".into())
}

/// Joins a multi-line value back into one line: `[\n  a(\n    x\n  )\n]` becomes `[a(x)]`.
fn one_line(s: &str) -> String {
    let mut out = String::new();
    for line in s.lines().map(str::trim) {
        let glue = !(out.is_empty() || out.ends_with(['(', '[']) || line.starts_with([')', ']']));
        if glue {
            out.push(' ');
        }
        out.push_str(line);
    }
    out
}

pub fn format_value(value: &DynSolValue) -> String {
    match value {
        DynSolValue::Address(a) => a.to_checksum(None),
        DynSolValue::Bool(b) => b.to_string(),
        DynSolValue::Int(i, _) => i.to_string(),
        DynSolValue::Uint(u, _) => format_uint(*u),
        DynSolValue::FixedBytes(word, size) => {
            let bytes = &word[..*size];
            // Short strings packed into fixed bytes, like a referrer tag.
            let end = bytes.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
            let text = std::str::from_utf8(&bytes[..end])
                .ok()
                .filter(|t| t.len() >= 3 && t.bytes().all(|b| (0x20..0x7f).contains(&b)));
            match text {
                Some(text) => format!("0x{} ({text:?})", hex::encode(bytes)),
                None => format!("0x{}", hex::encode(bytes)),
            }
        }
        DynSolValue::CustomStruct { name, prop_names, tuple } => {
            let fields: Vec<String> =
                prop_names.iter().zip(tuple).map(|(field, v)| format!("{field} = {}", format_value(v))).collect();
            format!("{name}({})", fields.join(", "))
        }
        DynSolValue::Bytes(b) => format!("0x{}", hex::encode(b)),
        DynSolValue::String(s) => format!("{s:?}"),
        DynSolValue::Function(f) => f.to_string(),
        DynSolValue::Array(items) | DynSolValue::FixedArray(items) => {
            format!("[{}]", items.iter().map(format_value).collect::<Vec<_>>().join(", "))
        }
        DynSolValue::Tuple(items) => {
            format!("({})", items.iter().map(format_value).collect::<Vec<_>>().join(", "))
        }
    }
}

/// Solidity's panic codes, worded like `cast`.
fn panic_reason(code: U256) -> &'static str {
    let Ok(code) = u64::try_from(code) else { return "unknown panic code" };
    match code {
        0x00 => "generic compiler panic",
        0x01 => "assertion failed",
        0x11 => "arithmetic underflow or overflow",
        0x12 => "division or modulo by zero",
        0x21 => "invalid enum value",
        0x22 => "invalid storage byte array encoding",
        0x31 => "pop on empty array",
        0x32 => "array index out of bounds",
        0x41 => "out of memory",
        0x51 => "call to an uninitialized function",
        _ => "unknown panic code",
    }
}

/// Decimal, plus the scientific form `cast` prints for large values (`1000000 [1e6]`).
fn format_uint(u: U256) -> String {
    let digits = u.to_string();
    let zeros = digits.len() - digits.trim_end_matches('0').len();
    if digits.len() > 4 && zeros >= 3 {
        let mantissa = digits.trim_end_matches('0');
        let exp = digits.len() - 1;
        let sci = if mantissa.len() == 1 {
            format!("{mantissa}e{exp}")
        } else {
            format!("{}.{}e{exp}", &mantissa[..1], &mantissa[1..])
        };
        format!("{digits} [{sci}]")
    } else {
        digits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_panic_code_is_unknown() {
        assert_eq!(panic_reason(U256::from(1) << 64), "unknown panic code");
    }

    #[test]
    fn decodes_erc20_transfer() {
        let data = hex::decode("a9059cbb000000000000000000000000f39fd6e51aad88f6f4ce6ab8827279cfffb922660000000000000000000000000000000000000000000000000de0b6b3a7640000").unwrap();
        let call = decode_with(&["transfer(address,uint256)".into(), "bogus(uint8)".into()], &data).unwrap();
        assert_eq!(call.signature, "transfer(address,uint256)");
        assert_eq!(call.args[0].value, "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
        assert_eq!(call.args[1].value, "1000000000000000000 [1e18]");
    }

    #[test]
    fn formats_structs_and_text_bytes() {
        let referrer = alloy::primitives::B256::right_padding_from(b"ENS Labs Explorer");
        let value = DynSolValue::CustomStruct {
            name: "RenewData".into(),
            prop_names: vec!["label".into(), "duration".into(), "referrer".into()],
            tuple: vec![
                DynSolValue::String("alice".into()),
                DynSolValue::Uint(U256::from(345600), 64),
                DynSolValue::FixedBytes(referrer, 32),
            ],
        };
        assert_eq!(
            format_value(&value),
            format!(r#"RenewData(label = "alice", duration = 345600, referrer = {referrer} ("ENS Labs Explorer"))"#)
        );
        assert_eq!(format_value(&DynSolValue::FixedBytes(alloy::primitives::B256::repeat_byte(0xab), 32)), format!("0x{}", "ab".repeat(32)));
    }

    #[tokio::test]
    async fn expands_multicall_items() {
        let abi = alloy::json_abi::JsonAbi::parse([
            "function multicall(bytes[] data) returns (bytes[])",
            "function setText(bytes32 node, string key, string value)",
        ])
        .unwrap();
        let contract = VerifiedContract { name: Some("PublicResolver".into()), abi, implementation: None };
        let set_text = &contract.abi.function("setText").unwrap()[0];
        let node = alloy::primitives::B256::repeat_byte(1);
        let item = |key: &str, value: &str| {
            let args = [DynSolValue::FixedBytes(node, 32), DynSolValue::String(key.into()), DynSolValue::String(value.into())];
            DynSolValue::Bytes(set_text.abi_encode_input(&args).unwrap())
        };
        let multicall = &contract.abi.function("multicall").unwrap()[0];
        let data = multicall
            .abi_encode_input(&[DynSolValue::Array(vec![item("description", "example developer"), item("com.github", "alice")])])
            .unwrap();

        let call = SignatureDb::new(None, true).decode_call(&data, Some(&contract)).await.unwrap();
        assert_eq!(
            call.display(),
            format!(
                "multicall(\n  data = [\n    setText(\n      node = {node},\n      key = \"description\",\n      value = \"example developer\"\n    ),\n    setText(\n      node = {node},\n      key = \"com.github\",\n      value = \"alice\"\n    )\n  ]\n)"
            )
        );
        assert_eq!(
            call.inline(),
            format!(
                "multicall(data = [setText(node = {node}, key = \"description\", value = \"example developer\"), setText(node = {node}, key = \"com.github\", value = \"alice\")])"
            )
        );
    }

    #[test]
    fn reads_foundry_cache_format() {
        let raw = r#"{"functions":{"0xa9059cbb":"transfer(address,uint256)"},"errors":{},"events":{}}"#;
        let cache: DiskCache = serde_json::from_str(raw).unwrap();
        assert_eq!(cache.functions.values().next().unwrap(), "transfer(address,uint256)");
    }
}

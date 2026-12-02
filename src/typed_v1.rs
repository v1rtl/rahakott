//! Legacy typed data (`eth_signTypedData` v1): an array of `{type, name, value}`. The hash is
//! eth-sig-util's `typedSignatureHash`:
//! `keccak256(keccak256(packed("type name"…)) ‖ keccak256(packed(value…)))`, signed without any
//! prefix.

use alloy::{
    dyn_abi::{DynSolType, DynSolValue},
    primitives::{B256, keccak256},
};
use serde::Deserialize;
use serde_json::Value;

use crate::decode::format_value;

#[derive(Debug, Clone, Deserialize)]
pub struct Entry {
    #[serde(rename = "type")]
    pub ty: String,
    pub name: String,
    pub value: Value,
}

#[derive(Debug, Clone)]
pub struct LegacyTypedData {
    pub entries: Vec<Entry>,
    pub values: Vec<DynSolValue>,
}

impl LegacyTypedData {
    pub fn parse(data: &Value) -> Result<Self, String> {
        let entries: Vec<Entry> =
            serde_json::from_value(data.clone()).map_err(|e| format!("invalid legacy typed data: {e}"))?;
        if entries.is_empty() {
            return Err("legacy typed data is empty".into());
        }
        let values = entries
            .iter()
            .map(|entry| {
                let ty = DynSolType::parse(&entry.ty).map_err(|e| format!("{}: {e}", entry.name))?;
                let raw = match &entry.value {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    other => other.to_string(),
                };
                ty.coerce_str(&raw).map_err(|e| format!("{}: {e}", entry.name))
            })
            .collect::<Result<_, String>>()?;
        Ok(Self { entries, values })
    }

    pub fn hash(&self) -> B256 {
        let schema: Vec<u8> =
            self.entries.iter().flat_map(|e| format!("{} {}", e.ty, e.name).into_bytes()).collect();
        let data: Vec<u8> = self.values.iter().flat_map(DynSolValue::abi_encode_packed).collect();
        let mut both = keccak256(schema).to_vec();
        both.extend_from_slice(keccak256(data).as_slice());
        keccak256(both)
    }

    /// `[label, value]` rows for display.
    pub fn rows(&self) -> Vec<(String, String)> {
        self.entries
            .iter()
            .zip(&self.values)
            .map(|(entry, value)| (format!("{} ({})", entry.name, entry.ty), format_value(value)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::b256;

    /// Vectors from @metamask/eth-sig-util 8 (`typedSignatureHash`, and `signTypedData` V1 with
    /// anvil's first dev key).
    #[tokio::test]
    async fn matches_eth_sig_util() {
        use alloy::signers::{SignerSync, local::PrivateKeySigner};

        let data = serde_json::json!([
            { "type": "string", "name": "message", "value": "Hi, Alice!" },
            { "type": "uint", "name": "value", "value": 42 },
        ]);
        let typed = LegacyTypedData::parse(&data).unwrap();
        assert_eq!(typed.hash(), b256!("d27f6012b9e706cc03d7487a9121fcd0bf463be8e91d948a6251379767612ba9"));

        let key: PrivateKeySigner =
            "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80".parse().unwrap();
        let sig = key.sign_hash_sync(&typed.hash()).unwrap();
        assert_eq!(
            alloy::primitives::Bytes::from(sig.as_bytes().to_vec()).to_string(),
            "0xda1a740ee594dd7483cb8c341ec27d8c73153fcb3c433a5c52ddd741ca269d0a4f15414833ac193b35c67fff8fb7269e7cffb259dcca3db02a694f6310623bad1c"
        );
    }
}

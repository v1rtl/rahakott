//! Foundry keystores (`~/.foundry/keystores/*`): Web3 Secret Storage v3, AES-128-CTR under
//! scrypt, with a keccak MAC. `cast wallet import` omits the `address` field, so the address is
//! only known after the first unlock.

use std::path::{Path, PathBuf};

use alloy::{primitives::Address, signers::local::PrivateKeySigner};
use anyhow::Result;
use serde::Deserialize;

#[derive(Debug, Clone)]
pub struct FoundryKeystore {
    pub name: String,
    pub path: PathBuf,
    /// The `address` field, when the file has one.
    pub address: Option<Address>,
}

#[derive(Deserialize)]
struct KeystoreFile {
    version: u64,
    address: Option<String>,
    crypto: Option<serde_json::Value>,
}

pub fn scan(dirs: &[PathBuf]) -> Vec<FoundryKeystore> {
    let mut keystores = vec![];
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Ok(raw) = std::fs::read(&path) else { continue };
            let Ok(file) = serde_json::from_slice::<KeystoreFile>(&raw) else { continue };
            if file.version != 3 || file.crypto.is_none() {
                continue;
            }
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let address = file.address.and_then(|a| {
                let a = a.strip_prefix("0x").unwrap_or(&a).to_owned();
                format!("0x{a}").parse().ok()
            });
            keystores.push(FoundryKeystore { name, path, address });
        }
    }
    keystores.sort_by(|a, b| a.name.cmp(&b.name));
    keystores
}

pub fn unlock(path: &Path, password: &str) -> Result<PrivateKeySigner> {
    PrivateKeySigner::decrypt_keystore(path, password)
        .map_err(|err| anyhow::anyhow!("failed to decrypt {}: {err}", path.display()))
}

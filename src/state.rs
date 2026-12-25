use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
};

use alloy::primitives::{Address, B256};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::{
    assets::Token,
    config::ChainConfig,
    ledger::LedgerAccount,
    safe::{account::SafeAccount, multisig::PendingSafeTx},
};

/// Everything the daemon remembers between runs. Holds no secrets.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub selected: Option<Address>,
    /// account -> origin -> time the permission was granted (ms since epoch).
    pub permissions: BTreeMap<Address, BTreeMap<String, u64>>,
    pub origins: BTreeMap<String, OriginState>,
    /// Firefox companion extension ids that were approved.
    pub known_extensions: BTreeMap<String, bool>,
    /// Foundry keystores don't store the address, so it's recorded after the first unlock.
    pub foundry_addresses: BTreeMap<PathBuf, Address>,
    /// Accounts added with `rahakott ledger add`.
    pub ledger_accounts: Vec<LedgerAccount>,
    /// Chains added through `wallet_addEthereumChain`.
    pub custom_chains: BTreeMap<u64, ChainConfig>,
    /// Tracked ERC-20 tokens: chain -> token address -> metadata.
    pub tokens: BTreeMap<u64, BTreeMap<Address, Token>>,
    /// Safes created or imported, by address.
    pub safes: BTreeMap<Address, SafeAccount>,
    /// Signatures for Safe transactions the Transaction Service doesn't hold (the Safe isn't
    /// deployed, or the chain has no service), by Safe transaction hash. Signatures aren't secret.
    pub safe_txs: BTreeMap<B256, PendingSafeTx>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OriginState {
    pub chain_id: u64,
}

impl State {
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(raw) => serde_json::from_slice(&raw)
                .with_context(|| format!("invalid state file {}", path.display())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(err).context(format!("reading {}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        write_private(path, &serde_json::to_vec_pretty(self)?)
    }

    pub fn is_permitted(&self, account: Address, origin: &str) -> bool {
        self.permissions.get(&account).is_some_and(|origins| origins.contains_key(origin))
    }
}

/// Atomically replaces `path` with a file only the current user can read.
pub fn write_private(path: &Path, contents: &[u8]) -> Result<()> {
    let dir = path.parent().context("path has no parent")?;
    std::fs::create_dir_all(dir)?;
    let tmp = path.with_extension("tmp");
    {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&tmp)?;
        file.write_all(contents)?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

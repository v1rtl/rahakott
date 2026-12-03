use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// Locations of everything rahakott reads or writes.
#[derive(Debug, Clone)]
pub struct Paths {
    pub config: PathBuf,
    pub state: PathBuf,
    pub socket: PathBuf,
}

impl Paths {
    /// `$RAHAKOTT_HOME`, or `~/.config/rahakott`.
    pub fn new(home: Option<PathBuf>) -> Result<Self> {
        let home = match home {
            Some(home) => home,
            None => user_home()?.join(".config").join("rahakott"),
        };
        Ok(Self {
            config: home.join("config.toml"),
            state: home.join("state.json"),
            socket: home.join("rahakott.sock"),
        })
    }
}

pub fn user_home() -> Result<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).context("HOME is not set")
}

/// Expands a leading `~/` to the user's home directory.
pub fn expand_tilde(path: &Path) -> PathBuf {
    match path.strip_prefix("~") {
        Ok(rest) => user_home().map(|home| home.join(rest)).unwrap_or_else(|_| path.to_owned()),
        Err(_) => path.to_owned(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChainConfig {
    pub name: String,
    pub rpc: String,
    /// WebSocket endpoint, used for `eth_subscribe` (otherwise subscriptions are polled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws: Option<String>,
    #[serde(default = "default_symbol")]
    pub symbol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explorer: Option<String>,
}

fn default_symbol() -> String {
    "ETH".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Address the JSON-RPC server listens on. Only loopback addresses are accepted.
    pub listen: SocketAddr,
    /// Chain assigned to origins that haven't picked one.
    pub default_chain: u64,
    /// How long a queued request waits for approval before it's rejected.
    pub request_timeout_secs: u64,
    /// How often polled subscriptions check the chain.
    pub poll_interval_ms: u64,
    /// How often balances are re-read for `assetsChanged` while dapps are connected.
    pub assets_interval_secs: u64,
    /// Chain whose Universal Resolver is used for ENS (its RPC must be configured).
    pub ens_chain: u64,
    /// Trusted ERC-7821 executors. Accounts delegated (EIP-7702) to one execute `wallet_sendCalls`
    /// batches atomically, and plain EOAs may be upgraded to the first when a dapp requires it.
    pub batch_executors: Vec<alloy::primitives::Address>,
    pub foundry_keystores: Vec<PathBuf>,
    pub frame_signers: Option<PathBuf>,
    /// Foundry's signature cache, shared with `cast`.
    pub signature_cache: Option<PathBuf>,
    /// Disables network lookups for decoding (signature database, Sourcify, Etherscan); only the
    /// local signature cache is used.
    pub offline: bool,
    /// Look up verified ABIs on Sourcify (free, no key). Etherscan is only asked when Sourcify
    /// doesn't have the contract.
    pub sourcify: bool,
    pub sourcify_url: String,
    /// Etherscan V2 key for verified ABIs; falls back to `ETHERSCAN_API_KEY`, like Foundry.
    pub etherscan_api_key: Option<String>,
    /// Foundry's Etherscan response cache, shared with `cast`.
    pub etherscan_cache: Option<PathBuf>,
    /// Explorer API URL used for every chain instead of Etherscan's (self-hosted or Blockscout-compatible explorers).
    pub etherscan_api_url: Option<String>,
    pub chains: BTreeMap<String, ChainConfig>,
}

impl Default for Config {
    fn default() -> Self {
        let mut chains = BTreeMap::new();
        chains.insert(
            "1".into(),
            ChainConfig {
                name: "Ethereum".into(),
                rpc: "https://ethereum-rpc.publicnode.com".into(),
                symbol: "ETH".into(),
                explorer: Some("https://etherscan.io".into()),
                ws: None,
            },
        );
        chains.insert(
            "11155111".into(),
            ChainConfig {
                name: "Sepolia".into(),
                rpc: "https://ethereum-sepolia-rpc.publicnode.com".into(),
                symbol: "ETH".into(),
                explorer: Some("https://sepolia.etherscan.io".into()),
                ws: None,
            },
        );
        Self {
            listen: "127.0.0.1:1248".parse().unwrap(),
            default_chain: 1,
            request_timeout_secs: 600,
            poll_interval_ms: 2000,
            assets_interval_secs: 30,
            ens_chain: 1,
            batch_executors: vec![],
            foundry_keystores: vec!["~/.foundry/keystores".into()],
            frame_signers: None,
            signature_cache: Some("~/.foundry/cache/signatures".into()),
            offline: false,
            sourcify: true,
            sourcify_url: "https://sourcify.dev/server".into(),
            etherscan_api_key: None,
            etherscan_cache: Some("~/.foundry/cache/etherscan".into()),
            etherscan_api_url: None,
            chains,
        }
    }
}

impl Config {
    pub fn load(paths: &Paths) -> Result<Self> {
        let config: Self = match std::fs::read_to_string(&paths.config) {
            Ok(raw) => toml::from_str(&raw)
                .with_context(|| format!("invalid config {}", paths.config.display()))?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(err) => return Err(err).context(format!("reading {}", paths.config.display())),
        };
        if !config.listen.ip().is_loopback() {
            bail!("listen address {} is not a loopback address", config.listen);
        }
        for id in config.chains.keys() {
            id.parse::<u64>().with_context(|| format!("chain id `{id}` is not a number"))?;
        }
        Ok(config)
    }

    pub fn chains(&self) -> impl Iterator<Item = (u64, &ChainConfig)> {
        self.chains.iter().map(|(id, chain)| (id.parse().unwrap(), chain))
    }

    pub fn foundry_dirs(&self) -> Vec<PathBuf> {
        self.foundry_keystores.iter().map(|dir| expand_tilde(dir)).collect()
    }

    pub fn frame_dir(&self) -> Option<PathBuf> {
        match &self.frame_signers {
            Some(dir) => Some(expand_tilde(dir)),
            None => default_frame_dir(),
        }
    }

    pub fn signature_cache(&self) -> Option<PathBuf> {
        self.signature_cache.as_deref().map(expand_tilde)
    }

    pub fn etherscan_api_key(&self) -> Option<String> {
        self.etherscan_api_key
            .clone()
            .or_else(|| std::env::var("ETHERSCAN_API_KEY").ok())
            .filter(|key| !key.is_empty())
    }

    pub fn etherscan_cache(&self) -> Option<PathBuf> {
        self.etherscan_cache.as_deref().map(expand_tilde)
    }
}

/// Frame's Electron `userData` directory plus `signers`.
fn default_frame_dir() -> Option<PathBuf> {
    let home = user_home().ok()?;
    let base = if cfg!(target_os = "macos") {
        home.join("Library/Application Support")
    } else if cfg!(target_os = "windows") {
        PathBuf::from(std::env::var_os("APPDATA")?)
    } else {
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or(home.join(".config"))
    };
    Some(base.join("frame").join("signers"))
}

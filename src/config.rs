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

/// A `[chains.<id>]` entry: overrides fields of a built-in chain, or defines a new one (which then
/// needs `name` and `rpc`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainOverride {
    pub name: Option<String>,
    pub rpc: Option<String>,
    pub ws: Option<String>,
    pub symbol: Option<String>,
    pub explorer: Option<String>,
}

/// Chains rahakott knows without configuration: (id, name, symbol, public RPC, explorer).
const BUILTIN_CHAINS: &[(u64, &str, &str, &str, &str)] = &[
    (1, "Ethereum", "ETH", "https://ethereum-rpc.publicnode.com", "https://etherscan.io"),
    (10, "Optimism", "ETH", "https://mainnet.optimism.io", "https://optimistic.etherscan.io"),
    (56, "BNB", "BNB", "https://bsc-dataseed.bnbchain.org", "https://bscscan.com"),
    (100, "Gnosis", "XDAI", "https://rpc.gnosischain.com", "https://gnosisscan.io"),
    (130, "Unichain", "ETH", "https://mainnet.unichain.org", "https://uniscan.xyz"),
    (137, "Polygon", "POL", "https://polygon-bor-rpc.publicnode.com", "https://polygonscan.com"),
    (324, "zkSync", "ETH", "https://mainnet.era.zksync.io", "https://era.zksync.network"),
    (8453, "Base", "ETH", "https://mainnet.base.org", "https://basescan.org"),
    (42161, "Arbitrum", "ETH", "https://arb1.arbitrum.io/rpc", "https://arbiscan.io"),
    (43114, "Avalanche", "AVAX", "https://api.avax.network/ext/bc/C/rpc", "https://snowtrace.io"),
    (59144, "Linea", "ETH", "https://rpc.linea.build", "https://lineascan.build"),
    (534352, "Scroll", "ETH", "https://rpc.scroll.io", "https://scrollscan.com"),
    (11155111, "Sepolia", "ETH", "https://ethereum-sepolia-rpc.publicnode.com", "https://sepolia.etherscan.io"),
    (560048, "Hoodi", "ETH", "https://ethereum-hoodi-rpc.publicnode.com", "https://hoodi.etherscan.io"),
    (84532, "Base Sepolia", "ETH", "https://sepolia.base.org", "https://sepolia.basescan.org"),
    (421614, "Arbitrum Sepolia", "ETH", "https://sepolia-rollup.arbitrum.io/rpc", "https://sepolia.arbiscan.io"),
    (11155420, "Optimism Sepolia", "ETH", "https://sepolia.optimism.io", "https://sepolia-optimism.etherscan.io"),
];

fn builtin_chains() -> BTreeMap<u64, ChainConfig> {
    BUILTIN_CHAINS
        .iter()
        .map(|&(id, name, symbol, rpc, explorer)| {
            let chain = ChainConfig {
                name: name.into(),
                rpc: rpc.into(),
                ws: None,
                symbol: symbol.into(),
                explorer: Some(explorer.into()),
            };
            (id, chain)
        })
        .collect()
}

/// The built-in chains with the config's overrides applied.
fn resolve_chains(overrides: &BTreeMap<String, ChainOverride>) -> Result<BTreeMap<u64, ChainConfig>> {
    let mut chains = builtin_chains();
    for (id, o) in overrides {
        let id: u64 = id.parse().with_context(|| format!("chain id `{id}` is not a number"))?;
        let chain = match chains.remove(&id) {
            Some(c) => ChainConfig {
                name: o.name.clone().unwrap_or(c.name),
                rpc: o.rpc.clone().unwrap_or(c.rpc),
                ws: o.ws.clone().or(c.ws),
                symbol: o.symbol.clone().unwrap_or(c.symbol),
                explorer: o.explorer.clone().or(c.explorer),
            },
            None => ChainConfig {
                name: o.name.clone().with_context(|| format!("chain {id} isn't built in, so it needs a `name`"))?,
                rpc: o.rpc.clone().with_context(|| format!("chain {id} isn't built in, so it needs an `rpc`"))?,
                ws: o.ws.clone(),
                symbol: o.symbol.clone().unwrap_or_else(default_symbol),
                explorer: o.explorer.clone(),
            },
        };
        chains.insert(id, chain);
    }
    Ok(chains)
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
    /// `[chains.<id>]` entries, applied over the built-in chains.
    #[serde(rename = "chains")]
    pub chain_overrides: BTreeMap<String, ChainOverride>,
    /// The built-in chains with `chain_overrides` applied.
    #[serde(skip)]
    pub chains: BTreeMap<u64, ChainConfig>,
}

impl Default for Config {
    fn default() -> Self {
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
            chain_overrides: BTreeMap::new(),
            chains: builtin_chains(),
        }
    }
}

impl Config {
    pub fn load(paths: &Paths) -> Result<Self> {
        let mut config: Self = match std::fs::read_to_string(&paths.config) {
            Ok(raw) => toml::from_str(&raw)
                .with_context(|| format!("invalid config {}", paths.config.display()))?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(err) => return Err(err).context(format!("reading {}", paths.config.display())),
        };
        if !config.listen.ip().is_loopback() {
            bail!("listen address {} is not a loopback address", config.listen);
        }
        config.chains = resolve_chains(&config.chain_overrides)
            .with_context(|| format!("invalid config {}", paths.config.display()))?;
        Ok(config)
    }

    pub fn chains(&self) -> impl Iterator<Item = (u64, &ChainConfig)> {
        self.chains.iter().map(|(id, chain)| (*id, chain))
    }

    /// Whether the chain is still on its built-in public RPC.
    pub fn uses_public_rpc(&self, id: u64) -> bool {
        let builtin = BUILTIN_CHAINS.iter().find(|(known, ..)| *known == id).map(|&(_, _, _, rpc, _)| rpc);
        builtin.is_some_and(|rpc| self.chains.get(&id).is_some_and(|c| c.rpc == rpc))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn overrides(raw: &str) -> Result<BTreeMap<u64, ChainConfig>> {
        let raw: BTreeMap<String, BTreeMap<String, ChainOverride>> = toml::from_str(raw).unwrap();
        resolve_chains(&raw["chains"])
    }

    #[test]
    fn overrides_apply_over_builtin_chains() {
        let chains = overrides("[chains.42161]\nrpc = \"https://example.com\"").unwrap();
        assert_eq!(chains[&42161].rpc, "https://example.com");
        assert_eq!(chains[&42161].name, "Arbitrum");
        assert_eq!(chains[&1], builtin_chains()[&1]);
    }

    #[test]
    fn new_chains_need_a_name_and_rpc() {
        let chains = overrides("[chains.7777]\nname = \"Dev\"\nrpc = \"http://127.0.0.1:8545\"").unwrap();
        assert_eq!(chains[&7777].symbol, "ETH");
        assert!(overrides("[chains.7777]\nrpc = \"http://127.0.0.1:8545\"").is_err());
        assert!(overrides("[chains.7777]\nname = \"Dev\"").is_err());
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

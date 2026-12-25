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
    /// The last token list fetched from `token_list_url`.
    pub token_list: PathBuf,
    /// Optional local exports of Ledger's signed clear-signing metadata.
    pub ledger: PathBuf,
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
            token_list: home.join("tokenlist.json"),
            ledger: home.join("ledger"),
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

/// Chains rahakott knows without configuration: (id, name, symbol, public RPC, explorer). Every
/// chain Safe supports is here.
const BUILTIN_CHAINS: &[(u64, &str, &str, &str, &str)] = &[
    (1, "Ethereum", "ETH", "https://ethereum-rpc.publicnode.com", "https://etherscan.io"),
    (10, "Optimism", "ETH", "https://optimism-rpc.publicnode.com", "https://optimistic.etherscan.io"),
    (50, "XDC", "XDC", "https://erpc.xinfin.network", "https://xdcscan.com"),
    (56, "BNB", "BNB", "https://bsc-dataseed.bnbchain.org", "https://bscscan.com"),
    (100, "Gnosis", "XDAI", "https://rpc.gnosischain.com", "https://gnosisscan.io"),
    (130, "Unichain", "ETH", "https://mainnet.unichain.org", "https://uniscan.xyz"),
    (137, "Polygon", "POL", "https://polygon-bor-rpc.publicnode.com", "https://polygonscan.com"),
    (143, "Monad", "MON", "https://rpc.monad.xyz", "https://mainnet-beta.monvision.io"),
    (146, "Sonic", "S", "https://rpc.soniclabs.com", "https://sonicscan.org"),
    (196, "X Layer", "OKB", "https://rpc.xlayer.tech", "https://www.oklink.com/xlayer"),
    (204, "opBNB", "BNB", "https://opbnb-mainnet-rpc.bnbchain.org", "https://opbnbscan.com"),
    (324, "zkSync", "ETH", "https://mainnet.era.zksync.io", "https://era.zksync.network"),
    (480, "World Chain", "ETH", "https://worldchain-mainnet.g.alchemy.com/public", "https://worldchain-mainnet.explorer.alchemy.com"),
    (677, "BOT Chain", "BOT", "https://rpc.botchain.ai", "https://scan.botchain.ai"),
    (988, "Stable", "USDT0", "https://rpc.stable.xyz", "https://stablescan.xyz"),
    (999, "HyperEVM", "HYPE", "https://rpc.hyperliquid.xyz/evm", "https://hyperevmscan.io"),
    (1672, "Pharos", "PROS", "https://rpc.pharos.xyz", "https://pharosscan.xyz"),
    (1875, "Whitechain", "WCH", "https://rpc.whitechain.io", "https://explorer.whitechain.io"),
    (2818, "Morph", "ETH", "https://rpc.morphl2.io", "https://explorer.morph.network"),
    (3338, "peaq", "PEAQ", "https://quicknode1.peaq.xyz", "https://peaqscan.xyz"),
    (4217, "Tempo", "USD", "https://rpc.tempo.xyz", "https://explore.mainnet.tempo.xyz"),
    (4326, "MegaETH", "ETH", "https://mainnet.megaeth.com/rpc", "https://megaeth.blockscout.com"),
    (4663, "Robinhood Chain", "ETH", "https://rpc.mainnet.chain.robinhood.com", "https://robinhoodchain.blockscout.com"),
    (5000, "Mantle", "MNT", "https://rpc.mantle.xyz", "https://mantlescan.xyz"),
    (5042, "Arc", "USDC", "https://rpc.mainnet.arc.io", "https://explorer.arc.io"),
    (8217, "Kaia", "KAIA", "https://public-en.node.kaia.io", "https://kaiascan.io"),
    (8453, "Base", "ETH", "https://mainnet.base.org", "https://basescan.org"),
    (9745, "Plasma", "XPL", "https://rpc.plasma.to", "https://plasmascan.to"),
    (16661, "0G", "0G", "https://evmrpc.0g.ai", "https://chainscan.0g.ai"),
    (25363, "Fluent", "ETH", "https://rpc.fluent.xyz", "https://fluentscan.xyz"),
    (33002, "Zero", "ZRO", "https://public.evm.zero.layerzero.network", "https://explorer.evm.zero.layerzero.network"),
    (36900, "ADI", "ADI", "https://rpc.adifoundation.ai", "https://explorer.adifoundation.ai"),
    (42161, "Arbitrum", "ETH", "https://arb1.arbitrum.io/rpc", "https://arbiscan.io"),
    (42220, "Celo", "CELO", "https://forno.celo.org", "https://explorer.celo.org/mainnet"),
    (43111, "Hemi", "ETH", "https://rpc.hemi.network/rpc", "https://explorer.hemi.xyz"),
    (43114, "Avalanche", "AVAX", "https://api.avax.network/ext/bc/C/rpc", "https://snowtrace.io"),
    (57073, "Ink", "ETH", "https://rpc-gel.inkonchain.com", "https://explorer.inkonchain.com"),
    (59144, "Linea", "ETH", "https://rpc.linea.build", "https://lineascan.build"),
    (80094, "Berachain", "BERA", "https://rpc.berachain.com", "https://berascan.com"),
    (102030, "Creditcoin", "CTC", "https://mainnet3.creditcoin.network", "https://creditcoin.blockscout.com"),
    (534352, "Scroll", "ETH", "https://rpc.scroll.io", "https://scrollscan.com"),
    (747474, "Katana", "ETH", "https://rpc.katanarpc.com", "https://katanascan.com"),
    (42424242, "GenLayer", "GEN", "https://rpc.chain.genlayer.com", "https://scan.chain.genlayer.com"),
    (1313161554, "Aurora", "ETH", "https://mainnet.aurora.dev", "https://aurorascan.dev"),
    (11155111, "Sepolia", "ETH", "https://ethereum-sepolia-rpc.publicnode.com", "https://sepolia.etherscan.io"),
    (560048, "Hoodi", "ETH", "https://ethereum-hoodi-rpc.publicnode.com", "https://hoodi.etherscan.io"),
    (84532, "Base Sepolia", "ETH", "https://sepolia.base.org", "https://sepolia.basescan.org"),
    (421614, "Arbitrum Sepolia", "ETH", "https://sepolia-rollup.arbitrum.io/rpc", "https://sepolia.arbiscan.io"),
    (11155420, "Optimism Sepolia", "ETH", "https://sepolia.optimism.io", "https://sepolia-optimism.etherscan.io"),
    (1001, "Kairos", "KAIA", "https://public-en-kairos.node.kaia.io", "https://kairos.kaiascan.io"),
    (1874, "Whitechain Sepolia", "WBT", "https://rpc.testnet.whitechain.io", "https://explorer.testnet.whitechain.io"),
    (4221, "GenLayer Bradbury", "GEN", "https://rpc.testnet-chain.genlayer.com", "https://scan.testnet-chain.genlayer.com"),
    (5003, "Mantle Sepolia", "MNT", "https://rpc.sepolia.mantle.xyz", "https://sepolia.mantlescan.xyz"),
    (10143, "Monad Testnet", "MON", "https://testnet-rpc.monad.xyz", "https://testnet.monadscan.com"),
    (10200, "Gnosis Chiado", "XDAI", "https://rpc.chiadochain.net", "https://gnosis-chiado.blockscout.com"),
    (20994, "Fluent Testnet", "ETH", "https://rpc.testnet.fluent.xyz", "https://testnet.fluentscan.xyz"),
    (42431, "Tempo Moderato", "USD", "https://rpc.moderato.tempo.xyz", "https://explore.tempo.xyz"),
    (46630, "Robinhood Testnet", "ETH", "https://rpc.testnet.chain.robinhood.com", "https://explorer.testnet.chain.robinhood.com"),
    (80069, "Bepolia", "BERA", "https://bepolia.rpc.berachain.com", "https://testnet.berascan.com"),
    (936485, "Zenith Testnet", "ZTH", "https://rpc.testnet.zenith.network", "https://explorer.testnet.zenith.network"),
    (5042002, "Arc Testnet", "USDC", "https://arc-testnet.drpc.org", "https://testnet.arcscan.app"),
    (11142220, "Celo Sepolia", "CELO", "https://forno.celo-sepolia.celo-testnet.org", "https://sepolia.celoscan.io"),
];

/// Chains without a native currency, whose `eth_getBalance` answers the same placeholder (about
/// 4·10^75) for every address.
pub const NO_NATIVE_BALANCE: &[u64] = &[4217, 42431];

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
    /// Token list (tokenlists.org format) whose tokens show up in balances once held, without
    /// tracking them. Fetched weekly and cached; empty turns it off.
    pub token_list_url: String,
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
    /// local signature cache is used. The token list isn't refreshed either.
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
    /// Use Safe's Transaction Service and relay. Off when `offline` is set.
    pub safe_services: bool,
    /// Safe API key (developer.safe.global); falls back to `SAFE_API_KEY`. Keyless requests are
    /// rate-limited harder.
    pub safe_api_key: Option<String>,
    /// Seconds between Safe syncs. Only poll the Transaction Service with an API key.
    pub safe_poll_secs: u64,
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
            token_list_url: "https://tokens.uniswap.org".into(),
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
            safe_services: true,
            safe_api_key: None,
            safe_poll_secs: 60,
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

    pub fn safe_api_key(&self) -> Option<String> {
        self.safe_api_key.clone().or_else(|| std::env::var("SAFE_API_KEY").ok()).filter(|key| !key.is_empty())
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
    fn builtin_chains_are_unique() {
        let mut ids = std::collections::HashSet::new();
        let mut names = std::collections::HashSet::new();
        for (id, name, ..) in BUILTIN_CHAINS {
            assert!(ids.insert(id), "chain {id} is listed twice");
            // `rahakott chain` finds chains by name.
            assert!(names.insert(name.to_lowercase()), "two chains are named {name}");
        }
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

//! Verified contract ABIs. Sourcify (free, no key) is asked first; Etherscan's V2 API is the
//! fallback when a key is configured, through `foundry-block-explorers` the way Foundry uses it,
//! with responses cached for 24 hours in Foundry's `~/.foundry/cache/etherscan/<chain>`, shared
//! with `cast`. Proxies are followed to their implementation.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use alloy::{
    json_abi::{Error, Function, JsonAbi},
    primitives::{Address, Selector, U256, uint},
    providers::{DynProvider, Provider},
};
use alloy_chains::Chain;
use foundry_block_explorers::{Client, errors::EtherscanError};
use serde::Deserialize;

const CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

// keccak256("eip1967.proxy.implementation") - 1, shared by UUPS and transparent proxies.
const IMPLEMENTATION_SLOT: U256 = uint!(0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc_U256);

#[derive(Debug, Clone)]
pub struct VerifiedContract {
    /// Absent when only the implementation could be verified.
    pub name: Option<String>,
    pub abi: JsonAbi,
    /// The implementation, when this is a proxy.
    pub implementation: Option<(Address, Arc<VerifiedContract>)>,
}

impl VerifiedContract {
    /// The function with this selector, preferring the implementation's, and a label for the
    /// contract that defines it.
    pub fn function(&self, selector: Selector) -> Option<(&Function, String)> {
        if let Some((_, implementation)) = &self.implementation
            && let Some(found) = implementation.function(selector)
        {
            return Some(match &self.name {
                Some(_) => found,
                None => (found.0, format!("❓ unverified proxy → {}", found.1)),
            });
        }
        let label = format!("{} ✅", self.name.as_ref()?);
        self.abi.functions().find(|f| f.selector() == selector).map(|f| (f, label))
    }

    pub fn error(&self, selector: Selector) -> Option<&Error> {
        if let Some((_, implementation)) = &self.implementation
            && let Some(found) = implementation.error(selector)
        {
            return Some(found);
        }
        self.abi.errors().find(|e| e.selector() == selector)
    }
}

/// The contract and its implementation address if it's a proxy.
type Fetched = Option<(VerifiedContract, Option<Address>)>;
type Metadata = (Arc<VerifiedContract>, Option<Address>);

pub struct Verified {
    sourcify: Option<Sourcify>,
    etherscan: Option<Etherscan>,
    /// Cache only hits: a contract or its implementation may be verified between requests.
    contracts: tokio::sync::Mutex<HashMap<(u64, Address), Metadata>>,
}

impl Verified {
    pub fn new(sourcify: Option<Sourcify>, etherscan: Option<Etherscan>) -> Self {
        Self { sourcify, etherscan, contracts: Default::default() }
    }

    /// The verified contract at `address`, if any source has one.
    pub async fn contract(
        &self,
        provider: &DynProvider,
        chain_id: u64,
        address: Address,
    ) -> Option<Arc<VerifiedContract>> {
        if self.sourcify.is_none() && self.etherscan.is_none() {
            return None;
        }
        let (mut contract, hint) = self.metadata(chain_id, address).await.unzip();
        let hint = hint.flatten();
        // Safe's singleton occupies slot zero. Never interpret ordinary contracts' slot zero
        // (often an owner or balance) as an implementation.
        let slot = match &contract {
            Some(c) if matches!(c.name.as_deref(), Some("SafeProxy" | "GnosisSafeProxy")) => U256::ZERO,
            Some(c) if c.abi.fallback.is_none() && !c.abi.functions.is_empty() && hint.is_none() => return contract,
            _ => IMPLEMENTATION_SLOT,
        };
        let implementation = match provider.get_storage_at(address, slot).await {
            Ok(word) if !word.is_zero() => {
                let target = Address::from_word(word.into());
                (word.bit_len() <= 160).then_some(target)
            }
            _ => hint,
        };
        if let Some(target) = implementation.filter(|&a| !a.is_zero() && a != address)
            && let Some((imp, _)) = self.metadata(chain_id, target).await
        {
            let proxy = contract.get_or_insert_with(|| {
                Arc::new(VerifiedContract { name: None, abi: JsonAbi::default(), implementation: None })
            });
            Arc::make_mut(proxy).implementation = Some((target, imp));
        }
        contract
    }

    // Cache source metadata, never the result of reading upgradeable storage.
    async fn metadata(&self, chain_id: u64, address: Address) -> Option<Metadata> {
        let mut contracts = self.contracts.lock().await;
        if let Some(hit) = contracts.get(&(chain_id, address)) {
            return Some(hit.clone());
        }
        let (contract, implementation) = self.fetch(chain_id, address).await?;
        let contract = (Arc::new(contract), implementation);
        contracts.insert((chain_id, address), contract.clone());
        Some(contract)
    }

    async fn fetch(&self, chain_id: u64, address: Address) -> Fetched {
        if let Some(sourcify) = &self.sourcify
            && let Some(found) = sourcify.fetch(chain_id, address).await
        {
            return Some(found);
        }
        self.etherscan.as_ref()?.fetch(chain_id, address).await
    }
}

/// Sourcify's v2 API.
pub struct Sourcify {
    url: String,
    client: reqwest::Client,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SourcifyContract {
    #[serde(rename = "match")]
    matched: Option<String>,
    abi: Option<JsonAbi>,
    compilation: Option<SourcifyCompilation>,
    proxy_resolution: Option<SourcifyProxy>,
}

#[derive(Deserialize)]
struct SourcifyCompilation {
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SourcifyProxy {
    is_proxy: bool,
    #[serde(default)]
    implementations: Vec<SourcifyImplementation>,
}

#[derive(Deserialize)]
struct SourcifyImplementation {
    address: Address,
}

impl Sourcify {
    pub fn new(url: &str) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent(concat!("rahakott/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("reqwest client");
        Self { url: url.trim_end_matches('/').to_owned(), client }
    }

    async fn fetch(&self, chain_id: u64, address: Address) -> Fetched {
        let url = format!("{}/v2/contract/{chain_id}/{address}", self.url);
        let response = self
            .client
            .get(&url)
            .query(&[("fields", "abi,compilation,proxyResolution")])
            .send()
            .await
            .inspect_err(|err| tracing::warn!(%address, %err, "Sourcify lookup failed"))
            .ok()?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return None;
        }
        let contract: SourcifyContract = response
            .error_for_status()
            .inspect_err(|err| tracing::warn!(%address, %err, "Sourcify lookup failed"))
            .ok()?
            .json()
            .await
            .inspect_err(|err| tracing::warn!(%address, %err, "unexpected Sourcify response"))
            .ok()?;
        contract.matched?;
        let abi = contract.abi?;
        let name = contract.compilation.map(|c| c.name).unwrap_or_else(|| "unnamed contract".into());
        let implementation = contract
            .proxy_resolution
            .filter(|p| p.is_proxy)
            .and_then(|p| p.implementations.into_iter().next())
            .map(|i| i.address);
        Some((VerifiedContract { name: Some(name), abi, implementation: None }, implementation))
    }
}

/// Etherscan's V2 multichain API.
pub struct Etherscan {
    key: String,
    cache_root: Option<PathBuf>,
    /// Overrides the API URL for every chain (tests, self-hosted explorers).
    api_url: Option<String>,
    clients: Mutex<HashMap<u64, Option<Client>>>,
}

impl Etherscan {
    pub fn new(key: String, cache_root: Option<PathBuf>, api_url: Option<String>) -> Self {
        Self { key, cache_root, api_url, clients: Mutex::default() }
    }

    fn client(&self, chain_id: u64) -> Option<Client> {
        let mut clients = self.clients.lock().unwrap();
        clients
            .entry(chain_id)
            .or_insert_with(|| {
                let chain = Chain::from_id(chain_id);
                let cache = self.cache_root.as_ref().map(|root| root.join(chain.to_string()));
                if let Some(cache) = &cache {
                    // Foundry creates `sources` alongside the cached responses too.
                    let _ = std::fs::create_dir_all(cache.join("sources"));
                }
                let builder = Client::builder().with_api_key(&self.key).with_cache(cache, CACHE_TTL);
                let builder = match &self.api_url {
                    Some(url) => builder.with_api_url(url.as_str()).and_then(|b| b.with_url(url.as_str())),
                    None => builder.chain(chain),
                };
                match builder.and_then(|b| b.build()) {
                    Ok(client) => Some(client),
                    Err(err) => {
                        tracing::debug!(chain_id, %err, "no Etherscan client for chain");
                        None
                    }
                }
            })
            .clone()
    }

    async fn fetch(&self, chain_id: u64, address: Address) -> Fetched {
        let client = self.client(chain_id)?;
        match client.contract_source_code(address).await {
            Ok(meta) => {
                let item = meta.items.into_iter().next()?;
                let abi = item.abi().ok()?;
                let implementation = if item.proxy == 0 { None } else { item.implementation };
                let contract = VerifiedContract { name: Some(item.contract_name), abi, implementation: None };
                Some((contract, implementation))
            }
            Err(EtherscanError::ContractCodeNotVerified(_)) => None,
            Err(err) => {
                tracing::warn!(%address, %err, "Etherscan lookup failed");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, extract::Query, routing::get};
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, Ordering};

    const TOKEN: &str = "0x1111111111111111111111111111111111111111";
    const PROXY: &str = "0x2222222222222222222222222222222222222222";
    const SAFE: &str = "0x5555555555555555555555555555555555555555";
    const UUPS: &str = "0x6666666666666666666666666666666666666666";
    const UNKNOWN: &str = "0x7777777777777777777777777777777777777777";

    async fn mock_rpc() -> (DynProvider, Arc<AtomicBool>) {
        let upgraded = Arc::new(AtomicBool::new(false));
        let flag = upgraded.clone();
        let app = Router::new().route("/", axum::routing::post(move |axum::Json(req): axum::Json<serde_json::Value>| {
            let upgraded = flag.load(Ordering::Relaxed);
            async move {
                assert_eq!(req["method"], "eth_getStorageAt");
                let address = req["params"][0].as_str().unwrap();
                let slot: U256 = serde_json::from_value(req["params"][1].clone()).unwrap();
                let target = match address {
                    SAFE if slot == U256::ZERO => TOKEN,
                    UUPS | SOURCIFY_PROXY if slot == IMPLEMENTATION_SLOT && upgraded => SAFE,
                    UUPS | UNKNOWN if slot == IMPLEMENTATION_SLOT => TOKEN,
                    _ => "0x0000000000000000000000000000000000000000",
                };
                axum::Json(json!({"jsonrpc":"2.0", "id":req["id"], "result":target.parse::<Address>().unwrap().into_word()}))
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (alloy::providers::ProviderBuilder::new().connect_http(url.parse().unwrap()).erased(), upgraded)
    }

    /// A stand-in for Etherscan's `getsourcecode`: a verified token, and a proxy pointing at it.
    async fn mock_etherscan() -> String {
        let abi = json!([
            { "type": "function", "name": "transfer", "stateMutability": "nonpayable",
              "inputs": [{ "name": "to", "type": "address" }, { "name": "amount", "type": "uint256" }],
              "outputs": [{ "name": "", "type": "bool" }] },
            { "type": "error", "name": "InsufficientBalance",
              "inputs": [{ "name": "available", "type": "uint256" }] }
        ])
        .to_string();
        let app = Router::new().route(
            "/",
            get(move |Query(q): Query<HashMap<String, String>>| {
                let abi = abi.clone();
                async move {
                    let address = q.get("address").cloned().unwrap_or_default().to_lowercase();
                    let item = |name: &str, abi: &str, proxy: &str, implementation: &str| {
                        json!({
                            "SourceCode": "contract X {}", "ABI": abi, "ContractName": name,
                            "CompilerVersion": "v0.8.30", "OptimizationUsed": "1", "Runs": "200",
                            "ConstructorArguments": "", "EVMVersion": "Default", "Library": "",
                            "LicenseType": "MIT", "Proxy": proxy, "Implementation": implementation,
                            "SwarmSource": ""
                        })
                    };
                    let result = match address.as_str() {
                        TOKEN => item("Token", &abi, "0", ""),
                        PROXY => item("TransparentProxy", "[]", "1", TOKEN),
                        _ => return axum::Json(json!({
                            "status": "0", "message": "NOTOK",
                            "result": "Contract source code not verified"
                        })),
                    };
                    axum::Json(json!({ "status": "1", "message": "OK", "result": [result] }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }

    const SOURCIFY_PROXY: &str = "0x4444444444444444444444444444444444444444";

    /// A stand-in for Sourcify's v2 `contract` endpoint: the token (under another name, to tell
    /// the sources apart), and a proxy of its own pointing at it.
    async fn mock_sourcify() -> (Sourcify, Arc<AtomicBool>) {
        let published = Arc::new(AtomicBool::new(true));
        let token_verified = published.clone();
        let abi = json!([
            { "type": "function", "name": "transfer", "stateMutability": "nonpayable",
              "inputs": [{ "name": "recipient", "type": "address" }, { "name": "value", "type": "uint256" }],
              "outputs": [{ "name": "", "type": "bool" }] }
        ]);
        let app = Router::new().route(
            "/v2/contract/{chain}/{address}",
            get(move |axum::extract::Path((_chain, address)): axum::extract::Path<(u64, String)>| {
                let abi = abi.clone();
                let verified = token_verified.load(Ordering::Relaxed);
                async move {
                    let body = match address.to_lowercase().as_str() {
                        SAFE | UUPS => json!({ "match": "match", "abi": [{"type":"fallback","stateMutability":"payable"}],
                            "compilation": {"name": if address == SAFE { "SafeProxy" } else { "ERC1967Proxy" }},
                            "proxyResolution": {"isProxy": false, "implementations": []} }),
                        TOKEN if verified => json!({ "match": "exact_match", "abi": abi, "compilation": { "name": "SourcifyToken" },
                                                     "proxyResolution": { "isProxy": false, "implementations": [] } }),
                        SOURCIFY_PROXY => json!({ "match": "match", "abi": [], "compilation": { "name": "Proxy" },
                                                  "proxyResolution": { "isProxy": true, "implementations": [{ "address": TOKEN, "name": "SourcifyToken" }] } }),
                        _ => return (axum::http::StatusCode::NOT_FOUND, axum::Json(json!({ "match": null }))),
                    };
                    (axum::http::StatusCode::OK, axum::Json(body))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (Sourcify::new(&url), published)
    }

    fn transfer() -> Selector {
        Function::parse("transfer(address,uint256)").unwrap().selector()
    }

    #[tokio::test]
    async fn resolves_missed_proxies_and_tracks_upgrades_over_explorer_hints() {
        let (provider, upgraded) = mock_rpc().await;
        let (sourcify, _) = mock_sourcify().await;
        let verified = Verified::new(Some(sourcify), None);
        for address in [SAFE, UUPS, SOURCIFY_PROXY] {
            let proxy = verified.contract(&provider, 1, address.parse().unwrap()).await.unwrap();
            assert_eq!(proxy.function(transfer()).unwrap().1, "SourcifyToken ✅");
        }
        let unknown = verified.contract(&provider, 1, UNKNOWN.parse().unwrap()).await.unwrap();
        assert_eq!(unknown.function(transfer()).unwrap().1, "❓ unverified proxy → SourcifyToken ✅");
        upgraded.store(true, Ordering::Relaxed);
        for address in [UUPS, SOURCIFY_PROXY] {
            let proxy = verified.contract(&provider, 1, address.parse().unwrap()).await.unwrap();
            assert_eq!(proxy.implementation.as_ref().unwrap().0, SAFE.parse::<Address>().unwrap());
            assert!(proxy.function(transfer()).is_none());
        }
    }

    #[tokio::test]
    async fn picks_up_verification_after_a_miss() {
        let (provider, _) = mock_rpc().await;
        let (sourcify, published) = mock_sourcify().await;
        let verified = Verified::new(Some(sourcify), None);
        let address = TOKEN.parse().unwrap();
        let proxy = SOURCIFY_PROXY.parse().unwrap();
        published.store(false, Ordering::Relaxed);
        assert!(verified.contract(&provider, 1, address).await.is_none());
        assert!(verified.contract(&provider, 1, proxy).await.unwrap().function(transfer()).is_none());

        published.store(true, Ordering::Relaxed);
        let token = verified.contract(&provider, 1, address).await.unwrap();
        assert_eq!(token.name.as_deref(), Some("SourcifyToken"));
        assert!(verified.contract(&provider, 1, proxy).await.unwrap().function(transfer()).is_some());
        assert!(Arc::ptr_eq(&token, &verified.contract(&provider, 1, address).await.unwrap()));
    }

    #[tokio::test]
    async fn follows_etherscan_proxies_to_named_functions() {
        let (provider, _) = mock_rpc().await;
        let url = mock_etherscan().await;
        let verified = Verified::new(None, Some(Etherscan::new("test".into(), None, Some(url))));

        let proxy = verified.contract(&provider, 1, PROXY.parse().unwrap()).await.unwrap();
        assert_eq!(proxy.name.as_deref(), Some("TransparentProxy"));
        let (function, defined_in) = proxy.function(transfer()).unwrap();
        assert_eq!(defined_in, "Token ✅");
        assert_eq!(function.inputs[1].name, "amount");
        assert!(proxy.error(Error::parse("InsufficientBalance(uint256)").unwrap().selector()).is_some());

        let unverified = "0x3333333333333333333333333333333333333333".parse().unwrap();
        assert!(verified.contract(&provider, 1, unverified).await.is_none());
    }

    #[tokio::test]
    async fn resolves_sourcify_proxies() {
        let (provider, _) = mock_rpc().await;
        let (sourcify, _) = mock_sourcify().await;
        let verified = Verified::new(Some(sourcify), None);
        let proxy = verified.contract(&provider, 1, SOURCIFY_PROXY.parse().unwrap()).await.unwrap();
        let (function, defined_in) = proxy.function(transfer()).unwrap();
        assert_eq!(defined_in, "SourcifyToken ✅");
        assert_eq!(function.inputs[0].name, "recipient");
    }

    #[tokio::test]
    async fn prefers_sourcify_and_falls_back_to_etherscan() {
        let (provider, _) = mock_rpc().await;
        let (sourcify, _) = mock_sourcify().await;
        let etherscan = Etherscan::new("test".into(), None, Some(mock_etherscan().await));
        let verified = Verified::new(Some(sourcify), Some(etherscan));
        // Sourcify doesn't know this proxy, so it comes from Etherscan; its implementation is on
        // Sourcify, which wins.
        let proxy = verified.contract(&provider, 1, PROXY.parse().unwrap()).await.unwrap();
        assert_eq!(proxy.name.as_deref(), Some("TransparentProxy"));
        let (_, defined_in) = proxy.function(transfer()).unwrap();
        assert_eq!(defined_in, "SourcifyToken ✅");
    }
}

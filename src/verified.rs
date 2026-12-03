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
    primitives::{Address, Selector},
};
use alloy_chains::Chain;
use foundry_block_explorers::{Client, errors::EtherscanError};
use serde::Deserialize;

const CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug)]
pub struct VerifiedContract {
    pub name: String,
    /// Where the verification came from.
    pub source: &'static str,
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
            return Some(found);
        }
        let label = format!("{}, verified on {}", self.name, self.source);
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

/// A source's answer: the contract and its implementation address if it's a proxy, `Ok(None)` if
/// it isn't verified there, or `Err` if the source couldn't be asked (not cached).
type Fetched = Result<Option<(VerifiedContract, Option<Address>)>, ()>;
type Lookup = Option<Arc<VerifiedContract>>;

pub struct Verified {
    sourcify: Option<Sourcify>,
    etherscan: Option<Etherscan>,
    /// (chain, address) -> contract, or `None` if no source has it verified.
    contracts: tokio::sync::Mutex<HashMap<(u64, Address), Lookup>>,
}

impl Verified {
    pub fn new(sourcify: Option<Sourcify>, etherscan: Option<Etherscan>) -> Self {
        Self { sourcify, etherscan, contracts: Default::default() }
    }

    /// The verified contract at `address`, if any source has one.
    pub async fn contract(&self, chain_id: u64, address: Address) -> Option<Arc<VerifiedContract>> {
        let mut contracts = self.contracts.lock().await;
        if let Some(hit) = contracts.get(&(chain_id, address)) {
            return hit.clone();
        }
        let Ok(found) = self.fetch(chain_id, address).await else { return None };
        let contract = match found {
            Some((mut contract, Some(implementation))) if implementation != address => {
                if let Ok(Some((imp, _))) = self.fetch(chain_id, implementation).await {
                    contract.implementation = Some((implementation, Arc::new(imp)));
                }
                Some(Arc::new(contract))
            }
            Some((contract, _)) => Some(Arc::new(contract)),
            None => None,
        };
        contracts.insert((chain_id, address), contract.clone());
        contract
    }

    async fn fetch(&self, chain_id: u64, address: Address) -> Fetched {
        let mut failed = false;
        if let Some(sourcify) = &self.sourcify {
            match sourcify.fetch(chain_id, address).await {
                Ok(Some(found)) => return Ok(Some(found)),
                Ok(None) => {}
                Err(()) => failed = true,
            }
        }
        if let Some(etherscan) = &self.etherscan {
            match etherscan.fetch(chain_id, address).await {
                Ok(Some(found)) => return Ok(Some(found)),
                Ok(None) => {}
                Err(()) => failed = true,
            }
        }
        if failed { Err(()) } else { Ok(None) }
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
            .map_err(|err| tracing::warn!(%address, %err, "Sourcify lookup failed"))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let contract: SourcifyContract = response
            .error_for_status()
            .map_err(|err| tracing::warn!(%address, %err, "Sourcify lookup failed"))?
            .json()
            .await
            .map_err(|err| tracing::warn!(%address, %err, "unexpected Sourcify response"))?;
        let (Some(_), Some(abi)) = (contract.matched, contract.abi) else { return Ok(None) };
        let name = contract.compilation.map(|c| c.name).unwrap_or_else(|| "unnamed contract".into());
        let implementation = contract
            .proxy_resolution
            .filter(|p| p.is_proxy)
            .and_then(|p| p.implementations.into_iter().next())
            .map(|i| i.address);
        Ok(Some((VerifiedContract { name, source: "Sourcify", abi, implementation: None }, implementation)))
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
        let Some(client) = self.client(chain_id) else { return Ok(None) };
        match client.contract_source_code(address).await {
            Ok(meta) => {
                let Some(item) = meta.items.into_iter().next() else { return Ok(None) };
                let Ok(abi) = item.abi() else { return Ok(None) };
                let implementation = if item.proxy == 0 { None } else { item.implementation };
                let contract = VerifiedContract { name: item.contract_name, source: "Etherscan", abi, implementation: None };
                Ok(Some((contract, implementation)))
            }
            Err(EtherscanError::ContractCodeNotVerified(_)) => Ok(None),
            Err(err) => {
                tracing::warn!(%address, %err, "Etherscan lookup failed");
                Err(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, extract::Query, routing::get};
    use serde_json::json;

    const TOKEN: &str = "0x1111111111111111111111111111111111111111";
    const PROXY: &str = "0x2222222222222222222222222222222222222222";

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
    async fn mock_sourcify() -> String {
        let abi = json!([
            { "type": "function", "name": "transfer", "stateMutability": "nonpayable",
              "inputs": [{ "name": "recipient", "type": "address" }, { "name": "value", "type": "uint256" }],
              "outputs": [{ "name": "", "type": "bool" }] }
        ]);
        let app = Router::new().route(
            "/v2/contract/{chain}/{address}",
            get(move |axum::extract::Path((_chain, address)): axum::extract::Path<(u64, String)>| {
                let abi = abi.clone();
                async move {
                    let body = match address.to_lowercase().as_str() {
                        TOKEN => json!({ "match": "exact_match", "abi": abi, "compilation": { "name": "SourcifyToken" },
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
        url
    }

    fn transfer() -> Selector {
        Function::parse("transfer(address,uint256)").unwrap().selector()
    }

    #[tokio::test]
    async fn follows_etherscan_proxies_to_named_functions() {
        let url = mock_etherscan().await;
        let verified = Verified::new(None, Some(Etherscan::new("test".into(), None, Some(url))));

        let proxy = verified.contract(1, PROXY.parse().unwrap()).await.unwrap();
        assert_eq!(proxy.name, "TransparentProxy");
        let (function, defined_in) = proxy.function(transfer()).unwrap();
        assert_eq!(defined_in, "Token, verified on Etherscan");
        assert_eq!(function.inputs[1].name, "amount");
        assert!(proxy.error(Error::parse("InsufficientBalance(uint256)").unwrap().selector()).is_some());

        let unverified = "0x3333333333333333333333333333333333333333".parse().unwrap();
        assert!(verified.contract(1, unverified).await.is_none());
    }

    #[tokio::test]
    async fn resolves_sourcify_proxies() {
        let sourcify = Sourcify::new(&mock_sourcify().await);
        let verified = Verified::new(Some(sourcify), None);
        let proxy = verified.contract(1, SOURCIFY_PROXY.parse().unwrap()).await.unwrap();
        let (function, defined_in) = proxy.function(transfer()).unwrap();
        assert_eq!(defined_in, "SourcifyToken, verified on Sourcify");
        assert_eq!(function.inputs[0].name, "recipient");
    }

    #[tokio::test]
    async fn prefers_sourcify_and_falls_back_to_etherscan() {
        let sourcify = Sourcify::new(&mock_sourcify().await);
        let etherscan = Etherscan::new("test".into(), None, Some(mock_etherscan().await));
        let verified = Verified::new(Some(sourcify), Some(etherscan));
        // Sourcify doesn't know this proxy, so it comes from Etherscan; its implementation is on
        // Sourcify, which wins.
        let proxy = verified.contract(1, PROXY.parse().unwrap()).await.unwrap();
        assert_eq!(proxy.source, "Etherscan");
        let (_, defined_in) = proxy.function(transfer()).unwrap();
        assert_eq!(defined_in, "SourcifyToken, verified on Sourcify");
    }
}

//! Verified contract ABIs from Etherscan (V2 multichain API), through `foundry-block-explorers`
//! the way Foundry uses it: responses are cached for 24 hours in Foundry's own
//! `~/.foundry/cache/etherscan/<chain>` directory, so `cast` and rahakott share them. Proxies
//! are followed to their implementation.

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

const CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug)]
pub struct VerifiedContract {
    pub name: String,
    pub abi: JsonAbi,
    /// The implementation, when this is a proxy.
    pub implementation: Option<(Address, Arc<VerifiedContract>)>,
}

impl VerifiedContract {
    /// The function with this selector, preferring the implementation's, and the name of the
    /// contract that defines it.
    pub fn function(&self, selector: Selector) -> Option<(&Function, &str)> {
        if let Some((_, implementation)) = &self.implementation
            && let Some(found) = implementation.function(selector)
        {
            return Some(found);
        }
        self.abi.functions().find(|f| f.selector() == selector).map(|f| (f, self.name.as_str()))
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

type Lookup = Option<Arc<VerifiedContract>>;

pub struct Etherscan {
    key: Option<String>,
    cache_root: Option<PathBuf>,
    /// Overrides the API URL for every chain (tests, self-hosted explorers).
    api_url: Option<String>,
    clients: Mutex<HashMap<u64, Option<Client>>>,
    /// (chain, address) -> contract, or `None` if it isn't verified.
    contracts: tokio::sync::Mutex<HashMap<(u64, Address), Lookup>>,
}

impl Etherscan {
    pub fn new(key: Option<String>, cache_root: Option<PathBuf>, api_url: Option<String>) -> Self {
        Self { key, cache_root, api_url, clients: Mutex::default(), contracts: Default::default() }
    }

    fn client(&self, chain_id: u64) -> Option<Client> {
        let key = self.key.as_ref()?;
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
                let builder = Client::builder().with_api_key(key).with_cache(cache, CACHE_TTL);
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

    /// The verified contract at `address`, if Etherscan has one. Misses are remembered too.
    pub async fn contract(&self, chain_id: u64, address: Address) -> Option<Arc<VerifiedContract>> {
        let client = self.client(chain_id)?;
        let mut contracts = self.contracts.lock().await;
        if let Some(hit) = contracts.get(&(chain_id, address)) {
            return hit.clone();
        }
        let contract = match fetch(&client, address).await {
            Some((mut contract, Some(implementation))) if implementation != address => {
                if let Some((imp, _)) = fetch(&client, implementation).await {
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
}

/// The verified contract and, if it's a proxy, its implementation address.
async fn fetch(client: &Client, address: Address) -> Option<(VerifiedContract, Option<Address>)> {
    match client.contract_source_code(address).await {
        Ok(meta) => {
            let item = meta.items.into_iter().next()?;
            let abi = item.abi().ok()?;
            let implementation = if item.proxy == 0 { None } else { item.implementation };
            Some((VerifiedContract { name: item.contract_name, abi, implementation: None }, implementation))
        }
        Err(EtherscanError::ContractCodeNotVerified(_)) => None,
        Err(err) => {
            tracing::warn!(%address, %err, "Etherscan lookup failed");
            None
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

    #[tokio::test]
    async fn follows_proxies_to_named_functions() {
        let url = mock_etherscan().await;
        let etherscan = Etherscan::new(Some("test".into()), None, Some(url));
        let selector = Function::parse("transfer(address,uint256)").unwrap().selector();

        let proxy = etherscan.contract(1, PROXY.parse().unwrap()).await.unwrap();
        assert_eq!(proxy.name, "TransparentProxy");
        let (function, defined_in) = proxy.function(selector).unwrap();
        assert_eq!(defined_in, "Token");
        assert_eq!(function.inputs[1].name, "amount");
        assert!(proxy.error(Error::parse("InsufficientBalance(uint256)").unwrap().selector()).is_some());

        let unverified = "0x3333333333333333333333333333333333333333".parse().unwrap();
        assert!(etherscan.contract(1, unverified).await.is_none());
    }
}

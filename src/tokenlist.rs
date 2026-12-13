//! A token list in the tokenlists.org format (Uniswap's by default), so held tokens show up in
//! balances without being tracked. It's fetched at runtime rather than bundled, and cached.

use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};

use alloy::primitives::Address;
use serde::Deserialize;

use crate::{assets::Token, daemon::Daemon};

const REFRESH: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const RETRY: Duration = Duration::from_secs(60 * 60);
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Listed tokens by chain, in the shape of tracked tokens.
pub type Tokens = BTreeMap<u64, BTreeMap<Address, Token>>;

#[derive(Deserialize)]
struct List {
    tokens: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    chain_id: u64,
    address: Address,
    name: String,
    symbol: String,
    decimals: u8,
    #[serde(default, rename = "logoURI")]
    logo_uri: String,
}

fn parse(raw: &str) -> Result<Tokens, serde_json::Error> {
    let list: List = serde_json::from_str(raw)?;
    let mut tokens = Tokens::new();
    // Lists carry non-EVM tokens too (Uniswap's has Solana's), which don't parse as an `Entry`.
    for e in list.tokens.into_iter().filter_map(|e| serde_json::from_value::<Entry>(e).ok()) {
        let token = Token { name: e.name, symbol: e.symbol, decimals: e.decimals, logo_uri: e.logo_uri };
        tokens.entry(e.chain_id).or_default().insert(e.address, token);
    }
    Ok(tokens)
}

/// The cached list; empty until the first fetch.
pub fn load(path: &Path) -> Tokens {
    let Ok(raw) = std::fs::read_to_string(path) else { return Tokens::new() };
    parse(&raw).unwrap_or_else(|err| {
        tracing::warn!(%err, "ignoring the cached token list");
        Tokens::new()
    })
}

/// Keeps the cached list at most a week old.
pub async fn track(d: Arc<Daemon>) {
    let url = &d.config.token_list_url;
    if url.is_empty() || d.config.offline {
        return;
    }
    let http = reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .user_agent(concat!("rahakott/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("reqwest client");
    loop {
        let age = std::fs::metadata(&d.paths.token_list).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
        if let Some(age) = age.filter(|age| *age < REFRESH) {
            tokio::time::sleep(REFRESH - age).await;
        }
        let wait = match fetch(&http, url).await {
            Ok((raw, tokens)) => {
                if let Err(err) = std::fs::write(&d.paths.token_list, raw) {
                    tracing::warn!(%err, "couldn't cache the token list");
                }
                tracing::info!(tokens = tokens.values().map(BTreeMap::len).sum::<usize>(), "token list updated");
                *d.token_list.lock().unwrap() = Arc::new(tokens);
                d.assets_refresh.notify_one();
                REFRESH
            }
            Err(err) => {
                tracing::warn!(%err, "couldn't fetch the token list");
                RETRY
            }
        };
        tokio::time::sleep(wait).await;
    }
}

async fn fetch(http: &reqwest::Client, url: &str) -> Result<(String, Tokens), String> {
    let error = |e: reqwest::Error| e.without_url().to_string();
    let raw = http.get(url).send().await.and_then(|r| r.error_for_status()).map_err(error)?.text().await.map_err(error)?;
    let tokens = parse(&raw).map_err(|e| format!("not a token list ({e})"))?;
    Ok((raw, tokens))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_by_chain() {
        let raw = r#"{
            "name": "Test", "version": { "major": 1, "minor": 0, "patch": 0 },
            "tokens": [
                { "chainId": 1, "address": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "name": "USD Coin", "symbol": "USDC", "decimals": 6, "logoURI": "https://example.com/usdc.png" },
                { "chainId": 10, "address": "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", "name": "USD Coin", "symbol": "USDC", "decimals": 6, "extensions": { "bridgeInfo": {} } },
                { "chainId": 501000101, "address": "5mbK36SZ7J19An8jFochhQS4of8g6BwUjbeCSxBSoWdp", "name": "michi", "symbol": "$MICHI", "decimals": 6 }
            ]
        }"#;
        let tokens = parse(raw).unwrap();
        let usdc: Address = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48".parse().unwrap();
        assert_eq!(tokens[&1][&usdc].decimals, 6);
        assert_eq!(tokens[&1][&usdc].logo_uri, "https://example.com/usdc.png");
        assert_eq!(tokens[&10].len(), 1);
        assert!(!tokens.contains_key(&501000101));
    }
}

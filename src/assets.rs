//! Tracked ERC-20 tokens and balances, in Frame's `wallet_getAssets` / `assetsChanged` shapes.

use std::time::Duration;

use alloy::{
    primitives::{Address, U256, address, utils::format_units},
    providers::{DynProvider, MulticallItem, Provider},
    sol,
};
use futures::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{config::NO_NATIVE_BALANCE, daemon::Daemon};

sol! {
    #[sol(rpc)]
    interface IERC20 {
        function name() external view returns (string);
        function symbol() external view returns (string);
        function decimals() external view returns (uint8);
        function balanceOf(address owner) external view returns (uint256);
        function transfer(address to, uint256 amount) external returns (bool);
        function approve(address spender, uint256 amount) external returns (bool);
        function transferFrom(address from, address to, uint256 amount) external returns (bool);
    }
}

/// Frame's `NATIVE_CURRENCY` address.
const NATIVE_CURRENCY: Address = Address::ZERO;
const BALANCE_TIMEOUT: Duration = Duration::from_secs(8);
/// Listed tokens read per Multicall3 call.
const LIST_BATCH: usize = 100;
/// ERC-20 faces of native currencies, whose balance is already the native one.
const NATIVE_TOKENS: [(u64, Address); 2] = [
    (137, address!("0x0000000000000000000000000000000000001010")),
    (42220, address!("0x471EcE3750Da237f93B8E339c536989b8978a438")),
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Token {
    pub name: String,
    pub symbol: String,
    pub decimals: u8,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub logo_uri: String,
}

/// What the token contract itself reports.
pub async fn metadata(provider: &DynProvider, address: Address) -> Option<Token> {
    let token = IERC20::new(address, provider);
    let decimals = token.decimals().call().await.ok()?;
    let symbol = token.symbol().call().await.ok()?;
    let name = token.name().call().await.unwrap_or_else(|_| symbol.clone());
    Some(Token { name, symbol, decimals, logo_uri: String::new() })
}

pub fn display(balance: U256, decimals: u8) -> String {
    let s = format_units(balance, decimals).unwrap_or_else(|_| balance.to_string());
    if s.contains('.') { s.trim_end_matches('0').trim_end_matches('.').to_owned() } else { s }
}

fn erc20(chain_id: u64, address: Address, token: &Token, balance: U256) -> Value {
    json!({
        "address": address,
        "chainId": chain_id,
        "name": token.name,
        "symbol": token.symbol,
        "decimals": token.decimals,
        "logoURI": token.logo_uri,
        "balance": format!("{balance:#x}"),
        "displayBalance": display(balance, token.decimals),
        "tokenInfo": { "lastKnownPrice": { "usd": { "price": 0 } } },
    })
}

/// The listed tokens `account` holds, read in Multicall3 batches; a batch that fails is left out.
async fn held(provider: &DynProvider, chain_id: u64, account: Address, listed: Vec<(Address, Token)>) -> Vec<Value> {
    let batches = listed.chunks(LIST_BATCH).map(|batch| async move {
        let calls = batch.iter().map(|(address, _)| IERC20::new(*address, provider).balanceOf(account).into_call(true));
        let multicall = provider.multicall().dynamic::<IERC20::balanceOfCall>().extend_calls(calls);
        let balances = tokio::time::timeout(BALANCE_TIMEOUT, multicall.aggregate3()).await.ok()?.ok()?;
        let held = batch.iter().zip(balances).filter_map(|((address, token), balance)| {
            let balance = balance.ok().filter(|b| !b.is_zero())?;
            Some(erc20(chain_id, *address, token, balance))
        });
        Some(held.collect::<Vec<_>>())
    });
    join_all(batches).await.into_iter().flatten().flatten().collect()
}

/// Balances of `account` on every configured chain, as Frame's `{ nativeCurrency, erc20 }`:
/// tracked tokens, and listed ones it holds. Chains that don't answer in time are left out.
pub async fn fetch(d: &Daemon, account: Address) -> Value {
    let tokens = d.state.lock().unwrap().tokens.clone();
    let list = d.token_list.lock().unwrap().clone();
    let chains = d.chains();
    let per_chain = chains.into_iter().map(|(chain_id, chain)| {
        let tokens = tokens.get(&chain_id).cloned().unwrap_or_default();
        let listed: Vec<(Address, Token)> = list
            .get(&chain_id)
            .into_iter()
            .flatten()
            .filter(|(address, _)| !tokens.contains_key(*address) && !NATIVE_TOKENS.contains(&(chain_id, **address)))
            .map(|(address, token)| (*address, token.clone()))
            .collect();
        async move {
            let Ok(provider) = d.provider(chain_id) else { return (None, vec![]) };
            let native = match NO_NATIVE_BALANCE.contains(&chain_id) {
                true => None,
                false => tokio::time::timeout(BALANCE_TIMEOUT, provider.get_balance(account)).await.ok(),
            };
            let native = match native {
                Some(Ok(balance)) => Some(json!({
                    "address": NATIVE_CURRENCY,
                    "chainId": chain_id,
                    "name": chain.symbol,
                    "symbol": chain.symbol,
                    "decimals": 18,
                    "balance": format!("{balance:#x}"),
                    "displayBalance": display(balance, 18),
                    "currencyInfo": {
                        "name": chain.symbol, "symbol": chain.symbol, "decimals": 18, "icon": "",
                        "usd": { "price": 0, "change24hr": 0 }
                    },
                })),
                _ => None,
            };
            let tracked = join_all(tokens.into_iter().map(|(address, token)| {
                let provider = provider.clone();
                async move {
                    let token_contract = IERC20::new(address, &provider);
                    let call = token_contract.balanceOf(account);
                    let balance = tokio::time::timeout(BALANCE_TIMEOUT, call.call()).await.ok()?.ok()?;
                    Some(erc20(chain_id, address, &token, balance))
                }
            }));
            let (tracked, held) = futures::join!(tracked, held(&provider, chain_id, account, listed));
            (native, tracked.into_iter().flatten().chain(held).collect::<Vec<_>>())
        }
    });
    let results = join_all(per_chain).await;
    let mut native = vec![];
    let mut erc20 = vec![];
    for (n, tokens) in results {
        native.extend(n);
        erc20.extend(tokens);
    }
    json!({ "nativeCurrency": native, "erc20": erc20 })
}

/// Re-reads balances while dapps are connected and emits `assetsChanged` when they change.
pub async fn track(d: std::sync::Arc<Daemon>) {
    let mut last: Option<(Address, Value)> = None;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(d.config.assets_interval_secs)) => {}
            _ = d.assets_refresh.notified() => {}
        }
        // Every WebSocket connection holds a receiver; with none, nobody can be subscribed.
        if d.events.receiver_count() == 0 {
            last = None;
            continue;
        }
        let Some(account) = d.selected() else { continue };
        let assets = fetch(&d, account).await;
        if last.as_ref() != Some(&(account, assets.clone())) {
            last = Some((account, assets.clone()));
            d.emit(crate::daemon::WalletEvent::AssetsChanged { account, assets });
        }
    }
}

//! CoW Protocol (GPv2) orders, signed as `Order` typed data in the settlement contract's domain:
//! what the order sells and buys, when it expires and where the proceeds go. The order is read
//! only when its type is exactly `GPv2Order`'s, so the fields mean what the settlement takes
//! them to mean. The hooks it runs are read from its app data on the CoW API, which the CoW SDK
//! uploads before asking for the signature.

use std::{
    sync::OnceLock,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use alloy::{
    dyn_abi::TypedData,
    primitives::{Address, B256, Bytes, U256, address, keccak256},
    providers::DynProvider,
    sol,
    sol_types::{SolCall, SolStruct, SolValue},
};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    decode::SignatureDb,
    http::{self, Gate},
    privacypools::{Asset, asset},
    safe::cli::rfc3339,
};

/// CoW orderbook networks (`https://api.cow.fi/<network>`).
pub const COW_NETWORKS: &[(u64, &str)] = &[
    (1, "mainnet"),
    (56, "bnb"),
    (100, "xdai"),
    (137, "polygon"),
    (8453, "base"),
    (42161, "arbitrum_one"),
    (43114, "avalanche"),
    (9745, "plasma"),
    (57073, "ink"),
    (59144, "linea"),
    (11155111, "sepolia"),
];

pub static COW_GATE: Gate = Gate::new(Duration::from_millis(150));
/// A signing request waits on the app data, so it isn't waited on for long.
const APP_DATA_TIMEOUT: Duration = Duration::from_secs(5);

sol! {
    /// `GPv2Order.Data` as orders are signed, with its enums as their names.
    struct Order {
        address sellToken;
        address buyToken;
        address receiver;
        uint256 sellAmount;
        uint256 buyAmount;
        uint32 validTo;
        bytes32 appData;
        uint256 feeAmount;
        string kind;
        bool partiallyFillable;
        string sellTokenBalance;
        string buyTokenBalance;
    }

    #[sol(rpc)]
    interface IERC20Funds {
        function balanceOf(address owner) external view returns (uint256);
        function allowance(address owner, address spender) external view returns (uint256);
    }

    /// The permits CoW Swap puts in a pre-hook so an order fills without an approval.
    interface IERC2612 {
        function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s);
    }
    interface IDaiPermit {
        function permit(address holder, address spender, uint256 nonce, uint256 expiry, bool allowed, uint8 v, bytes32 r, bytes32 s);
    }
}

/// `GPv2Settlement` and `GPv2VaultRelayer`, at the same addresses on every chain.
const SETTLEMENT: Address = address!("0x9008D19f58AAbD9eD0D60971565AA8510560ab41");
const VAULT_RELAYER: Address = address!("0xC92E8bdf79f0507f65a392b0ab4667716BFE0110");
/// The buy token that pays out in the chain's native currency.
const NATIVE: Address = address!("0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE");

pub struct CowOrder {
    order: Order,
    sell: Asset,
    buy: Asset,
    owner: Address,
    settlement: Option<Address>,
    /// The owner's sell token balance and allowance to the vault relayer, for orders that sell
    /// from an ERC-20 balance.
    funds: Option<(U256, U256)>,
    /// `None` when the CoW API doesn't have the app data (or not as hashed).
    hooks: Option<Hooks>,
}

/// What the settlement calls before and after the order trades.
#[derive(Default)]
struct Hooks {
    pre: Vec<Hook>,
    post: Vec<Hook>,
}

struct Hook {
    call: String,
    /// What a permit of the sell token lets the vault relayer spend for the owner.
    approves: Option<U256>,
}

/// A hook as the app data lists it, under `metadata.hooks.pre` or `.post`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawHook {
    target: Address,
    call_data: Bytes,
}

/// Reads a CoW Protocol order signed by `owner` on `chain_id`; `None` for any other typed data.
pub async fn inspect(
    provider: &DynProvider,
    sigs: &SignatureDb,
    chain_id: u64,
    owner: Address,
    typed: &TypedData,
    native: &str,
) -> Option<CowOrder> {
    let domain = &typed.domain;
    if domain.name.as_deref() != Some("Gnosis Protocol") || domain.version.as_deref() != Some("v2") {
        return None;
    }
    if typed.primary_type != "Order" || typed.encode_type().ok()? != Order::eip712_encode_type() {
        return None;
    }
    let order = Order::abi_decode(&typed.coerce().ok()?.abi_encode()).ok()?;

    let buy = async {
        match order.buyToken {
            NATIVE => Asset { address: NATIVE, symbol: native.to_owned(), decimals: 18 },
            token => asset(provider, token).await,
        }
    };
    let funds = async {
        if order.sellTokenBalance != "erc20" {
            return None;
        }
        let token = IERC20Funds::new(order.sellToken, provider);
        let (balance, allowance) = (token.balanceOf(owner), token.allowance(owner, VAULT_RELAYER));
        let (balance, allowance) = tokio::join!(balance.call(), allowance.call());
        Some((balance.ok()?, allowance.ok()?))
    };
    let (sell, buy, funds, raw) =
        tokio::join!(asset(provider, order.sellToken), buy, funds, app_data_hooks(chain_id, order.appData));
    let hooks = match raw {
        Some((pre, post)) => {
            let describe = |raw: Vec<RawHook>| futures::future::join_all(raw.into_iter().map(|h| hook(sigs, h, owner, &sell)));
            let (pre, post) = tokio::join!(describe(pre), describe(post));
            Some(Hooks { pre, post })
        }
        None => None,
    };
    Some(CowOrder { order, sell, buy, owner, settlement: domain.verifying_contract, funds, hooks })
}

/// The hooks in the app data `hash` stands for, from the chain's CoW orderbook.
async fn app_data_hooks(chain_id: u64, hash: B256) -> Option<(Vec<RawHook>, Vec<RawHook>)> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct AppData {
        full_app_data: String,
    }
    static HTTP: OnceLock<reqwest::Client> = OnceLock::new();
    let client = HTTP.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(APP_DATA_TIMEOUT)
            .user_agent(concat!("rahakott/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client")
    });
    let network = COW_NETWORKS.iter().find(|(id, _)| *id == chain_id)?.1;
    let url = format!("https://api.cow.fi/{network}/api/v1/app_data/{hash}");
    let app_data = http::get::<AppData>(client, &COW_GATE, "CoW API", &url)
        .await
        .inspect_err(|err| tracing::debug!(%err, %hash, "no CoW app data"))
        .ok()?;
    parse_hooks(&app_data.full_app_data, hash)
}

/// The hooks in `full`, if it's the app data `hash` stands for.
fn parse_hooks(full: &str, hash: B256) -> Option<(Vec<RawHook>, Vec<RawHook>)> {
    if keccak256(full.as_bytes()) != hash {
        tracing::debug!(%hash, "CoW app data doesn't match its hash");
        return None;
    }
    let doc: Value = serde_json::from_str(full).ok()?;
    let hooks = match doc.as_object()?.get("metadata") {
        None | Some(Value::Null) => return Some((vec![], vec![])),
        Some(metadata) => metadata.as_object()?.get("hooks"),
    };
    let Some(hooks) = hooks.filter(|h| !h.is_null()) else { return Some((vec![], vec![])) };
    let hooks = hooks.as_object()?;
    let read = |which: &str| match hooks.get(which) {
        None => Some(vec![]),
        Some(list) => serde_json::from_value(list.clone()).ok(),
    };
    Some((read("pre")?, read("post")?))
}

/// A hook as a call: a permit of the sell token as what it lets whom spend, anything else
/// decoded as far as the signature database goes.
async fn hook(sigs: &SignatureDb, raw: RawHook, owner: Address, sell: &Asset) -> Hook {
    if let Some(hook) = permit(&raw, owner, sell) {
        return hook;
    }
    let call = match sigs.decode_call(&raw.call_data, None).await {
        Some(call) => call.inline(),
        None => format!("{}…", Bytes::copy_from_slice(&raw.call_data[..raw.call_data.len().min(4)])),
    };
    Hook { call: format!("{}: {call}", raw.target), approves: None }
}

fn permit(raw: &RawHook, owner: Address, sell: &Asset) -> Option<Hook> {
    if raw.target != sell.address {
        return None;
    }
    let (holder, spender, value) = if let Ok(c) = IERC2612::permitCall::abi_decode(&raw.call_data) {
        (c.owner, c.spender, c.value)
    } else {
        let c = IDaiPermit::permitCall::abi_decode(&raw.call_data).ok()?;
        (c.holder, c.spender, if c.allowed { U256::MAX } else { U256::ZERO })
    };
    let amount = if value == U256::MAX { format!("any amount of {}", sell.symbol) } else { sell.amount(value) };
    let whom = if spender == VAULT_RELAYER { "the vault relayer".to_owned() } else { spender.to_string() };
    let from = if holder == owner { String::new() } else { format!(" from {holder}") };
    Some(Hook {
        call: format!("permit: lets {whom} spend {amount}{from}"),
        approves: (spender == VAULT_RELAYER && holder == owner).then_some(value),
    })
}

impl CowOrder {
    /// What the order trades, as `sell 1 WETH for at least 3000 USDC`.
    fn trade(&self) -> String {
        let (sell, buy) = (self.sell.amount(self.order.sellAmount), self.buy.amount(self.order.buyAmount));
        match self.order.kind.as_str() {
            "buy" => format!("buy {buy} for at most {sell}"),
            _ => format!("sell {sell} for at least {buy}"),
        }
    }

    /// For the queue's one-line summary.
    pub fn summary(&self) -> String {
        format!("CoW order to {}", self.trade())
    }

    pub fn rows(&self) -> Vec<(String, String)> {
        self.rows_at(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs())
    }

    fn rows_at(&self, now: u64) -> Vec<(String, String)> {
        let order = &self.order;
        let mut rows = vec![("cow order".into(), self.trade())];
        if !matches!(order.kind.as_str(), "sell" | "buy") {
            rows.push(("⚠ kind".into(), format!("`{}` isn't sell or buy: the settlement will reject it", order.kind)));
        }
        if self.settlement != Some(SETTLEMENT) {
            rows.push(("⚠ contract".into(), format!("not CoW Protocol's settlement contract {SETTLEMENT}")));
        }
        if !order.receiver.is_zero() && order.receiver != self.owner {
            rows.push(("⚠ receiver".into(), order.receiver.to_string()));
        }
        if !order.feeAmount.is_zero() {
            rows.push(("  fee".into(), self.sell.amount(order.feeAmount)));
        }

        let valid_to = u64::from(order.validTo);
        match valid_to {
            _ if order.validTo == u32::MAX => rows.push(("  expires".into(), "never".into())),
            _ if valid_to <= now => {
                rows.push(("⚠ expired".into(), format!("{}: the order can't be filled", rfc3339(valid_to))));
            }
            _ => rows.push(("  expires".into(), format!("{} (in {})", rfc3339(valid_to), span(valid_to - now)))),
        }
        rows.push((
            "  fill".into(),
            if order.partiallyFillable { "in parts".into() } else { "all at once or not at all".into() },
        ));

        match order.sellTokenBalance.as_str() {
            "erc20" => {}
            "external" => rows.push(("  sells from".into(), "the Balancer Vault, through its ERC-20 allowance".into())),
            "internal" => rows.push(("  sells from".into(), "the account's Balancer Vault internal balance".into())),
            other => rows.push(("⚠ sells from".into(), format!("`{other}`: the settlement will reject it"))),
        }
        match order.buyTokenBalance.as_str() {
            "erc20" => {}
            "internal" => rows.push(("  pays into".into(), "the receiver's Balancer Vault internal balance".into())),
            other => rows.push(("⚠ pays into".into(), format!("`{other}`: the settlement will reject it"))),
        }
        let hooks = self.hooks.as_ref();
        for hook in hooks.map_or(&[][..], |h| &h.pre) {
            rows.push(("  pre-hook".into(), hook.call.clone()));
        }
        for hook in hooks.map_or(&[][..], |h| &h.post) {
            rows.push(("  post-hook".into(), hook.call.clone()));
        }

        if let Some((balance, allowance)) = self.funds {
            let needed = order.sellAmount.saturating_add(order.feeAmount);
            let pre = hooks.map_or(&[][..], |h| &h.pre);
            if balance < needed {
                let balance = self.sell.amount(balance);
                // A pre-hook that isn't a permit may bring the funds (an unwrap, a withdrawal).
                if pre.iter().any(|h| h.approves.is_none()) {
                    rows.push(("  balance".into(), format!("only {balance} now, unless a pre-hook brings more")));
                } else {
                    rows.push(("⚠ balance".into(), format!("only {balance}: the order can't fill until there's more")));
                }
            }
            // Approving after signing is fine: the order waits for it.
            let permitted = pre.iter().filter_map(|h| h.approves).max().unwrap_or_default();
            if allowance < needed && permitted < needed {
                let approved = if allowance.is_zero() {
                    format!("isn't approved to spend {}", self.sell.symbol)
                } else {
                    format!("may spend only {}", self.sell.amount(allowance))
                };
                let unless = if hooks.is_some() { "" } else { ", or a pre-hook in the app data approves it" };
                rows.push((
                    "  allowance".into(),
                    format!("the vault relayer {VAULT_RELAYER} {approved}: the order fills once it is{unless}"),
                ));
            }
        }
        let known = if hooks.is_some() { "" } else { " (⚠ couldn't verify or read app data; hooks aren't shown)" };
        rows.push(("  app data".into(), format!("{}{known}", order.appData)));
        rows
    }
}

/// A time span as its largest units: `45m`, `5h` or `3d 4h`.
fn span(secs: u64) -> String {
    match secs {
        0..3_600 => format!("{}m", secs.div_ceil(60)),
        3_600..86_400 => format!("{}h", secs / 3_600),
        _ => format!("{}d {}h", secs / 86_400, secs % 86_400 / 3_600),
    }
}

#[cfg(test)]
mod tests {
    use alloy::primitives::{B256, U256, b256};

    use super::*;

    /// A swap.cow.fi order selling USDS for USDC on Ethereum.
    fn typed() -> TypedData {
        serde_json::from_value(serde_json::json!({
            "types": {
                "EIP712Domain": [
                    { "name": "name", "type": "string" },
                    { "name": "version", "type": "string" },
                    { "name": "chainId", "type": "uint256" },
                    { "name": "verifyingContract", "type": "address" }
                ],
                "Order": [
                    { "name": "sellToken", "type": "address" },
                    { "name": "buyToken", "type": "address" },
                    { "name": "receiver", "type": "address" },
                    { "name": "sellAmount", "type": "uint256" },
                    { "name": "buyAmount", "type": "uint256" },
                    { "name": "validTo", "type": "uint32" },
                    { "name": "appData", "type": "bytes32" },
                    { "name": "feeAmount", "type": "uint256" },
                    { "name": "kind", "type": "string" },
                    { "name": "partiallyFillable", "type": "bool" },
                    { "name": "sellTokenBalance", "type": "string" },
                    { "name": "buyTokenBalance", "type": "string" }
                ]
            },
            "primaryType": "Order",
            "domain": {
                "name": "Gnosis Protocol",
                "version": "v2",
                "chainId": 1,
                "verifyingContract": "0x9008D19f58AAbD9eD0D60971565AA8510560ab41"
            },
            "message": {
                "appData": "0x3333333333333333333333333333333333333333333333333333333333333333",
                "buyAmount": "1234000001",
                "buyToken": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                "buyTokenBalance": "erc20",
                "feeAmount": "0",
                "kind": "sell",
                "partiallyFillable": false,
                "receiver": "0x7777777777777777777777777777777777777777",
                "sellAmount": "1234567890123456789012",
                "sellToken": "0xdc035d45d973e3ec169d2276ddab16f1e407384f",
                "sellTokenBalance": "erc20",
                "validTo": 1797199806
            }
        }))
        .unwrap()
    }

    #[test]
    fn reads_the_order_from_its_typed_data() {
        let typed = typed();
        assert_eq!(typed.encode_type().unwrap(), Order::eip712_encode_type());
        let order = Order::abi_decode(&typed.coerce().unwrap().abi_encode()).unwrap();
        assert_eq!(order.sellToken, address!("0xdc035d45d973e3ec169d2276ddab16f1e407384f"));
        assert_eq!(order.buyToken, address!("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"));
        assert_eq!(order.sellAmount, "1234567890123456789012".parse::<U256>().unwrap());
        assert_eq!(order.buyAmount, U256::from(1_234_000_001u64));
        assert_eq!(order.validTo, 1_797_199_806);
        assert_eq!(order.kind, "sell");
        assert_eq!(order.appData, b256!("0x3333333333333333333333333333333333333333333333333333333333333333"));
        // The settlement checks the signature against the order's own struct hash.
        assert_eq!(order.eip712_hash_struct(), typed.hash_struct().unwrap());
        assert_ne!(order.eip712_hash_struct(), B256::ZERO);
    }

    #[test]
    fn shows_the_trade_and_expiry() {
        let typed = typed();
        let order = Order::abi_decode(&typed.coerce().unwrap().abi_encode()).unwrap();
        let usds = Asset { address: order.sellToken, symbol: "USDS".into(), decimals: 18 };
        let usdc = Asset { address: order.buyToken, symbol: "USDC".into(), decimals: 6 };
        let owner = order.receiver;
        let hooks = Some(Hooks::default());
        let order = CowOrder { order, sell: usds, buy: usdc, owner, settlement: Some(SETTLEMENT), funds: None, hooks };
        assert_eq!(order.summary(), "CoW order to sell 1234.567890123456789012 USDS for at least 1234.000001 USDC");
        let rows = order.rows_at(1_797_199_806 - 2 * 3_600 - 300);
        assert!(rows.iter().all(|(label, _)| !label.starts_with('⚠')), "{rows:?}");
        let expires = &rows.iter().find(|(label, _)| label.trim() == "expires").unwrap().1;
        assert_eq!(expires, "2026-12-13T22:10:06Z (in 2h)");
        let expired = order.rows_at(1_797_199_806);
        assert!(expired.iter().any(|(label, _)| label == "⚠ expired"), "{expired:?}");
    }

    /// Synthetic sUSDS permit with dummy signature fields.
    const PERMIT_APP_DATA: &str = r#"{"appCode":"CoW Swap","environment":"production","metadata":{"enableWaitForCow":false,"hooks":{"pre":[{"callData":"0xd505accf0000000000000000000000007777777777777777777777777777777777777777000000000000000000000000c92e8bdf79f0507f65a392b0ab4667716bfe0110ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000001b00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000","dappId":"cow-swap://libs/hook-dapp-lib/permit","gasLimit":"160000","target":"0xa3931d71877C0E7a3148CB7Eb4463524FEc27fbD"}]},"orderClass":{"orderClass":"market"},"quote":{"slippageBips":13,"smartSlippage":true}},"version":"1.16.0"}"#;
    const PERMIT_APP_DATA_HASH: B256 = b256!("0x816cdc3df0d10dc769debb3943e6d603134cacc6e03aeba6cc2e45df6e1e2341");
    const OWNER: Address = address!("0x7777777777777777777777777777777777777777");

    fn susds() -> Asset {
        Asset { address: address!("0xa3931d71877C0E7a3148CB7Eb4463524FEc27fbD"), symbol: "sUSDS".into(), decimals: 18 }
    }

    #[test]
    fn malformed_hooks_are_not_an_empty_list() {
        for doc in [
            r#"{"metadata":{"hooks":{"pre":[{}]}}}"#,
            r#"{"metadata":{"hooks":{"post":"invalid"}}}"#,
            r#"{"metadata":{"hooks":[]}}"#,
        ] {
            assert!(parse_hooks(doc, keccak256(doc)).is_none());
        }
    }

    #[test]
    fn reads_hooks_only_from_the_app_data_hashed() {
        let (pre, post) = parse_hooks(PERMIT_APP_DATA, PERMIT_APP_DATA_HASH).unwrap();
        assert_eq!((pre.len(), post.len()), (1, 0));
        assert_eq!(pre[0].target, susds().address);
        assert!(parse_hooks(PERMIT_APP_DATA, B256::ZERO).is_none());
        let none = r#"{"appCode":"CoW Swap","metadata":{"hooks":null}}"#;
        let (pre, post) = parse_hooks(none, keccak256(none)).unwrap();
        assert!(pre.is_empty() && post.is_empty());
    }

    #[test]
    fn a_permit_hook_approves_the_vault_relayer() {
        let (mut pre, _) = parse_hooks(PERMIT_APP_DATA, PERMIT_APP_DATA_HASH).unwrap();
        let hook = permit(&pre[0], OWNER, &susds()).unwrap();
        assert_eq!(hook.call, "permit: lets the vault relayer spend any amount of sUSDS");
        assert_eq!(hook.approves, Some(U256::MAX));
        // Someone else's permit doesn't approve the owner's order.
        assert_eq!(permit(&pre[0], Address::ZERO, &susds()).unwrap().approves, None);
        pre[0].target = Address::ZERO;
        assert!(permit(&pre[0], OWNER, &susds()).is_none());
    }

    #[test]
    fn a_missing_allowance_is_only_noted() {
        let typed = typed();
        let mut order = Order::abi_decode(&typed.coerce().unwrap().abi_encode()).unwrap();
        order.sellToken = susds().address;
        let usdc = Asset { address: order.buyToken, symbol: "USDC".into(), decimals: 6 };
        let funds = Some((order.sellAmount, U256::ZERO));
        let mut cow = CowOrder { order, sell: susds(), buy: usdc, owner: OWNER, settlement: Some(SETTLEMENT), funds, hooks: None };
        let now = 1_797_199_806 - 60;
        let allowance = |cow: &CowOrder| cow.rows_at(now).into_iter().find(|(label, _)| label.ends_with("allowance"));

        let (label, note) = allowance(&cow).unwrap();
        assert_eq!(label, "  allowance");
        assert!(note.ends_with("the order fills once it is, or a pre-hook in the app data approves it"), "{note}");

        cow.hooks = Some(Hooks::default());
        assert!(allowance(&cow).unwrap().1.ends_with("the order fills once it is"));

        let (pre, _) = parse_hooks(PERMIT_APP_DATA, PERMIT_APP_DATA_HASH).unwrap();
        cow.hooks = Some(Hooks { pre: vec![permit(&pre[0], OWNER, &susds()).unwrap()], post: vec![] });
        let rows = cow.rows_at(now);
        assert!(allowance(&cow).is_none(), "{rows:?}");
        assert!(rows.contains(&("  pre-hook".into(), "permit: lets the vault relayer spend any amount of sUSDS".into())));
        assert!(rows.iter().all(|(label, _)| !label.starts_with('⚠')), "{rows:?}");
    }

    #[test]
    fn spans_read_in_their_largest_units() {
        assert_eq!(span(59), "1m");
        assert_eq!(span(2 * 3_600 + 59), "2h");
        assert_eq!(span(3 * 86_400 + 4 * 3_600 + 1), "3d 4h");
    }
}



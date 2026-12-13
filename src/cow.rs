//! CoW Protocol (GPv2) orders, signed as `Order` typed data in the settlement contract's domain:
//! what the order sells and buys, when it expires and where the proceeds go. The order is read
//! only when its type is exactly `GPv2Order`'s, so the fields mean what the settlement takes
//! them to mean.

use std::time::{SystemTime, UNIX_EPOCH};

use alloy::{
    dyn_abi::TypedData,
    primitives::{Address, U256, address},
    providers::DynProvider,
    sol,
    sol_types::{SolStruct, SolValue},
};

use crate::{
    privacypools::{Asset, asset},
    safe::cli::rfc3339,
};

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
}

/// Reads a CoW Protocol order signed by `owner`; `None` for any other typed data.
pub async fn inspect(provider: &DynProvider, owner: Address, typed: &TypedData, native: &str) -> Option<CowOrder> {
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
    let (sell, buy, funds) = tokio::join!(asset(provider, order.sellToken), buy, funds);
    Some(CowOrder { order, sell, buy, owner, settlement: domain.verifying_contract, funds })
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
        if let Some((balance, allowance)) = self.funds {
            let needed = order.sellAmount.saturating_add(order.feeAmount);
            if balance < needed {
                rows.push(("⚠ balance".into(), format!("only {}: the order can't fill until there's more", self.sell.amount(balance))));
            }
            if allowance < needed {
                rows.push((
                    "⚠ allowance".into(),
                    format!(
                        "the CoW vault relayer {VAULT_RELAYER} may spend only {}: the order can't fill until it's approved",
                        self.sell.amount(allowance)
                    ),
                ));
            }
        }
        rows.push(("  app data".into(), order.appData.to_string()));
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
                "appData": "0xc14dcd2243307fbd802ea18f729e310c97b9120923bad9e5351230a9fd71940d",
                "buyAmount": "13677453866",
                "buyToken": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                "buyTokenBalance": "erc20",
                "feeAmount": "0",
                "kind": "sell",
                "partiallyFillable": false,
                "receiver": "0xe1797486df27dea5bf63bf47db81600ed2b3e306",
                "sellAmount": "13680229355177503467135",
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
        assert_eq!(order.sellAmount, "13680229355177503467135".parse::<U256>().unwrap());
        assert_eq!(order.buyAmount, U256::from(13_677_453_866u64));
        assert_eq!(order.validTo, 1_797_199_806);
        assert_eq!(order.kind, "sell");
        assert_eq!(order.appData, b256!("0xc14dcd2243307fbd802ea18f729e310c97b9120923bad9e5351230a9fd71940d"));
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
        let order = CowOrder { order, sell: usds, buy: usdc, owner, settlement: Some(SETTLEMENT), funds: None };
        assert_eq!(order.summary(), "CoW order to sell 13680.229355177503467135 USDS for at least 13677.453866 USDC");
        let rows = order.rows_at(1_797_199_806 - 2 * 3_600 - 300);
        assert!(rows.iter().all(|(label, _)| !label.starts_with('⚠')), "{rows:?}");
        let expires = &rows.iter().find(|(label, _)| label.trim() == "expires").unwrap().1;
        assert_eq!(expires, "2026-12-13T22:10:06Z (in 2h)");
        let expired = order.rows_at(1_797_199_806);
        assert!(expired.iter().any(|(label, _)| label == "⚠ expired"), "{expired:?}");
    }

    #[test]
    fn spans_read_in_their_largest_units() {
        assert_eq!(span(59), "1m");
        assert_eq!(span(2 * 3_600 + 59), "2h");
        assert_eq!(span(3 * 86_400 + 4 * 3_600 + 1), "3d 4h");
    }
}


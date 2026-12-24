//! Privacy Pools V2 (0xbow) router and vault calls, read the way the contracts read them. A deposit
//! proof's public signals are `(commitment, tokenId, value, context)` and a transact proof's
//! `(nullifiers, commitments, state root, keystore root, ASP root, amountOut, tokenIdOut,
//! context)`, as in `ProofLibV2`; amounts are shown in the pool's share token and the router's
//! underlying, and the proof's context is checked against the note data it binds.

use alloy::{
    primitives::{Address, B256, U256, keccak256, uint},
    providers::DynProvider,
    sol,
    sol_types::{SolCall, SolValue},
};
use serde::Serialize;

use crate::tx::units;

sol! {
    #[sol(rpc)]
    interface IPPRouter {
        struct DepositProof { uint256[2] pA; uint256[2][2] pB; uint256[2] pC; uint256[4] pubSignals; }
        struct TransactProof { uint256[2] pA; uint256[2][2] pB; uint256[2] pC; uint256[][] pubSignals; }
        struct NoteData { bytes32 hint; bytes data; }
        struct TransactParams { address processor; bytes data; }

        function depositExactShares(DepositProof _proof, NoteData _noteData, bytes _aspCiphertext, uint256 _maxUnderlyingIn) external returns (uint256 _underlyingIn);
        function depositExactSharesNative(DepositProof _proof, NoteData _noteData, bytes _aspCiphertext) external payable returns (uint256 _underlyingIn);
        function withdrawToUnderlying(TransactProof _proof, TransactParams _transactParams, NoteData[] _noteData, uint256 _minUnderlyingOut) external payable returns (uint256 _underlyingToRecipient, uint256 _underlyingFee);
        function transact(TransactProof _proof, TransactParams _transactParams, NoteData[] _noteData) external;
        function VAULT() external view returns (address);
        function UNDERLYING() external view returns (address);
        function NATIVE_MODE() external view returns (bool);
        function quote(uint256 _value) external view returns (uint256 _underlyingNeeded, uint256 _total);
        function quoteWithdraw(uint256 _shares) external view returns (uint256 _underlyingOut);
    }

    /// `IPrivacyPoolRelay.PayoutRouting`, ABI-encoded in `TransactParams.data`.
    struct PayoutRouting { address recipient; address feeRecipient; uint256 feeAmount; uint256 nativeGas; }
}

/// The BN254 scalar field the circuits work in; a context is a keccak hash reduced into it.
const SNARK_FIELD: U256 = uint!(21888242871839275222246405745257275088548364400416034343698204186575808495617_U256);

#[derive(Debug, Clone, Serialize)]
pub struct Asset {
    pub address: Address,
    pub symbol: String,
    pub decimals: u8,
}

impl Asset {
    pub fn amount(&self, amount: U256) -> String {
        format!("{} {}", units(amount, self.decimals), self.symbol)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Notes {
    pub count: usize,
    /// Notes that publish a hint or a ciphertext, so a recipient can find them.
    pub published: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum PoolCall {
    #[serde(rename_all = "camelCase")]
    Transact {
        asset: Option<Asset>,
        amount_out: U256,
        processor: Address,
        data: alloy::primitives::Bytes,
        spends: usize,
        notes: Notes,
        context_matches: bool,
    },
    #[serde(rename_all = "camelCase")]
    Deposit {
        /// The share token the note holds (`tokenId`), and the router's own vault.
        share: Asset,
        vault: Address,
        value: U256,
        /// `value` plus the vetting fee, from `quote`.
        total: Option<U256>,
        underlying: Asset,
        max_underlying_in: U256,
        /// What minting `total` costs at the current block.
        underlying_needed: Option<U256>,
        commitment: U256,
        note: Notes,
        asp_ciphertext: usize,
        context_matches: bool,
    },
    #[serde(rename_all = "camelCase")]
    Withdraw {
        share: Asset,
        vault: Address,
        amount_out: U256,
        underlying: Asset,
        min_underlying_out: U256,
        /// What the recipient's shares unwrap to at the current block.
        underlying_out: Option<U256>,
        /// `None` when `TransactParams.data` isn't a PayoutRouting (the router would revert).
        routing: Option<(Address, Address, U256, U256)>,
        processor: Address,
        router: Address,
        spends: usize,
        notes: Notes,
        context_matches: bool,
    },
}

/// The router and direct vault functions `inspect` reads.
pub const SELECTORS: [[u8; 4]; 4] = [
    IPPRouter::transactCall::SELECTOR,
    IPPRouter::depositExactSharesCall::SELECTOR,
    IPPRouter::depositExactSharesNativeCall::SELECTOR,
    IPPRouter::withdrawToUnderlyingCall::SELECTOR,
];

/// A direct PoolVault call pays the processor without a router unwrapping shares.
async fn transact(provider: &DynProvider, input: &[u8], native: &str) -> Option<PoolCall> {
    let c = IPPRouter::transactCall::abi_decode_validate(input).ok()?;
    let signals = &c._proof.pubSignals;
    if signals.len() != 8 || signals[2..].iter().any(|s| s.len() != 1) {
        return None;
    }
    let amount = signals[5][0];
    let address = Address::from_word(signals[6][0].into());
    let asset = if amount.is_zero() {
        None
    } else if address == Address::repeat_byte(0xee) {
        Some(Asset { address, symbol: native.to_owned(), decimals: 18 })
    } else {
        Some(asset(provider, address).await)
    };
    let context_matches = field_hash(&(c._transactParams.clone(), c._noteData.clone()).abi_encode_params()) == signals[7][0];
    Some(PoolCall::Transact {
        asset,
        amount_out: amount,
        processor: c._transactParams.processor,
        data: c._transactParams.data,
        spends: signals[0].len(),
        notes: notes(&c._noteData),
        context_matches,
    })
}

pub async fn inspect(provider: &DynProvider, router: Address, input: &[u8], value: U256, native: &str) -> Option<PoolCall> {
    let contract = IPPRouter::new(router, provider);
    let deposit = match input.get(..4)?.try_into().ok()? {
        IPPRouter::transactCall::SELECTOR => return transact(provider, input, native).await,
        IPPRouter::depositExactSharesCall::SELECTOR => {
            let c = IPPRouter::depositExactSharesCall::abi_decode(input).ok()?;
            Some((c._proof, c._noteData, c._aspCiphertext, c._maxUnderlyingIn))
        }
        // `msg.value` is the bound, the remainder refunded.
        IPPRouter::depositExactSharesNativeCall::SELECTOR => {
            let c = IPPRouter::depositExactSharesNativeCall::abi_decode(input).ok()?;
            Some((c._proof, c._noteData, c._aspCiphertext, value))
        }
        IPPRouter::withdrawToUnderlyingCall::SELECTOR => None,
        _ => return None,
    };
    let (vault, underlying, native_mode) = (contract.VAULT(), contract.UNDERLYING(), contract.NATIVE_MODE());
    let (vault, underlying, native_mode) = tokio::join!(vault.call(), underlying.call(), native_mode.call());
    let (vault, underlying) = (vault.ok()?, underlying.ok()?);
    let underlying = match native_mode {
        Ok(true) => Asset { address: underlying, symbol: native.to_owned(), decimals: 18 },
        _ => asset(provider, underlying).await,
    };

    if let Some((proof, note, asp_ciphertext, max_underlying_in)) = deposit {
        let [commitment, token_id, value, context] = proof.pubSignals;
        let share = asset(provider, Address::from_word(token_id.into())).await;
        let quote = contract.quote(value).call().await.ok();
        let context_matches = field_hash(&(note.clone(),).abi_encode_params()) == context;
        return Some(PoolCall::Deposit {
            share,
            vault,
            value,
            total: quote.as_ref().map(|q| q._total),
            underlying,
            max_underlying_in,
            underlying_needed: quote.map(|q| q._underlyingNeeded),
            commitment,
            note: notes(std::slice::from_ref(&note)),
            asp_ciphertext: asp_ciphertext.len(),
            context_matches,
        });
    }

    let c = IPPRouter::withdrawToUnderlyingCall::abi_decode(input).ok()?;
    let signal = |i: usize| c._proof.pubSignals.get(i).and_then(|s| s.first()).copied().unwrap_or_default();
    let count = |i: usize| c._proof.pubSignals.get(i).map_or(0, Vec::len);
    let amount_out = signal(5);
    let share = asset(provider, Address::from_word(signal(6).into())).await;
    let routing = PayoutRouting::abi_decode(&c._transactParams.data).ok();
    let fee = routing.as_ref().map_or(U256::ZERO, |r| r.feeAmount);
    let underlying_out = contract.quoteWithdraw(amount_out.saturating_sub(fee)).call().await.ok();
    let context_matches =
        field_hash(&(c._transactParams.clone(), c._noteData.clone()).abi_encode_params()) == signal(7);
    Some(PoolCall::Withdraw {
        share,
        vault,
        amount_out,
        underlying,
        min_underlying_out: c._minUnderlyingOut,
        underlying_out,
        routing: routing.map(|r| (r.recipient, r.feeRecipient, r.feeAmount, r.nativeGas)),
        processor: c._transactParams.processor,
        router,
        spends: count(0),
        notes: notes(&c._noteData),
        context_matches,
    })
}

pub async fn asset(provider: &DynProvider, address: Address) -> Asset {
    match crate::assets::metadata(provider, address).await {
        Some(token) => Asset { address, symbol: token.symbol, decimals: token.decimals },
        None => Asset { address, symbol: format!("of token {address}"), decimals: 0 },
    }
}

fn notes(notes: &[IPPRouter::NoteData]) -> Notes {
    let published = notes.iter().filter(|n| n.hint != B256::ZERO || !n.data.is_empty()).count();
    Notes { count: notes.len(), published }
}

/// `uint256(keccak256(encoded)) % SNARK_SCALAR_FIELD`, as the pool derives a proof's context.
fn field_hash(encoded: &[u8]) -> U256 {
    U256::from_be_bytes(keccak256(encoded).0) % SNARK_FIELD
}

impl PoolCall {
    /// For the queue's one-line summary.
    pub fn summary(&self) -> String {
        match self {
            PoolCall::Transact { asset, amount_out, processor, .. } => match asset {
                Some(asset) => format!("Privacy Pools withdrawal of {} to processor {processor}", asset.amount(*amount_out)),
                None => "Privacy Pools private transfer".into(),
            },
            PoolCall::Deposit { share, value, underlying, max_underlying_in, .. } => format!(
                "Privacy Pools deposit {} for at most {}",
                share.amount(*value),
                underlying.amount(*max_underlying_in)
            ),
            PoolCall::Withdraw { share, amount_out, underlying, routing, .. } => {
                let to = routing.map(|(recipient, ..)| format!(" to {recipient}")).unwrap_or_default();
                format!("Privacy Pools withdrawal of {} as {}{to}", share.amount(*amount_out), underlying.symbol)
            }
        }
    }

    pub fn rows(&self, symbol: &str) -> Vec<(String, String)> {
        let mut rows = vec![];
        let context = |rows: &mut Vec<(String, String)>, matches: bool, what: &str| {
            if matches {
                rows.push(("  context".into(), format!("matches the {what}")));
            } else {
                rows.push(("⚠ context".into(), format!("doesn't match the {what}: the pool will reject the proof")));
            }
        };
        match self {
            PoolCall::Transact { asset, amount_out, processor, data, spends, notes, context_matches } => {
                let action = match asset {
                    Some(asset) => format!("withdraw {}", asset.amount(*amount_out)),
                    None => "private transfer (no public payout)".into(),
                };
                rows.push(("privacy pool".into(), action));
                rows.push(("  processor".into(), processor.to_string()));
                if data.len() == 128 && let Ok(route) = PayoutRouting::abi_decode_validate(data) {
                    rows.push(("  routing recipient".into(), route.recipient.to_string()));
                    rows.push(("  fee recipient".into(), route.feeRecipient.to_string()));
                    if !route.feeAmount.is_zero() {
                        let fee = asset.as_ref().map_or_else(|| route.feeAmount.to_string(), |a| a.amount(route.feeAmount));
                        rows.push(("  relay fee".into(), fee));
                    }
                    if !route.nativeGas.is_zero() {
                        rows.push(("  gas funding".into(), format!("{} {symbol}", units(route.nativeGas, 18))));
                    }
                } else if !data.is_empty() {
                    rows.push(("  processor data".into(), data.to_string()));
                }
                note_rows(&mut rows, *spends, notes);
                context(&mut rows, *context_matches, "processor and note data");
            }
            PoolCall::Deposit {
                share,
                vault,
                value,
                total,
                underlying,
                max_underlying_in,
                underlying_needed,
                commitment,
                note,
                asp_ciphertext,
                context_matches,
            } => {
                rows.push(("privacy pool".into(), format!("deposit {} into a new note", share.amount(*value))));
                if share.address != *vault {
                    rows.push((
                        "⚠ asset".into(),
                        format!("the proof is for {}, but this router deposits {vault}", share.address),
                    ));
                }
                let now = underlying_needed.map(|n| format!(" (costs {} now)", underlying.amount(n))).unwrap_or_default();
                rows.push(("  pays".into(), format!("at most {}{now}", underlying.amount(*max_underlying_in))));
                if let Some(total) = total {
                    rows.push(("  vetting fee".into(), share.amount(total.saturating_sub(*value))));
                }
                rows.push(("  commitment".into(), format!("{commitment:#066x}")));
                rows.push((
                    "  note data".into(),
                    if note.published == 0 { "none published".into() } else { "published for the recipient".into() },
                ));
                rows.push((
                    "  ASP data".into(),
                    match asp_ciphertext {
                        0 => "none: the deposit isn't registered with the ASP".into(),
                        n => format!("{n} bytes encrypted to the ASP"),
                    },
                ));
                context(&mut rows, *context_matches, "note data");
            }
            PoolCall::Withdraw {
                share,
                vault,
                amount_out,
                underlying,
                min_underlying_out,
                underlying_out,
                routing,
                processor,
                router,
                spends,
                notes,
                context_matches,
            } => {
                rows.push((
                    "privacy pool".into(),
                    format!("withdraw {} as {}", share.amount(*amount_out), underlying.symbol),
                ));
                if share.address != *vault {
                    rows.push((
                        "⚠ asset".into(),
                        format!("the proof withdraws {}, but this router unwraps {vault}", share.address),
                    ));
                }
                if processor != router {
                    rows.push(("⚠ processor".into(), format!("the proof pays {processor}, not this router")));
                }
                match routing {
                    Some((recipient, fee_recipient, fee, native_gas)) => {
                        rows.push(("  recipient".into(), recipient.to_string()));
                        let now = underlying_out.map(|o| format!(" ({} now)", underlying.amount(o))).unwrap_or_default();
                        rows.push(("  receives".into(), format!("at least {}{now}", underlying.amount(*min_underlying_out))));
                        if !fee.is_zero() {
                            let to = if fee_recipient.is_zero() { "the sender".to_owned() } else { fee_recipient.to_string() };
                            rows.push(("  relay fee".into(), format!("{} to {to}", share.amount(*fee))));
                        }
                        if !native_gas.is_zero() {
                            rows.push(("  gas funding".into(), format!("{} {symbol} to the recipient", units(*native_gas, 18))));
                        }
                    }
                    None => rows.push(("⚠ payout".into(), "the transact data isn't a payout routing".into())),
                }
                note_rows(&mut rows, *spends, notes);
                context(&mut rows, *context_matches, "payout and note data");
            }
        }
        rows
    }
}

fn note_rows(rows: &mut Vec<(String, String)>, spends: usize, notes: &Notes) {
    let plural = |n: usize| if n == 1 { "" } else { "s" };
    rows.push(("  spends".into(), format!("{spends} note{}", plural(spends))));
    if notes.count > 0 {
        let published = if notes.published == 0 { ", none published" } else { "" };
        rows.push(("  change".into(), format!("{} new note{}{published}", notes.count, plural(notes.count))));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn direct_vault_withdrawal_distinguishes_processor_and_recipient() {
        use alloy::providers::{Provider, ProviderBuilder};
        let provider = ProviderBuilder::new().connect_http("http://localhost:1".parse().unwrap()).erased();
        let processor = Address::repeat_byte(1);
        let recipient = Address::repeat_byte(2);
        let params = IPPRouter::TransactParams {
            processor,
            data: (recipient, Address::repeat_byte(3), U256::ZERO, U256::ZERO).abi_encode().into(),
        };
        let notes = vec![IPPRouter::NoteData {
            hint: B256::repeat_byte(4),
            data: vec![5, 6, 7].into(),
        }];
        let mut signals = vec![vec![U256::ONE]; 8];
        signals[5][0] = U256::from(1_000_000_000_000_000u64);
        signals[6][0] = U256::from_be_bytes(Address::repeat_byte(0xee).into_word().0);
        signals[7][0] = field_hash(&(params.clone(), notes.clone()).abi_encode_params());
        let mut call = IPPRouter::transactCall {
            _proof: IPPRouter::TransactProof {
                pA: Default::default(), pB: Default::default(), pC: Default::default(), pubSignals: signals,
            },
            _transactParams: params,
            _noteData: notes,
        };
        let pool = inspect(&provider, Address::ZERO, &call.abi_encode(), U256::ZERO, "ETH").await.unwrap();
        assert_eq!(pool.summary(), format!("Privacy Pools withdrawal of 0.001 ETH to processor {processor}"));
        assert!(pool.rows("ETH").contains(&("  routing recipient".into(), recipient.to_string())));
        assert!(matches!(pool, PoolCall::Transact { spends: 1, context_matches: true, .. }));

        call._proof.pubSignals[5][0] = U256::ZERO;
        call._transactParams.data = vec![8, 9].into();
        let pool = inspect(&provider, Address::ZERO, &call.abi_encode(), U256::ZERO, "ETH").await.unwrap();
        assert_eq!(pool.summary(), "Privacy Pools private transfer");
        assert!(pool.rows("ETH").contains(&("  processor data".into(), "0x0809".into())));
        assert!(matches!(pool, PoolCall::Transact { context_matches: false, .. }));

        call._proof.pubSignals[5].clear();
        assert!(inspect(&provider, Address::ZERO, &call.abi_encode(), U256::ZERO, "ETH").await.is_none());
    }

    #[test]
    fn selectors_match_the_routers() {
        assert_eq!(IPPRouter::depositExactSharesCall::SELECTOR, [0xc6, 0x31, 0x48, 0xe8]);
        assert_eq!(IPPRouter::depositExactSharesNativeCall::SELECTOR, [0x31, 0xc0, 0x9b, 0xb4]);
        assert_eq!(IPPRouter::withdrawToUnderlyingCall::SELECTOR, [0x23, 0xb3, 0x70, 0xbb]);
    }

    /// From a ppUSDC deposit through the Arbitrum USDC router that publishes no note data.
    #[test]
    fn deposit_context_binds_the_note_data() {
        let note = IPPRouter::NoteData { hint: B256::ZERO, data: Default::default() };
        let context: U256 = "11527669220348676330058847276948081716653813296218464560370598519590609487045".parse().unwrap();
        assert_eq!(field_hash(&(note,).abi_encode_params()), context);
    }
}

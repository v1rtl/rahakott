//! ENS through the Universal Resolver (`0xeEeE…EeEe`) on the configured ENS chain, with CCIP Read,
//! via alloy-ens. Primary names use the chain-specific coin type (ENSIP-11/19); the Universal
//! Resolver verifies the forward record, and names that aren't ENSIP-15 normalized are ignored,
//! as ensjs does, so a lookalike can't be shown.

use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

use alloy::{
    ens::{ProviderEnsExt, UNIVERSAL_RESOLVER_ADDRESS, UniversalResolver, coin_type},
    primitives::{Address, Bytes, U256},
    providers::shared_http_ccip_read_client,
    sol_types::SolCall,
};
use ens_normalize_rs::EnsNameNormalizer;
use futures::future::join_all;

use crate::daemon::Daemon;

static NORMALIZER: LazyLock<EnsNameNormalizer> = LazyLock::new(EnsNameNormalizer::default);

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(6);
const CACHE_TTL: Duration = Duration::from_secs(10 * 60);

pub fn normalize(name: &str) -> Result<String, String> {
    NORMALIZER.normalize(name).map_err(|e| format!("invalid ENS name `{name}`: {e}"))
}

/// Whether CLI input should be treated as a name rather than an address.
pub fn is_name(input: &str) -> bool {
    input.contains('.') && input.parse::<Address>().is_err()
}

/// When a primary name was looked up, and the result (`None` if there isn't one).
type CachedName = (Instant, Option<String>);

#[derive(Default)]
pub struct Ens {
    /// (address, chain) -> cached primary name.
    names: Mutex<HashMap<(Address, u64), CachedName>>,
}

impl Ens {
    /// Forward-resolves a name to its ETH address.
    pub async fn resolve(&self, d: &Daemon, name: &str) -> Result<Address, String> {
        let name = normalize(name)?;
        let provider = d.provider(d.config.ens_chain).map_err(|e| e.message)?;
        tokio::time::timeout(LOOKUP_TIMEOUT, provider.resolve_name(&name))
            .await
            .map_err(|_| format!("timed out resolving {name}"))?
            .map_err(|e| e.to_string())
    }

    /// Accepts either an address or a name.
    pub async fn address(&self, d: &Daemon, input: &str) -> Result<Address, String> {
        match input.parse::<Address>() {
            Ok(address) => Ok(address),
            Err(_) if is_name(input) => self.resolve(d, input).await,
            Err(_) => Err(format!("`{input}` is neither an address nor an ENS name")),
        }
    }

    /// The verified primary name of `address` on `chain_id`, if it has one.
    pub async fn name(&self, d: &Daemon, address: Address, chain_id: u64) -> Option<String> {
        if let Some((at, name)) = self.names.lock().unwrap().get(&(address, chain_id))
            && at.elapsed() < CACHE_TTL
        {
            return name.clone();
        }
        let name = tokio::time::timeout(LOOKUP_TIMEOUT, self.reverse(d, address, chain_id))
            .await
            .ok()
            .flatten();
        self.names.lock().unwrap().insert((address, chain_id), (Instant::now(), name.clone()));
        name
    }

    async fn reverse(&self, d: &Daemon, address: Address, chain_id: u64) -> Option<String> {
        let provider = d.provider(d.config.ens_chain).ok()?;
        let coin = coin_type::evm_chain(chain_id)?;
        let call = UniversalResolver::new(UNIVERSAL_RESOLVER_ADDRESS, &provider)
            .reverse(Bytes::copy_from_slice(address.as_slice()), U256::from(coin))
            .into_transaction_request();
        // Reverts (no primary name, mismatched forward record) come back as errors: no name.
        let output = shared_http_ccip_read_client().call(&provider, call).await.ok()?;
        let name = UniversalResolver::reverseCall::abi_decode_returns(&output).ok()?.name;
        (!name.is_empty() && normalize(&name).ok()? == name).then_some(name)
    }

    /// Appends the primary name to every `[label, value]` row whose value is exactly an address.
    pub async fn annotate(&self, d: &Daemon, chain_id: u64, rows: &mut [(String, String)]) {
        let lookups = rows.iter().map(|(_, value)| async move {
            match value.parse::<Address>() {
                Ok(address) => self.name(d, address, chain_id).await,
                Err(_) => None,
            }
        });
        let names = join_all(lookups).await;
        for ((_, value), name) in rows.iter_mut().zip(names) {
            if let Some(name) = name {
                value.push_str(&format!(" ({name})"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_tells_names_from_addresses() {
        assert_eq!(normalize("Nick.ETH").unwrap(), "nick.eth");
        assert!(normalize("bad..name").is_err());
        assert!(is_name("vitalik.eth"));
        assert!(!is_name("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"));
        assert!(!is_name("dev0"));
    }
}

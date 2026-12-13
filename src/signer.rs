use alloy::{
    consensus::SignableTransaction,
    dyn_abi::TypedData,
    eips::eip7702::Authorization,
    network::TxSigner,
    primitives::{Address, Signature},
    signers::{Result, Signer, local::PrivateKeySigner},
};

use crate::ledger::LedgerProxy;

/// The key behind an account: a decrypted local key, or a Ledger that signs on the device.
#[derive(Debug, Clone)]
pub enum WalletSigner {
    Local(PrivateKeySigner),
    Ledger(LedgerProxy),
}

impl WalletSigner {
    pub async fn sign_message(&self, message: &[u8]) -> Result<Signature> {
        match self {
            Self::Local(key) => key.sign_message(message).await,
            Self::Ledger(ledger) => ledger.sign_message(message).await,
        }
    }

    pub async fn sign_typed_data(&self, data: &TypedData) -> Result<Signature> {
        match self {
            Self::Local(key) => key.sign_dynamic_typed_data(data).await,
            Self::Ledger(ledger) => ledger.sign_typed_data(data).await,
        }
    }

    /// A Ledger refuses bare hashes, so it signs authorizations with its EIP-7702 instruction,
    /// which shows the delegate, chain and nonce on screen.
    pub async fn sign_authorization(&self, auth: &Authorization) -> Result<Signature> {
        match self {
            Self::Local(key) => key.sign_hash(&auth.signature_hash()).await,
            Self::Ledger(ledger) => ledger.sign_authorization(auth).await,
        }
    }
}

#[async_trait::async_trait]
impl TxSigner<Signature> for WalletSigner {
    fn address(&self) -> Address {
        match self {
            Self::Local(key) => key.address(),
            Self::Ledger(ledger) => TxSigner::address(ledger),
        }
    }

    async fn sign_transaction(&self, tx: &mut dyn SignableTransaction<Signature>) -> Result<Signature> {
        match self {
            Self::Local(key) => TxSigner::sign_transaction(key, tx).await,
            Self::Ledger(ledger) => ledger.sign_transaction(tx).await,
        }
    }
}

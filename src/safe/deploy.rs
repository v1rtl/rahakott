//! Creating Safes. A Safe's address follows from its setup alone, so the same Safe can be deployed
//! at the same address on every chain, now or when its first transaction runs.
//!
//! Safe's factory derives the address from the setup call (owners, threshold, fallback handler)
//! and a salt nonce, so anyone may deploy it: they can only create the Safe that was meant.
//! Through CreateX, the address follows from the proxy and a salt alone, not from the setup, so the
//! salt is permissioned to one deploying account. That account could deploy the address with other
//! owners on any chain it isn't deployed on yet.

use alloy::{
    primitives::{Address, B256, Bytes, U256, keccak256},
    sol_types::{SolCall, SolValue},
};
use serde::{Deserialize, Serialize};

use super::contracts::{CREATEX, ICreateX, ISafe, ISafeProxyFactory, Version};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Deployer {
    /// Safe's own SafeProxyFactory.
    Factory,
    /// CreateX, with the salt permissioned to `deployer`, who has to send every deployment.
    Createx { deployer: Address },
}

/// Everything a Safe's address follows from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeConfig {
    pub owners: Vec<Address>,
    pub threshold: u64,
    pub version: Version,
    pub salt_nonce: U256,
    pub deployer: Deployer,
}

impl SafeConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.owners.is_empty() {
            return Err("a Safe needs at least one owner".into());
        }
        let mut seen = std::collections::HashSet::new();
        for owner in &self.owners {
            // The Safe's owner list uses 0x1 as its sentinel and rejects it and the zero address.
            if owner.is_zero() || *owner == Address::with_last_byte(1) {
                return Err(format!("{owner} can't be an owner"));
            }
            if !seen.insert(owner) {
                return Err(format!("{owner} is listed twice"));
            }
        }
        if self.threshold == 0 || self.threshold > self.owners.len() as u64 {
            return Err(format!("the threshold must be between 1 and {}", self.owners.len()));
        }
        if let Deployer::Createx { deployer } = self.deployer
            && deployer.is_zero()
        {
            return Err("CreateX needs a deploying account".into());
        }
        Ok(())
    }

    /// The `setup` call that initializes the proxy.
    pub fn initializer(&self) -> Bytes {
        ISafe::setupCall {
            _owners: self.owners.clone(),
            _threshold: U256::from(self.threshold),
            to: Address::ZERO,
            data: Bytes::new(),
            fallbackHandler: self.version.deployment().fallback_handler,
            paymentToken: Address::ZERO,
            payment: U256::ZERO,
            paymentReceiver: Address::ZERO,
        }
        .abi_encode()
        .into()
    }

    /// The proxy's creation code with its constructor argument, the singleton.
    fn proxy_init_code(&self) -> Vec<u8> {
        let deployment = self.version.deployment();
        let mut code = deployment.proxy_creation_code().to_vec();
        code.extend_from_slice(&deployment.singleton.abi_encode());
        code
    }

    /// The salt CreateX is given: the deployer, `0x00` (the same address on every chain), and 11
    /// bytes of the setup's hash, so another setup by the same deployer gets another address.
    fn createx_salt(&self, deployer: Address) -> B256 {
        let mut salt = [0u8; 32];
        salt[..20].copy_from_slice(deployer.as_slice());
        let digest = keccak256((keccak256(self.initializer()), self.salt_nonce).abi_encode_packed());
        salt[21..].copy_from_slice(&digest[..11]);
        B256::from(salt)
    }

    pub fn address(&self) -> Address {
        let init_code_hash = keccak256(self.proxy_init_code());
        match self.deployer {
            Deployer::Factory => {
                let salt = keccak256((keccak256(self.initializer()), self.salt_nonce).abi_encode_packed());
                self.version.deployment().factory.create2(salt, init_code_hash)
            }
            Deployer::Createx { deployer } => {
                // CreateX's `_guard` for a permissioned salt without cross-chain redeploy
                // protection: keccak256(msg.sender as a word ++ salt).
                let salt = self.createx_salt(deployer);
                let guarded = keccak256([deployer.into_word().as_slice(), salt.as_slice()].concat());
                CREATEX.create2(guarded, init_code_hash)
            }
        }
    }

    /// The contract to call and the calldata that deploys the Safe, from the deployer for CreateX.
    pub fn deploy_call(&self) -> (Address, Bytes) {
        match self.deployer {
            Deployer::Factory => {
                let call = ISafeProxyFactory::createProxyWithNonceCall {
                    _singleton: self.version.deployment().singleton,
                    initializer: self.initializer(),
                    saltNonce: self.salt_nonce,
                };
                (self.version.deployment().factory, call.abi_encode().into())
            }
            Deployer::Createx { deployer } => {
                let call = ICreateX::deployCreate2AndInitCall {
                    salt: self.createx_salt(deployer),
                    initCode: self.proxy_init_code().into(),
                    data: self.initializer(),
                    values: ICreateX::Values { constructorAmount: U256::ZERO, initCallAmount: U256::ZERO },
                };
                (CREATEX, call.abi_encode().into())
            }
        }
    }

    /// Who may send the deployment, if not anyone.
    pub fn required_sender(&self) -> Option<Address> {
        match self.deployer {
            Deployer::Factory => None,
            Deployer::Createx { deployer } => Some(deployer),
        }
    }

    /// A short description of how the Safe is deployed.
    pub fn deployer_label(&self) -> String {
        match self.deployer {
            Deployer::Factory => format!("Safe {} factory", self.version.as_str()),
            Deployer::Createx { deployer } => format!("CreateX, deployed by {deployer}"),
        }
    }
}

/// A salt nonce for a new Safe: the time in milliseconds, as Safe{Wallet} uses.
pub fn new_salt_nonce() -> U256 {
    U256::from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis())
}

#[cfg(test)]
mod tests {
    use alloy::primitives::address;

    use super::*;

    fn config(deployer: Deployer) -> SafeConfig {
        SafeConfig {
            owners: vec![address!("0x00000000000000000000000000000000000000aa"), address!("0x00000000000000000000000000000000000000bb")],
            threshold: 2,
            version: Version::V1_4_1,
            salt_nonce: U256::from(7),
            deployer,
        }
    }

    #[test]
    fn validates_owners_and_threshold() {
        assert!(config(Deployer::Factory).validate().is_ok());
        let mut c = config(Deployer::Factory);
        c.threshold = 3;
        assert!(c.validate().is_err());
        c.threshold = 0;
        assert!(c.validate().is_err());
        let mut c = config(Deployer::Factory);
        c.owners.push(c.owners[0]);
        assert!(c.validate().is_err());
        c.owners = vec![Address::with_last_byte(1)];
        c.threshold = 1;
        assert!(c.validate().is_err());
    }

    /// The addresses SafeProxyFactory and CreateX return for these deployments, simulated with
    /// `eth_call` on mainnet.
    #[test]
    fn predicts_deployed_addresses() {
        let createx = Deployer::Createx { deployer: address!("0x00000000000000000000000000000000000000aa") };
        let at = |version, deployer| SafeConfig { version, ..config(deployer) }.address();
        assert_eq!(at(Version::V1_4_1, Deployer::Factory), address!("0xb01CfCF0e474258fDe63137017D68D33CB82E655"));
        assert_eq!(at(Version::V1_4_1, createx), address!("0xEA5c72f6c0A54bC37223AA69Aa4e608b2D7Ed84b"));
        assert_eq!(at(Version::V1_5_0, Deployer::Factory), address!("0x693f6e364A6cb785f6e9d88470F1c13dcd39CaD0"));
        assert_eq!(at(Version::V1_5_0, createx), address!("0x5ce0305f438a5D86091EF8687E2C0FBBaf22831d"));
    }

    #[test]
    fn createx_salt_is_permissioned_and_cross_chain() {
        let deployer = address!("0x00000000000000000000000000000000000000aa");
        let c = config(Deployer::Createx { deployer });
        let salt = c.createx_salt(deployer);
        assert_eq!(&salt[..20], deployer.as_slice());
        assert_eq!(salt[20], 0);
        assert_ne!(c.address(), config(Deployer::Factory).address());
    }
}

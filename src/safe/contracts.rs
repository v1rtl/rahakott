//! Safe's contracts, their canonical deployments, and CreateX.

use alloy::{
    primitives::{Address, Bytes, address},
    sol,
};
use serde::{Deserialize, Serialize};

sol! {
    #[sol(rpc)]
    #[allow(clippy::too_many_arguments)]
    interface ISafe {
        function setup(address[] _owners, uint256 _threshold, address to, bytes data, address fallbackHandler, address paymentToken, uint256 payment, address paymentReceiver) external;
        function execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures) external payable returns (bool success);
        function nonce() external view returns (uint256);
        function getThreshold() external view returns (uint256);
        function getOwners() external view returns (address[]);
        function getTransactionHash(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, uint256 _nonce) external view returns (bytes32);
        function VERSION() external view returns (string);
    }

    #[sol(rpc)]
    interface ISafeProxyFactory {
        function createProxyWithNonce(address _singleton, bytes initializer, uint256 saltNonce) external returns (address proxy);
        function proxyCreationCode() external pure returns (bytes);
    }

    interface IMultiSend {
        function multiSend(bytes transactions) external payable;
    }

    /// CreateX (github.com/pcaversaccio/createx).
    interface ICreateX {
        struct Values {
            uint256 constructorAmount;
            uint256 initCallAmount;
        }

        function deployCreate2AndInit(bytes32 salt, bytes initCode, bytes data, Values values) external payable returns (address newContract);
    }
}

/// CreateX's address on every chain it's deployed to with its keyless transaction.
pub const CREATEX: Address = address!("0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed");

/// Safe versions rahakott creates Safes with. Imported Safes can be any version from 1.3.0, the
/// first whose transaction hash includes the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, clap::ValueEnum)]
pub enum Version {
    #[default]
    #[serde(rename = "1.4.1")]
    #[value(name = "1.4.1")]
    V1_4_1,
    #[serde(rename = "1.5.0")]
    #[value(name = "1.5.0")]
    V1_5_0,
}

/// A version's canonical deployments (safe-global/safe-deployments), at the same address on every
/// chain they're deployed to with the Safe Singleton Factory. zkSync has its own and isn't
/// supported for creating Safes.
pub struct Deployment {
    pub factory: Address,
    /// SafeL2, which emits events the Transaction Service indexes without tracing. Using it on
    /// every chain keeps the Safe's address the same everywhere.
    pub singleton: Address,
    pub fallback_handler: Address,
    pub multi_send_call_only: Address,
    /// The factory's `proxyCreationCode()`.
    proxy_code: &'static str,
}

const V1_4_1: Deployment = Deployment {
    factory: address!("0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67"),
    singleton: address!("0x29fcB43b46531BcA003ddC8FCB67FFE91900C762"),
    fallback_handler: address!("0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99"),
    multi_send_call_only: address!("0x9641d764fc13c8B624c04430C7356C1C7C8102e2"),
    proxy_code: include_str!("proxy-1.4.1.hex"),
};

const V1_5_0: Deployment = Deployment {
    factory: address!("0x14F2982D601c9458F93bd70B218933A6f8165e7b"),
    singleton: address!("0xEdd160fEBBD92E350D4D398fb636302fccd67C7e"),
    fallback_handler: address!("0x3EfCBb83A4A7AfcB4F68D501E2c2203a38be77f4"),
    multi_send_call_only: address!("0xA83c336B20401Af773B6219BA5027174338D1836"),
    proxy_code: include_str!("proxy-1.5.0.hex"),
};

/// Chains where the canonical deployments aren't at their usual addresses.
pub const UNSUPPORTED_CHAINS: &[u64] = &[324];

impl Version {
    pub fn deployment(self) -> &'static Deployment {
        match self {
            Self::V1_4_1 => &V1_4_1,
            Self::V1_5_0 => &V1_5_0,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::V1_4_1 => "1.4.1",
            Self::V1_5_0 => "1.5.0",
        }
    }
}

impl Deployment {
    pub fn proxy_creation_code(&self) -> Bytes {
        self.proxy_code.trim().parse().expect("valid proxy creation code")
    }

    /// The contracts a chain needs for creating a Safe with this version.
    pub fn contracts(&self) -> [(&'static str, Address); 3] {
        [("SafeProxyFactory", self.factory), ("SafeL2", self.singleton), ("CompatibilityFallbackHandler", self.fallback_handler)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_creation_code_parses() {
        for version in [Version::V1_4_1, Version::V1_5_0] {
            assert!(version.deployment().proxy_creation_code().len() > 400);
        }
    }
}

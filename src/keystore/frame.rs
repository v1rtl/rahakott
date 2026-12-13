//! Frame's hot signers (`<userData>/signers/*.json`).
//!
//! Frame doesn't use Web3 Secret Storage. Its worker encrypts with AES-256-CBC (PKCS#7 padding)
//! under `scrypt(password, salt, N=32768, r=8, p=1, len=32)` and stores
//! `salt_hex:iv_hex:ciphertext_hex`. The plaintext is the ASCII hex of the BIP39 seed for `seed`
//! signers, or hex private keys joined with `:` for `ring` signers. There is no MAC, so a wrong
//! password is only reliably caught by checking the derived addresses against `addresses`.

use std::path::{Path, PathBuf};

use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use alloy::{primitives::Address, signers::local::PrivateKeySigner};
use anyhow::{Context, Result, bail, ensure};
use coins_bip32::{
    prelude::{Hint, SigningKey},
    xkeys::XPriv,
};
use serde::Deserialize;
use zeroize::Zeroizing;

type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignerKind {
    Seed,
    Ring,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameSigner {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: SignerKind,
    pub addresses: Vec<Address>,
    pub encrypted_keys: Option<String>,
    pub encrypted_seed: Option<String>,
    /// The signer file, set by `scan`.
    #[serde(skip)]
    pub path: PathBuf,
}

/// Reads every signer file in `dir`. Unreadable files are skipped, as Frame does.
pub fn scan(dir: &Path) -> Vec<FrameSigner> {
    let Ok(entries) = std::fs::read_dir(dir) else { return vec![] };
    let mut signers: Vec<FrameSigner> = entries
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            let raw = std::fs::read(&path).ok()?;
            match serde_json::from_slice::<FrameSigner>(&raw) {
                Ok(signer) if !signer.addresses.is_empty() => Some(FrameSigner { path, ..signer }),
                Ok(_) => None,
                Err(err) => {
                    tracing::warn!(path = %path.display(), %err, "skipping Frame signer file");
                    None
                }
            }
        })
        .collect();
    signers.sort_by(|a, b| a.id.cmp(&b.id));
    signers
}

impl FrameSigner {
    /// Decrypts the signer and returns a key for every address it lists, in order.
    pub fn unlock(&self, password: &str) -> Result<Vec<PrivateKeySigner>> {
        let signers = match self.kind {
            SignerKind::Ring => {
                let blob = self.encrypted_keys.as_deref().context("ring signer has no keys")?;
                let plain = decrypt(blob, password)?;
                plain
                    .split(':')
                    .map(|key| {
                        let bytes = Zeroizing::new(const_hex::decode(key)?);
                        Ok(PrivateKeySigner::from_slice(&bytes)?)
                    })
                    .collect::<Result<Vec<_>>>()?
            }
            SignerKind::Seed => {
                let seed = self.seed(password)?;
                (0..self.addresses.len()).map(|index| derive(&seed, index)).collect::<Result<_>>()?
            }
        };
        ensure!(signers.len() == self.addresses.len(), "invalid password");
        for (signer, address) in signers.iter().zip(&self.addresses) {
            // Without a MAC, this is what tells a wrong password apart from a lucky padding check.
            ensure!(signer.address() == *address, "invalid password");
        }
        Ok(signers)
    }

    /// Decrypts a seed signer's BIP39 seed, checked against its first address. Frame keeps the
    /// seed, not the mnemonic, and the words can't be recovered from it.
    pub fn seed(&self, password: &str) -> Result<Zeroizing<Vec<u8>>> {
        ensure!(self.kind == SignerKind::Seed, "only seed signers have a seed");
        let blob = self.encrypted_seed.as_deref().context("seed signer has no seed")?;
        let plain = decrypt(blob, password)?;
        let seed = Zeroizing::new(const_hex::decode(plain.as_bytes()).context("invalid password")?);
        ensure!(derive(&seed, 0)?.address() == self.addresses[0], "invalid password");
        Ok(seed)
    }
}

/// The BIP32 root key of a seed, as an `xprv` (without a hint, coins-bip32 writes a SegWit
/// `zprv`, which Ethereum tools don't read).
pub fn root_xprv(seed: &[u8]) -> Result<Zeroizing<String>> {
    Ok(XPriv::root_from_seed(seed, Some(Hint::Legacy))?.to_base58())
}

fn derive(seed: &[u8], index: usize) -> Result<PrivateKeySigner> {
    let root = XPriv::root_from_seed(seed, None)?;
    let child = root.derive_path(format!("m/44'/60'/0'/0/{index}").as_str())?;
    let key: &SigningKey = child.as_ref();
    Ok(PrivateKeySigner::from_slice(key.to_bytes().as_slice())?)
}

/// Reverses Frame's `HotSignerWorker._encrypt`.
pub fn decrypt(blob: &str, password: &str) -> Result<Zeroizing<String>> {
    let mut parts = blob.splitn(3, ':');
    let (Some(salt), Some(iv), Some(ciphertext)) = (parts.next(), parts.next(), parts.next())
    else {
        bail!("malformed Frame ciphertext");
    };
    let salt = const_hex::decode(salt)?;
    let iv = const_hex::decode(iv)?;
    let mut buf = const_hex::decode(ciphertext.replace(':', ""))?;
    ensure!(iv.len() == 16, "malformed Frame ciphertext");

    let key = derive_key(password, &salt)?;
    let plain = Aes256CbcDec::new_from_slices(key.as_slice(), &iv)?
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| anyhow::anyhow!("invalid password"))?
        .to_vec();
    buf.iter_mut().for_each(|b| *b = 0);
    let plain = Zeroizing::new(plain);
    Ok(Zeroizing::new(String::from_utf8(plain.to_vec()).context("invalid password")?))
}

fn derive_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let params = scrypt::Params::new(15, 8, 1, 32)?;
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(password.as_bytes(), salt, &params, key.as_mut_slice())?;
    Ok(key)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use aes::cipher::BlockEncryptMut;

    type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;

    /// Mirrors Frame's `HotSignerWorker._encrypt`, for fixtures.
    pub fn encrypt(plain: &str, password: &str, salt: [u8; 16], iv: [u8; 16]) -> String {
        let key = derive_key(password, &salt).unwrap();
        let ciphertext = Aes256CbcEnc::new_from_slices(key.as_slice(), &iv)
            .unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(plain.as_bytes());
        format!("{}:{}:{}", const_hex::encode(salt), const_hex::encode(iv), const_hex::encode(ciphertext))
    }

    // anvil's first two dev keys
    const KEY0: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const KEY1: &str = "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
    const ADDR0: &str = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";
    const ADDR1: &str = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8";

    pub fn ring_fixture(password: &str) -> String {
        serde_json::json!({
            "id": "c0ffee00c0ffee00c0ffee00c0ffee00",
            "type": "ring",
            "addresses": [ADDR0, ADDR1],
            "encryptedKeys": encrypt(&format!("{KEY0}:{KEY1}"), password, [1; 16], [2; 16]),
        })
        .to_string()
    }

    pub fn seed_fixture(password: &str) -> String {
        // BIP39 seed of anvil's mnemonic, "test test ... junk".
        let mnemonic = "test test test test test test test test test test test junk";
        let seed = alloy::signers::local::coins_bip39::Mnemonic::<
            alloy::signers::local::coins_bip39::English,
        >::new_from_phrase(mnemonic)
        .unwrap()
        .to_seed(None)
        .unwrap();
        serde_json::json!({
            "id": "5eed5eed5eed5eed5eed5eed5eed5eed",
            "type": "seed",
            "addresses": [ADDR0, ADDR1],
            "encryptedSeed": encrypt(&const_hex::encode(seed), password, [3; 16], [4; 16]),
        })
        .to_string()
    }

    #[test]
    fn decrypts_ring_signer() {
        let signer: FrameSigner = serde_json::from_str(&ring_fixture("hunter2hunter2")).unwrap();
        let keys = signer.unlock("hunter2hunter2").unwrap();
        assert_eq!(keys[0].address(), ADDR0.parse::<Address>().unwrap());
        assert_eq!(keys[1].address(), ADDR1.parse::<Address>().unwrap());
        assert!(signer.unlock("wrong password").is_err());
    }

    #[test]
    fn decrypts_seed_signer() {
        let signer: FrameSigner = serde_json::from_str(&seed_fixture("hunter2hunter2")).unwrap();
        let keys = signer.unlock("hunter2hunter2").unwrap();
        assert_eq!(keys[1].address(), ADDR1.parse::<Address>().unwrap());
        assert!(signer.unlock("wrong password").is_err());
        assert!(signer.seed("wrong password").is_err());
        // The exported root key derives the same accounts.
        let xprv = root_xprv(&signer.seed("hunter2hunter2").unwrap()).unwrap();
        assert!(xprv.starts_with("xprv"));
        let xprv: XPriv = xprv.parse().unwrap();
        let child = xprv.derive_path("m/44'/60'/0'/0/0").unwrap();
        let key: &SigningKey = child.as_ref();
        assert_eq!(const_hex::encode(key.to_bytes()), KEY0);
    }

    /// A ciphertext produced by Node's `crypto` (Frame's own code), not by `encrypt` above.
    #[test]
    fn decrypts_node_ciphertext() {
        let blob = include_str!("../../tests/fixtures/frame-node-ciphertext.txt").trim();
        assert_eq!(decrypt(blob, "correct horse battery staple").unwrap().as_str(), KEY0);
    }
}

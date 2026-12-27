use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
};

use alloy::{primitives::Address, signers::local::PrivateKeySigner};
use anyhow::{Result, bail};
use serde::Serialize;

use crate::{
    keystore::{
        foundry::{self, FoundryKeystore},
        frame::{self, FrameSigner, SignerKind},
    },
    ledger::LedgerAccount,
};

/// A file that's unlocked as a whole (a Foundry keystore or a Frame signer), or a Ledger account.
#[derive(Debug, Clone)]
pub enum Unit {
    Foundry(FoundryKeystore),
    Frame(FrameSigner),
    Ledger(LedgerAccount),
}

impl Unit {
    pub fn label(&self) -> String {
        match self {
            Self::Foundry(k) => format!("foundry:{}", k.name),
            Self::Frame(s) => format!("frame:{}", &s.id[..s.id.len().min(8)]),
            Self::Ledger(a) => a.label(),
        }
    }

    pub fn source(&self) -> &'static str {
        match self {
            Self::Foundry(_) => "foundry",
            Self::Frame(s) => match s.kind {
                SignerKind::Seed => "frame-seed",
                SignerKind::Ring => "frame-ring",
            },
            Self::Ledger(_) => "ledger",
        }
    }

    /// The file holding the keys; Ledger accounts have none.
    pub fn path(&self) -> Option<&Path> {
        match self {
            Self::Foundry(k) => Some(&k.path),
            Self::Frame(s) => Some(&s.path),
            Self::Ledger(_) => None,
        }
    }

    /// The addresses known without unlocking.
    pub fn addresses(&self) -> Vec<Address> {
        match self {
            Self::Foundry(k) => k.address.into_iter().collect(),
            Self::Frame(s) => s.addresses.clone(),
            Self::Ledger(a) => vec![a.address],
        }
    }

    fn matches(&self, target: &str) -> bool {
        match self {
            Self::Foundry(k) => k.name == target || self.label() == target,
            Self::Frame(s) => {
                let id = target.strip_prefix("frame:").unwrap_or(target);
                id.len() >= 4 && s.id.starts_with(id)
            }
            Self::Ledger(a) => self.label() == target || target.strip_prefix("ledger:").unwrap_or(target) == a.path,
        }
    }

    /// Decrypts the unit. CPU-heavy (scrypt), so run it off the async runtime.
    pub fn unlock(&self, password: &str) -> Result<Vec<PrivateKeySigner>> {
        match self {
            Self::Foundry(k) => {
                let signer = foundry::unlock(&k.path, password)?;
                if let Some(address) = k.address
                    && address != signer.address()
                {
                    bail!("keystore {} decrypts to {}, not {address}", k.name, signer.address());
                }
                Ok(vec![signer])
            }
            Self::Frame(s) => s.unlock(password),
            Self::Ledger(a) => bail!("{} is a Ledger account; it signs on the device, so there's nothing to unlock", a.label()),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AccountView {
    pub address: Option<Address>,
    pub unit: String,
    pub source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    pub unlocked: bool,
    pub selected: bool,
    /// A Safe's threshold, `2 of 3`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threshold: Option<String>,
}

#[derive(Default)]
pub struct Keyring {
    units: Vec<Unit>,
    unlocked: HashMap<Address, PrivateKeySigner>,
    lock_epoch: u64,
    locked_all: u64,
    locked_files: HashMap<PathBuf, u64>,
    locked_addresses: HashMap<Address, u64>,
}

impl Keyring {
    pub fn rescan(
        &mut self,
        foundry_dirs: &[PathBuf],
        frame_dir: Option<&PathBuf>,
        foundry_addresses: &BTreeMap<PathBuf, Address>,
        ledger_accounts: &[LedgerAccount],
    ) {
        let mut units: Vec<Unit> = foundry::scan(foundry_dirs)
            .into_iter()
            .map(|mut k| {
                k.address = k.address.or_else(|| foundry_addresses.get(&k.path).copied());
                Unit::Foundry(k)
            })
            .collect();
        if let Some(dir) = frame_dir {
            units.extend(frame::scan(dir).into_iter().map(Unit::Frame));
        }
        units.extend(ledger_accounts.iter().cloned().map(Unit::Ledger));
        self.units = units;
    }

    pub fn contains(&self, address: Address) -> bool {
        self.unit_for(address).is_some()
    }

    pub fn views(&self, selected: Option<Address>) -> Vec<AccountView> {
        let mut views = vec![];
        for unit in &self.units {
            match unit {
                Unit::Foundry(k) => views.push(AccountView {
                    address: k.address,
                    unit: unit.label(),
                    source: unit.source(),
                    index: None,
                    unlocked: k.address.is_some_and(|a| self.unlocked.contains_key(&a)),
                    selected: k.address.is_some() && k.address == selected,
                    threshold: None,
                }),
                Unit::Frame(s) => {
                    for (index, address) in s.addresses.iter().enumerate() {
                        views.push(AccountView {
                            address: Some(*address),
                            unit: unit.label(),
                            source: unit.source(),
                            index: (s.kind == SignerKind::Seed).then_some(index),
                            unlocked: self.unlocked.contains_key(address),
                            selected: Some(*address) == selected,
                            threshold: None,
                        });
                    }
                }
                Unit::Ledger(a) => views.push(AccountView {
                    address: Some(a.address),
                    unit: unit.label(),
                    source: unit.source(),
                    index: None,
                    unlocked: false,
                    selected: Some(a.address) == selected,
                    threshold: None,
                }),
            }
        }
        views
    }

    /// Finds the unit a CLI target refers to: an address, a Foundry keystore name, or a Frame
    /// signer id (or a prefix of at least 4 characters).
    pub fn resolve(&self, target: &str) -> Result<Unit> {
        if let Ok(address) = target.parse::<Address>() {
            return self.unit_for(address).cloned().ok_or_else(|| {
                anyhow::anyhow!("no keystore holds {address} (Foundry keystores need one unlock by name first)")
            });
        }
        let matches: Vec<&Unit> = self.units.iter().filter(|u| u.matches(target)).collect();
        match matches.as_slice() {
            [unit] => Ok((*unit).clone()),
            [] => bail!("no keystore matches `{target}`"),
            _ => bail!("`{target}` matches more than one keystore"),
        }
    }

    pub fn unit_for(&self, address: Address) -> Option<&Unit> {
        self.units_for(address).next()
    }

    /// Every unit holding `address`; the same key can be in a Foundry keystore and a Frame signer.
    pub fn units_for(&self, address: Address) -> impl Iterator<Item = &Unit> {
        self.units.iter().filter(move |unit| unit.addresses().contains(&address))
    }

    pub fn ledger(&self, address: Address) -> Option<LedgerAccount> {
        match self.unit_for(address)? {
            Unit::Ledger(a) => Some(a.clone()),
            _ => None,
        }
    }

    /// Whether signing for `address` needs a password: it's locked and isn't a Ledger account.
    pub fn needs_password(&self, address: Address) -> bool {
        !self.unlocked.contains_key(&address) && self.ledger(address).is_none()
    }

    pub fn lock_epoch(&self) -> u64 {
        self.lock_epoch
    }

    /// Decryption runs outside the mutex. A later lock wins, including for a keystore
    /// whose address was unknown when it was locked.
    pub fn finish_unlock(&mut self, unit: &Unit, started: u64, signers: Vec<PrivateKeySigner>) -> Result<()> {
        if self.locked_all > started
            || unit.path().and_then(|path| self.locked_files.get(path)).is_some_and(|epoch| *epoch > started)
            || signers.iter().any(|s| self.locked_addresses.get(&s.address()).is_some_and(|epoch| *epoch > started))
        {
            bail!("{} was locked while unlocking; unlock cancelled", unit.label());
        }
        self.insert(signers);
        Ok(())
    }

    pub fn insert(&mut self, signers: Vec<PrivateKeySigner>) {
        for signer in signers {
            self.unlocked.insert(signer.address(), signer);
        }
    }

    pub fn signer(&self, address: Address) -> Option<PrivateKeySigner> {
        self.unlocked.get(&address).cloned()
    }

    /// Drops the unlocked keys of `addresses`.
    pub fn forget(&mut self, addresses: &[Address]) {
        for address in addresses {
            self.unlocked.remove(address);
        }
    }

    /// Locks one unit, or everything when `unit` is `None`. Returns the addresses locked.
    pub fn lock(&mut self, unit: Option<&Unit>) -> Vec<Address> {
        self.lock_epoch += 1;
        let addresses: Vec<Address> = match unit {
            None => {
                self.locked_all = self.lock_epoch;
                self.locked_files.clear();
                self.locked_addresses.clear();
                self.unlocked.keys().copied().collect()
            }
            Some(unit) => {
                if let Some(path) = unit.path() {
                    self.locked_files.insert(path.to_owned(), self.lock_epoch);
                }
                let addresses = unit.addresses();
                for &address in &addresses {
                    self.locked_addresses.insert(address, self.lock_epoch);
                }
                addresses
            }
        };
        addresses.into_iter().filter(|a| self.unlocked.remove(a).is_some()).collect()
    }
}

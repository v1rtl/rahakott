//! Ledger accounts. Each device operation runs in a short-lived helper process
//! (`rahakott ledger-helper`): coins-ledger lists HID devices once per process, so a long-running
//! daemon would never see a Ledger plugged in (or replugged) after its first use, and it panics
//! when HID is unavailable. The helper also releases the device when it exits, so Ledger Live
//! can use it in between.

mod cal;
mod clear;
mod eip712;

use std::{path::PathBuf, process::Stdio, sync::Arc};

use alloy::{
    consensus::SignableTransaction,
    dyn_abi::TypedData,
    eips::eip7702::Authorization,
    network::TxSigner,
    primitives::{Address, Bytes, Signature},
    signers::Signer,
};
use alloy_signer_ledger::{HDPath, LedgerError, LedgerSigner, coins_ledger};
use anyhow::{Result, bail};
use coins_ledger::transports::{Ledger, LedgerAsync};
use futures::lock::Mutex;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A Ledger account: the address and the path the device derives it at. The keys stay on the
/// device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerAccount {
    pub address: Address,
    pub path: String,
}

impl LedgerAccount {
    /// `ledger:live/0` for a known derivation, else `ledger:<path>`.
    pub fn label(&self) -> String {
        format!("ledger:{}", path_label(&self.path))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Derivation {
    /// Ledger Live: m/44'/60'/<i>'/0/0.
    Live,
    /// Ledger's legacy (MEW) path: m/44'/60'/0'/<i>.
    Legacy,
    /// BIP44: m/44'/60'/0'/0/<i>.
    Standard,
}

impl Derivation {
    pub fn path(self, index: u32) -> String {
        match self {
            Self::Live => format!("m/44'/60'/{index}'/0/0"),
            Self::Legacy => format!("m/44'/60'/0'/{index}"),
            Self::Standard => format!("m/44'/60'/0'/0/{index}"),
        }
    }
}

fn path_label(path: &str) -> String {
    let Some(rest) = path.strip_prefix("m/44'/60'/") else { return path.to_owned() };
    let index = |s: &str| s.parse::<u32>().ok();
    match rest.split('/').collect::<Vec<_>>().as_slice() {
        [account, "0", "0"] if account.strip_suffix('\'').and_then(index).is_some() => {
            format!("live/{}", account.trim_end_matches('\''))
        }
        ["0'", i] if index(i).is_some() => format!("legacy/{i}"),
        ["0'", "0", i] if index(i).is_some() => format!("standard/{i}"),
        _ => path.to_owned(),
    }
}

/// Checks a derivation path like `m/44'/60'/0'/0/1`.
pub fn validate_path(path: &str) -> Result<()> {
    let Some(rest) = path.strip_prefix("m/") else { bail!("derivation path `{path}` doesn't start with m/") };
    for part in rest.split('/') {
        if part.trim_end_matches('\'').parse::<u32>().is_err() {
            bail!("derivation path `{path}` has an invalid component `{part}`");
        }
    }
    Ok(())
}

/// One device operation, sent to the helper on stdin.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum Request {
    Addresses { paths: Vec<String> },
    SignTransaction { path: String, address: Address, payload: Bytes, #[serde(default)] descriptors: Option<PathBuf> },
    SignMessage { path: String, address: Address, message: Bytes },
    SignTypedData { path: String, address: Address, data: Box<TypedData>, #[serde(default)] descriptors: Option<PathBuf> },
    SignAuthorization { path: String, address: Address, auth: Authorization },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Response {
    Addresses(Vec<Address>),
    Signature(Bytes),
    Error(String),
}

/// Runs one request in a helper process. The device serves one connection at a time, so
/// requests wait for each other.
async fn exec(req: &Request) -> Result<Response, String> {
    static DEVICE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _device = DEVICE.lock().await;
    let exe = std::env::current_exe().map_err(|e| format!("can't find the rahakott binary: {e}"))?;
    let mut child = tokio::process::Command::new(exe)
        .arg("ledger-helper")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("can't start the Ledger helper: {e}"))?;
    let input = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(&input).await.map_err(|e| format!("can't reach the Ledger helper: {e}"))?;
    drop(stdin);
    let output = child.wait_with_output().await.map_err(|e| format!("Ledger helper failed: {e}"))?;
    match serde_json::from_slice(&output.stdout) {
        Ok(Response::Error(err)) => Err(err),
        Ok(res) => Ok(res),
        Err(_) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(format!("Ledger helper failed: {}", stderr.trim().lines().last().unwrap_or("no output")))
        }
    }
}

/// The addresses the connected Ledger derives at `paths`, in order.
pub async fn addresses(paths: Vec<String>) -> Result<Vec<Address>, String> {
    match exec(&Request::Addresses { paths }).await? {
        Response::Addresses(addresses) => Ok(addresses),
        _ => Err("unexpected response from the Ledger helper".into()),
    }
}

/// Signs on the Ledger for one account. Every signature needs confirming on the device.
#[derive(Debug, Clone)]
pub struct LedgerProxy {
    pub account: LedgerAccount,
    pub descriptors: PathBuf,
}

impl LedgerProxy {
    async fn sign(&self, req: Request) -> alloy::signers::Result<Signature> {
        let other = |e: String| alloy::signers::Error::other(e);
        match exec(&req).await.map_err(other)? {
            Response::Signature(sig) => Signature::try_from(sig.as_ref()).map_err(alloy::signers::Error::other),
            _ => Err(other("unexpected response from the Ledger helper".into())),
        }
    }

    pub async fn sign_message(&self, message: &[u8]) -> alloy::signers::Result<Signature> {
        let LedgerAccount { address, path } = self.account.clone();
        self.sign(Request::SignMessage { path, address, message: message.to_vec().into() }).await
    }

    pub async fn sign_typed_data(&self, data: &TypedData) -> alloy::signers::Result<Signature> {
        let LedgerAccount { address, path } = self.account.clone();
        let descriptors = Some(self.descriptors.clone());
        self.sign(Request::SignTypedData { path, address, data: Box::new(data.clone()), descriptors }).await
    }

    pub async fn sign_authorization(&self, auth: &Authorization) -> alloy::signers::Result<Signature> {
        let LedgerAccount { address, path } = self.account.clone();
        self.sign(Request::SignAuthorization { path, address, auth: auth.clone() }).await
    }
}

#[async_trait::async_trait]
impl TxSigner<Signature> for LedgerProxy {
    fn address(&self) -> Address {
        self.account.address
    }

    async fn sign_transaction(&self, tx: &mut dyn SignableTransaction<Signature>) -> alloy::signers::Result<Signature> {
        let LedgerAccount { address, path } = self.account.clone();
        let descriptors = Some(self.descriptors.clone());
        self.sign(Request::SignTransaction { path, address, payload: tx.encoded_for_signing().into(), descriptors }).await
    }
}

/// The helper process: reads one request from stdin, drives the device and prints the response.
pub async fn helper() -> Result<()> {
    let mut input = vec![];
    tokio::io::stdin().read_to_end(&mut input).await?;
    let res = match serde_json::from_slice(&input) {
        Ok(req) => run(req).await.unwrap_or_else(Response::Error),
        Err(err) => Response::Error(format!("invalid Ledger request: {err}")),
    };
    println!("{}", serde_json::to_string(&res)?);
    Ok(())
}

async fn run(req: Request) -> Result<Response, String> {
    let signature = |sig: Signature| Response::Signature(sig.as_bytes().to_vec().into());
    match req {
        Request::Addresses { paths } => {
            let Some(first) = paths.first() else { return Ok(Response::Addresses(vec![])) };
            let signer = LedgerSigner::new(HDPath::Other(first.clone()), None).await.map_err(describe)?;
            let mut addresses = vec![Signer::address(&signer)];
            for path in &paths[1..] {
                addresses.push(signer.get_address_with_path(&HDPath::Other(path.clone())).await.map_err(describe)?);
            }
            Ok(Response::Addresses(addresses))
        }
        Request::SignTransaction { path, address, payload, descriptors } => {
            let (signer, transport) = open(&path, address).await?;
            clear::sign_transaction(&signer, &transport, &path, &payload, descriptors.as_deref()).await.map(signature)
        }
        Request::SignMessage { path, address, message } => {
            let (signer, _) = open(&path, address).await?;
            signer.sign_message(&message).await.map(signature).map_err(describe_signer)
        }
        Request::SignTypedData { path, address, data, descriptors } => {
            let (signer, transport) = open(&path, address).await?;
            clear::sign_typed_data(&signer, &transport, &path, &data, descriptors.as_deref()).await.map(signature)
        }
        Request::SignAuthorization { path, address, auth } => {
            let (signer, _) = open(&path, address).await?;
            signer.sign_auth(&auth).await.map(signature).map_err(describe)
        }
    }
}

/// Connects and checks that the device holds `address`, so a different Ledger (or seed) fails
/// before asking for a confirmation.
async fn open(path: &str, address: Address) -> Result<(LedgerSigner, Arc<Mutex<Ledger>>), String> {
    // The address check, app version and clear-signing APDUs must use the same HID connection.
    let device = Ledger::init().await.map_err(|e| describe(e.into()))?;
    let transport = Arc::new(Mutex::new(device));
    let signer = LedgerSigner::new_with_transport(HDPath::Other(path.to_owned()), None, transport.clone())
        .await.map_err(describe)?;
    let derived = Signer::address(&signer);
    if derived != address {
        return Err(format!("the connected Ledger derives {derived} at {path}, not {address}"));
    }
    Ok((signer, transport))
}

fn describe_signer(err: alloy::signers::Error) -> String {
    match err {
        alloy::signers::Error::Other(inner) => match inner.downcast::<LedgerError>() {
            Ok(ledger) => describe(*ledger),
            Err(inner) => inner.to_string(),
        },
        other => other.to_string(),
    }
}

/// Turns device errors into what to do about them.
fn describe(err: LedgerError) -> String {
    use coins_ledger::{common::APDUResponseCodes as Code, errors::LedgerError as Device};
    let LedgerError::LedgerError(device) = &err else { return err.to_string() };
    match device {
        Device::NativeTransportError(coins_ledger::transports::native::NativeTransportError::DeviceNotFound) => {
            "no Ledger found: connect and unlock it, and open the Ethereum app".into()
        }
        Device::BadRetcode(Code::ConditionsNotSatisfied) => "rejected on the Ledger".into(),
        Device::BadRetcode(Code::UnlockDeviceError) | Device::UnknownAPDUCode(0x5515) => {
            "the Ledger is locked: unlock it and open the Ethereum app".into()
        }
        Device::BadRetcode(Code::InsNotSupported | Code::ClaNotSupported) | Device::UnknownAPDUCode(0x6511) => {
            "open the Ethereum app on the Ledger".into()
        }
        Device::BadRetcode(Code::InvalidData) => {
            "the Ethereum app refused the data; contract calls and typed data may need Blind signing \
             enabled in its settings"
                .into()
        }
        _ => format!("Ledger: {err}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_known_derivations() {
        assert_eq!(path_label(&Derivation::Live.path(3)), "live/3");
        assert_eq!(path_label(&Derivation::Legacy.path(1)), "legacy/1");
        assert_eq!(path_label(&Derivation::Standard.path(2)), "standard/2");
        // Live account 0 and standard index 0 are the same path.
        assert_eq!(path_label(&Derivation::Standard.path(0)), "live/0");
        assert_eq!(path_label("m/44'/1'/0'/0/0"), "m/44'/1'/0'/0/0");
    }

    #[test]
    fn validates_paths() {
        assert!(validate_path("m/44'/60'/0'/0/1").is_ok());
        assert!(validate_path("44'/60'/0'").is_err());
        assert!(validate_path("m/44'/x/0").is_err());
    }
}

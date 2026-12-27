//! The dapp-facing JSON-RPC API. Request handling follows Frame's `main/api/ws.ts` and
//! `origins.ts` so the Frame Companion extension works unmodified: origins come from the
//! `Origin` header or the extension's `__frameOrigin`, each origin has its own chain, and
//! protected methods require the origin to be approved for the selected account.

use std::{collections::HashMap, sync::{Arc, Mutex}};

use alloy::{
    dyn_abi::TypedData,
    primitives::{Address, Bytes, Signature, TxKind},
    rpc::types::TransactionRequest,
    transports::{RpcError as TransportRpcError, TransportError},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use crate::{
    assets, batch,
    config::ChainConfig,
    cow,
    daemon::{Daemon, WalletEvent},
    queue::{Kind, NewItem, Payload},
    safe, subscriptions, tx,
};

pub const CLIENT_VERSION: &str = concat!("rahakott/v", env!("CARGO_PKG_VERSION"));

/// Methods that ask to connect an origin that isn't approved yet: connection requests, and
/// signing or sending, which need a connected account. Reads such as `eth_accounts` or
/// `wallet_getAssets` answer as unconnected instead, and adding a chain or token has its own
/// queue item.
const PROTECTED: &[&str] = &[
    "eth_requestAccounts",
    "wallet_requestPermissions",
    "eth_sendTransaction",
    "eth_signTransaction",
    "eth_sendRawTransaction",
    "personal_sign",
    "eth_sign",
    "eth_signTypedData",
    "eth_signTypedData_v3",
    "eth_signTypedData_v4",
    "wallet_sendCalls",
];

const SUBSCRIPTIONS: &[&str] =
    &["accountsChanged", "chainChanged", "networkChanged", "chainsChanged", "assetsChanged"];

const FRAME_EXTENSION: &str = "frame-extension";
const CHROME_EXTENSION_ID: &str = "ldcoohedfbjoobcadoglnnmmfbdlmmhf";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), data: None }
    }
    pub fn rejected(message: impl Into<String>) -> Self {
        Self::new(4001, message)
    }
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(4100, message)
    }
    pub fn unknown_chain(chain_id: u64) -> Self {
        Self::new(4902, format!("Unrecognized chain ID {chain_id:#x}; add it to the rahakott config"))
    }
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(-32602, message)
    }
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(-32603, message)
    }
    pub fn from_transport(err: TransportError) -> Self {
        match err {
            TransportRpcError::ErrorResp(payload) => Self {
                code: payload.code,
                message: payload.message.into_owned(),
                data: payload.data.and_then(|d| serde_json::from_str(d.get()).ok()),
            },
            other => Self::internal(format!("upstream RPC error: {other}")),
        }
    }
}

/// A Firefox/Chrome Frame Companion connection (Frame's `parseFrameExtension`).
#[derive(Debug, Clone)]
pub struct Extension {
    pub browser: &'static str,
    pub id: String,
}

pub fn parse_extension(origin: Option<&str>, identity: Option<&str>) -> Option<Extension> {
    let origin = origin?;
    if origin == format!("chrome-extension://{CHROME_EXTENSION_ID}") {
        return Some(Extension { browser: "chrome", id: CHROME_EXTENSION_ID.into() });
    }
    if let Some(id) = origin.strip_prefix("moz-extension://")
        && identity == Some(FRAME_EXTENSION)
    {
        return Some(Extension { browser: "firefox", id: id.into() });
    }
    None
}

pub const LOCAL_ORIGIN: &str = "Unknown";

pub fn origin_label(origin: &str) -> &str {
    match origin {
        LOCAL_ORIGIN => "local",
        "local" => "http://local",
        other => other,
    }
}

/// Strips the scheme, as Frame's `parseOrigin` does.
pub fn parse_origin(origin: Option<&str>) -> String {
    let Some(origin) = origin else { return LOCAL_ORIGIN.into() };
    for scheme in ["https://", "http://", "wss://", "ws://"] {
        if let Some(rest) = origin.strip_prefix(scheme) {
            return rest.into();
        }
    }
    origin.into()
}

pub fn invalid_origin(origin: &str) -> bool {
    !origin.chars().all(|c| c.is_ascii_alphanumeric() || "/:.[]-".contains(c))
}

/// One WebSocket connection's subscriptions and outgoing message channel.
pub struct Conn {
    /// subscription id -> (type, origin)
    pub subs: Mutex<HashMap<String, (String, String)>>,
    /// Upstream chain subscriptions; dropping a sender stops that subscription.
    pub upstream: Mutex<HashMap<String, oneshot::Sender<()>>>,
    pub out: mpsc::UnboundedSender<String>,
}

/// Where a request came from, before per-message origin swapping.
pub struct Source {
    pub header_origin: Option<String>,
    pub extension: Option<Extension>,
    pub conn: Option<Arc<Conn>>,
}

struct Ctx {
    origin: String,
    chain_id: u64,
    conn: Option<Arc<Conn>>,
}

/// Handles one JSON-RPC message. `None` means no response is sent (like Frame's `frame_summon`).
pub async fn handle(d: &Arc<Daemon>, source: &Source, mut raw: Value) -> Option<Value> {
    let id = raw.get("id").cloned().unwrap_or(Value::Null);
    let valid = matches!(id, Value::Number(_) | Value::String(_))
        && raw.get("method").is_some_and(Value::is_string)
        && raw.get("jsonrpc").is_some_and(Value::is_string);
    if !valid {
        return Some(error_response(id, RpcError::new(-32600, "Invalid request")));
    }
    let obj = raw.as_object_mut().unwrap();
    let method = obj["method"].as_str().unwrap().to_owned();
    let params = match obj.remove("params") {
        None | Some(Value::Null) => Value::Array(vec![]),
        Some(p) => p,
    };
    let connecting = obj.get("__extensionConnecting").and_then(Value::as_bool).unwrap_or(false);
    let frame_origin = obj.get("__frameOrigin").and_then(Value::as_str).map(str::to_owned);

    let mut request_origin = source.header_origin.clone();
    if let Some(ext) = &source.extension {
        if let Err(err) = ensure_extension(d, ext).await {
            return Some(error_response(id, err));
        }
        request_origin = Some(frame_origin.unwrap_or_else(|| FRAME_EXTENSION.into()));
    }
    let origin = parse_origin(request_origin.as_deref());

    let origin_chain = match d.touch_origin(&origin, connecting) {
        Ok(chain) => chain,
        Err(e) => return Some(error_response(id, RpcError::internal(e.message))),
    };
    let chain_id = match obj.get("chainId") {
        None | Some(Value::Null) => origin_chain,
        Some(v) => match v.as_str().and_then(parse_hex_u64) {
            Some(chain_id) => chain_id,
            None => {
                return Some(error_response(
                    id,
                    RpcError::new(-1, format!("Invalid chain id ({v}), chain id must be hex-prefixed string")),
                ));
            }
        },
    };

    if origin == FRAME_EXTENSION {
        match method.as_str() {
            "frame_summon" => return None,
            "eth_chainId" => return Some(result_response(id, json!(hex_u64(chain_id)))),
            "net_version" => return Some(result_response(id, json!(chain_id))),
            _ => {}
        }
    }

    if PROTECTED.contains(&method.as_str())
        && let Err(err) = ensure_access(d, &origin, &method, chain_id).await
    {
        return Some(error_response(id, err));
    }

    let ctx = Ctx { origin, chain_id, conn: source.conn.clone() };
    let response = match dispatch(d, &ctx, &method, params).await {
        Ok(result) => result_response(id, result),
        Err(err) => error_response(id, err),
    };
    if method != "eth_chainId" && method != "net_version" {
        tracing::debug!(origin = ctx.origin, method, "handled");
    }
    Some(response)
}

async fn ensure_extension(d: &Arc<Daemon>, ext: &Extension) -> Result<(), RpcError> {
    if ext.browser == "chrome" {
        return Ok(());
    }
    if d.state.lock().unwrap().known_extensions.get(&ext.id).copied() == Some(true) {
        return Ok(());
    }
    let waiter = d.push(NewItem {
        kind: Kind::Extension,
        origin: format!("{}-extension://{}", ext.browser, ext.id),
        method: "connect".into(),
        account: None,
        chain_id: d.config.default_chain,
        summary: format!("connect Frame Companion ({})", ext.browser),
        details: vec![],
        data: json!({ "browser": ext.browser, "id": ext.id }),
        payload: Payload::Extension { id: ext.id.clone() },
        dedupe: Some(format!("extension:{}", ext.id)),
    }).await;
    waiter.wait().await.map(|_| ()).map_err(|_| {
        RpcError::rejected(format!(
            "Permission denied, approve connection from Frame Companion with id {} in rahakott to continue",
            ext.id
        ))
    })
}

async fn ensure_access(d: &Arc<Daemon>, origin: &str, method: &str, chain_id: u64) -> Result<(), RpcError> {
    let denied = || RpcError::rejected(format!("Permission denied, approve {} in rahakott to continue", origin_label(origin)));
    if invalid_origin(origin) {
        return Err(denied());
    }
    let Some(account) = d.selected() else {
        return Err(RpcError::rejected("No rahakott account selected; run `rahakott select <account>`"));
    };
    if d.state.lock().unwrap().is_permitted(account, origin) {
        return Ok(());
    }
    let waiter = d.push(NewItem {
        kind: Kind::Access,
        origin: origin.into(),
        method: method.into(),
        account: Some(account),
        chain_id,
        // The header already shows the origin and the account.
        summary: "connect".into(),
        details: vec![],
        data: json!({ "origin": origin, "account": account }),
        payload: Payload::Access { address: account, origin: origin.into() },
        dedupe: Some(format!("access:{account}:{origin}")),
    }).await;
    waiter.wait().await.map(|_| ()).map_err(|_| denied())
}

async fn dispatch(d: &Arc<Daemon>, ctx: &Ctx, method: &str, params: Value) -> Result<Value, RpcError> {
    let p = params.as_array().cloned().unwrap_or_default();
    match method {
        "web3_clientVersion" => Ok(json!(CLIENT_VERSION)),
        "eth_chainId" => Ok(json!(hex_u64(ctx.chain_id))),
        "net_version" => Ok(json!(ctx.chain_id.to_string())),
        "eth_accounts" | "eth_requestAccounts" => Ok(json!(d.accounts_for(&ctx.origin))),
        "eth_coinbase" => Ok(json!(d.accounts_for(&ctx.origin).first())),
        "wallet_requestPermissions" | "wallet_getPermissions" => {
            let permitted = !d.accounts_for(&ctx.origin).is_empty();
            Ok(if permitted {
                json!([{ "parentCapability": "eth_accounts", "invoker": ctx.origin }])
            } else {
                json!([])
            })
        }
        "personal_sign" | "eth_sign" => sign_message(d, ctx, method, &p).await,
        "eth_signTypedData" | "eth_signTypedData_v3" | "eth_signTypedData_v4" => sign_typed_data(d, ctx, method, &p).await,
        "eth_signTypedData_v1" => Err(legacy_typed_data(method)),
        "personal_ecRecover" => {
            let message = message_bytes(p.first())?;
            let sig: Signature = serde_json::from_value::<Bytes>(p.get(1).cloned().unwrap_or_default())
                .ok()
                .and_then(|b| Signature::try_from(b.as_ref()).ok())
                .ok_or_else(|| RpcError::invalid_params("invalid signature"))?;
            let address = sig
                .recover_address_from_msg(&message)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            Ok(json!(address))
        }
        "eth_sendTransaction" | "eth_signTransaction" => transaction(d, ctx, method, &p).await,
        "wallet_switchEthereumChain" => {
            let chain_id = param_chain_id(p.first())?;
            if d.chain(chain_id).is_none() {
                return Err(RpcError::unknown_chain(chain_id));
            }
            d.set_origin_chain(&ctx.origin, chain_id).map_err(|e| RpcError::internal(e.message))?;
            Ok(Value::Null)
        }
        "wallet_addEthereumChain" => add_chain(d, ctx, p.first()).await,
        "wallet_getEthereumChains" => Ok(chains_json(d)),
        "wallet_getAssets" => {
            let account = d.accounts_for(&ctx.origin).first().copied();
            let account = account.ok_or_else(|| RpcError::unauthorized(format!("{} is not connected", origin_label(&ctx.origin))))?;
            Ok(assets::fetch(d, account).await)
        }
        "wallet_watchAsset" | "eth_watchAsset" => watch_asset(d, ctx, &params).await,
        "wallet_sendCalls" => send_calls(d, ctx, p.first()).await,
        "wallet_getCallsStatus" => {
            let id = p.first().and_then(Value::as_str).ok_or_else(|| RpcError::invalid_params("missing bundle id"))?;
            batch::status(d, &ctx.origin, id).await
        }
        "wallet_showCallsStatus" => {
            let id = p.first().and_then(Value::as_str).ok_or_else(|| RpcError::invalid_params("missing bundle id"))?;
            batch::status(d, &ctx.origin, id).await?;
            Ok(Value::Null)
        }
        "wallet_getCapabilities" => {
            let account = as_address(p.first()).ok_or_else(|| RpcError::invalid_params("missing account"))?;
            if !d.accounts_for(&ctx.origin).contains(&account) {
                return Err(RpcError::unauthorized(format!("{account} is not connected to {}", origin_label(&ctx.origin))));
            }
            let chains = match p.get(1).and_then(Value::as_array) {
                Some(ids) => Some(
                    ids.iter()
                        .map(|c| c.as_str().and_then(parse_hex_u64).ok_or_else(|| RpcError::invalid_params("chain ids must be hex strings")))
                        .collect::<Result<Vec<_>, _>>()?,
                ),
                None => None,
            };
            Ok(batch::capabilities(d, account, chains).await)
        }
        "eth_subscribe" => subscribe(d, ctx, p).await,
        "eth_unsubscribe" => {
            let Some(conn) = &ctx.conn else { return Ok(json!(false)) };
            let id = p.first().and_then(Value::as_str).unwrap_or_default();
            let local = conn.subs.lock().unwrap().remove(id).is_some();
            let upstream = conn.upstream.lock().unwrap().remove(id).is_some();
            Ok(json!(local || upstream))
        }
        _ => proxy(d, ctx.chain_id, method, &params).await,
    }
}

async fn proxy(d: &Arc<Daemon>, chain_id: u64, method: &str, params: &Value) -> Result<Value, RpcError> {
    d.raw(chain_id, method, params.clone()).await
}

/// The account a signing request names must be the selected one, since that's what the origin
/// was approved for.
fn check_account(d: &Daemon, ctx: &Ctx, address: Address) -> Result<(), RpcError> {
    if d.accounts_for(&ctx.origin).contains(&address) {
        Ok(())
    } else {
        Err(RpcError::unauthorized(format!("{address} is not the selected account for {}", origin_label(&ctx.origin))))
    }
}

fn as_address(v: Option<&Value>) -> Option<Address> {
    v?.as_str()?.parse().ok()
}

async fn sign_message(d: &Arc<Daemon>, ctx: &Ctx, method: &str, p: &[Value]) -> Result<Value, RpcError> {
    // personal_sign is [data, address] and eth_sign is [address, data]; like Frame, accept
    // either order by looking for the account.
    let (first, second) = (as_address(p.first()), as_address(p.get(1)));
    let (address, data) = match (method, first, second) {
        ("personal_sign", _, Some(a)) | ("eth_sign", None, Some(a)) => (a, p.first()),
        (_, Some(a), _) => (a, p.get(1)),
        _ => return Err(RpcError::invalid_params("missing account")),
    };
    check_account(d, ctx, address)?;
    let message = message_bytes(data)?;
    let text = std::str::from_utf8(&message)
        .ok()
        .filter(|s| s.chars().all(|c| !c.is_control() || c.is_whitespace()))
        .map(str::to_owned);
    let shown = text.clone().unwrap_or_else(|| message.to_string());
    let preview: String = shown.lines().next().unwrap_or_default().chars().take(60).collect();
    let mut details = vec![("account".into(), address.to_string())];
    match &text {
        Some(text) => details.push(("message".into(), text.clone())),
        None => details.push(("message (hex)".into(), message.to_string())),
    }
    let payload = if d.safe(address).is_some() {
        let raw = text.clone().map(Value::String).unwrap_or_else(|| json!(message));
        let hash = alloy::primitives::eip191_hash_message(&message);
        let prepared = safe::message::prepare(d, address, ctx.chain_id, hash, raw).await?;
        details.extend(prepared.rows());
        Payload::SafeMessage(Box::new(prepared))
    } else {
        Payload::Sign { address, message: message.clone() }
    };
    d.ens.annotate(d, ctx.chain_id, &mut details).await;
    let waiter = d.push_dapp(NewItem {
        kind: Kind::Sign,
        origin: ctx.origin.clone(),
        method: method.into(),
        account: Some(address),
        chain_id: ctx.chain_id,
        summary: format!("sign message: {preview}"),
        details,
        data: json!({ "message": message, "text": text }),
        payload,
        dedupe: None,
    }).await?;
    waiter.wait().await
}

async fn sign_typed_data(d: &Arc<Daemon>, ctx: &Ctx, method: &str, p: &[Value]) -> Result<Value, RpcError> {
    let (address, data) = match (as_address(p.first()), as_address(p.get(1))) {
        (Some(a), _) => (a, p.get(1)),
        (None, Some(a)) => (a, p.first()),
        _ => return Err(RpcError::invalid_params("missing account")),
    };
    check_account(d, ctx, address)?;
    let data = match data {
        Some(Value::String(s)) => serde_json::from_str::<Value>(s).map_err(|e| RpcError::invalid_params(e.to_string()))?,
        Some(v) => v.clone(),
        None => return Err(RpcError::invalid_params("missing typed data")),
    };
    if data.is_array() {
        return Err(legacy_typed_data(method));
    }
    let typed: TypedData =
        serde_json::from_value(data.clone()).map_err(|e| RpcError::invalid_params(format!("invalid typed data: {e}")))?;
    typed.eip712_signing_hash().map_err(|e| RpcError::invalid_params(format!("invalid typed data: {e}")))?;

    let domain = &typed.domain;
    let mut details = vec![("account".into(), address.to_string())];
    if let Some(name) = &domain.name {
        details.push(("domain".into(), name.to_string()));
    }
    if let Some(version) = &domain.version {
        details.push(("version".into(), version.to_string()));
    }
    if let Some(chain) = domain.chain_id {
        details.push(("domain chain".into(), chain.to_string()));
    }
    if let Some(contract) = domain.verifying_contract {
        details.push(("contract".into(), contract.to_string()));
    }
    details.push(("type".into(), typed.primary_type.clone()));
    if typed.primary_type.contains("Permit") {
        details.push(("⚠ permit".into(), "this signature authorizes token spending".into()));
    }
    if let Some(chain) = domain.chain_id
        && chain != alloy::primitives::U256::from(ctx.chain_id)
    {
        details.push(("⚠ chain".into(), format!("domain chain {chain} differs from the active chain {}", ctx.chain_id)));
    }
    // Tokens are read on the domain's chain when it's one we know.
    let token_chain = domain
        .chain_id
        .and_then(|c| u64::try_from(c).ok())
        .filter(|c| d.chain(*c).is_some())
        .unwrap_or(ctx.chain_id);
    let order = match (d.provider(token_chain), d.chain(token_chain)) {
        (Ok(provider), Some(chain)) => {
            cow::inspect(&provider, &d.sigs, token_chain, address, &typed, &chain.symbol).await
        }
        _ => None,
    };
    match &order {
        Some(order) => details.extend(order.rows()),
        None => details.push(("message".into(), serde_json::to_string_pretty(&typed.message).unwrap_or_default())),
    }
    // Older Ledger apps show just these hashes; newer ones can show them alongside the fields.
    if d.keyring.lock().unwrap().ledger(address).is_some()
        && let Ok(message_hash) = typed.hash_struct()
    {
        details.push(("domain hash".into(), typed.domain.separator().to_string()));
        details.push(("message hash".into(), message_hash.to_string()));
    }
    let payload = if d.safe(address).is_some() {
        let hash = typed.eip712_signing_hash().map_err(|e| RpcError::invalid_params(format!("invalid typed data: {e}")))?;
        let prepared = safe::message::prepare(d, address, ctx.chain_id, hash, data.clone()).await?;
        details.extend(prepared.rows());
        Payload::SafeMessage(Box::new(prepared))
    } else {
        Payload::TypedData { address, data: Box::new(typed.clone()) }
    };
    d.ens.annotate(d, ctx.chain_id, &mut details).await;

    let waiter = d.push_dapp(NewItem {
        kind: Kind::TypedData,
        origin: ctx.origin.clone(),
        method: method.into(),
        account: Some(address),
        chain_id: ctx.chain_id,
        summary: match &order {
            Some(order) => format!("sign {}", order.summary()),
            None => format!(
                "sign typed data: {} ({})",
                typed.primary_type,
                domain.name.as_deref().unwrap_or("unnamed domain")
            ),
        },
        details,
        data,
        payload,
        dedupe: None,
    }).await?;
    waiter.wait().await
}

fn legacy_typed_data(method: &str) -> RpcError {
    RpcError::new(-32601, format!("{method} with legacy (v1) typed data is not supported"))
}

async fn transaction(d: &Arc<Daemon>, ctx: &Ctx, method: &str, p: &[Value]) -> Result<Value, RpcError> {
    let mut req: TransactionRequest = serde_json::from_value(p.first().cloned().unwrap_or_default())
        .map_err(|e| RpcError::invalid_params(format!("invalid transaction: {e}")))?;
    let account = d.accounts_for(&ctx.origin).first().copied();
    let from = *req.from.get_or_insert(account.unwrap_or_default());
    check_account(d, ctx, from)?;
    let chain_id = req.chain_id.unwrap_or(ctx.chain_id);
    let send = method == "eth_sendTransaction";
    if d.safe(from).is_some() {
        if !send {
            return Err(RpcError::new(-32601, "a Safe can't sign a raw transaction; send it with eth_sendTransaction"));
        }
        return safe_transaction(d, ctx, from, chain_id, req).await;
    }
    let prepared = tx::prepare(d, req, chain_id, send, Default::default()).await?;
    let mut details = prepared.details();
    d.ens.annotate(d, chain_id, &mut details).await;

    let waiter = d.push_dapp(NewItem {
        kind: Kind::Transaction,
        origin: ctx.origin.clone(),
        method: method.into(),
        account: Some(from),
        chain_id,
        summary: prepared.summary(),
        details,
        data: prepared.data(),
        payload: Payload::Transaction(Box::new(prepared)),
        dedupe: None,
    }).await?;
    waiter.wait().await
}

/// A transaction from a Safe: once approved, the dapp gets the hash of the transaction that
/// executed it, or the Safe transaction hash while it waits for more owners (as Safe{Wallet}
/// answers).
async fn safe_transaction(d: &Arc<Daemon>, ctx: &Ctx, safe: Address, chain_id: u64, req: TransactionRequest) -> Result<Value, RpcError> {
    let Some(TxKind::Call(to)) = req.to else {
        return Err(RpcError::invalid_params("a Safe can't deploy contracts directly"));
    };
    let call = (to, req.value.unwrap_or_default(), req.input.input().cloned().unwrap_or_default(), safe::tx::CALL);
    let (waiter, _) = safe::multisig::enqueue(d, safe, chain_id, call, None, Some(&ctx.origin), "eth_sendTransaction", None).await?;
    waiter.wait().await
}

async fn send_calls(d: &Arc<Daemon>, ctx: &Ctx, param: Option<&Value>) -> Result<Value, RpcError> {
    let param = param.ok_or_else(|| RpcError::invalid_params("missing params"))?;
    let account = d.accounts_for(&ctx.origin).first().copied();
    let request = batch::parse(d, account, param).await?;
    if d.safe(request.from).is_some() {
        return safe_calls(d, ctx, request).await;
    }
    let prepared = batch::prepare(d, &ctx.origin, request).await?;
    let upgrade = matches!(prepared.mode, batch::Mode::Atomic { upgrade: true, .. });
    let mut details = prepared.details();
    d.ens.annotate(d, prepared.chain_id, &mut details).await;
    let waiter = d.push_dapp(NewItem {
        kind: Kind::Calls,
        origin: ctx.origin.clone(),
        method: "wallet_sendCalls".into(),
        account: Some(prepared.from),
        chain_id: prepared.chain_id,
        summary: prepared.summary(),
        details,
        data: prepared.data(),
        payload: Payload::Calls(Box::new(prepared)),
        dedupe: None,
    }).await?;
    match waiter.wait().await {
        Err(e) if upgrade && e.code == 4001 => Err(RpcError::new(5750, "the account upgrade needed for an atomic batch was rejected")),
        other => other,
    }
}

/// A batch from a Safe: one Safe transaction, tracked as a bundle until it's executed.
async fn safe_calls(d: &Arc<Daemon>, ctx: &Ctx, request: batch::Request) -> Result<Value, RpcError> {
    let calls: Vec<(Address, alloy::primitives::U256, Bytes)> = request.calls.iter().map(|c| (c.to, c.value, c.data.clone())).collect();
    let call = safe::multisig::batch_call(d, request.chain_id, &calls).await?;
    let (waiter, safe_tx_hash) = safe::multisig::enqueue(
        d, request.from, request.chain_id, call, None, Some(&ctx.origin), "wallet_sendCalls", None,
    ).await?;
    let outcome = waiter.wait().await?;
    let executed = serde_json::from_value::<alloy::primitives::B256>(outcome).ok().filter(|h| *h != safe_tx_hash);
    d.bundles.lock().unwrap().insert(
        request.id.clone(),
        batch::Bundle {
            origin: ctx.origin.clone(),
            chain_id: request.chain_id,
            atomic: true,
            total: 1,
            hashes: executed.into_iter().collect(),
            error: None,
            safe: Some((request.from, safe_tx_hash)),
        },
    );
    Ok(json!({ "id": request.id }))
}

async fn add_chain(d: &Arc<Daemon>, ctx: &Ctx, param: Option<&Value>) -> Result<Value, RpcError> {
    let chain_id = param_chain_id(param)?;
    if d.chain(chain_id).is_some() {
        d.set_origin_chain(&ctx.origin, chain_id).map_err(|e| RpcError::internal(e.message))?;
        return Ok(Value::Null);
    }
    let p = param.unwrap();
    let rpc = p["rpcUrls"]
        .as_array()
        .and_then(|urls| urls.iter().filter_map(Value::as_str).find(|u| u.starts_with("http")))
        .ok_or_else(|| RpcError::invalid_params("rpcUrls must include an http(s) URL"))?;
    let chain = ChainConfig {
        name: p["chainName"].as_str().unwrap_or("Unnamed chain").into(),
        rpc: rpc.into(),
        symbol: p["nativeCurrency"]["symbol"].as_str().unwrap_or("ETH").into(),
        ws: None,
        explorer: p["blockExplorerUrls"].get(0).and_then(Value::as_str).map(Into::into),
    };
    let mut details = vec![
        ("chain id".into(), chain_id.to_string()),
        ("name".into(), chain.name.clone()),
        ("rpc".into(), chain.rpc.clone()),
        ("symbol".into(), chain.symbol.clone()),
    ];
    if let Some(explorer) = &chain.explorer {
        details.push(("explorer".into(), explorer.clone()));
    }
    let waiter = d.push(NewItem {
        kind: Kind::AddChain,
        origin: ctx.origin.clone(),
        method: "wallet_addEthereumChain".into(),
        account: None,
        chain_id,
        summary: format!("add chain {} ({chain_id})", chain.name),
        details,
        data: json!({ "chainId": chain_id, "chain": chain }),
        payload: Payload::AddChain { origin: ctx.origin.clone(), chain_id, chain },
        dedupe: Some(format!("add-chain:{}:{chain_id}", ctx.origin)),
    }).await;
    waiter.wait().await
}

/// EIP-747. Params are `{ type, options }`, or that object wrapped in an array.
async fn watch_asset(d: &Arc<Daemon>, ctx: &Ctx, params: &Value) -> Result<Value, RpcError> {
    let p = match params {
        Value::Array(items) => items.first().cloned().unwrap_or_default(),
        other => other.clone(),
    };
    if !p["type"].as_str().is_some_and(|t| t.eq_ignore_ascii_case("erc20")) {
        return Err(RpcError::invalid_params("only ERC-20 tokens are supported"));
    }
    let options = &p["options"];
    let address: Address = options["address"]
        .as_str()
        .and_then(|a| a.parse().ok())
        .ok_or_else(|| RpcError::invalid_params("tokens must define an address"))?;
    let chain_id = ctx.chain_id;
    if d.state.lock().unwrap().tokens.get(&chain_id).is_some_and(|t| t.contains_key(&address)) {
        return Ok(json!(true));
    }
    let claimed_symbol = options["symbol"].as_str().unwrap_or_default().to_owned();
    let claimed_decimals = options["decimals"].as_u64().or_else(|| options["decimals"].as_str()?.parse().ok());
    let onchain = assets::metadata(&d.provider(chain_id)?, address).await;

    let mut details = vec![
        ("token".to_owned(), address.to_string()),
        ("chain".into(), format!("{} ({chain_id})", d.chain_label(chain_id))),
        ("claimed".into(), format!("{claimed_symbol}, {} decimals", claimed_decimals.map(|d| d.to_string()).unwrap_or("?".into()))),
    ];
    let token = match &onchain {
        Some(token) => {
            details.push(("on-chain".into(), format!("{} ({}), {} decimals", token.symbol, token.name, token.decimals)));
            if !token.symbol.eq_ignore_ascii_case(&claimed_symbol) || claimed_decimals.is_some_and(|d| d != token.decimals as u64) {
                details.push(("⚠ mismatch".into(), "the dapp's description doesn't match the contract; the on-chain values are used".into()));
            }
            crate::assets::Token {
                logo_uri: options["image"].as_str().unwrap_or_default().to_owned(),
                ..token.clone()
            }
        }
        None => {
            return Err(RpcError::invalid_params(format!("{address} on chain {chain_id} doesn't respond like an ERC-20 token")));
        }
    };
    let waiter = d.push(NewItem {
        kind: Kind::AddToken,
        origin: ctx.origin.clone(),
        method: "wallet_watchAsset".into(),
        account: d.selected(),
        chain_id,
        summary: format!("track token {} ({address})", token.symbol),
        details,
        data: json!({ "address": address, "token": token, "claimed": options }),
        payload: Payload::AddToken { chain_id, address, token },
        dedupe: Some(format!("add-token:{chain_id}:{address}")),
    }).await;
    waiter.wait().await
}

async fn subscribe(d: &Arc<Daemon>, ctx: &Ctx, p: Vec<Value>) -> Result<Value, RpcError> {
    let kind = p.first().and_then(Value::as_str).unwrap_or_default().to_owned();
    let Some(conn) = &ctx.conn else {
        return Err(RpcError::new(-32601, "subscriptions require a WebSocket connection"));
    };
    let id = format!("0x{}", uuid::Uuid::new_v4().simple());
    if SUBSCRIPTIONS.contains(&kind.as_str()) {
        conn.subs.lock().unwrap().insert(id.clone(), (kind, ctx.origin.clone()));
    } else {
        let cancel = subscriptions::start(d, ctx.chain_id, p, id.clone(), conn.out.clone()).await?;
        conn.upstream.lock().unwrap().insert(id.clone(), cancel);
    }
    Ok(json!(id))
}

/// `eth_subscription` notifications a wallet event produces for one connection.
pub fn notifications(d: &Daemon, conn: &Conn, event: &WalletEvent) -> Vec<String> {
    let subs = conn.subs.lock().unwrap().clone();
    subs.into_iter()
        .filter_map(|(id, (kind, origin))| {
            let result = match (event, kind.as_str()) {
                (WalletEvent::AccountsChanged, "accountsChanged") => json!(d.accounts_for(&origin)),
                (WalletEvent::ChainChanged { origin: o }, "chainChanged") if *o == origin => {
                    json!(hex_u64(d.origin_chain(&origin)))
                }
                (WalletEvent::ChainChanged { origin: o }, "networkChanged") if *o == origin => {
                    json!(d.origin_chain(&origin).to_string())
                }
                (WalletEvent::ChainsChanged, "chainsChanged") => chains_json(d),
                (WalletEvent::AssetsChanged { account, assets }, "assetsChanged") => {
                    if !d.state.lock().unwrap().is_permitted(*account, &origin) {
                        return None;
                    }
                    let mut result = assets.clone();
                    result["account"] = json!(account);
                    result
                }
                _ => return None,
            };
            Some(
                json!({
                    "jsonrpc": "2.0",
                    "method": "eth_subscription",
                    "params": { "subscription": id, "result": result }
                })
                .to_string(),
            )
        })
        .collect()
}

/// Frame's `wallet_getEthereumChains` shape.
fn chains_json(d: &Daemon) -> Value {
    Value::Array(
        d.chains()
            .into_iter()
            .map(|(id, chain)| {
                json!({
                    "chainId": id,
                    "networkId": id,
                    "name": chain.name,
                    "connected": true,
                    "nativeCurrency": { "name": chain.symbol, "symbol": chain.symbol, "decimals": 18 },
                    "icon": [],
                    "explorers": chain.explorer.iter().map(|url| json!({ "url": url })).collect::<Vec<_>>(),
                })
            })
            .collect(),
    )
}

fn message_bytes(v: Option<&Value>) -> Result<Bytes, RpcError> {
    let s = v.and_then(Value::as_str).ok_or_else(|| RpcError::invalid_params("missing message"))?;
    if let Some(hex) = s.strip_prefix("0x")
        && let Ok(bytes) = const_hex::decode(hex)
    {
        return Ok(bytes.into());
    }
    Ok(Bytes::copy_from_slice(s.as_bytes()))
}

fn param_chain_id(v: Option<&Value>) -> Result<u64, RpcError> {
    v.and_then(|v| v.get("chainId"))
        .and_then(|c| match c {
            Value::String(s) => parse_hex_u64(s),
            Value::Number(n) => n.as_u64(),
            _ => None,
        })
        .ok_or_else(|| RpcError::invalid_params("missing or invalid chainId"))
}

fn parse_hex_u64(s: &str) -> Option<u64> {
    u64::from_str_radix(s.strip_prefix("0x")?, 16).ok()
}

fn hex_u64(n: u64) -> String {
    format!("{n:#x}")
}

fn result_response(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error_response(id: Value, error: RpcError) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": error })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_match_frame() {
        assert_eq!(parse_origin(Some("https://app.uniswap.org")), "app.uniswap.org");
        assert_eq!(parse_origin(Some("http://localhost:3000")), "localhost:3000");
        assert_eq!(parse_origin(None), "Unknown");
        assert!(!invalid_origin("app.uniswap.org"));
        assert!(invalid_origin("evil.com/<script>"));
    }

    #[test]
    fn detects_companion_extension() {
        let chrome = parse_extension(Some("chrome-extension://ldcoohedfbjoobcadoglnnmmfbdlmmhf"), None);
        assert_eq!(chrome.unwrap().browser, "chrome");
        assert!(parse_extension(Some("moz-extension://abc"), None).is_none());
        let firefox = parse_extension(Some("moz-extension://abc"), Some("frame-extension")).unwrap();
        assert_eq!((firefox.browser, firefox.id.as_str()), ("firefox", "abc"));
        assert!(parse_extension(Some("chrome-extension://other"), Some("frame-extension")).is_none());
    }

    #[tokio::test]
    async fn reads_dont_ask_to_connect() {
        let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/rpc-test-home");
        let config = crate::config::Config { offline: true, ..Default::default() };
        let d = Daemon::new(config, crate::config::Paths::new(Some(home)).unwrap()).unwrap();
        let source = Source { header_origin: Some("https://example.com".into()), extension: None, conn: None };
        let call = |method: &str| {
            let payload = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": [] });
            handle(&d, &source, payload)
        };

        assert_eq!(call("eth_accounts").await.unwrap()["result"], json!([]));
        assert_eq!(call("eth_coinbase").await.unwrap()["result"], Value::Null);
        assert_eq!(call("wallet_getPermissions").await.unwrap()["result"], json!([]));
        assert_eq!(call("wallet_getAssets").await.unwrap()["error"]["code"], 4100);
        assert!(call("wallet_getEthereumChains").await.unwrap()["result"].is_array());
        // No account is selected, so a connection request fails instead of queueing.
        assert_eq!(call("eth_requestAccounts").await.unwrap()["error"]["code"], 4001);
        assert!(d.queue.list().is_empty());
    }

    #[tokio::test]
    async fn failed_save_does_not_publish_a_grant_or_chain_change() {
        let (d, _) = Daemon::mock();
        let account = Address::repeat_byte(1);
        d.state.lock().unwrap().selected = Some(account);
        // A directory at the destination makes rename fail even when tests run as root.
        std::fs::create_dir_all(&d.paths.state).unwrap();
        assert!(d.connect(LOCAL_ORIGIN).unwrap_err().message.contains("failed to save state"));
        assert!(d.accounts_for(LOCAL_ORIGIN).is_empty());
        assert!(d.switch_chain(LOCAL_ORIGIN, "10").is_err());
        assert_eq!(d.origin_chain(LOCAL_ORIGIN), 1);
        std::fs::remove_dir_all(d.paths.state.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn connect_grants_without_a_request() {
        let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/rpc-test-connect-home");
        let _ = std::fs::remove_dir_all(&home);
        let config = crate::config::Config { offline: true, ..Default::default() };
        let d = Daemon::new(config, crate::config::Paths::new(Some(home)).unwrap()).unwrap();
        let account = Address::repeat_byte(1);
        d.state.lock().unwrap().selected = Some(account);
        let source = Source { header_origin: None, extension: None, conn: None };
        let payload = json!({ "jsonrpc": "2.0", "id": 1, "method": "eth_accounts", "params": [] });

        assert_eq!(handle(&d, &source, payload.clone()).await.unwrap()["result"], json!([]));
        assert_eq!(d.connect("Unknown").unwrap(), ("Unknown".to_owned(), account));
        assert_eq!(handle(&d, &source, payload.clone()).await.unwrap()["result"], json!([account]));
        assert_eq!(origin_label("Unknown"), "local");
        d.set_origin_chain(LOCAL_ORIGIN, 8453).unwrap();
        assert_eq!(d.connections().unwrap(), vec![(LOCAL_ORIGIN.to_owned(), 8453)]);
        d.connect("http://local").unwrap();
        d.state.lock().unwrap().selected = Some(Address::repeat_byte(2));
        assert!(d.connections().unwrap().is_empty());
        assert!(d.disconnect(LOCAL_ORIGIN).is_err());
        d.state.lock().unwrap().selected = Some(account);
        d.disconnect(LOCAL_ORIGIN).unwrap();
        assert_eq!(handle(&d, &source, payload).await.unwrap()["result"], json!([]));
        assert_eq!(d.accounts_for("local"), vec![account]);
        assert_eq!(d.origin_chain(LOCAL_ORIGIN), 8453);
        d.disconnect(origin_label("local")).unwrap();
        assert!(d.connections().unwrap().is_empty());
        assert_eq!(d.connect("https://app.uniswap.org").unwrap().0, "app.uniswap.org");
        assert!(d.connect("evil.com/<script>").is_err());
    }
}

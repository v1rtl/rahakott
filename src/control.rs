//! The control socket: a Unix socket (mode 0600) carrying newline-delimited JSON. The CLI,
//! TUI and other clients use it to unlock keys and work the queue. Passwords never touch the
//! TCP JSON-RPC port.

use std::{path::Path, sync::Arc};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};

use alloy::primitives::{Address, Bytes, U256};

use crate::{
    assets,
    daemon::{ApproveParams, ControlError, Daemon},
    ledger::LedgerAccount,
    queue::QueueFilter,
    rpc::CLIENT_VERSION,
    safe::deploy::SafeConfig,
    screen,
};

#[derive(Debug, Serialize, Deserialize)]
pub struct Request {
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Response {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ControlError>,
}

pub async fn serve(d: Arc<Daemon>) -> Result<()> {
    let path = &d.paths.socket;
    if path.exists() {
        if UnixStream::connect(path).await.is_ok() {
            bail!("another rahakott daemon is already running ({})", path.display());
        }
        std::fs::remove_file(path)?;
    }
    std::fs::create_dir_all(path.parent().unwrap())?;
    let listener = UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    tracing::info!("control socket at {}", path.display());
    loop {
        let (stream, _) = listener.accept().await?;
        let d = d.clone();
        tokio::spawn(async move {
            if let Err(err) = client(d, stream).await {
                tracing::debug!(%err, "control client error");
            }
        });
    }
}

async fn client(d: Arc<Daemon>, stream: UnixStream) -> Result<()> {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    while let Some(line) = lines.next_line().await? {
        let req: Request = match serde_json::from_str(&line) {
            Ok(req) => req,
            Err(err) => {
                let res = Response { result: None, error: Some(ControlError::new(err.to_string())) };
                write.write_all(format!("{}\n", serde_json::to_string(&res)?).as_bytes()).await?;
                continue;
            }
        };
        if req.method == "wallet_subscribe" {
            let mut snapshots = subscribe_wallet(&d);
            let mut initial = true;
            loop {
                let line = {
                    let snapshot = &*snapshots.borrow_and_update();
                    if initial { format!("{{\"result\":{snapshot}}}\n") } else { format!("{snapshot}\n") }
                };
                write.write_all(line.as_bytes()).await?;
                initial = false;
                tokio::select! {
                    result = snapshots.changed() => result?,
                    _ = lines.next_line() => return Ok(()),
                }
            }
        }
        if req.method == "queue_subscribe" {
            let mut events = d.queue.events.subscribe();
            let ack = Response { result: Some(json!(d.queue.list())), error: None };
            write.write_all(format!("{}\n", serde_json::to_string(&ack)?).as_bytes()).await?;
            loop {
                tokio::select! {
                    event = events.recv() => match event {
                        Ok(event) => write.write_all(format!("{}\n", serde_json::to_string(&event)?).as_bytes()).await?,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) if req.params["resync"] == true => return Ok(()),
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => return Ok(()),
                    },
                    line = lines.next_line() => if line?.is_none() { return Ok(()) },
                }
            }
        }
        let res = if req.method == "screen" && req.params["progress"] == true {
            let (sender, mut progress) = tokio::sync::mpsc::unbounded_channel();
            let request = screen_account(&d, &req.params, screen::Reporter::new(sender));
            with_progress(&mut write, &mut progress, request).await?
        } else if req.method == "safe_deploy" && req.params["progress"] == true {
            let (sender, mut progress) = tokio::sync::mpsc::unbounded_channel();
            let request = call(&d, req, Some(sender));
            with_progress(&mut write, &mut progress, request).await?
        } else {
            call(&d, req, None).await
        };
        let res = match res {
            Ok(result) => Response { result: Some(result), error: None },
            Err(error) => Response { result: None, error: Some(error) },
        };
        write.write_all(format!("{}\n", serde_json::to_string(&res)?).as_bytes()).await?;
    }
    Ok(())
}

fn subscribe_wallet(d: &Arc<Daemon>) -> tokio::sync::watch::Receiver<Value> {
    let mut current = d.wallet_snapshots.lock().unwrap();
    if let Some(tx) = current.as_ref() {
        let rx = tx.subscribe();
        if tx.receiver_count() > 1 {
            return rx;
        }
    }
    let mut events = d.events.subscribe();
    let (tx, rx) = tokio::sync::watch::channel(wallet_snapshot(d));
    *current = Some(tx.clone());
    let d = d.clone();
    tokio::spawn(async move {
        let mut poll = tokio::time::interval(std::time::Duration::from_secs(2));
        poll.tick().await;
        loop {
            tokio::select! {
                _ = tx.closed() => break,
                event = events.recv() => {
                    if matches!(event, Ok(crate::daemon::WalletEvent::AssetsChanged { .. })) {
                        continue;
                    }
                }
                // Keystore files can change without a wallet event.
                _ = poll.tick() => {}
            }
            let next = wallet_snapshot(&d);
            tx.send_if_modified(|previous| {
                if *previous == next { return false; }
                *previous = next;
                true
            });
        }
    });
    rx
}

fn wallet_snapshot(d: &Daemon) -> Value {
    let mut connections = vec![];
    {
        let state = d.state.lock().unwrap();
        for (account, origins) in &state.permissions {
            for origin in origins.keys() {
                let chain = state.origins.get(origin).map_or(d.config.default_chain, |o| o.chain_id);
                connections.push((*account, origin.clone(), chain));
            }
        }
    }
    let connections: Vec<_> = connections.into_iter().map(|(account, origin, id)| {
        json!({"account": account, "origin": origin, "chain": d.chain_label(id)})
    }).collect();
    let lock_epoch = d.keyring.lock().unwrap().lock_epoch();
    json!({"accounts": d.account_views(), "connections": connections, "lockEpoch": lock_epoch})
}

/// Send progress lines before the final response, including events queued just as the request finished.
async fn with_progress<T: Serialize, R>(
    write: &mut (impl tokio::io::AsyncWrite + Unpin),
    progress: &mut tokio::sync::mpsc::UnboundedReceiver<T>,
    request: impl Future<Output = R>,
) -> Result<R> {
    tokio::pin!(request);
    let res = loop {
        tokio::select! {
            res = &mut request => break res,
            Some(event) = progress.recv() => {
                write.write_all(format!("{}\n", json!({ "progress": event })).as_bytes()).await?;
            }
        }
    };
    while let Ok(event) = progress.try_recv() {
        write.write_all(format!("{}\n", json!({ "progress": event })).as_bytes()).await?;
    }
    Ok(res)
}

async fn screen_account(d: &Arc<Daemon>, params: &Value, report: screen::Reporter) -> Result<Value, ControlError> {
    #[derive(Deserialize)]
    struct Account {
        account: Option<String>,
    }
    let Account { account } = param(params)?;
    let account = match account {
        Some(input) => d.ens.address(d, &input).await?,
        None => d.selected().ok_or_else(|| ControlError::new("no account selected"))?,
    };
    Ok(json!(screen::screen(d, account, &report).await))
}

fn param<T: for<'de> Deserialize<'de>>(params: &Value) -> Result<T, ControlError> {
    serde_json::from_value(params.clone()).map_err(|e| ControlError::new(format!("invalid params: {e}")))
}

async fn call(d: &Arc<Daemon>, req: Request, progress: Option<tokio::sync::mpsc::UnboundedSender<String>>) -> Result<Value, ControlError> {
    #[derive(Deserialize)]
    struct Target {
        target: String,
    }
    #[derive(Deserialize)]
    struct OptTarget {
        target: Option<String>,
    }
    #[derive(Deserialize)]
    struct Unlock {
        target: String,
        password: String,
        #[serde(rename = "lockEpoch")]
        lock_epoch: Option<u64>,
    }
    #[derive(Deserialize)]
    struct Id {
        id: u64,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct TokenRef {
        chain_id: u64,
        address: Address,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Reject {
        id: Option<u64>,
        #[serde(default)]
        all: bool,
        #[serde(default)]
        filter: QueueFilter,
    }

    let p = &req.params;
    match req.method.as_str() {
        "tui_v2" => {
            static ID: std::sync::LazyLock<uuid::Uuid> = std::sync::LazyLock::new(uuid::Uuid::new_v4);
            Ok(json!(ID.to_string()))
        }
        "disconnect_account" => {
            #[derive(Deserialize)]
            struct Disconnect { account: Address, origin: String }
            let Disconnect { account, origin } = param(p)?;
            Ok(json!(d.disconnect_account(Some(account), &origin)?))
        }
        "status" => Ok(json!({
            "version": CLIENT_VERSION,
            "listen": d.config.listen,
            "pending": d.queue.list().len(),
            "selected": d.selected(),
        })),
        "accounts" => {
            #[derive(Deserialize)]
            struct Accounts {
                /// Look up primary names; `screen --all` skips this so the addresses don't reach
                /// the ENS chain's RPC in one burst.
                #[serde(default = "yes")]
                names: bool,
            }
            fn yes() -> bool {
                true
            }
            let Accounts { names } = if p.is_null() { Accounts { names: true } } else { param(p)? };
            let views = d.account_views();
            let names = futures::future::join_all(views.iter().map(|v| async move {
                match v.address {
                    Some(address) if names => d.ens.name(d, address, 1).await,
                    _ => None,
                }
            }))
            .await;
            let mut out = serde_json::to_value(&views).unwrap();
            for (view, name) in out.as_array_mut().unwrap().iter_mut().zip(names) {
                view["ens"] = json!(name);
            }
            Ok(out)
        }
        "resolve" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Resolve {
                input: String,
                chain_id: Option<u64>,
            }
            let Resolve { input, chain_id } = param(p)?;
            let address = d.ens.address(d, &input).await?;
            let chain_id = chain_id.unwrap_or(1);
            let name = d.ens.name(d, address, chain_id).await;
            Ok(json!({ "address": address, "name": name, "chainId": chain_id }))
        }
        "unlock" => {
            let Unlock { target, password, lock_epoch } = param(p)?;
            Ok(d.unlock(&target, password, lock_epoch).await?)
        }
        "export" => {
            let Unlock { target, password, .. } = param(p)?;
            d.export(&target, password).await
        }
        "remove" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Remove {
                target: String,
                password: Option<String>,
                #[serde(default)]
                dry_run: bool,
            }
            let Remove { target, password, dry_run } = param(p)?;
            d.remove(&target, password, dry_run).await
        }
        "lock" => {
            let OptTarget { target } = param(p)?;
            Ok(json!(d.lock(target.as_deref())?))
        }
        "select" => {
            let Target { target } = param(p)?;
            Ok(json!(d.select(&target)?))
        }
        "connections" => {
            let rows: Vec<_> = d.connections()?.into_iter().map(|(origin, id)| {
                json!({ "origin": origin, "chainId": id, "chain": d.chain_label(id) })
            }).collect();
            Ok(json!(rows))
        }
        "connect" | "disconnect" => {
            #[derive(Deserialize)]
            struct Connect {
                origin: String,
            }
            let Connect { origin } = param(p)?;
            if req.method == "disconnect" {
                return Ok(json!({ "origin": d.disconnect(&origin)? }));
            }
            let (origin, account) = d.connect(&origin)?;
            Ok(json!({ "origin": origin, "account": account }))
        }
        "chain" => {
            #[derive(Deserialize)]
            struct Chain {
                origin: String,
                chain: String,
            }
            let Chain { origin, chain } = param(p)?;
            let (origin, chain_id) = d.switch_chain(&origin, &chain)?;
            Ok(json!({ "origin": origin, "chainId": chain_id, "chain": d.chain_label(chain_id) }))
        }
        "ledger_addresses" | "ledger_add" => {
            #[derive(Deserialize)]
            struct Paths {
                paths: Vec<String>,
            }
            let Paths { paths } = param(p)?;
            let view = |a: &LedgerAccount| json!({ "address": a.address, "path": a.path, "label": a.label() });
            if req.method == "ledger_add" {
                return Ok(json!(d.ledger_add(paths).await?.iter().map(view).collect::<Vec<_>>()));
            }
            let accounts = d.ledger_addresses(paths).await?;
            let views: Vec<Value> = accounts
                .iter()
                .map(|(a, added)| {
                    let mut v = view(a);
                    v["added"] = json!(added);
                    v
                })
                .collect();
            Ok(json!(views))
        }
        "ledger_remove" => {
            let Target { target } = param(p)?;
            let account = d.ledger_remove(&target)?;
            Ok(json!({ "address": account.address, "path": account.path, "label": account.label() }))
        }
        "tokens_list" => {
            let tokens = d.state.lock().unwrap().tokens.clone();
            let list: Vec<Value> = tokens
                .into_iter()
                .flat_map(|(chain_id, list)| {
                    let chain = d.chain_label(chain_id);
                    list.into_iter().map(move |(address, token)| {
                        let mut entry = json!({ "chainId": chain_id, "chain": chain, "address": address });
                        entry.as_object_mut().unwrap().extend(json!(token).as_object().cloned().unwrap_or_default());
                        entry
                    })
                })
                .collect();
            Ok(json!(list))
        }
        "tokens_add" => {
            let TokenRef { chain_id, address } = param(p)?;
            Ok(json!(d.track_token(chain_id, address).await?))
        }
        "tokens_remove" => {
            let TokenRef { chain_id, address } = param(p)?;
            if !d.remove_token(chain_id, address)? {
                return Err(ControlError::new(format!("{address} isn't tracked on chain {chain_id}")));
            }
            Ok(json!(true))
        }
        "assets" => {
            #[derive(Deserialize)]
            struct Account {
                account: Option<String>,
            }
            let Account { account } = param(p)?;
            let account = match account {
                Some(input) => d.ens.address(d, &input).await?,
                None => d.selected().ok_or_else(|| ControlError::new("no account selected"))?,
            };
            let mut assets = assets::fetch(d, account).await;
            for kind in ["nativeCurrency", "erc20"] {
                for a in assets[kind].as_array_mut().into_iter().flatten() {
                    a["chain"] = json!(d.chain_label(a["chainId"].as_u64().unwrap_or_default()));
                }
            }
            assets["account"] = json!(account);
            Ok(assets)
        }
        "screen" => screen_account(d, p, screen::Reporter::default()).await,
        "safe_list" => {
            let safes: Vec<Value> = d
                .safes()
                .into_iter()
                .map(|(address, safe)| {
                    let mut v = json!(safe);
                    v["address"] = json!(address);
                    v["label"] = json!(safe.label(address));
                    v["selected"] = json!(d.selected() == Some(address));
                    v
                })
                .collect();
            Ok(json!(safes))
        }
        "safe_chains" => Ok(json!(
            d.chains()
                .into_iter()
                .map(|(id, c)| json!({ "chainId": id, "chain": c.name, "service": d.safe_chains().contains(&id) }))
                .collect::<Vec<_>>()
        )),
        "safe_add" => {
            #[derive(Deserialize)]
            struct Add {
                address: String,
                name: Option<String>,
                #[serde(default)]
                chains: Vec<String>,
            }
            let Add { address, name, chains } = param(p)?;
            let address = d.ens.address(d, &address).await?;
            let chains = chains.iter().map(|c| d.resolve_chain(c)).collect::<Result<Vec<_>, _>>()?;
            d.safe_add(address, name, chains).await
        }
        "safe_remove" => {
            let Target { target } = param(p)?;
            d.safe_remove(&target)
        }
        "safe_show" => {
            let Target { target } = param(p)?;
            d.safe_show(&target).await
        }
        "safe_plan" | "safe_create" => {
            #[derive(Deserialize)]
            struct Create {
                config: SafeConfig,
                chains: Vec<String>,
                name: Option<String>,
            }
            let Create { config, chains, name } = param(p)?;
            let chains = chains.iter().map(|c| d.resolve_chain(c)).collect::<Result<Vec<_>, _>>()?;
            if req.method == "safe_plan" {
                return d.safe_plan(&config, &chains).await;
            }
            d.safe_create(config, chains, name).await
        }
        "safe_deploy" => {
            #[derive(Deserialize)]
            struct Deploy {
                target: String,
                chain: String,
                from: Option<Address>,
                #[serde(default)]
                relay: bool,
            }
            let Deploy { target, chain, from, relay } = param(p)?;
            let chain_id = d.resolve_chain(&chain)?;
            d.safe_deploy(&target, chain_id, from, relay, |message| {
                if let Some(sender) = &progress {
                    let _ = sender.send(message);
                }
            }).await
        }
        "safe_send" => {
            #[derive(Deserialize)]
            struct Send {
                target: String,
                chain: String,
                /// Without `to`, a rejection: an empty call from the Safe to itself at `nonce`.
                to: Option<String>,
                #[serde(default)]
                value: U256,
                #[serde(default)]
                data: Bytes,
                nonce: Option<U256>,
                /// Proposed by this proposer instead of signed by owners.
                proposer: Option<String>,
            }
            let Send { target, chain, to, value, data, nonce, proposer } = param(p)?;
            let proposer = match proposer {
                Some(p) => Some(d.ens.address(d, &p).await?),
                None => None,
            };
            let chain_id = d.resolve_chain(&chain)?;
            let (safe, _) = d.resolve_safe(&target)?;
            let (call, method) = match to {
                Some(to) => ((d.ens.address(d, &to).await?, value, data, crate::safe::tx::CALL), "safe_send"),
                None if nonce.is_some() => ((safe, U256::ZERO, Bytes::new(), crate::safe::tx::CALL), "safe_reject"),
                None => return Err(ControlError::new("a rejection needs the nonce it replaces")),
            };
            d.safe_propose(&target, chain_id, call, nonce, method, proposer).await
        }
        "safe_proposer_list" => {
            #[derive(Deserialize)]
            struct List {
                target: String,
                #[serde(default)]
                chains: Vec<String>,
            }
            let List { target, chains } = param(p)?;
            let chains = chains.iter().map(|c| d.resolve_chain(c)).collect::<Result<Vec<_>, _>>()?;
            d.safe_proposer_list(&target, chains).await
        }
        "safe_queue" => {
            #[derive(Deserialize)]
            struct Queue {
                target: String,
                #[serde(default)]
                chains: Vec<String>,
            }
            let Queue { target, chains } = param(p)?;
            let chains = chains.iter().map(|c| d.resolve_chain(c)).collect::<Result<Vec<_>, _>>()?;
            d.safe_queue(&target, chains).await
        }
        "safe_proposer_add" | "safe_proposer_remove" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Proposer {
                target: String,
                proposer: String,
                #[serde(default)]
                chains: Vec<String>,
                by: Option<String>,
                #[serde(default)]
                label: Option<String>,
                expires: Option<String>,
                #[serde(default)]
                all_safes: bool,
                password: Option<String>,
                #[serde(default)]
                dry_run: bool,
            }
            let Proposer { target, proposer, chains, by, label, expires, all_safes, password, dry_run } = param(p)?;
            let chains = chains.iter().map(|c| d.resolve_chain(c)).collect::<Result<Vec<_>, _>>()?;
            let proposer = d.ens.address(d, &proposer).await?;
            let by = match by {
                Some(by) => Some(d.ens.address(d, &by).await?),
                None => None,
            };
            if req.method == "safe_proposer_add" {
                let label = label.unwrap_or_else(|| "rahakott".into());
                return d.safe_proposer_add(&target, proposer, chains, by, label, expires, all_safes, password, dry_run).await;
            }
            d.safe_proposer_remove(&target, proposer, chains, by, password, dry_run).await
        }
        "resolve_chain" => {
            let chain: String = param(&p["chain"])?;
            Ok(json!(d.resolve_chain(&chain)?))
        }
        "queue_list" => Ok(json!(d.queue.list())),
        "queue_show" => {
            let Id { id } = param(p)?;
            let (item, _) = d.queue.get(id).ok_or_else(|| ControlError::not_queued(id))?;
            Ok(json!(item))
        }
        "queue_approve" => {
            let params: ApproveParams = param(p)?;
            d.approve(params).await
        }
        "queue_reject" | "queue_reject_filtered" => {
            let Reject { id, all, filter } = param(p)?;
            if req.method == "queue_reject_filtered" && filter.is_empty() {
                return Err(ControlError::new("expected an account or chain filter"));
            }
            let ids = match (id, all) {
                (Some(id), false) if !filter.is_empty() && !d.queue.ids(filter).contains(&id) => {
                    return Err(ControlError::new(format!("no queued request #{id} matches the filters")));
                }
                (Some(id), false) => {
                    if let Some((item, _)) = d.queue.get(id) {
                        item.ensure_actionable()?;
                    }
                    vec![id]
                }
                (None, true) => d.queue.ids(filter),
                _ => return Err(ControlError::new("pass either an id or --all")),
            };
            let rejected: Vec<u64> = ids.into_iter().filter(|id| d.reject(*id)).collect();
            if let Some(id) = id
                && rejected.is_empty()
            {
                return Err(ControlError::new(format!("no queued request #{id}")));
            }
            Ok(json!(rejected))
        }
        other => Err(ControlError::new(format!("unknown method `{other}`"))),
    }
}

/// Client side of the control socket.
pub struct Client {
    lines: tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
    write: tokio::net::unix::OwnedWriteHalf,
}

impl Client {
    pub async fn connect(path: &Path) -> Result<Self> {
        let stream = UnixStream::connect(path).await.with_context(|| {
            format!("can't reach the daemon at {} — start it with `rahakott daemon`", path.display())
        })?;
        Ok(Self::from_stream(stream))
    }

    #[cfg(test)]
    pub fn for_test(d: Arc<Daemon>) -> Self {
        let (server, stream) = UnixStream::pair().unwrap();
        tokio::spawn(client(d, server));
        Self::from_stream(stream)
    }

    fn from_stream(stream: UnixStream) -> Self {
        let (read, write) = stream.into_split();
        Self { lines: BufReader::new(read).lines(), write }
    }

    pub async fn call(&mut self, method: &str, params: Value) -> Result<Value, ControlError> {
        self.call_with_progress(method, params, |_| {}).await
    }

    /// Like `call`, handing each `{"progress": …}` line the daemon sends before its response to
    /// `on_progress`.
    pub async fn call_with_progress(
        &mut self,
        method: &str,
        params: Value,
        mut on_progress: impl FnMut(Value),
    ) -> Result<Value, ControlError> {
        let req = serde_json::to_string(&Request { method: method.into(), params }).unwrap();
        let io = |e: std::io::Error| ControlError::transport(e.to_string());
        self.write.write_all(format!("{req}\n").as_bytes()).await.map_err(io)?;
        loop {
            let line = self.next_line().await?;
            let mut value: Value = serde_json::from_str(&line).map_err(|e| ControlError::transport(e.to_string()))?;
            if let Some(progress) = value.get_mut("progress") {
                on_progress(progress.take());
                continue;
            }
            let res: Response = serde_json::from_value(value).map_err(|e| ControlError::transport(e.to_string()))?;
            return match (res.result, res.error) {
                (_, Some(error)) => Err(error),
                (result, None) => Ok(result.unwrap_or(Value::Null)),
            };
        }
    }

    pub async fn next_line(&mut self) -> Result<String, ControlError> {
        self.lines
            .next_line()
            .await
            .map_err(|e| ControlError::transport(e.to_string()))?
            .ok_or_else(|| ControlError::transport("daemon closed the connection"))
    }
}

//! Command-line client for the control socket.

use std::io::IsTerminal;

use alloy::primitives::{U256, utils::parse_units};
use anyhow::{Result, bail};
use clap::{Args, Subcommand};
use comfy_table::{Attribute, Cell, CellAlignment, Color, ContentLineStyle, LineStyle, Table, TableStyle};
use console::{Style, style};
use serde_json::{Value, json};

use crate::{
    assets,
    config::Paths,
    control::Client,
    daemon::ControlError,
    ledger::Derivation,
    queue::{Item, QueueEvent, QueueFilter, now_secs},
    rpc::origin_label,
    screen::{ChainResult, Outcome, Progress, RelayerOutcome, RelayerResult, Report, SafeOutcome, SafeSignature, Verdict},
    tx::FeeOverrides,
};

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum QueueCommand {
    /// List pending requests. In a terminal, pick one to show, approve or reject.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show a request in full, with its decoded calldata or message. Without an id, pick one.
    Show {
        /// A request ID, or an account to filter the picker.
        #[arg(value_name = "ID|ACCOUNT")]
        target: Option<QueueTarget>,
        #[arg(long)]
        json: bool,
    },
    /// Approve a request: sign it and answer the caller. Without an id, pick one interactively.
    Approve {
        /// A request ID, or an account to filter the picker.
        #[arg(value_name = "ID|ACCOUNT")]
        target: Option<QueueTarget>,
        #[command(flatten)]
        args: ApproveArgs,
    },
    /// Reject a request; the caller gets error 4001.
    Reject {
        id: Option<u64>,
        /// Reject every request matching the queue filters.
        #[arg(long, conflicts_with = "id")]
        all: bool,
    },
    /// Print requests as they're added and removed.
    Watch,
}

#[derive(Clone)]
pub enum QueueTarget {
    Id(u64),
    Account(String),
}

impl std::str::FromStr for QueueTarget {
    type Err = std::num::ParseIntError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        if input.bytes().all(|b| b.is_ascii_digit()) {
            input.parse().map(Self::Id)
        } else {
            Ok(Self::Account(input.to_owned()))
        }
    }
}

#[derive(Args, Clone, Default)]
pub struct ApproveArgs {
    /// EIP-1559 maxFeePerGas, e.g. `30gwei` (a bare number is gwei).
    #[arg(long, value_parser = parse_fee)]
    max_fee: Option<U256>,
    /// EIP-1559 maxPriorityFeePerGas.
    #[arg(long, value_parser = parse_fee)]
    priority_fee: Option<U256>,
    /// Legacy gasPrice.
    #[arg(long, value_parser = parse_fee)]
    gas_price: Option<U256>,
    #[arg(long)]
    gas_limit: Option<u64>,
    /// EIP-4844 maxFeePerBlobGas.
    #[arg(long, value_parser = parse_fee)]
    blob_fee: Option<U256>,
    /// Don't ask for confirmation.
    #[arg(short, long)]
    pub yes: bool,
    /// Sign even though the transaction failed to simulate.
    #[arg(long)]
    pub force: bool,
    /// Safe transactions: sign with this owner (address or keystore name). Repeat for each; by
    /// default every keystore owner still needed signs.
    #[arg(long = "sign-with")]
    pub sign_with: Vec<String>,
    /// Safe transactions: execute once enough owners have signed, from this account or with
    /// `relay` (Safe pays, where it sponsors transactions). Alone, picks a funded owner.
    #[arg(long, num_args = 0..=1, default_missing_value = "auto", conflicts_with = "no_execute")]
    pub execute: Option<String>,
    /// Safe transactions: only sign, even if that's enough to execute.
    #[arg(long)]
    pub no_execute: bool,
    /// Safe transactions: propose it to the Safe Transaction Service as this proposer, without
    /// signing as an owner.
    #[arg(long, conflicts_with_all = ["sign_with", "execute", "no_execute"])]
    pub propose_as: Option<String>,
}

impl ApproveArgs {
    pub fn new(yes: bool) -> Self {
        Self { yes, ..Default::default() }
    }
}

/// Parses `30gwei`, `0.5gwei`, `1ether`, `100wei`, or a bare number of gwei, into wei.
pub fn parse_fee(s: &str) -> Result<U256, String> {
    let s = s.trim();
    let split = s.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(s.len());
    let (amount, unit) = s.split_at(split);
    let unit = if unit.is_empty() { "gwei" } else { unit };
    parse_units(amount.trim(), unit).map(|u| u.get_absolute()).map_err(|e| format!("invalid amount `{s}`: {e}"))
}

pub async fn client(paths: &Paths) -> Result<Client> {
    Client::connect(&paths.socket).await
}

pub fn control(err: ControlError) -> anyhow::Error {
    err.into()
}

/// Reads a password from the terminal, or one line of stdin when it isn't a terminal.
pub fn password(prompt: &str) -> Result<String> {
    if std::io::stdin().is_terminal() {
        Ok(dialoguer::Password::new().with_prompt(prompt).interact()?)
    } else {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        Ok(line.lines().next().unwrap_or_default().to_owned())
    }
}

pub async fn status(paths: &Paths) -> Result<()> {
    let status = client(paths).await?.call("status", json!({})).await.map_err(control)?;
    println!("{}", serde_json::to_string_pretty(&status)?);
    Ok(())
}

/// How many addresses of a Frame seed signer `accounts` shows without `--all` or a pager.
const SEED_ADDRESSES: u64 = 10;

pub async fn accounts(paths: &Paths, all: bool, unlocked: bool, as_json: bool, pager: bool) -> Result<()> {
    let accounts = client(paths).await?.call("accounts", json!({})).await.map_err(control)?;
    let accounts: Vec<Value> = accounts
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| !unlocked || a["unlocked"].as_bool().unwrap_or(false))
        .cloned()
        .collect();
    if as_json {
        println!("{}", serde_json::to_string_pretty(&accounts)?);
        return Ok(());
    }
    if accounts.is_empty() {
        println!("{}", if unlocked { "no accounts are unlocked" } else { "no keystores found" });
        return Ok(());
    }
    let all = all || self::pager(pager).is_some();
    let mut out = String::new();
    let mut hidden: std::collections::BTreeMap<&str, usize> = Default::default();
    for a in &accounts {
        let unit = a["unit"].as_str().unwrap_or_default();
        if !all && a["index"].as_u64().is_some_and(|i| i >= SEED_ADDRESSES) && !a["selected"].as_bool().unwrap_or(false) {
            *hidden.entry(unit).or_default() += 1;
            continue;
        }
        out.push_str(&account_line(a));
        out.push('\n');
    }
    for (unit, n) in hidden {
        out.push_str(&format!("  … {n} more addresses in {unit} (--all shows them)\n"));
    }
    page(&out, pager).await
}

pub fn account_line(a: &Value) -> String {
    let unit = a["unit"].as_str().unwrap_or_default();
    let source = a["source"].as_str().unwrap_or_default();
    let address = match a["address"].as_str().and_then(|s| s.parse::<alloy::primitives::Address>().ok()) {
        Some(address) => address.to_checksum(None),
        None => "(address unknown until first unlock)".into(),
    };
    let marker = if a["selected"].as_bool().unwrap_or(false) { "*" } else { " " };
    let status = match () {
        _ if source == "safe" => a["threshold"].as_str().unwrap_or("safe"),
        _ if source == "ledger" => "device",
        _ if a["unlocked"].as_bool().unwrap_or(false) => "unlocked",
        _ => "locked",
    };
    let index = a["index"].as_u64().map(|i| format!(" #{i}")).unwrap_or_default();
    let ens = a["ens"].as_str().map(|n| format!("  {n}")).unwrap_or_default();
    format!("{marker} {address:<42}  {status:<8}  {unit}{index}  ({source}){ens}")
}

pub async fn export(paths: &Paths, target: &str) -> Result<()> {
    let password = password(&format!("Password for {target}"))?;
    let exported = client(paths)
        .await?
        .call("export", json!({ "target": target, "password": password }))
        .await
        .map_err(control)?;
    if std::io::stdout().is_terminal() {
        eprintln!("{}", style("anyone who sees these can take the funds; clear your scrollback after copying").yellow());
    }
    if let Some(xprv) = exported["xprv"].as_str() {
        println!("seed        {}", exported["seed"].as_str().unwrap_or_default());
        println!("xprv        {xprv}");
        println!("derivation  {}", exported["derivation"].as_str().unwrap_or_default());
    }
    for key in exported["keys"].as_array().into_iter().flatten() {
        println!("{}  {}", key["address"].as_str().unwrap_or_default(), key["privateKey"].as_str().unwrap_or_default());
    }
    Ok(())
}

pub async fn remove(paths: &Paths, target: &str, yes: bool) -> Result<()> {
    let mut c = client(paths).await?;
    let plan = c.call("remove", json!({ "target": target, "dryRun": true })).await.map_err(control)?;
    let unit = plan["unit"].as_str().unwrap_or_default().to_owned();
    let addresses: Vec<&str> = plan["addresses"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    match plan["path"].as_str() {
        Some(path) => println!("removing {unit} deletes {path}, with the keys for:"),
        None => println!("removing {unit} forgets the Ledger account (its key stays on the device):"),
    }
    for address in addresses.iter().take(10) {
        println!("  {address}");
    }
    match addresses.len() {
        0 => println!("  (address unknown until first unlock)"),
        n if n > 10 => println!("  … and {} more", n - 10),
        _ => {}
    }
    let needs_password = plan["needsPassword"].as_bool().unwrap_or(false);
    if needs_password {
        println!("{}", style(format!("this can't be undone; run `rahakott export {target}` first if you have no other backup")).yellow());
    }
    if !yes {
        if !std::io::stdin().is_terminal() {
            bail!("pass -y to remove without a terminal");
        }
        if !dialoguer::Confirm::new().with_prompt(format!("Remove {unit}?")).default(false).interact()? {
            println!("nothing removed");
            return Ok(());
        }
    }
    let password = if needs_password { Some(password(&format!("Password for {unit}"))?) } else { None };
    c.call("remove", json!({ "target": target, "password": password })).await.map_err(control)?;
    println!("removed {unit}");
    Ok(())
}

/// Shows `text` through `$RAHAKOTT_PAGER` or `$PAGER` (default `less`, with `LESS=FRX` unless
/// `LESS` is set, so a screenful prints as is), or prints it when stdout isn't a terminal.
/// The pager command, unless output goes straight to stdout.
fn pager(enabled: bool) -> Option<String> {
    let pager = std::env::var("RAHAKOTT_PAGER").or_else(|_| std::env::var("PAGER")).unwrap_or_else(|_| "less".into());
    (enabled && std::io::stdout().is_terminal() && !pager.trim().is_empty() && pager.trim() != "cat").then_some(pager)
}

async fn page(text: &str, enabled: bool) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let Some(pager) = pager(enabled) else {
        print!("{text}");
        return Ok(());
    };
    let mut cmd = tokio::process::Command::new("sh");
    cmd.arg("-c").arg(&pager).stdin(std::process::Stdio::piped());
    if std::env::var_os("LESS").is_none() {
        cmd.env("LESS", "FRX");
    }
    // Ctrl-C is the pager's to handle; without a handler it would kill rahakott and leave the
    // pager on the terminal.
    let _sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let Ok(mut child) = cmd.spawn() else {
        print!("{text}");
        return Ok(());
    };
    let mut stdin = child.stdin.take().unwrap();
    // Quitting the pager early closes the pipe, which isn't an error.
    let _ = stdin.write_all(text.as_bytes()).await;
    drop(stdin);
    child.wait().await?;
    Ok(())
}

#[derive(Subcommand)]
pub enum LedgerCommand {
    /// Add accounts from the connected Ledger. Without indices or --path, pick from its first
    /// addresses.
    Add {
        /// Account indices on the derivation path.
        indices: Vec<u32>,
        #[arg(long, value_enum, default_value_t = Derivation::Live)]
        derivation: Derivation,
        /// A derivation path to add instead, e.g. m/44'/60'/0'/0/7.
        #[arg(long, conflicts_with = "indices")]
        path: Option<String>,
        /// How many addresses to pick from.
        #[arg(long, default_value_t = 5)]
        count: u32,
    },
    /// Forget a Ledger account, by address or label (e.g. ledger:live/0).
    Remove { target: String },
}

pub async fn ledger(paths: &Paths, cmd: LedgerCommand) -> Result<()> {
    let mut c = client(paths).await?;
    match cmd {
        LedgerCommand::Add { indices, derivation, path, count } => {
            let paths = match (path, indices.is_empty()) {
                (Some(path), _) => vec![path],
                (None, false) => indices.iter().map(|&i| derivation.path(i)).collect(),
                (None, true) => match pick_ledger(&mut c, derivation, count).await? {
                    Some(paths) => paths,
                    None => return Ok(()),
                },
            };
            if paths.is_empty() {
                println!("nothing added");
                return Ok(());
            }
            let added = c.call("ledger_add", json!({ "paths": paths })).await.map_err(control)?;
            for a in added.as_array().into_iter().flatten() {
                println!("added {}  {}", a["address"].as_str().unwrap_or_default(), a["label"].as_str().unwrap_or_default());
            }
        }
        LedgerCommand::Remove { target } => {
            let removed = c.call("ledger_remove", json!({ "target": target })).await.map_err(control)?;
            println!("removed {}  {}", removed["address"].as_str().unwrap_or_default(), removed["label"].as_str().unwrap_or_default());
        }
    }
    Ok(())
}

/// Reads the first `count` addresses from the Ledger and lets the user tick the ones to add.
async fn pick_ledger(c: &mut Client, derivation: Derivation, count: u32) -> Result<Option<Vec<String>>> {
    if !std::io::stdin().is_terminal() {
        bail!("pass account indices or --path when stdin isn't a terminal");
    }
    let paths: Vec<String> = (0..count).map(|i| derivation.path(i)).collect();
    eprintln!("reading {count} addresses from the Ledger…");
    let found = c.call("ledger_addresses", json!({ "paths": paths })).await.map_err(control)?;
    let found = found.as_array().cloned().unwrap_or_default();
    let labels: Vec<String> = found
        .iter()
        .map(|a| {
            let added = if a["added"].as_bool().unwrap_or(false) { "  (added)" } else { "" };
            format!("{}  {}{added}", a["address"].as_str().unwrap_or_default(), a["label"].as_str().unwrap_or_default())
        })
        .collect();
    let picked = dialoguer::MultiSelect::new()
        .with_prompt("Add which accounts? (space to tick, enter to add)")
        .items(&labels)
        .interact_opt()?;
    Ok(picked.map(|picked| picked.into_iter().map(|i| found[i]["path"].as_str().unwrap_or_default().to_owned()).collect()))
}

pub async fn unlock(paths: &Paths, target: &str) -> Result<()> {
    let password = password(&format!("Password for {target}"))?;
    let mut client = client(paths).await?;
    let unlocked = client
        .call("unlock", json!({ "target": target, "password": password }))
        .await
        .map_err(control)?;
    match unlocked["addresses"].as_array().map(Vec::as_slice).unwrap_or_default() {
        [address] => println!("unlocked {}", address.as_str().unwrap_or_default()),
        addresses => {
            let kind = match unlocked["source"].as_str() {
                Some("frame-seed") => "seed",
                Some("frame-ring") => "ring",
                _ => "keystore",
            };
            println!(
                "unlocked {kind} {} ({} accounts)",
                unlocked["unit"].as_str().unwrap_or_default(),
                addresses.len()
            );
        }
    }
    let address = client.call("select", json!({ "target": target })).await.map_err(control)?;
    println!("selected {}", address.as_str().unwrap_or_default());
    Ok(())
}

pub async fn lock(paths: &Paths, target: Option<&str>) -> Result<()> {
    let locked = client(paths).await?.call("lock", json!({ "target": target })).await.map_err(control)?;
    let locked = locked.as_array().cloned().unwrap_or_default();
    if locked.is_empty() {
        println!("nothing was unlocked");
    }
    for address in locked {
        println!("locked {}", address.as_str().unwrap_or_default());
    }
    Ok(())
}

pub async fn select(paths: &Paths, target: &str) -> Result<()> {
    let address = client(paths).await?.call("select", json!({ "target": target })).await.map_err(control)?;
    println!("selected {}", address.as_str().unwrap_or_default());
    Ok(())
}

pub fn parse_origin(input: &str) -> Result<String, String> {
    if crate::rpc::parse_origin(Some(input)).parse::<alloy::primitives::Address>().is_ok() {
        return Err("expected a dapp origin, got an Ethereum address; run `rahakott select <account>` then `rahakott connect`".into());
    }
    Ok(input.to_owned())
}

fn origin_key(origin: Option<&str>) -> &str {
    match origin {
        None | Some("local") => crate::rpc::LOCAL_ORIGIN,
        Some(other) => other,
    }
}

pub async fn connect(paths: &Paths, origin: Option<&str>) -> Result<()> {
    let origin = origin_key(origin);
    let granted = client(paths).await?.call("connect", json!({ "origin": origin })).await.map_err(control)?;
    println!(
        "connected {} to {}",
        origin_label(granted["origin"].as_str().unwrap_or_default()),
        granted["account"].as_str().unwrap_or_default()
    );
    Ok(())
}

pub async fn disconnect(paths: &Paths, origin: Option<&str>) -> Result<()> {
    let result = client(paths).await?.call("disconnect", json!({ "origin": origin_key(origin) })).await.map_err(control)?;
    println!("disconnected {}", origin_label(result["origin"].as_str().unwrap_or_default()));
    Ok(())
}

pub async fn connections(paths: &Paths) -> Result<()> {
    let result = client(paths).await?.call("connections", json!({})).await.map_err(control)?;
    let rows: Vec<_> = result
        .as_array()
        .into_iter()
        .flatten()
        .map(|row| {
            let origin = origin_label(row["origin"].as_str().unwrap_or_default());
            (origin, row["chain"].as_str().unwrap_or_default())
        })
        .collect();
    if rows.is_empty() {
        println!("no connections");
        return Ok(());
    }
    let width = rows.iter().map(|(origin, _)| origin.len()).max().unwrap_or_default().max(6);
    println!("{:<width$}  CHAIN", "ORIGIN");
    for (origin, chain) in rows {
        println!("{origin:<width$}  {chain}");
    }
    Ok(())
}

pub async fn chain(paths: &Paths, origin: Option<&str>, chain: &str) -> Result<()> {
    let origin = origin_key(origin);
    let switched = client(paths)
        .await?
        .call("chain", json!({ "origin": origin, "chain": chain }))
        .await
        .map_err(control)?;
    println!(
        "switched {} to {}",
        origin_label(switched["origin"].as_str().unwrap_or_default()),
        switched["chain"].as_str().unwrap_or_default()
    );
    Ok(())
}

async fn queue_filter(c: &mut Client, account: Option<&str>, chain: Option<&str>) -> Result<QueueFilter> {
    Ok(QueueFilter {
        account: match account {
            Some(input) => Some(crate::safe::cli::account(c, input).await?),
            None => None,
        },
        chain_id: match chain {
            Some(chain) => Some(serde_json::from_value(c.call("resolve_chain", json!({ "chain": chain })).await.map_err(control)?)?),
            None => None,
        },
    })
}

pub async fn queue(paths: &Paths, cmd: QueueCommand, account: Option<String>, chain: Option<String>, interactive: bool) -> Result<()> {
    let mut c = client(paths).await?;
    let filter = queue_filter(&mut c, account.as_deref(), chain.as_deref()).await?;
    match cmd {
        QueueCommand::List { json: as_json } => {
            let items = list(&mut c, filter).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&items)?);
                return Ok(());
            }
            if items.is_empty() {
                println!("{}", empty_queue(filter));
            } else if interactive && std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
                browse(&mut c, items, filter).await?;
            } else {
                for item in &items {
                    let (header, summary) = header_lines(item);
                    println!("{header}\n      {summary}");
                }
            }
        }
        QueueCommand::Show { target, json: as_json } => {
            with_request(&mut c, target, filter, "Show which request?", async |_, item| {
                if as_json {
                    println!("{}", serde_json::to_string_pretty(item)?);
                } else {
                    print_item(item);
                }
                Ok(())
            }).await?;
        }
        QueueCommand::Approve { target, args } => {
            with_request(&mut c, target, filter, "Approve which request?", async |c, item| {
                approve_item(c, item, args.clone()).await
            }).await?;
        }
        QueueCommand::Reject { id, all } => {
            if id.is_none() && !all {
                bail!("pass a request id or --all");
            }
            let rejected = reject(&mut c, id, all, filter).await?;
            for id in rejected.as_array().into_iter().flatten() {
                println!("rejected #{id}");
            }
        }
        QueueCommand::Watch => {
            let items = c.call("queue_subscribe", json!({})).await.map_err(control)?;
            let items: Vec<Item> = serde_json::from_value(items)?;
            // Only show a history note once. A Safe sync updates the summary without adding a note.
            let mut shown = std::collections::HashMap::new();
            for item in items.iter().filter(|item| filter.matches(item)) {
                shown.insert(item.id, item.history.len());
                print_header(item);
            }
            loop {
                let line = c.next_line().await.map_err(control)?;
                match serde_json::from_str::<QueueEvent>(&line) {
                    Ok(QueueEvent::Added { item }) if filter.matches(&item) => {
                        shown.insert(item.id, item.history.len());
                        print_header(&item);
                    }
                    Ok(QueueEvent::Updated { item }) if filter.matches(&item) => {
                        let before = shown.insert(item.id, item.history.len()).unwrap_or_default();
                        let update = item.history.get(before..).and_then(|notes| notes.last()).unwrap_or(&item.summary);
                        println!("#{} updated: {update}", item.id)
                    }
                    Ok(QueueEvent::Removed { id, reason }) if shown.remove(&id).is_some() || filter.is_empty() => println!("#{id} {reason}"),
                    Ok(_) => {}
                    Err(err) => tracing::warn!(%err, "unexpected event"),
                }
            }
        }
    }
    Ok(())
}

async fn list(c: &mut Client, filter: QueueFilter) -> Result<Vec<Item>> {
    let mut items: Vec<Item> = serde_json::from_value(c.call("queue_list", json!({})).await.map_err(control)?)?;
    items.retain(|item| filter.matches(item));
    Ok(items)
}

fn empty_queue(filter: QueueFilter) -> &'static str {
    if filter.is_empty() { "queue is empty" } else { "no queued requests match the filters" }
}

async fn get(c: &mut Client, id: u64, filter: QueueFilter) -> Result<Item> {
    let item: Item = serde_json::from_value(c.call("queue_show", json!({ "id": id })).await.map_err(control)?)?;
    if !filter.matches(&item) {
        bail!("queued request #{id} doesn't match the filters");
    }
    Ok(item)
}

async fn with_request(
    c: &mut Client,
    target: Option<QueueTarget>,
    mut filter: QueueFilter,
    prompt: &str,
    mut action: impl AsyncFnMut(&mut Client, &Item) -> Result<()>,
) -> Result<()> {
    if let Some(QueueTarget::Id(id)) = target {
        let item = get(c, id, filter).await?;
        return action(c, &item).await;
    }
    if let Some(QueueTarget::Account(input)) = target {
        if filter.account.is_some() {
            bail!("give the account either positionally or with --account, not both");
        }
        filter.account = Some(crate::safe::cli::account(c, &input).await?);
    }
    let mut items = list(c, filter).await?;
    if items.is_empty() {
        bail!(empty_queue(filter));
    }
    while let Some(id) = pick(&items, prompt)? {
        let result = match get(c, id, filter).await {
            Ok(item) => action(c, &item).await,
            Err(err) => Err(err),
        };
        match result {
            Err(err) if err.downcast_ref::<ControlError>().is_some_and(|e| e.code == ControlError::NOT_QUEUED) => {
                // Never transfer a selection to another request, even at the same Safe nonce.
                eprintln!("#{id} is no longer queued. Refreshing the list.");
                items = list(c, filter).await?;
                if items.is_empty() {
                    eprintln!("{}", empty_queue(filter));
                    break;
                }
            }
            result => return result,
        }
    }
    Ok(())
}

async fn reject(c: &mut Client, id: Option<u64>, all: bool, filter: QueueFilter) -> Result<Value> {
    // Older daemons ignore unknown parameters on queue_reject, including filters on --all.
    let method = if filter.is_empty() { "queue_reject" } else { "queue_reject_filtered" };
    c.call(method, json!({ "id": id, "all": all, "filter": filter })).await.map_err(control)
}

/// Lets the user pick a request; `None` if they pressed Esc or q.
fn pick(items: &[Item], prompt: &str) -> Result<Option<u64>> {
    if !std::io::stdin().is_terminal() {
        bail!("pass a request id when stdin isn't a terminal");
    }
    // dialoguer puts two columns of marker before each item.
    let labels: Vec<String> = items.iter()
        .map(|i| {
            let status = if i.waiting_for().is_some() { "read only · " } else { "" };
            fit(&format!("#{} {status}{} {} — {}", i.id, chain_label(i), origin_label(&i.origin), i.summary), 2)
        })
        .collect();
    let pick = dialoguer::Select::new().with_prompt(prompt).items(&labels).default(0).interact_opt()?;
    Ok(pick.map(|i| items[i].id))
}

/// Pick a request, see it in full, then approve, reject or go back, until the queue is empty or
/// the user quits.
async fn browse(c: &mut Client, mut items: Vec<Item>, filter: QueueFilter) -> Result<()> {
    loop {
        let Some(id) = pick(&items, "Open which request? (esc to quit)")? else { return Ok(()) };
        let outcome = async {
            let overrides = FeeOverrides::default();
            let item = get(c, id, filter).await?;
            if item.waiting_for().is_some() {
                print_item(&item);
                return Ok(());
            }
            let preview = show(c, &item, &overrides, None).await?;
            println!();
            let action = dialoguer::Select::new()
                .with_prompt(format!("#{id}"))
                .items(["approve", "reject", "back"])
                .default(0)
                .interact_opt()?;
            match action {
                Some(0) if preview.get("safe").is_some() => {
                    crate::safe::cli::submit(c, &item, &preview, &overrides, &ApproveArgs::default()).await
                }
                Some(0) => submit(c, &item, &preview, &overrides, false).await,
                Some(1) => {
                    reject(c, Some(id), false, filter).await?;
                    println!("rejected #{id}");
                    Ok(())
                }
                _ => Ok(()),
            }
        }
        .await;
        if let Err(err) = outcome {
            eprintln!("error: {err:#}");
        }
        items = list(c, filter).await?;
        if items.is_empty() {
            return Ok(());
        }
        println!();
    }
}

pub async fn approve(c: &mut Client, id: u64, args: ApproveArgs) -> Result<()> {
    let item = get(c, id, QueueFilter::default()).await?;
    approve_item(c, &item, args).await
}

async fn approve_item(c: &mut Client, item: &Item, mut args: ApproveArgs) -> Result<()> {
    let id = item.id;
    let overrides = FeeOverrides {
        max_fee: args.max_fee,
        priority_fee: args.priority_fee,
        gas_price: args.gas_price,
        gas_limit: args.gas_limit,
        blob_fee: args.blob_fee,
    };
    // Resolve once so the preview checks the exact account that will pay for execution.
    let executor = match args.execute.as_deref() {
        None | Some("auto" | "relay") => None,
        Some(input) => {
            let address = crate::safe::cli::account(c, input).await?;
            args.execute = Some(address.to_string());
            Some(address)
        }
    };
    let preview = show(c, item, &overrides, executor).await?;
    check_simulation(item, &preview, args.force)?;
    if preview.get("safe").is_some() {
        return crate::safe::cli::submit(c, item, &preview, &overrides, &args).await;
    }
    if !args.yes {
        if !std::io::stdin().is_terminal() {
            bail!("pass -y to approve without a terminal");
        }
        let ok = dialoguer::Confirm::new().with_prompt(format!("Approve #{id}?")).default(false).interact()?;
        if !ok {
            println!("not approved; #{id} is still queued");
            return Ok(());
        }
    }
    submit(c, item, &preview, &overrides, args.force).await
}

/// Prints a request as it would be approved: a transaction in its final form, with edits
/// applied and any warnings. Returns the dry-run preview.
async fn show(c: &mut Client, item: &Item, overrides: &FeeOverrides, executor: Option<alloy::primitives::Address>) -> Result<Value> {
    let preview = c
        .call("queue_approve", json!({ "id": item.id, "overrides": overrides, "dryRun": true, "execute": executor }))
        .await
        .map_err(control)?;
    if preview.get("details").is_none() {
        print_item(item);
        return Ok(preview);
    }
    let mut shown = item.clone();
    shown.details = serde_json::from_value(preview["details"].clone())?;
    print_item(&shown);
    let changes: Vec<(String, String, String)> = serde_json::from_value(preview["changes"].clone())?;
    if !changes.is_empty() {
        println!("\n{}", style("edits:").bold());
        for (field, before, after) in changes {
            println!("  {}: {before} → {after}", style(field).dim());
        }
    }
    for warning in preview["warnings"].as_array().into_iter().flatten() {
        println!("{}", style(format!("⚠ {}", warning.as_str().unwrap_or_default())).yellow());
    }
    Ok(preview)
}

async fn submit(c: &mut Client, item: &Item, preview: &Value, overrides: &FeeOverrides, force: bool) -> Result<()> {
    let id = item.id;
    check_simulation(item, preview, force)?;
    let prompt = || {
        let account = item.account.map(|a| a.to_string()).unwrap_or_default();
        password(&format!("Password for {account}"))
    };
    let mut params = json!({ "id": id, "overrides": overrides, "force": force });
    if preview["needsPassword"].as_bool().unwrap_or(false) {
        params["password"] = json!(prompt()?);
    }
    if preview["ledger"].as_bool().unwrap_or(false) {
        eprintln!("confirm on your Ledger…");
    }
    let result = match c.call("queue_approve", params.clone()).await {
        Err(e) if e.code == ControlError::LOCKED && params["password"].is_null() => {
            params["password"] = json!(prompt()?);
            c.call("queue_approve", params).await
        }
        result => result,
    }.map_err(control)?;
    let field = |key: &str| style(result[key].as_str().unwrap_or_default().to_owned()).cyan();
    match () {
        _ if result.get("bundle").is_some() => {
            println!("submitted batch {}", field("bundle"));
            for hash in result["hashes"].as_array().into_iter().flatten() {
                println!("sent {}", style(hash.as_str().unwrap_or_default()).cyan());
            }
        }
        _ if result.get("hash").is_some() => println!("sent {}", field("hash")),
        _ if result.get("signature").is_some() => println!("signed {}", field("signature")),
        _ if result.get("raw").is_some() => println!("signed {}", field("raw")),
        _ => println!("approved #{id}"),
    }
    Ok(())
}

/// A transaction that failed to simulate is only signed with `--force`.
pub fn check_simulation(item: &Item, preview: &Value, force: bool) -> Result<()> {
    if preview["simulationFailed"].as_bool().unwrap_or(false) && !force {
        bail!("#{} failed to simulate; run `rahakott queue approve {} --force` to sign it anyway", item.id, item.id);
    }
    Ok(())
}

fn age(item: &Item) -> String {
    let secs = now_secs().saturating_sub(item.created_at);
    match secs {
        0..60 => format!("{secs}s ago"),
        60..3600 => format!("{}m ago", secs / 60),
        _ => format!("{}h ago", secs / 3600),
    }
}

fn chain_label(item: &Item) -> String {
    if item.chain.is_empty() { format!("chain {}", item.chain_id) } else { item.chain.clone() }
}

fn print_header(item: &Item) {
    let (header, summary) = header_lines(item);
    println!("{}", fit(&header, 0));
    println!("      {}", fit(&summary, 6));
}

fn header_lines(item: &Item) -> (String, String) {
    let kind = serde_json::to_value(item.kind).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default();
    let account = match (&item.account_name, item.account) {
        (Some(name), _) => style(name.clone()).cyan().to_string(),
        (None, Some(account)) => highlight(&account.to_string()),
        (None, None) => "-".into(),
    };
    let header = format!(
        "{} {} {}  {}  {}  {}  {}",
        style(format!("#{:<4}", item.id)).bold(),
        style(format!("{kind:<12}")).magenta(),
        style(origin_label(&item.origin)).bold(),
        style(&item.method).dim(),
        account,
        style(chain_label(item)).dim(),
        style(age(item)).dim(),
    );
    (header, highlight(&item.summary))
}

/// Cuts a line to the terminal width, less `indent` columns already used. Left alone when
/// stdout isn't a terminal.
fn fit(line: &str, indent: usize) -> String {
    match console::Term::stdout().size_checked() {
        Some((_, cols)) => console::truncate_str(line, (cols as usize).saturating_sub(indent), "…").into_owned(),
        None => line.to_owned(),
    }
}

/// Label-value rows, labels aligned, warnings (`⚠` labels) in yellow.
pub fn print_details(details: &[(String, String)], indent: &str) {
    let width = details.iter().map(|(k, _)| k.chars().count()).max().unwrap_or(0);
    for (label, value) in details {
        let warning = label.starts_with('⚠');
        let paint = |s: &str| if warning { style(s).yellow().to_string() } else { highlight(s) };
        let padded = format!("{label:<width$}");
        let label = if warning { style(padded).yellow().bold() } else { style(padded).dim() };
        let mut lines = value.lines();
        println!("{indent}{label}  {}", paint(lines.next().unwrap_or_default()));
        for line in lines {
            println!("{indent}{:<width$}  {}", "", paint(line));
        }
    }
}

fn print_item(item: &Item) {
    print_header(item);
    if !item.details.is_empty() {
        println!();
    }
    print_details(&item.details, "  ");
    if !item.history.is_empty() {
        println!("\n{}", style("history:").bold());
        for entry in &item.history {
            println!("  {entry}");
        }
    }
}

/// Colours a value: strings, hex, numbers, function and struct names, and `name =` arguments.
pub fn highlight(s: &str) -> String {
    if !console::colors_enabled() {
        return s.to_owned();
    }
    let chars: Vec<char> = s.chars().collect();
    let take = |from: usize, keep: &dyn Fn(char) -> bool| {
        let mut end = from;
        while end < chars.len() && keep(chars[end]) {
            end += 1;
        }
        end
    };
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let (end, painted) = if c == '"' {
            let mut end = i + 1;
            while end < chars.len() && chars[end] != '"' {
                end += if chars[end] == '\\' { 2 } else { 1 };
            }
            let end = (end + 1).min(chars.len());
            (end, style(chars[i..end].iter().collect::<String>()).green())
        } else if c == '0' && chars.get(i + 1) == Some(&'x') {
            let end = take(i + 2, &|c| c.is_ascii_hexdigit());
            (end, style(chars[i..end].iter().collect::<String>()).cyan())
        } else if c.is_ascii_digit() {
            let end = take(i, &|c| c.is_ascii_alphanumeric() || c == '.');
            (end, style(chars[i..end].iter().collect::<String>()).yellow())
        } else if c.is_alphabetic() || c == '_' {
            let end = take(i, &|c| c.is_alphanumeric() || c == '_');
            let word = chars[i..end].iter().collect::<String>();
            let rest: String = chars[end..chars.len().min(end + 3)].iter().collect();
            let word = match () {
                _ if rest.starts_with('(') => style(word).bold(),
                _ if rest == " = " => style(word).blue(),
                _ => style(word),
            };
            (end, word)
        } else {
            (i + 1, style(c.to_string()))
        };
        out.push_str(&painted.to_string());
        i = end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_account_is_independent_of_the_executor_and_request_id() {
        use crate::{Cli, Command};
        use clap::Parser;

        let parse = |args: &[&str]| Cli::try_parse_from(["rahakott", "queue"].into_iter().chain(args.iter().copied())).unwrap().command.unwrap();
        let Command::Queue {
            command: Some(QueueCommand::Approve { target: Some(QueueTarget::Account(safe)), args }),
            ..
        } = parse(&["approve", "--execute", "gas-payer", "safe:treasury"]) else { panic!() };
        assert_eq!(safe, "safe:treasury");
        assert_eq!(args.execute.as_deref(), Some("gas-payer"));

        let Command::Queue {
            command: Some(QueueCommand::Approve { target: Some(QueueTarget::Id(42)), .. }),
            account, chain,
        } = parse(&["--chain", "10", "approve", "42", "--account", "safe:funds"]) else { panic!() };
        assert_eq!(account.as_deref(), Some("safe:funds"));
        assert_eq!(chain.as_deref(), Some("10"));
        assert!(matches!(parse(&["show", "safe:funds"]), Command::Queue {
            command: Some(QueueCommand::Show { target: Some(QueueTarget::Account(_)), .. }), ..
        }));
    }

    #[tokio::test]
    async fn queue_filters_scope_picking_explicit_ids_and_bulk_rejection() {
        use crate::{
            config::Config,
            daemon::Daemon,
            queue::{Kind, NewItem, Payload},
            safe::account::SafeAccount,
        };
        use alloy::primitives::Address;

        let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/test-queue-filter");
        let config = Config {
            offline: true,
            foundry_keystores: vec![],
            frame_signers: Some(home.join("frame")),
            ..Default::default()
        };
        let d = Daemon::new(config, Paths::new(Some(home)).unwrap()).unwrap();
        let safe = Address::repeat_byte(1);
        let owner = Address::repeat_byte(2);
        d.state.lock().unwrap().safes.insert(safe, SafeAccount {
            name: Some("funds".into()), owners: vec![owner], threshold: 1,
            version: "1.4.1".into(), config: None, chains: Default::default(),
        });
        let push = |account, chain_id| d.queue.push(NewItem {
            kind: Kind::Extension,
            origin: "test".into(),
            method: "connect".into(),
            account,
            chain_id,
            summary: String::new(),
            details: vec![],
            data: Value::Null,
            payload: Payload::Extension { id: "test".into() },
            dedupe: None,
        }, d.chain_label(chain_id), None).id;
        let eth = push(Some(safe), 1);
        let op = push(Some(safe), 10);
        let other = push(Some(owner), 10);
        let unscoped = push(None, 10);

        let mut c = Client::for_test(d.clone());
        let filter = queue_filter(&mut c, Some("safe:funds"), Some("optimism")).await.unwrap();
        let items = list(&mut c, filter).await.unwrap();
        assert_eq!(items.iter().map(|i| i.id).collect::<Vec<_>>(), [op]);
        assert!(get(&mut c, other, filter).await.is_err());
        assert!(get(&mut c, eth, filter).await.is_err());
        assert!(reject(&mut c, Some(other), false, filter).await.is_err());
        assert!(reject(&mut c, Some(eth), false, filter).await.is_err());
        assert_eq!(reject(&mut c, None, true, filter).await.unwrap(), json!([op]));
        assert_eq!(d.queue.ids(QueueFilter::default()), [eth, other, unscoped]);

        let chain = queue_filter(&mut c, None, Some("10")).await.unwrap();
        let err = with_request(&mut c, Some(QueueTarget::Account("safe:funds".into())), chain, "Pick", async |_, _| unreachable!()).await.unwrap_err();
        assert!(err.to_string().contains("no queued requests"));
        let err = with_request(&mut c, Some(QueueTarget::Id(op)), chain, "Pick", async |_, _| unreachable!()).await.unwrap_err();
        assert_eq!(err.downcast_ref::<ControlError>().unwrap().code, ControlError::NOT_QUEUED);
        let account = queue_filter(&mut c, Some("safe:funds"), None).await.unwrap();
        assert_eq!(reject(&mut c, None, true, account).await.unwrap(), json!([eth]));
        assert_eq!(d.queue.ids(QueueFilter::default()), [other, unscoped]);
    }

    #[test]
    fn connection_arguments() {
        use crate::{Cli, Command, rpc};
        use clap::Parser;

        for args in [vec!["connect"], vec!["connect", "local"], vec!["disconnect"], vec!["chain", "base"]] {
            let command = Cli::try_parse_from(std::iter::once("rahakott").chain(args)).unwrap().command.unwrap();
            let origin = match command {
                Command::Connect { origin } | Command::Disconnect { origin } => origin,
                Command::Chain { origin, chain } if chain == "base" => origin,
                _ => panic!("unexpected command"),
            };
            assert_eq!(origin_key(origin.as_deref()), rpc::parse_origin(None));
        }
        let command = Cli::try_parse_from(["rahakott", "chain", "app.example.org", "base"]).unwrap().command.unwrap();
        assert!(matches!(command, Command::Chain { origin: Some(o), chain } if o == "app.example.org" && chain == "base"));
        let address = alloy::primitives::Address::ZERO.to_string();
        assert!(Cli::try_parse_from(["rahakott", "connect", &address]).is_err());
        assert!(Cli::try_parse_from(["rahakott", "disconnect", &address]).is_ok());
        assert!(Cli::try_parse_from(["rahakott", "chain"]).is_err());
    }

    #[test]
    fn parses_fees() {
        assert_eq!(parse_fee("30gwei").unwrap(), U256::from(30_000_000_000u64));
        assert_eq!(parse_fee("0.5gwei").unwrap(), U256::from(500_000_000u64));
        assert_eq!(parse_fee("2").unwrap(), U256::from(2_000_000_000u64));
        assert_eq!(parse_fee("100wei").unwrap(), U256::from(100));
        assert!(parse_fee("abc").is_err());
    }

    #[test]
    fn names_what_a_screen_waits_on() {
        let running = |names: &[&str]| in_flight(&names.iter().map(|n| n.to_string()).collect::<Vec<_>>());
        assert_eq!(running(&[]), "");
        assert_eq!(running(&["Gnosis", "CoW"]), "Gnosis, CoW");
        assert_eq!(running(&["Gnosis", "CoW", "Across"]), "Gnosis, CoW, Across");
        assert_eq!(running(&["Gnosis", "CoW", "Across", "Base", "Safe on Ethereum"]), "Gnosis, CoW, Across +2");
    }

    #[test]
    fn screen_lines() {
        console::set_colors_enabled(false);
        let report = |value: Value| -> Report { serde_json::from_value(value).unwrap() };
        let gnosis = json!({ "chainId": 100, "name": "Gnosis", "outcome": { "kind": "clean" }, "safe": { "kind": "clean" } });
        let address = "0x1111111111111111111111111111111111111111";

        let fresh = report(json!({ "address": address, "verdict": "fresh", "checked": 1, "chains": [gnosis] }));
        assert_eq!(screen_line(&fresh), format!("{address}  FRESH"));

        let used = report(json!({
            "address": address, "verdict": "used", "chains": [gnosis],
            "relayers": [
                { "relayer": "cow", "outcome": { "kind": "signed", "chainId": 100, "reference": "0x1234567890abcdef1234" } },
                { "relayer": "uniswapX", "outcome": { "kind": "signed", "chainId": 8453, "reference": "0x9e8c" } },
            ],
        }));
        assert_eq!(
            screen_line(&used),
            format!("{address}  USED          CoW order on Gnosis (0x12345678…), UniswapX order on chain 8453 (0x9e8c)")
        );

        let traced = report(json!({
            "address": address, "verdict": "traced", "unchecked": ["UniswapX"], "chains": [gnosis],
            "relayers": [
                { "relayer": "uniswapX", "outcome": { "kind": "unreachable", "error": "UniswapX API: HTTP 500" } },
                { "relayer": "across", "outcome": { "kind": "deposited", "chainId": 137, "reference": "0x2c24" } },
                { "relayer": "across", "outcome": { "kind": "received", "chainId": 100, "reference": "0xad39" } },
            ],
        }));
        assert_eq!(
            screen_line(&traced),
            format!(
                "{address}  TRACED        Across deposit from chain 137 (0x2c24), Across fill on Gnosis (0xad39); not fully checked: UniswapX"
            )
        );

        let inconclusive = report(json!({
            "address": address, "verdict": "inconclusive", "unchecked": ["CoW"], "chains": [gnosis],
            "relayers": [{ "relayer": "cow", "outcome": { "kind": "unreachable", "error": "CoW API: HTTP 503" } }],
        }));
        assert_eq!(screen_line(&inconclusive), format!("{address}  INCONCLUSIVE  CoW (CoW API: HTTP 503)"));
    }
}

#[derive(Subcommand)]
pub enum TokensCommand {
    /// List tracked tokens.
    List,
    /// Track a token; its name, symbol and decimals are read from the contract.
    Add { chain_id: u64, address: alloy::primitives::Address },
    /// Stop tracking a token.
    Remove { chain_id: u64, address: alloy::primitives::Address },
}

pub async fn tokens(paths: &Paths, cmd: TokensCommand) -> Result<()> {
    let mut c = client(paths).await?;
    match cmd {
        TokensCommand::List => {
            let tokens = c.call("tokens_list", json!({})).await.map_err(control)?;
            let tokens = tokens.as_array().cloned().unwrap_or_default();
            if tokens.is_empty() {
                println!("no tracked tokens");
                return Ok(());
            }
            let mut table = table(&["Chain", "Symbol", "Name", "Decimals", "Address"]);
            let mut last_chain = None;
            for t in &tokens {
                let text = |key: &str| t[key].as_str().unwrap_or_default().to_owned();
                let chain_id = t["chainId"].as_u64();
                table.add_row([
                    chain_cell(text("chain"), last_chain.replace(chain_id) == Some(chain_id)),
                    Cell::new(text("symbol")).add_attribute(Attribute::Bold),
                    Cell::new(text("name")),
                    Cell::new(t["decimals"].to_string()).add_attribute(Attribute::Dim),
                    Cell::new(text("address")).fg(Color::Cyan),
                ]);
            }
            table.column_mut(3).expect("decimals column").set_cell_alignment(CellAlignment::Right);
            println!("{table}");
        }
        TokensCommand::Add { chain_id, address } => {
            let token = c.call("tokens_add", json!({ "chainId": chain_id, "address": address })).await.map_err(control)?;
            println!("tracking {} ({}) on chain {chain_id}", token["symbol"].as_str().unwrap_or_default(), address);
        }
        TokensCommand::Remove { chain_id, address } => {
            c.call("tokens_remove", json!({ "chainId": chain_id, "address": address })).await.map_err(control)?;
            println!("stopped tracking {address} on chain {chain_id}");
        }
    }
    Ok(())
}

pub async fn assets(paths: &Paths, account: Option<&str>, as_json: bool) -> Result<()> {
    let assets = client(paths).await?.call("assets", json!({ "account": account })).await.map_err(control)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&assets)?);
        return Ok(());
    }
    println!("{}", assets["account"].as_str().unwrap_or_default());
    // Each chain's native balance, then its tokens.
    let mut rows: Vec<(u64, [String; 4])> = vec![];
    for kind in ["nativeCurrency", "erc20"] {
        for a in assets[kind].as_array().into_iter().flatten().filter(|a| a["balance"] != "0x0") {
            let text = |key: &str| a[key].as_str().unwrap_or_default().to_owned();
            let token = if kind == "erc20" { text("address") } else { String::new() };
            rows.push((a["chainId"].as_u64().unwrap_or_default(), [text("chain"), text("displayBalance"), text("symbol"), token]));
        }
    }
    if rows.is_empty() {
        println!("no balances");
        return Ok(());
    }
    rows.sort_by_key(|(chain_id, _)| *chain_id);
    // Right-aligned balances line up on the decimal point once their fractions are padded alike.
    let frac = |balance: &str| balance.find('.').map_or(0, |dot| balance.len() - dot);
    let frac_w = rows.iter().map(|(_, [_, balance, ..])| frac(balance)).max().unwrap_or_default();
    let with_tokens = rows.iter().any(|(_, [.., token])| !token.is_empty());
    let mut table = table(&["Chain", "Balance", "Symbol", "Token"][..if with_tokens { 4 } else { 3 }]);
    let mut last_chain = None;
    for (chain_id, [chain, balance, symbol, token]) in rows {
        let balance = format!("{balance}{}", " ".repeat(frac_w - frac(&balance)));
        let row = [
            chain_cell(chain, last_chain.replace(chain_id) == Some(chain_id)),
            Cell::new(balance),
            Cell::new(symbol).add_attribute(Attribute::Bold),
            Cell::new(token).fg(Color::Cyan),
        ];
        table.add_row(row.into_iter().take(if with_tokens { 4 } else { 3 }));
    }
    table.column_mut(1).expect("balance column").set_cell_alignment(CellAlignment::Right);
    println!("{table}");
    Ok(())
}

/// Rounded, thin lines throughout; the presets separate the header with `═`.
const TABLE_STYLE: TableStyle = TableStyle::new()
    .top_border(LineStyle::new('╭', '─', '┬', '╮'))
    .header_lines(ContentLineStyle::new('│', '│', '│'))
    .header_separator(LineStyle::new('├', '─', '┼', '┤'))
    .content_lines(ContentLineStyle::new('│', '│', '│'))
    .bottom_border(LineStyle::new('╰', '─', '┴', '╯'));

fn table(header: &[&str]) -> Table {
    let mut table = Table::new();
    table.load_style(TABLE_STYLE);
    table.set_header(header.iter().map(|h| Cell::new(h).add_attribute(Attribute::Bold)));
    table
}

/// A chain's name, dimmed on the rows after its first so each chain's rows read as a group.
fn chain_cell(chain: String, repeated: bool) -> Cell {
    let cell = Cell::new(chain);
    if repeated { cell.add_attribute(Attribute::Dim) } else { cell }
}

/// Screens one account, or every keystore account one after another, and returns the exit code of
/// the worst verdict.
pub async fn screen(paths: &Paths, account: Option<&str>, all: bool, as_json: bool) -> Result<i32> {
    let mut c = client(paths).await?;
    let mut targets: Vec<Option<String>> = vec![];
    let mut skipped: Vec<String> = vec![];
    if all {
        let accounts = c.call("accounts", json!({ "names": false })).await.map_err(control)?;
        for a in accounts.as_array().into_iter().flatten() {
            match a["address"].as_str() {
                Some(address) if !targets.iter().flatten().any(|t| t == address) => targets.push(Some(address.into())),
                Some(_) => {}
                None => skipped.push(a["unit"].as_str().unwrap_or_default().into()),
            }
        }
    } else {
        targets.push(account.map(str::to_owned));
    }

    let mut reports: Vec<Report> = vec![];
    let mut warned = false;
    // A progress bar while each screen runs, replaced by its line; never in output for programs.
    let show = !as_json && std::io::stdout().is_terminal();
    let count = targets.len();
    for (i, target) in targets.into_iter().enumerate() {
        let prefix = if all { format!("{}/{count} ", i + 1) } else { String::new() };
        let bar = show.then(|| screen_bar(prefix));
        let mut running: Vec<String> = vec![];
        let params = json!({ "account": target, "progress": show });
        let report = c
            .call_with_progress("screen", params, |event| {
                let (Some(bar), Ok(event)) = (&bar, serde_json::from_value::<Progress>(event)) else { return };
                match event {
                    Progress::Planned { tasks } => {
                        if bar.is_hidden() {
                            bar.set_draw_target(indicatif::ProgressDrawTarget::stdout());
                            bar.enable_steady_tick(std::time::Duration::from_millis(100));
                        }
                        bar.inc_length(tasks as u64);
                    }
                    Progress::Started { task } => running.push(task),
                    Progress::Finished { task } => {
                        running.retain(|t| *t != task);
                        bar.inc(1);
                    }
                }
                bar.set_message(in_flight(&running));
            })
            .await
            .map_err(control)?;
        if let Some(bar) = bar {
            bar.finish_and_clear();
        }
        let report: Report = serde_json::from_value(report)?;
        if all && !warned && report.chains.iter().any(|r| r.public_rpc) {
            eprintln!(
                "{}",
                style("screening every account through the same public RPCs lets their operators link the addresses to your IP").yellow()
            );
            warned = true;
        }
        if !as_json {
            println!("{}", screen_line(&report));
        }
        reports.push(report);
    }

    if as_json {
        let out = if all { json!({ "reports": reports, "skipped": skipped }) } else { json!(reports[0]) };
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        for unit in &skipped {
            println!("skipped {unit}: address unknown until first unlock");
        }
    }

    let worst = reports.iter().map(|r| &r.verdict).max_by_key(|v| v.severity());
    let code = worst.map_or(0, Verdict::exit_code);
    let inconclusive = Verdict::Inconclusive { unchecked: vec![] };
    if !skipped.is_empty() && worst.is_none_or(|v| v.severity() < inconclusive.severity()) {
        return Ok(inconclusive.exit_code());
    }
    Ok(code)
}

fn screen_bar(prefix: String) -> indicatif::ProgressBar {
    let style = indicatif::ProgressStyle::with_template("{prefix}{spinner} [{bar:24}] {pos}/{len} {wide_msg}")
        .expect("valid template")
        .progress_chars("=> ");
    // Hidden until the daemon says how many tasks there are; a bar with none draws full.
    indicatif::ProgressBar::with_draw_target(Some(0), indicatif::ProgressDrawTarget::hidden())
        .with_style(style)
        .with_prefix(prefix)
        // Cleared even when an error ends the screen early.
        .with_finish(indicatif::ProgressFinish::AndClear)
}

/// The chains and services a screen is still waiting on, the first few by name.
fn in_flight(running: &[String]) -> String {
    const SHOWN: usize = 3;
    let names = running.iter().take(SHOWN).map(String::as_str).collect::<Vec<_>>().join(", ");
    match running.len().checked_sub(SHOWN) {
        Some(more) if more > 0 => format!("{names} +{more}"),
        _ => names,
    }
}

fn screen_line(report: &Report) -> String {
    let address = report.address.to_checksum(None);
    // `Chain (detail, detail)` for every chain with something to say.
    let named = |f: &dyn Fn(&ChainResult) -> Vec<String>| -> String {
        let chains: Vec<String> = report
            .chains
            .iter()
            .filter_map(|r| {
                let parts = f(r);
                (!parts.is_empty()).then(|| format!("{} ({})", r.name, parts.join(", ")))
            })
            .collect();
        chains.join(", ")
    };
    let chain_name =
        |id: u64| report.chains.iter().find(|c| c.chain_id == id).map_or(format!("chain {id}"), |c| c.name.clone());
    // The chains' details, then `Relayer what` for every relayer with something to say.
    let relayed = |chains: String, f: &dyn Fn(&RelayerResult) -> Option<String>| -> String {
        let relayers = report.relayers.iter().filter_map(f);
        std::iter::once(chains).filter(|s| !s.is_empty()).chain(relayers).collect::<Vec<_>>().join(", ")
    };
    let short = |reference: &str| match reference.get(..10) {
        Some(head) if reference.len() > 12 => format!("{head}…"),
        _ => reference.to_owned(),
    };
    let (paint, label, detail) = match &report.verdict {
        Verdict::Fresh { .. } => return format!("{address}  {}", style("FRESH").green()),
        Verdict::Used => {
            let detail = named(&|r| {
                let mut parts = vec![];
                match &r.outcome {
                    Outcome::Signed { nonce, delegate } => {
                        parts.extend(nonce.map(|n| format!("nonce {n}")));
                        parts.extend(delegate.map(|d| format!("delegated to {}", d.to_checksum(None))));
                    }
                    Outcome::Permit { tokens } => parts.push(format!("permit on {}", tokens.join(", "))),
                    _ => {}
                }
                if let Some(SafeOutcome::Signed { safe, signature }) = &r.safe {
                    let what = match signature {
                        SafeSignature::Confirmation => "Safe confirmation",
                        SafeSignature::Proposal => "Safe proposal",
                        SafeSignature::Message => "Safe message",
                        SafeSignature::Delegate => "Safe delegate",
                    };
                    parts.push(match safe {
                        Some(safe) => format!("{what} for {}", safe.to_checksum(None)),
                        None => what.into(),
                    });
                }
                parts
            });
            let detail = relayed(detail, &|r| match &r.outcome {
                RelayerOutcome::Signed { chain_id, reference } => {
                    Some(format!("{} order on {} ({})", r.relayer, chain_name(*chain_id), short(reference)))
                }
                _ => None,
            });
            (Style::new().red(), "USED", detail)
        }
        Verdict::Traced { unchecked } => {
            let mut detail = named(&|r| {
                let mut parts = vec![];
                if let Outcome::Received { balance, symbol } = &r.outcome {
                    parts.push(format!("{} {symbol}", assets::display(*balance, 18)));
                }
                match &r.safe {
                    Some(SafeOutcome::Owner { safes, .. }) if safes.len() == 1 => {
                        parts.push(format!("owns Safe {}", safes[0].to_checksum(None)))
                    }
                    Some(SafeOutcome::Owner { safes, .. }) => parts.push(format!("owns {} Safes", safes.len())),
                    _ => {}
                }
                parts
            });
            detail = relayed(detail, &|r| match &r.outcome {
                RelayerOutcome::Deposited { chain_id, reference } => {
                    Some(format!("{} deposit from {} ({})", r.relayer, chain_name(*chain_id), short(reference)))
                }
                RelayerOutcome::Received { chain_id, reference } => {
                    Some(format!("{} fill on {} ({})", r.relayer, chain_name(*chain_id), short(reference)))
                }
                _ => None,
            });
            if !unchecked.is_empty() {
                detail.push_str(&format!("; not fully checked: {}", unchecked.join(", ")));
            }
            (Style::new().yellow(), "TRACED", detail)
        }
        Verdict::Inconclusive { unchecked } if unchecked.is_empty() => {
            (Style::new().yellow(), "INCONCLUSIVE", "no chains configured".into())
        }
        Verdict::Inconclusive { .. } => {
            let detail = named(&|r| {
                let mut parts = vec![];
                if let Outcome::Unreachable { error } = &r.outcome {
                    parts.push(error.clone());
                }
                if let Some(SafeOutcome::Unreachable { error }) = &r.safe {
                    parts.push(error.clone());
                }
                parts
            });
            let detail = relayed(detail, &|r| match &r.outcome {
                RelayerOutcome::Unreachable { error } => Some(format!("{} ({error})", r.relayer)),
                _ => None,
            });
            (Style::new().yellow(), "INCONCLUSIVE", detail)
        }
        Verdict::Contract => {
            let chains: Vec<&str> =
                report.chains.iter().filter(|r| r.outcome == Outcome::Contract).map(|r| r.name.as_str()).collect();
            (Style::new().cyan(), "NOT AN EOA", format!("contract code on {}", chains.join(", ")))
        }
    };
    // Pad before styling: the escape codes would otherwise count towards the width.
    let label = paint.apply_to(format!("{label:<12}"));
    format!("{address}  {label}  {detail}")
}

pub async fn resolve(paths: &Paths, input: &str, chain: Option<u64>) -> Result<()> {
    let res = client(paths).await?.call("resolve", json!({ "input": input, "chainId": chain })).await.map_err(control)?;
    let address = res["address"].as_str().unwrap_or_default();
    match res["name"].as_str() {
        Some(name) => println!("{address}  {name}"),
        None => println!("{address}  (no primary name on chain {})", res["chainId"]),
    }
    Ok(())
}

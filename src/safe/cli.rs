//! `rahakott safe`: creating, importing and deploying Safes.

use std::io::IsTerminal;

use alloy::primitives::{Address, U256};
use anyhow::{Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use console::style;
use serde_json::{Value, json};

use super::{
    contracts::Version,
    deploy::{Deployer, SafeConfig, new_salt_nonce},
};
use crate::{
    cli::{self, ApproveArgs},
    config::Paths,
    control::Client,
    daemon::ControlError,
    queue::Item,
    tx::FeeOverrides,
};

#[derive(Subcommand)]
pub enum SafeCommand {
    /// Create a Safe: its owners, threshold, chains, and when it's deployed. Asks for whatever
    /// the flags leave out.
    Create(CreateArgs),
    /// Add a deployed Safe, by address or ENS name, looking for it on every chain Safe serves.
    Add {
        address: String,
        #[arg(long)]
        name: Option<String>,
        /// Only look on this chain, by ID or name. Repeat for each.
        #[arg(long = "chain")]
        chains: Vec<String>,
    },
    /// List the Safes rahakott knows.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show a Safe's owners and where it's deployed: its address, name or `safe:<name>`.
    Show {
        target: String,
        #[arg(long)]
        json: bool,
    },
    /// Deploy a created Safe on one of its chains, at the address it has everywhere.
    Deploy {
        target: String,
        /// The chain, by ID or name.
        #[arg(long)]
        chain: String,
        /// The account that pays for it (with CreateX, the only one that can deploy it).
        #[arg(long)]
        from: Option<String>,
        /// Have Safe's relay pay, where Safe sponsors creating Safes.
        #[arg(long, conflicts_with = "from")]
        relay: bool,
        /// Don't ask for confirmation.
        #[arg(short, long)]
        yes: bool,
    },
    /// Send a transaction from a Safe, signed by its keystore owners like a dapp's.
    Send {
        target: String,
        /// The chain, by ID or name.
        #[arg(long)]
        chain: String,
        /// The recipient: an address or ENS name.
        #[arg(long)]
        to: String,
        /// Native currency to send, e.g. `0.1` or `100gwei` (a bare number is in ether).
        #[arg(long, value_parser = parse_value)]
        value: Option<U256>,
        /// Calldata.
        #[arg(long)]
        data: Option<alloy::primitives::Bytes>,
        /// Replace the queued transaction with this nonce instead of taking the next.
        #[arg(long)]
        nonce: Option<U256>,
        #[command(flatten)]
        approve: SafeApproveArgs,
    },
    /// Reject a queued transaction: replace its nonce with an empty one, which Safe{Wallet} shows
    /// as an on-chain rejection.
    Reject {
        target: String,
        #[arg(long)]
        chain: String,
        /// The nonce of the transaction to reject.
        #[arg(long)]
        nonce: U256,
        #[command(flatten)]
        approve: SafeApproveArgs,
    },
    /// List the transactions waiting in a Safe's queue, from the Transaction Service and those
    /// rahakott holds: what they do, who signed and who's still needed. Unlike `rahakott queue`,
    /// it includes those no keystore owner here can sign.
    Queue {
        target: String,
        /// Only this chain, by ID or name. Repeat for each; by default every chain of the Safe.
        #[arg(long = "chain")]
        chains: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Forget a Safe. Nothing changes on-chain; add it again with `rahakott safe add`.
    Remove { target: String },
    /// Manage proposers: accounts that propose transactions to a Safe without being owners.
    Proposer {
        #[command(subcommand)]
        command: ProposerCommand,
    },
}

#[derive(Subcommand)]
pub enum ProposerCommand {
    /// Let an account propose transactions to a Safe. A keystore owner signs; the Safe must be
    /// deployed on the chains.
    Add {
        safe: String,
        /// The proposer: an address, ENS name or keystore account.
        proposer: String,
        /// A chain, by ID or name. Repeat for each; by default every chain the Safe is deployed on.
        #[arg(long = "chain")]
        chains: Vec<String>,
        /// The owner who signs (by default a keystore owner that needs no password).
        #[arg(long)]
        by: Option<String>,
        #[arg(long, default_value = "rahakott")]
        label: String,
        /// When it stops being a proposer: a date (`2027-06-30`), or from now (`30d`, `12h`).
        #[arg(long, value_parser = parse_expiry)]
        expires: Option<String>,
        /// Make it a proposer for every Safe of the signing owner, not just this one.
        #[arg(long)]
        all_safes: bool,
    },
    /// Remove a proposer, signed by the owner who added it or by the proposer itself.
    Remove {
        safe: String,
        proposer: String,
        #[arg(long = "chain")]
        chains: Vec<String>,
        /// Who signs: the owner who added it, or the proposer.
        #[arg(long)]
        by: Option<String>,
    },
    /// List a Safe's proposers.
    List {
        safe: String,
        #[arg(long = "chain")]
        chains: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Propose a transaction to a Safe as a proposer; its owners sign and execute it.
    Send {
        safe: String,
        /// The proposer, a keystore account.
        #[arg(long)]
        from: String,
        #[arg(long)]
        chain: String,
        /// The recipient: an address or ENS name.
        #[arg(long)]
        to: String,
        /// Native currency to send, e.g. `0.1` or `100gwei` (a bare number is in ether).
        #[arg(long, value_parser = parse_value)]
        value: Option<U256>,
        #[arg(long)]
        data: Option<alloy::primitives::Bytes>,
        /// Replace the queued transaction with this nonce instead of taking the next.
        #[arg(long)]
        nonce: Option<U256>,
        /// Don't ask for confirmation.
        #[arg(short, long)]
        yes: bool,
        /// Propose even though the transaction failed to simulate.
        #[arg(long)]
        force: bool,
    },
}

/// `2027-06-30`, a full RFC 3339 time, or a span from now (`30d`, `12h`), as the RFC 3339 time
/// the Transaction Service takes.
fn parse_expiry(s: &str) -> Result<String, String> {
    let s = s.trim();
    if s.contains('T') {
        return Ok(s.to_owned());
    }
    if let Some((amount, unit)) = s.split_at_checked(s.len().saturating_sub(1))
        && let Ok(amount) = amount.parse::<u64>()
    {
        let seconds = match unit {
            "d" => amount * 86_400,
            "h" => amount * 3_600,
            _ => return Err(format!("`{s}`: use a date like 2027-06-30, or a span like 30d or 12h")),
        };
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        return Ok(rfc3339(now + seconds));
    }
    match s.split('-').map(|p| p.parse::<u32>()).collect::<Result<Vec<_>, _>>().as_deref() {
        Ok([y, m, d]) if (1..=12).contains(m) && (1..=31).contains(d) => Ok(format!("{y:04}-{m:02}-{d:02}T00:00:00Z")),
        _ => Err(format!("`{s}`: use a date like 2027-06-30, or a span like 30d or 12h")),
    }
}

/// Seconds since the epoch as an RFC 3339 UTC time (Howard Hinnant's `civil_from_days`).
pub fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rest = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rest / 3_600, rest % 3_600 / 60, rest % 60)
}

/// How `safe send` and `safe reject` approve what they queue.
#[derive(Args)]
pub struct SafeApproveArgs {
    /// Sign with this owner. Repeat for each; by default every keystore owner still needed signs.
    #[arg(long = "sign-with")]
    sign_with: Vec<String>,
    /// Execute once enough owners have signed, from this account or with `relay`.
    #[arg(long, num_args = 0..=1, default_missing_value = "auto", conflicts_with = "no_execute")]
    execute: Option<String>,
    /// Only sign, even if that's enough to execute.
    #[arg(long)]
    no_execute: bool,
    /// Don't ask for confirmation.
    #[arg(short, long)]
    yes: bool,
    /// Sign even though the transaction failed to simulate.
    #[arg(long)]
    force: bool,
}

impl SafeApproveArgs {
    fn into_args(self) -> ApproveArgs {
        let mut args = ApproveArgs::new(self.yes);
        args.sign_with = self.sign_with;
        args.execute = self.execute;
        args.no_execute = self.no_execute;
        args.force = self.force;
        args
    }
}

/// `0.1`, `0.1ether`, `100gwei`: an amount of native currency in wei; a bare number is in ether.
fn parse_value(s: &str) -> Result<U256, String> {
    let s = s.trim();
    let split = s.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(s.len());
    let (amount, unit) = s.split_at(split);
    let unit = if unit.is_empty() { "ether" } else { unit };
    alloy::primitives::utils::parse_units(amount.trim(), unit).map(|u| u.get_absolute()).map_err(|e| format!("invalid amount `{s}`: {e}"))
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DeployerKind {
    /// Safe's SafeProxyFactory: anyone can deploy the Safe, and only with its setup.
    Factory,
    /// CreateX: only the deploying account (--from) can deploy it, on any chain.
    Createx,
}

#[derive(Args)]
pub struct CreateArgs {
    /// An owner: an address or ENS name. Repeat for each.
    #[arg(long = "owner")]
    owners: Vec<String>,
    /// How many owners must sign a transaction.
    #[arg(long)]
    threshold: Option<u64>,
    /// A chain to create it on, by ID or name. Repeat for each; the address is the same on all.
    #[arg(long = "chain")]
    chains: Vec<String>,
    #[arg(long, value_enum)]
    deployer: Option<DeployerKind>,
    /// The account that pays for deploying it now, and with CreateX the only one that can deploy
    /// it on any chain.
    #[arg(long)]
    from: Option<String>,
    /// Deploy it now through Safe's relay, on chains where Safe sponsors creating Safes.
    #[arg(long)]
    relay: bool,
    /// Don't deploy it yet: it's deployed with its first transaction, or by `rahakott safe deploy`.
    #[arg(long, conflicts_with = "relay")]
    later: bool,
    /// A name to refer to it by, e.g. `treasury` (then `safe:treasury`).
    #[arg(long)]
    name: Option<String>,
    #[arg(long, value_enum, default_value_t)]
    version: Version,
    /// The salt nonce; by default the current time, so every Safe gets a new address.
    #[arg(long)]
    salt_nonce: Option<U256>,
    /// Don't ask for confirmation.
    #[arg(short, long)]
    yes: bool,
}

pub async fn run(paths: &Paths, cmd: SafeCommand) -> Result<()> {
    let mut c = cli::client(paths).await?;
    match cmd {
        SafeCommand::Create(args) => create(&mut c, args).await,
        SafeCommand::Add { address, name, chains } => {
            let added = call(&mut c, "safe_add", json!({ "address": address, "name": name, "chains": chains })).await?;
            let chains: Vec<&str> = added["chains"].as_array().into_iter().flatten().filter_map(|c| c["chain"].as_str()).collect();
            println!(
                "added {}  {} ({} of {} owners, Safe {}) on {}",
                addr(&added["address"]),
                added["label"].as_str().unwrap_or_default(),
                added["threshold"],
                added["owners"].as_array().map_or(0, Vec::len),
                added["version"].as_str().unwrap_or_default(),
                chains.join(", ")
            );
            for chain in added["differing"].as_array().into_iter().flatten() {
                println!("{}", style(format!("⚠ its owners or threshold differ on {}", chain.as_str().unwrap_or_default())).yellow());
            }
            for error in added["errors"].as_array().into_iter().flatten() {
                eprintln!("{}", style(format!("couldn't check {}", error.as_str().unwrap_or_default())).dim());
            }
            Ok(())
        }
        SafeCommand::List { json: as_json } => {
            let safes = call(&mut c, "safe_list", json!({})).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&safes)?);
                return Ok(());
            }
            let safes = safes.as_array().cloned().unwrap_or_default();
            if safes.is_empty() {
                println!("no Safes yet; create one with `rahakott safe create` or add one with `rahakott safe add`");
            }
            let chains = chain_names(&mut c).await?;
            for safe in safes {
                let marker = if safe["selected"].as_bool().unwrap_or(false) { "*" } else { " " };
                let mut deployed = vec![];
                let mut later = vec![];
                for (id, state) in safe["chains"].as_object().into_iter().flatten() {
                    let name = chains.iter().find(|(c, _)| c.to_string() == *id).map_or(format!("chain {id}"), |(_, n)| n.to_lowercase());
                    if state == "deployed" { deployed.push(name) } else { later.push(name) }
                }
                let mut where_ = deployed.join(", ");
                if !later.is_empty() {
                    where_.push_str(&format!("{}not deployed on {}", if where_.is_empty() { "" } else { "; " }, later.join(", ")));
                }
                println!(
                    "{marker} {}  {:<8}  {}  {where_}",
                    addr(&safe["address"]),
                    format!("{} of {}", safe["threshold"], safe["owners"].as_array().map_or(0, Vec::len)),
                    safe["label"].as_str().unwrap_or_default(),
                );
            }
            Ok(())
        }
        SafeCommand::Show { target, json: as_json } => {
            let shown = call(&mut c, "safe_show", json!({ "target": target })).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&shown)?);
            } else {
                print_safe(&shown);
            }
            Ok(())
        }
        SafeCommand::Deploy { target, chain, from, relay, yes } => {
            let from = match from {
                Some(from) => Some(account(&mut c, &from).await?),
                None => None,
            };
            deploy(&mut c, &target, &chain, from, relay, yes).await
        }
        SafeCommand::Send { target, chain, to, value, data, nonce, approve } => {
            let params = json!({ "target": target, "chain": chain, "to": to, "value": value.unwrap_or_default(), "data": data.unwrap_or_default(), "nonce": nonce });
            let queued = call(&mut c, "safe_send", params).await?;
            cli::approve(&mut c, queued["id"].as_u64().unwrap_or_default(), approve.into_args()).await
        }
        SafeCommand::Reject { target, chain, nonce, approve } => {
            let queued = call(&mut c, "safe_send", json!({ "target": target, "chain": chain, "nonce": nonce })).await?;
            cli::approve(&mut c, queued["id"].as_u64().unwrap_or_default(), approve.into_args()).await
        }
        SafeCommand::Proposer { command } => proposer(&mut c, command).await,
        SafeCommand::Queue { target, chains, json: as_json } => {
            let queue = call(&mut c, "safe_queue", json!({ "target": target, "chains": chains })).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&queue)?);
            } else {
                print_queue(&queue);
            }
            Ok(())
        }
        SafeCommand::Remove { target } => {
            let removed = call(&mut c, "safe_remove", json!({ "target": target })).await?;
            println!("removed {}  {}", addr(&removed["address"]), removed["label"].as_str().unwrap_or_default());
            if removed["deselected"].as_bool().unwrap_or(false) {
                println!("it was selected; select another account with `rahakott select`");
            }
            Ok(())
        }
    }
}

async fn proposer(c: &mut Client, command: ProposerCommand) -> Result<()> {
    match command {
        ProposerCommand::Add { safe, proposer, chains, by, label, expires, all_safes } => {
            let proposer = account(c, &proposer).await?;
            let by = match by {
                Some(by) => Some(account(c, &by).await?),
                None => None,
            };
            let params = json!({
                "target": safe, "proposer": proposer, "chains": chains, "by": by,
                "label": label, "expires": expires, "allSafes": all_safes,
            });
            let added = signed_call(c, "safe_proposer_add", params).await?;
            let chains: Vec<&str> = added["added"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            println!("{proposer} can propose to {} on {}, added by {}", added["label"].as_str().unwrap_or_default(), chains.join(", "), addr(&added["by"]));
            print_errors(&added);
        }
        ProposerCommand::Remove { safe, proposer, chains, by } => {
            let proposer = account(c, &proposer).await?;
            let by = match by {
                Some(by) => Some(account(c, &by).await?),
                None => None,
            };
            let params = json!({ "target": safe, "proposer": proposer, "chains": chains, "by": by });
            let removed = signed_call(c, "safe_proposer_remove", params).await?;
            let chains: Vec<&str> = removed["removed"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            println!("{proposer} no longer proposes to {} on {}", removed["label"].as_str().unwrap_or_default(), chains.join(", "));
            print_errors(&removed);
        }
        ProposerCommand::List { safe, chains, json: as_json } => {
            let listed = call(c, "safe_proposer_list", json!({ "target": safe, "chains": chains })).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&listed)?);
                return Ok(());
            }
            let proposers = listed["proposers"].as_array().cloned().unwrap_or_default();
            if proposers.is_empty() {
                println!("{} has no proposers", listed["label"].as_str().unwrap_or_default());
            }
            for p in proposers {
                let mut notes = vec![format!("added by {}", addr(&p["addedBy"]))];
                if p["allSafes"].as_bool().unwrap_or(false) {
                    notes.push("for all their Safes".into());
                }
                if let Some(expires) = p["expires"].as_str() {
                    notes.push(format!("until {expires}"));
                }
                if p["local"].as_bool().unwrap_or(false) {
                    notes.push("yours".into());
                }
                println!(
                    "{}  {:<9}  {}  ({})",
                    addr(&p["proposer"]),
                    p["chain"].as_str().unwrap_or_default(),
                    p["label"].as_str().unwrap_or_default(),
                    notes.join(", ")
                );
            }
            print_errors(&listed);
        }
        ProposerCommand::Send { safe, from, chain, to, value, data, nonce, yes, force } => {
            let from = account(c, &from).await?;
            if !local_accounts(c).await?.iter().any(|(a, _)| *a == from) {
                bail!("{from} isn't in any known keystore");
            }
            let params = json!({
                "target": safe, "chain": chain, "to": to, "value": value.unwrap_or_default(),
                "data": data.unwrap_or_default(), "nonce": nonce, "proposer": from,
            });
            let queued = call(c, "safe_send", params).await?;
            let mut args = ApproveArgs::new(yes);
            args.propose_as = Some(from.to_string());
            args.force = force;
            cli::approve(c, queued["id"].as_u64().unwrap_or_default(), args).await?;
        }
    }
    Ok(())
}

/// Calls a method that signs with a keystore account: a dry run says which and whether it needs
/// a password or a Ledger.
async fn signed_call(c: &mut Client, method: &str, mut params: Value) -> Result<Value> {
    params["dryRun"] = json!(true);
    let plan = call(c, method, params.clone()).await?;
    params["dryRun"] = json!(false);
    if plan["needsPassword"].as_bool().unwrap_or(false) {
        params["password"] = json!(cli::password(&format!("Password for {}", addr(&plan["by"])))?);
    }
    if plan["ledger"].as_bool().unwrap_or(false) {
        eprintln!("confirm on your Ledger…");
    }
    call(c, method, params).await
}

fn print_errors(v: &Value) {
    for error in v["errors"].as_array().into_iter().flatten() {
        eprintln!("{}", style(format!("error: {}", error.as_str().unwrap_or_default())).red());
    }
}

async fn call(c: &mut Client, method: &str, params: Value) -> Result<Value> {
    c.call(method, params).await.map_err(cli::control)
}

/// Keystore accounts with a known address: `(address, how it's shown)`.
async fn local_accounts(c: &mut Client) -> Result<Vec<(Address, String)>> {
    let accounts = call(c, "accounts", json!({})).await?;
    let mut out: Vec<(Address, String)> = vec![];
    for a in accounts.as_array().into_iter().flatten().filter(|a| a["source"] != "safe") {
        let Some(address) = a["address"].as_str().and_then(|s| s.parse::<Address>().ok()) else { continue };
        if out.iter().any(|(known, _)| *known == address) {
            continue;
        }
        let ens = a["ens"].as_str().map(|n| format!("  {n}")).unwrap_or_default();
        let index = a["index"].as_u64().map(|i| format!(" #{i}")).unwrap_or_default();
        out.push((address, format!("{address}  {}{index}{ens}", a["unit"].as_str().unwrap_or_default())));
    }
    Ok(out)
}

/// An address, ENS name, or local account label (including Safes).
pub(crate) async fn account(c: &mut Client, input: &str) -> Result<Address> {
    if let Ok(address) = input.parse() {
        return Ok(address);
    }
    let accounts = call(c, "accounts", json!({ "names": false })).await?;
    let by_unit: Vec<Address> = accounts
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| a["unit"].as_str().is_some_and(|u| u == input || u.split_once(':').is_some_and(|(_, n)| n == input)))
        .filter_map(|a| a["address"].as_str()?.parse().ok())
        .collect();
    match by_unit.as_slice() {
        [address] => Ok(*address),
        [_, _, ..] => bail!("`{input}` holds more than one account; give the address"),
        [] if !crate::ens::is_name(input) => bail!("no account matches `{input}`; check `rahakott accounts` or give an address"),
        [] => {
            let resolved = call(c, "resolve", json!({ "input": input })).await?;
            Ok(serde_json::from_value(resolved["address"].clone())?)
        }
    }
}

async fn chain_names(c: &mut Client) -> Result<Vec<(u64, String)>> {
    let chains = call(c, "safe_chains", json!({})).await?;
    Ok(chains
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| Some((c["chainId"].as_u64()?, c["chain"].as_str()?.to_owned())))
        .collect())
}

fn interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// How the Safe gets deployed on its chains right after it's created.
enum DeployNow {
    Later,
    /// Paid by an account, and relayed where Safe sponsors it if `relay` is set.
    Now { from: Option<Address>, relay: bool },
}

async fn create(c: &mut Client, args: CreateArgs) -> Result<()> {
    let tty = interactive();
    if !tty && (args.owners.is_empty() || args.threshold.is_none() || args.chains.is_empty()) {
        bail!("pass --owner, --threshold and --chain when stdin isn't a terminal");
    }
    let locals = local_accounts(c).await?;

    let mut owners: Vec<(Address, String)> = vec![];
    for input in &args.owners {
        let address = account(c, input).await?;
        if !owners.iter().any(|(a, _)| *a == address) {
            owners.push((address, owner_label(address, &locals, Some(input))));
        }
    }
    if owners.is_empty() || (tty && args.owners.is_empty()) {
        pick_owners(c, &locals, &mut owners).await?;
    }
    let n = owners.len() as u64;
    let threshold = match args.threshold {
        Some(t) => t,
        None => {
            let default = if n == 1 { 1 } else { n / 2 + 1 };
            dialoguer::Input::<u64>::new()
                .with_prompt(format!("Threshold: how many of the {n} owners must sign?"))
                .default(default)
                .validate_with(|t: &u64| if (1..=n).contains(t) { Ok(()) } else { Err(format!("pick 1 to {n}")) })
                .interact_text()?
        }
    };
    if threshold == 1 && n > 1 {
        println!("{}", style(format!("⚠ any one of the {n} owners can move everything alone")).yellow());
    }

    let chains = if args.chains.is_empty() { pick_chains(c).await? } else { args.chains.clone() };

    let from = match &args.from {
        Some(from) => Some(account(c, from).await?),
        None => None,
    };
    let kind = match args.deployer {
        Some(kind) => kind,
        None if tty => {
            let choice = dialoguer::Select::new()
                .with_prompt("Deploy through")
                .items([
                    "Safe's factory (recommended): anyone can deploy it, only with this setup; Safe may sponsor it",
                    "CreateX: only one of your accounts can deploy it, on any chain, with any owners",
                ])
                .default(0)
                .interact()?;
            if choice == 0 { DeployerKind::Factory } else { DeployerKind::Createx }
        }
        None => DeployerKind::Factory,
    };
    let deployer = match kind {
        DeployerKind::Factory => Deployer::Factory,
        DeployerKind::Createx => {
            let deployer = match from {
                Some(from) => from,
                None if tty => pick_local(&locals, &owners, "Which account deploys it (and is the only one that can)?")?,
                None => bail!("--deployer createx needs --from, the account that deploys it"),
            };
            Deployer::Createx { deployer }
        }
    };

    let name = match args.name {
        Some(name) => Some(name),
        None if tty => {
            let name: String = dialoguer::Input::new().with_prompt("Name (optional)").allow_empty(true).interact_text()?;
            (!name.trim().is_empty()).then(|| name.trim().to_owned())
        }
        None => None,
    };

    let config = SafeConfig {
        owners: owners.iter().map(|(a, _)| *a).collect(),
        threshold,
        version: args.version,
        salt_nonce: args.salt_nonce.unwrap_or_else(new_salt_nonce),
        deployer,
    };
    let plan = call(c, "safe_plan", json!({ "config": config, "chains": chains, "name": name })).await?;
    print_plan(&plan, &owners, threshold);
    let problems: Vec<&Value> = plan["chains"].as_array().into_iter().flatten().filter(|c| c["problem"].is_string()).collect();
    if !problems.is_empty() {
        bail!("drop the chains it can't be created on and try again");
    }

    let any_sponsored = plan["chains"].as_array().into_iter().flatten().any(|c| c["sponsored"].as_bool().unwrap_or(false));
    let all_deployed = plan["chains"].as_array().into_iter().flatten().all(|c| c["deployed"].as_bool().unwrap_or(false));
    let deploy_now = if all_deployed || args.later {
        DeployNow::Later
    } else if args.relay || from.is_some() {
        DeployNow::Now { from, relay: args.relay }
    } else if tty {
        let mut items = vec!["Now, paid by one of your accounts"];
        if any_sponsored {
            items.push("Now, sponsored by Safe where it can be (paid elsewhere)");
        }
        items.push("Later, with its first transaction (or `rahakott safe deploy`)");
        let choice = dialoguer::Select::new().with_prompt("Deploy").items(&items).default(0).interact()?;
        match items[choice] {
            s if s.starts_with("Later") => DeployNow::Later,
            s => DeployNow::Now { from: None, relay: s.contains("sponsored") },
        }
    } else {
        bail!("pass --from, --relay or --later");
    };

    if !args.yes {
        if !tty {
            bail!("pass -y to create without a terminal");
        }
        if !dialoguer::Confirm::new().with_prompt("Create this Safe?").default(true).interact()? {
            println!("nothing created");
            return Ok(());
        }
    }
    let created = call(c, "safe_create", json!({ "config": config, "chains": chains, "name": name })).await?;
    let address = created["address"].as_str().ok_or_else(|| anyhow::anyhow!("safe_create returned no address"))?;
    let label = created["label"].as_str().unwrap_or_default();
    println!("created {} {label}", addr(&created["address"]));

    let DeployNow::Now { from, relay } = deploy_now else {
        println!("it's deployed with its first transaction on each chain, or by `rahakott safe deploy {address} --chain <chain>`");
        return Ok(());
    };
    let mut payer = from.or(config.required_sender());
    for chain in plan["chains"].as_array().cloned().unwrap_or_default() {
        if chain["deployed"].as_bool().unwrap_or(false) {
            continue;
        }
        let chain_id = chain["chainId"].as_u64().unwrap_or_default().to_string();
        let sponsored = relay && chain["sponsored"].as_bool().unwrap_or(false);
        if !sponsored && payer.is_none() {
            payer = Some(pick_local(&locals, &owners, "Which account pays for deploying it?")?);
        }
        let outcome = deploy(c, address, &chain_id, if sponsored { None } else { payer }, sponsored, args.yes).await;
        if let Err(err) = outcome {
            eprintln!("error: {err:#}");
            eprintln!("deploy it later with `rahakott safe deploy {address} --chain {chain_id}`");
        }
    }
    Ok(())
}

/// Deploys on one chain: relayed, it waits for the relay; paid, the deployment is queued and
/// approved here like any transaction.
async fn deploy(c: &mut Client, target: &str, chain: &str, from: Option<Address>, relay: bool, yes: bool) -> Result<()> {
    if relay {
        eprintln!("checking whether {target} is deployed on {chain}…");
    }
    let params = json!({ "target": target, "chain": chain, "from": from, "relay": relay, "progress": relay });
    let deployed = c.call_with_progress("safe_deploy", params, |event| {
        if let Some(message) = event.as_str() {
            eprintln!("{message}");
        }
    }).await.map_err(cli::control)?;
    if deployed["alreadyDeployed"] == true {
        println!("{} is already deployed on {chain}", addr(&deployed["address"]));
        return Ok(());
    }
    if let Some(hash) = deployed["hash"].as_str() {
        println!("deployed {} on chain {chain}: {}", addr(&deployed["address"]), style(hash).cyan());
        return Ok(());
    }
    if let Some(task) = deployed["task"].as_str() {
        println!("deployed {} on chain {chain} (confirmed on-chain, relay task {task})", addr(&deployed["address"]));
        return Ok(());
    }
    let id = deployed["id"].as_u64().ok_or_else(|| anyhow::anyhow!("the daemon didn't queue the deployment"))?;
    println!();
    cli::approve(c, id, ApproveArgs::new(yes)).await
}

async fn pick_owners(c: &mut Client, locals: &[(Address, String)], owners: &mut Vec<(Address, String)>) -> Result<()> {
    loop {
        if owners.is_empty() {
            println!("owners: none yet");
        } else {
            println!("owners:");
            for (_, label) in owners.iter() {
                println!("  {label}");
            }
        }
        let mut items = vec!["Add your accounts", "Add an address or ENS name"];
        if !owners.is_empty() {
            items.push("Remove an owner");
            items.push("Done");
        }
        let default = if owners.is_empty() { 0 } else { items.len() - 1 };
        let Some(choice) = dialoguer::Select::new().with_prompt("Owners").items(&items).default(default).interact_opt()? else {
            bail!("nothing created");
        };
        match items[choice] {
            "Add your accounts" => {
                let available: Vec<&(Address, String)> = locals.iter().filter(|(a, _)| !owners.iter().any(|(o, _)| o == a)).collect();
                if available.is_empty() {
                    println!("{}", style("no more keystore accounts to add").dim());
                    continue;
                }
                let labels: Vec<&str> = available.iter().map(|(_, l)| l.as_str()).collect();
                let picked = dialoguer::MultiSelect::new()
                    .with_prompt("Add which? (space to tick, enter to add)")
                    .items(&labels)
                    .interact_opt()?
                    .unwrap_or_default();
                for i in picked {
                    let (address, label) = available[i];
                    owners.push((*address, format!("{label}  (yours)")));
                }
            }
            "Add an address or ENS name" => {
                let input: String = dialoguer::Input::new().with_prompt("Address or ENS name").interact_text()?;
                match account(c, input.trim()).await {
                    Ok(address) if owners.iter().any(|(a, _)| *a == address) => println!("{address} is already an owner"),
                    Ok(address) => owners.push((address, owner_label(address, locals, Some(input.trim())))),
                    Err(err) => eprintln!("error: {err:#}"),
                }
            }
            "Remove an owner" => {
                let labels: Vec<&str> = owners.iter().map(|(_, l)| l.as_str()).collect();
                if let Some(i) = dialoguer::Select::new().with_prompt("Remove which?").items(&labels).interact_opt()? {
                    owners.remove(i);
                }
            }
            _ => return Ok(()),
        }
    }
}

fn owner_label(address: Address, locals: &[(Address, String)], input: Option<&str>) -> String {
    match locals.iter().find(|(a, _)| *a == address) {
        Some((_, label)) => format!("{label}  (yours)"),
        None => match input.filter(|i| i.parse::<Address>().is_err()) {
            Some(name) => format!("{address}  {name}"),
            None => address.to_string(),
        },
    }
}

/// One of the keystore accounts, owners first.
fn pick_local(locals: &[(Address, String)], owners: &[(Address, String)], prompt: &str) -> Result<Address> {
    let mut candidates: Vec<&(Address, String)> = locals.iter().filter(|(a, _)| owners.iter().any(|(o, _)| o == a)).collect();
    candidates.extend(locals.iter().filter(|(a, _)| !owners.iter().any(|(o, _)| o == a)));
    if candidates.is_empty() {
        bail!("no keystore accounts to pick from");
    }
    if !interactive() {
        bail!("pass --from");
    }
    let labels: Vec<&str> = candidates.iter().map(|(_, l)| l.as_str()).collect();
    let i = dialoguer::Select::new().with_prompt(prompt).items(&labels).default(0).interact()?;
    Ok(candidates[i].0)
}

async fn pick_chains(c: &mut Client) -> Result<Vec<String>> {
    let chains = call(c, "safe_chains", json!({})).await?;
    let served: Vec<(u64, String)> = chains
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["service"].as_bool().unwrap_or(false))
        .filter_map(|c| Some((c["chainId"].as_u64()?, c["chain"].as_str()?.to_owned())))
        .collect();
    loop {
        let labels: Vec<String> = served.iter().map(|(id, name)| format!("{name} ({id})")).collect();
        let picked = dialoguer::MultiSelect::new()
            .with_prompt("Which chains? It has the same address on all of them (space to tick, enter when done)")
            .items(&labels)
            .max_length(15)
            .interact_opt()?
            .unwrap_or_default();
        if !picked.is_empty() {
            return Ok(picked.into_iter().map(|i| served[i].0.to_string()).collect());
        }
        println!("pick at least one; other chains can be passed with --chain");
    }
}

fn print_plan(plan: &Value, owners: &[(Address, String)], threshold: u64) {
    println!();
    println!("{}  {}", style("Safe").bold(), style(addr(&plan["address"])).cyan());
    println!("  {}  {threshold} of {}", style("threshold").dim(), owners.len());
    for (i, (_, label)) in owners.iter().enumerate() {
        println!("  {}  {label}", style(if i == 0 { "owners   " } else { "         " }).dim());
    }
    println!("  {}  {}", style("deployer ").dim(), plan["deployer"].as_str().unwrap_or_default());
    if plan["requiredSender"].is_string() {
        println!(
            "{}",
            style("⚠ that account alone can deploy this address on chains it isn't on yet, with any owners").yellow()
        );
    }
    for chain in plan["chains"].as_array().into_iter().flatten() {
        let name = chain["chain"].as_str().unwrap_or_default();
        let status = match () {
            _ if chain["problem"].is_string() => style(format!("✗ {}", chain["problem"].as_str().unwrap_or_default())).red().to_string(),
            _ if chain["deployed"].as_bool().unwrap_or(false) => "already deployed".to_owned(),
            _ if chain["sponsored"].as_bool().unwrap_or(false) => "ready; Safe sponsors creating it".to_owned(),
            _ => "ready".to_owned(),
        };
        println!("  {}  {status}", style(format!("{name:<9}")).dim());
    }
    println!();
}

fn print_queue(queue: &Value) {
    println!("{}  {}", style(queue["label"].as_str().unwrap_or_default()).bold(), style(addr(&queue["address"])).cyan());
    for chain in queue["chains"].as_array().into_iter().flatten() {
        let txs = chain["txs"].as_array().cloned().unwrap_or_default();
        let deployed = if chain["deployed"].as_bool().unwrap_or(false) { "" } else { ", not deployed" };
        println!(
            "\n{}  nonce {} · {} of {} owners must sign{deployed}",
            style(chain["chain"].as_str().unwrap_or_default()).bold(),
            chain["nonce"].as_str().unwrap_or_default(),
            chain["threshold"],
            chain["owners"],
        );
        if chain["queueUnavailable"] == true {
            println!("  {}", style("remote queue unavailable; showing local transactions only").yellow());
        } else if txs.is_empty() {
            println!("  {}", style("nothing waiting").dim());
        }
        for tx in txs {
            let signed = tx["signed"].as_array().map_or(0, Vec::len);
            let status = tx["status"].as_str().unwrap_or_default();
            let status = if tx["ready"].as_bool().unwrap_or(false) { style(status).green() } else { style(status).yellow() };
            println!(
                "\n  {}  {signed}/{} signed · {status} · {}",
                style(format!("nonce {}", tx["nonce"].as_str().unwrap_or_default())).bold(),
                chain["threshold"],
                tx["summary"].as_str().unwrap_or_default(),
            );
            let mut details: Vec<(String, String)> = serde_json::from_value(tx["details"].clone()).unwrap_or_default();
            // The chain's header already says the threshold.
            details.retain(|(label, _)| label != "safe");
            let mut sources = vec![];
            if tx["proposed"].as_bool().unwrap_or(false) {
                sources.push("Safe Transaction Service".to_owned());
            }
            if tx["held"].as_bool().unwrap_or(false) {
                sources.push("held by rahakott".to_owned());
            }
            details.push(("from".into(), sources.join(", ")));
            if let Some(id) = tx["queueId"].as_u64() {
                details.push(("approve".into(), format!("#{id} in `rahakott queue`")));
            }
            cli::print_details(&details, "    ");
        }
    }
    print_errors(queue);
}

fn print_safe(shown: &Value) {
    println!("{}  {}", style(shown["label"].as_str().unwrap_or_default()).bold(), style(addr(&shown["address"])).cyan());
    let owners = shown["owners"].as_array().cloned().unwrap_or_default();
    println!("  {}  {} of {}", style("threshold").dim(), shown["threshold"], owners.len());
    for (i, owner) in owners.iter().enumerate() {
        let yours = if owner["local"].as_bool().unwrap_or(false) { "  (yours)" } else { "" };
        println!("  {}  {}{yours}", style(if i == 0 { "owners   " } else { "         " }).dim(), addr(&owner["address"]));
    }
    println!("  {}  {}", style("version  ").dim(), shown["version"].as_str().unwrap_or_default());
    if let Some(deployer) = shown["deployer"].as_str() {
        println!("  {}  {deployer}", style("deployer ").dim());
    }
    println!();
    for chain in shown["chains"].as_array().into_iter().flatten() {
        let name = chain["chain"].as_str().unwrap_or_default();
        let mut parts = vec![];
        match chain["state"].as_str() {
            Some("deployed") => {
                let on_chain = &chain["onChain"];
                parts.push(format!("deployed, nonce {}", on_chain["nonce"]));
                let differs = on_chain["threshold"] != shown["threshold"]
                    || on_chain["owners"].as_array().map(|o| o.len()) != Some(owners.len());
                if differs {
                    parts.push(style(format!("⚠ {} of {} owners here", on_chain["threshold"], on_chain["owners"].as_array().map_or(0, Vec::len))).yellow().to_string());
                }
            }
            Some(state) => parts.push(state.replace('-', " ")),
            None => {}
        }
        if let Some(balance) = chain["balance"].as_str() {
            parts.push(balance.to_owned());
        }
        if let Some(error) = chain["error"].as_str() {
            parts.push(style(error).red().to_string());
        }
        println!("  {}  {}", style(format!("{name:<9}")).dim(), parts.join(" · "));
    }
}

/// Approves a Safe transaction: picks the owners who sign and whether (and how) it's executed,
/// asks for the passwords those need, and reports what happened.
pub async fn submit(c: &mut Client, item: &Item, preview: &Value, overrides: &FeeOverrides, args: &ApproveArgs) -> Result<()> {
    let id = item.id;
    let tty = interactive();
    let s = &preview["safe"];
    let threshold = s["threshold"].as_u64().unwrap_or(1) as usize;
    let signed: Vec<Address> = parse_addresses(&s["signed"]);
    let deployed = s["deployed"].as_bool().unwrap_or(false);
    let local = s["local"].as_array().cloned().unwrap_or_default();
    let unsigned: Vec<&Value> = local.iter().filter(|l| !l["signed"].as_bool().unwrap_or(false)).collect();
    let local_info = |a: Address| local.iter().find(|l| l["address"].as_str().and_then(|s| s.parse().ok()) == Some(a));

    let message = s["message"].as_bool().unwrap_or(false);
    if let Some(proposer) = proposer_for(c, s, args, local.is_empty()).await? {
        return propose(c, id, s, proposer, args).await;
    }
    println!();
    println!("{} of {threshold} owners have signed", signed.len());
    if message && !deployed {
        println!("{}", style("the Safe isn't deployed here yet, so the signature carries its deployment (ERC-6492)").dim());
    }
    if local.is_empty() {
        println!("{}", style("none of this Safe's owners are keystore accounts, so it can only be executed here").dim());
    }

    let defaults = parse_addresses(&s["signers"]);
    let signers: Vec<Address> = if !args.sign_with.is_empty() {
        let mut signers = vec![];
        for input in &args.sign_with {
            signers.push(account(c, input).await?);
        }
        signers
    } else if tty && !args.yes && unsigned.len() > 1 {
        let labels: Vec<String> = unsigned.iter().map(|l| local_label(l)).collect();
        let ticked: Vec<bool> = unsigned
            .iter()
            .map(|l| l["address"].as_str().and_then(|a| a.parse().ok()).is_some_and(|a: Address| defaults.contains(&a)))
            .collect();
        let picked = dialoguer::MultiSelect::new()
            .with_prompt("Sign with (space to tick, enter to go on)")
            .items(&labels)
            .defaults(&ticked)
            .interact_opt()?;
        let Some(picked) = picked else {
            println!("not approved; #{id} is still queued");
            return Ok(());
        };
        picked.into_iter().filter_map(|i| unsigned[i]["address"].as_str()?.parse().ok()).collect()
    } else {
        defaults
    };

    let executors = s["executors"].as_array().cloned().unwrap_or_default();
    let funded: Vec<Address> = executors
        .iter()
        .filter(|e| e["funded"].as_bool().unwrap_or(false))
        .filter_map(|e| e["address"].as_str()?.parse().ok())
        .collect();
    let relay = &s["relay"];
    let relay_left = relay.is_object() && relay["remaining"].as_u64().is_none_or(|left| left > 0);
    // An owner who hasn't signed approves by sending it, if the Safe is called directly.
    let counts = |executor: Option<Address>| {
        let approves = executor.is_some_and(|e| deployed && local_info(e).is_some() && !signed.contains(&e) && !signers.contains(&e));
        signed.len() + signers.len() + approves as usize
    };
    let execute: Option<String> = match &args.execute {
        _ if args.no_execute => None,
        Some(e) if e == "relay" => Some("relay".into()),
        Some(e) if e != "auto" => Some(e.clone()),
        Some(_) => match funded.first() {
            Some(a) => Some(a.to_string()),
            None if relay_left => Some("relay".into()),
            None => bail!("no owner in the keystore has funds to execute it; pass --execute <account> or --execute relay"),
        },
        None => {
            let mut options: Vec<(String, Option<String>)> = vec![];
            for e in &executors {
                let Some(address) = e["address"].as_str().and_then(|a| a.parse::<Address>().ok()) else { continue };
                if funded.contains(&address) && counts(Some(address)) >= threshold {
                    let balance = e["balance"].as_str().unwrap_or_default();
                    options.push((format!("Execute now from {address} ({balance})"), Some(address.to_string())));
                }
            }
            if relay_left && counts(None) >= threshold {
                let left = match relay["remaining"].as_u64() {
                    Some(left) => format!(" ({left} of {} free left)", relay["limit"]),
                    None => String::new(),
                };
                options.push((format!("Execute now through Safe's relay{left}"), Some("relay".into())));
            }
            if options.is_empty() {
                None
            } else if tty && !args.yes {
                options.push(("Don't execute yet, only sign".into(), None));
                let labels: Vec<&str> = options.iter().map(|(l, _)| l.as_str()).collect();
                let choice = dialoguer::Select::new().with_prompt("Execute?").items(&labels).default(0).interact_opt()?;
                match choice {
                    Some(i) => options[i].1.clone(),
                    None => {
                        println!("not approved; #{id} is still queued");
                        return Ok(());
                    }
                }
            } else {
                options[0].1.clone()
            }
        }
    };
    if signers.is_empty() && execute.is_none() {
        bail!("nothing to do: no keystore owner left to sign, and not executing");
    }

    if !args.yes {
        if !tty {
            bail!("pass -y to approve without a terminal");
        }
        let mut plan = vec![];
        if !signers.is_empty() {
            plan.push(format!("sign with {}", signers.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")));
        }
        match execute.as_deref() {
            Some("relay") => plan.push("execute through Safe's relay".into()),
            Some(from) => plan.push(format!("execute from {from}")),
            None => {}
        }
        if !dialoguer::Confirm::new().with_prompt(format!("{}?", capitalize(&plan.join(" and ")))).default(true).interact()? {
            println!("not approved; #{id} is still queued");
            return Ok(());
        }
    }

    if execute.as_deref() == Some("relay") {
        eprintln!("execution method: Safe's relay");
    }
    let executor = execute.as_deref().filter(|e| *e != "relay").map(str::parse::<Address>).transpose()?;
    let owners = signers.iter().copied().filter(|a| !signed.contains(a));
    let params = json!({
        "id": id,
        "overrides": overrides,
        "force": args.force,
        "signers": signers,
        "execute": execute,
    });
    let result = match approve_with_accounts(c, params, owners.chain(executor)).await {
        Ok(result) => result,
        // Signed; the request stays queued until the other owners sign elsewhere.
        Err(e) if e.code == ControlError::PENDING => {
            println!("{}", e.message);
            return Ok(());
        }
        Err(e) => return Err(cli::control(e)),
    };
    for owner in result["signed"].as_array().into_iter().flatten() {
        println!("signed as {}", addr(owner));
    }
    for note in result["notes"].as_array().into_iter().flatten() {
        println!("{}", style(format!("⚠ {}", note.as_str().unwrap_or_default())).yellow());
    }
    if let Some(signature) = result["signature"].as_str() {
        println!("signed by the Safe: {}", style(signature).cyan());
        return Ok(());
    }
    let safe_tx_hash = result["safeTxHash"].as_str().unwrap_or_default();
    match result["hash"].as_str() {
        Some(hash) if result["relayed"].as_bool().unwrap_or(false) => println!("executed through Safe's relay: {}", style(hash).cyan()),
        Some(hash) => println!("executed: {}", style(hash).cyan()),
        None => {
            let have = result["signatures"].as_u64().unwrap_or_default();
            let need = result["threshold"].as_u64().unwrap_or_default();
            let kept = if result["proposed"].as_bool().unwrap_or(false) {
                "shared with the Safe Transaction Service"
            } else {
                "kept by rahakott"
            };
            println!("{have} of {need} signatures, {kept}; Safe transaction {}", style(safe_tx_hash).cyan());
        }
    }
    Ok(())
}

/// The proposer to propose as: `--propose-as`, the one the transaction was made for, or a
/// keystore proposer when no keystore account is an owner.
async fn proposer_for(c: &mut Client, s: &Value, args: &ApproveArgs, no_owners: bool) -> Result<Option<Address>> {
    if let Some(input) = &args.propose_as {
        return Ok(Some(account(c, input).await?));
    }
    if !args.sign_with.is_empty() || args.execute.is_some() || args.no_execute {
        return Ok(None);
    }
    if let Some(proposer) = s["proposer"]["address"].as_str().and_then(|a| a.parse().ok()) {
        return Ok(Some(proposer));
    }
    let proposers: Vec<Address> =
        s["proposers"].as_array().into_iter().flatten().filter_map(|p| p["address"].as_str()?.parse().ok()).collect();
    match proposers.as_slice() {
        _ if !no_owners => Ok(None),
        [] => Ok(None),
        [one] => Ok(Some(*one)),
        many if interactive() && !args.yes => {
            let labels: Vec<String> = many.iter().map(ToString::to_string).collect();
            let i = dialoguer::Select::new().with_prompt("Propose as").items(&labels).default(0).interact()?;
            Ok(Some(many[i]))
        }
        many => Ok(Some(many[0])),
    }
}

async fn propose(c: &mut Client, id: u64, s: &Value, proposer: Address, args: &ApproveArgs) -> Result<()> {
    let info = s["proposers"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(std::iter::once(&s["proposer"]))
        .find(|p| p["address"].as_str().and_then(|a| a.parse().ok()) == Some(proposer))
        .cloned()
        .unwrap_or_default();
    println!();
    if info["registered"] == false {
        println!("{}", style(format!("⚠ {proposer} isn't a proposer of this Safe; the Safe Transaction Service will refuse it")).yellow());
    }
    if !args.yes {
        if !interactive() {
            bail!("pass -y to approve without a terminal");
        }
        if !dialoguer::Confirm::new().with_prompt(format!("Propose as {proposer}?")).default(true).interact()? {
            println!("not approved; #{id} is still queued");
            return Ok(());
        }
    }
    let params = json!({ "id": id, "proposeAs": proposer, "force": args.force });
    let result = approve_with_accounts(c, params, [proposer]).await.map_err(cli::control)?;
    println!("proposed as {proposer}; Safe transaction {}", style(result["safeTxHash"].as_str().unwrap_or_default()).cyan());
    Ok(())
}

/// Check the actual accounts after confirmation. The executor needn't be a Safe owner or
/// appear in the preview's suggestions, and a key can be locked while reviewing the request.
async fn approve_with_accounts(c: &mut Client, mut params: Value, addresses: impl IntoIterator<Item = Address>) -> Result<Value, ControlError> {
    let mut needed = vec![];
    for address in addresses {
        if !needed.contains(&address) {
            needed.push(address);
        }
    }
    if needed.is_empty() {
        return c.call("queue_approve", params).await;
    }
    params["passwords"] = json!({});
    let mut locked = None;
    loop {
        let accounts = c.call("accounts", json!({ "names": false })).await?;
        let mut ledger_accounts = 0;
        let mut prompted = false;
        for &address in &needed {
            let account = accounts.as_array().into_iter().flatten()
                .find(|a| a["source"] != "safe" && a["address"].as_str().and_then(|s| s.parse().ok()) == Some(address))
                .ok_or_else(|| ControlError::new(format!("{address} isn't in any known keystore")))?;
            if account["source"] == "ledger" {
                ledger_accounts += 1;
            } else if account["unlocked"] == false && params["passwords"][address.to_string()].is_null() {
                let unit = account["unit"].as_str().unwrap_or("keystore");
                params["passwords"][address.to_string()] = json!(cli::password(&format!("Password for {unit} ({address})"))?);
                prompted = true;
            }
        }
        // A key may have locked while another password was being entered. Retry only
        // a lock challenge, and only if we can supply a previously missing password.
        if let Some(err) = locked && !prompted {
            return Err(err);
        }
        match ledger_accounts {
            0 => {}
            1 => eprintln!("confirm on your Ledger…"),
            n => eprintln!("confirm on your Ledger for each of the {n} selected accounts…"),
        }
        match c.call("queue_approve", params.clone()).await {
            Err(e) if e.code == ControlError::LOCKED => locked = Some(e),
            result => return result,
        }
    }
}

fn parse_addresses(v: &Value) -> Vec<Address> {
    v.as_array().into_iter().flatten().filter_map(|a| a.as_str()?.parse().ok()).collect()
}

fn local_label(l: &Value) -> String {
    let state = match () {
        _ if l["ledger"].as_bool().unwrap_or(false) => "  (Ledger)",
        _ if l["needsPassword"].as_bool().unwrap_or(false) => "  (locked)",
        _ => "",
    };
    format!("{}{state}", addr(&l["address"]))
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    chars.next().map(|c| c.to_uppercase().chain(chars).collect()).unwrap_or_default()
}

/// An address from the daemon, checksummed.
fn addr(v: &Value) -> String {
    v.as_str().and_then(|s| s.parse::<Address>().ok()).map_or_else(|| v.as_str().unwrap_or_default().to_owned(), |a| a.to_checksum(None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_expiry() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_798_761_600), "2027-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_825_600 + 3_661), "2000-02-29T13:01:01Z");
        assert_eq!(parse_expiry("2027-06-30").unwrap(), "2027-06-30T00:00:00Z");
        assert_eq!(parse_expiry("2027-06-30T12:00:00Z").unwrap(), "2027-06-30T12:00:00Z");
        assert!(parse_expiry("30d").unwrap().ends_with('Z'));
        assert!(parse_expiry("soon").is_err());
        assert!(parse_expiry("2027-13-01").is_err());
    }
}

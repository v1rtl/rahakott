mod assets;
mod batch;
mod cli;
mod config;
mod contenthash;
mod control;
mod cow;
mod daemon;
mod decode;
mod ens;
mod http;
mod keyring;
mod keystore;
mod ledger;
mod privacypools;
mod queue;
mod rpc;
mod safe;
mod screen;
mod server;
mod signer;
mod state;
mod subscriptions;
mod tokenlist;
mod tui;
mod tx;
mod verified;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use crate::config::{Config, Paths};

/// Ethereum wallet. Run without a command to open the TUI and start the daemon if needed.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Config and state directory.
    #[arg(long, global = true, env = "RAHAKOTT_HOME")]
    home: Option<PathBuf>,
    /// Colour output: `auto` colours only a terminal.
    #[arg(long, global = true, value_enum, default_value_t = Color::Auto)]
    color: Color,
    /// Print directly, skipping `$PAGER` and the interactive queue list.
    #[arg(short = 'P', long, global = true)]
    no_pager: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Color {
    Auto,
    Always,
    Never,
}

#[derive(Subcommand)]
enum Command {
    /// Run the daemon in the foreground.
    Daemon,
    /// Show daemon status.
    Status,
    /// List accounts from Foundry and Frame keystores, added Ledger accounts, and Safes.
    Accounts {
        /// Show every address of Frame seed signers when printing without a pager, not just the
        /// first 10 (the pager always shows them).
        #[arg(long)]
        all: bool,
        /// Show only unlocked accounts.
        #[arg(long)]
        unlocked: bool,
        #[arg(long)]
        json: bool,
    },
    /// Unlock a keystore and select it: an address, a Foundry keystore name, or a Frame signer id prefix.
    Unlock { target: String },
    /// Print private keys: an address's, every key in a keystore, or a Frame seed's seed and xprv.
    Export { target: String },
    /// Delete a keystore file (Foundry keystore or Frame signer), or forget a Ledger account.
    Remove {
        target: String,
        /// Don't ask for confirmation.
        #[arg(short, long)]
        yes: bool,
    },
    /// Add or remove Ledger accounts.
    Ledger {
        #[command(subcommand)]
        command: cli::LedgerCommand,
    },
    /// Drives the Ledger for the daemon: one request on stdin, one response on stdout.
    #[command(hide = true)]
    LedgerHelper,
    /// Lock a keystore, or every unlocked key.
    Lock { target: Option<String> },
    /// Select the account connected clients see.
    Select { target: String },
    /// Connect the selected account to local (all clients without an Origin header) or a dapp.
    Connect {
        #[arg(value_parser = cli::parse_origin)]
        origin: Option<String>,
    },
    /// List the selected account's connections and their chains.
    Connections,
    /// Disconnect local (default) or a dapp from the selected account.
    Disconnect { origin: Option<String> },
    /// Switch the chain for local (default) or a dapp, by chain ID or name.
    #[command(allow_missing_positional = true)]
    Chain {
        #[arg(value_parser = cli::parse_origin)]
        origin: Option<String>,
        chain: String,
    },
    /// Manage tracked ERC-20 tokens.
    Tokens {
        #[command(subcommand)]
        command: cli::TokensCommand,
    },
    /// Show balances of the selected account (or another) on every chain.
    Assets {
        account: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Check whether an account (an address or ENS name, default the selected one) was ever used
    /// on-chain. Exits 0 fresh, 2 used or traced, 3 inconclusive, 4 not an EOA.
    Screen {
        account: Option<String>,
        /// Screen every keystore account, one at a time.
        #[arg(long, conflicts_with = "account")]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Resolve an ENS name to its address, or an address to its primary name.
    Resolve {
        input: String,
        /// Chain for the primary name (ENSIP-19), default mainnet.
        #[arg(long)]
        chain: Option<u64>,
    },
    /// Create, add and deploy Safes. Select one like any account for dapps to use.
    Safe {
        #[command(subcommand)]
        command: safe::cli::SafeCommand,
    },
    /// Work the approval queue. Without a command, alias to `queue list`.
    Queue {
        /// Only include requests for this account (address, Safe or keystore label, or ENS name).
        #[arg(long, global = true)]
        account: Option<String>,
        /// Only include requests on this chain (name or numeric ID).
        #[arg(long, global = true)]
        chain: Option<String>,
        #[command(subcommand)]
        command: Option<cli::QueueCommand>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    // `auto` keeps console's own detection: a terminal, honouring NO_COLOR and CLICOLOR.
    match cli.color {
        Color::Auto => {}
        Color::Always => console::set_colors_enabled(true),
        Color::Never => console::set_colors_enabled(false),
    }
    let paths = Paths::new(cli.home)?;
    let Some(command) = cli.command else {
        return tui::run(paths).await;
    };
    let default_level = if matches!(command, Command::Daemon) { "rahakott=info" } else { "warn" };
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level)))
        .with_writer(std::io::stderr)
        .init();

    match command {
        Command::Daemon => {
            let _lock = tui::background::lock(&paths)?;
            // macOS starts processes with 256 open files; screening opens a connection per read
            // on every chain.
            if let Err(err) = rlimit::increase_nofile_limit(u64::MAX) {
                tracing::warn!(%err, "couldn't raise the open files limit");
            }
            let config = Config::load(&paths)?;
            let d = daemon::Daemon::new(config, paths)?;
            let accounts = d.account_views();
            tracing::info!("{} accounts found", accounts.len());
            tokio::spawn(assets::track(d.clone()));
            tokio::spawn(tokenlist::track(d.clone()));
            tokio::spawn(safe::sync::track(d.clone()));
            tokio::select! {
                res = server::serve(d.clone()) => res?,
                res = control::serve(d.clone()) => res?,
                _ = tokio::signal::ctrl_c() => tracing::info!("shutting down"),
            }
            let _ = std::fs::remove_file(&d.paths.socket);
            Ok(())
        }
        Command::Status => cli::status(&paths).await,
        Command::Accounts { all, unlocked, json } => cli::accounts(&paths, all, unlocked, json, !cli.no_pager).await,
        Command::Unlock { target } => cli::unlock(&paths, &target).await,
        Command::Export { target } => cli::export(&paths, &target).await,
        Command::Remove { target, yes } => cli::remove(&paths, &target, yes).await,
        Command::Ledger { command } => cli::ledger(&paths, command).await,
        Command::LedgerHelper => ledger::helper().await,
        Command::Lock { target } => cli::lock(&paths, target.as_deref()).await,
        Command::Select { target } => cli::select(&paths, &target).await,
        Command::Connect { origin } => cli::connect(&paths, origin.as_deref()).await,
        Command::Connections => cli::connections(&paths).await,
        Command::Disconnect { origin } => cli::disconnect(&paths, origin.as_deref()).await,
        Command::Chain { origin, chain } => cli::chain(&paths, origin.as_deref(), &chain).await,
        Command::Queue { command, account, chain } => {
            cli::queue(&paths, command.unwrap_or(cli::QueueCommand::List { json: false }), account, chain, !cli.no_pager).await
        }
        Command::Safe { command } => safe::cli::run(&paths, command).await,
        Command::Resolve { input, chain } => cli::resolve(&paths, &input, chain).await,
        Command::Tokens { command } => cli::tokens(&paths, command).await,
        Command::Assets { account, json } => cli::assets(&paths, account.as_deref(), json).await,
        Command::Screen { account, all, json } => {
            let code = cli::screen(&paths, account.as_deref(), all, json).await?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
    }
}

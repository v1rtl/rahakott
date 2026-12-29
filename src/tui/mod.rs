mod action;
pub mod background;
mod client;
mod rows;
#[cfg(test)]
mod tests;
mod ui;

use anyhow::{Result, ensure};
use crossterm::event::{Event, EventStream, KeyCode, KeyEventKind, KeyModifiers};
use futures::StreamExt;
use ratatui::widgets::ListState;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, VecDeque},
    io::{self, IsTerminal},
    time::{Duration, Instant},
};
use tokio::{sync::mpsc, task::JoinSet};
use zeroize::Zeroizing;

use crate::{
    config::Paths,
    queue::{Item, Kind, QueueEvent},
};
use action::Action;
use client::Update;
use rows::{Row, Target};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Accounts,
    Connections,
    Queue,
    Safe,
}

const TABS: [Tab; 4] = [Tab::Accounts, Tab::Connections, Tab::Queue, Tab::Safe];

#[derive(Default)]
struct Page {
    key: Option<String>,
    list: ListState,
    query: String,
}

#[derive(Default)]
enum Mode {
    #[default]
    Browse,
    Filter,
    Details,
    Help,
    Confirm(Action),
    Password(Action, Zeroizing<String>),
    Interrupted(&'static str),
}

enum ResultEvent {
    Preview(u64, Result<Action>),
    Submitted(Result<String>),
    Safes(u64, Vec<Value>),
}

struct Submission {
    instance: String,
    id: u64,
}

#[derive(Default)]
struct App {
    tab: Tab,
    pages: [Page; 4],
    mode: Mode,
    scroll: u16,
    unlocked: bool,
    instance: Option<String>,
    wallet: Value,
    names: BTreeMap<String, String>,
    items: BTreeMap<u64, Item>,
    safe_results: Vec<Value>,
    safe_error: String,
    refreshing: bool,
    safe_generation: u64,
    preview_generation: u64,
    preparing: bool,
    submitted: Option<Submission>,
    uncertain: Option<Submission>,
    busy: Option<String>,
    notices: VecDeque<String>,
    shown_since: Option<Instant>,
    jobs: JoinSet<ResultEvent>,
    pending_changes: JoinSet<Result<String>>,
}

impl App {
    fn notify(&mut self, message: impl Into<String>) {
        let message = message.into();
        if self.notices.back() != Some(&message) {
            if self.notices.len() >= 8 {
                // Preserve the currently visible notice; drop the oldest waiting one.
                self.notices.remove(1);
            }
            self.notices.push_back(message);
        }
    }

    fn notice(&mut self, now: Instant) -> Option<&str> {
        if self.shown_since.is_some_and(|start| now.duration_since(start) >= Duration::from_secs(6)) {
            self.notices.pop_front();
            self.shown_since = None;
        }
        let message = self.notices.front()?;
        self.shown_since.get_or_insert(now);
        Some(message)
    }

    fn interrupt(&mut self, reason: &'static str) {
        self.mode = match self.mode {
            Mode::Password(..) | Mode::Interrupted(_) => Mode::Interrupted(reason),
            _ => Mode::Browse,
        };
        self.scroll = 0;
    }

    fn invalidate_safes(&mut self) {
        self.safe_generation += 1;
        self.refreshing = false;
        self.safe_results.clear();
        self.safe_error.clear();
    }

    fn cancel_preview(&mut self) {
        if self.preparing {
            self.preview_generation += 1;
            self.preparing = false;
            self.busy = None;
        }
    }

    fn reconcile_submission(&mut self) {
        let Some(instance) = &self.instance else { return };
        if let Some(Submission { instance: previous, id }) = self.uncertain.take() {
            let state = if previous != *instance {
                "daemon restarted"
            } else if self.items.contains_key(&id) {
                "still in queue"
            } else {
                "no longer queued"
            };
            self.notify(format!("#{id} outcome unknown ({state}) · verify before retrying"));
        }
    }

    fn update(&mut self, update: Update) {
        if let Update::Queue(QueueEvent::Updated { item }) = &update
            && let Mode::Confirm(a) | Mode::Password(a, _) = &self.mode
            && a.params["id"].as_u64() == Some(item.id)
            && self.items.get(&item.id).is_some_and(|old| old.revision != item.revision)
        {
            self.interrupt("Request changed");
            self.notify("Request changed · review it again");
        }
        match update {
            Update::Incompatible => unreachable!("handled by the event loop"),
            Update::Connected(id, wallet, items) => {
                self.instance = Some(id);
                self.wallet = wallet;
                self.items = items.into_iter().map(|i| (i.id, i)).collect();
                self.reconcile_submission();
            }
            Update::Offline(error) => {
                if self.instance.take().is_none() {
                    return;
                }
                self.interrupt("Daemon disconnected");
                // Submitted actions have their own socket and may still return a definitive result.
                self.cancel_preview();
                self.invalidate_safes();
                self.names.clear();
                self.notify(error);
            }
            Update::Names(names) => self.names = names,
            Update::Wallet(wallet) => {
                let old = self.safes();
                self.wallet = wallet;
                if self.safes() != old {
                    self.invalidate_safes();
                }
            }
            Update::Queue(QueueEvent::Added { item } | QueueEvent::Updated { item }) => {
                self.items.insert(item.id, item);
            }
            Update::Queue(QueueEvent::Removed { id, reason }) => {
                if let Some(item) = self.items.remove(&id)
                    && let Some(hash) = item.data.get("safeTxHash")
                {
                    for result in &mut self.safe_results {
                        for chain in result["chains"].as_array_mut().into_iter().flatten() {
                            if let Some(txs) = chain["txs"].as_array_mut() {
                                txs.retain(|tx| tx["hashMismatch"] == true || tx["safeTxHash"] != *hash);
                            }
                        }
                    }
                }
                if self.submitted.as_ref().is_none_or(|s| s.id != id) {
                    self.notify(format!("#{id} {reason}"));
                }
            }
        }
        if self.tab == Tab::Safe && self.safes().is_empty() {
            self.cancel_preview();
            self.tab = Tab::Queue;
            self.interrupt("Safe removed");
        }
        if let Mode::Confirm(a) | Mode::Password(a, _) = &self.mode
            && let Some(id) = a.params["id"].as_u64()
            && !self.items.contains_key(&id)
        {
            self.interrupt("Request is no longer queued");
        }
    }

    fn refresh(&mut self, paths: &Paths) {
        let Some(instance) = self.instance.clone() else { return };
        if self.refreshing {
            return;
        }
        self.refreshing = true;
        let generation = self.safe_generation;
        let future = client::refresh(paths.clone(), instance, self.safes());
        self.jobs.spawn(async move {
            let results = future.await.unwrap_or_else(|e| vec![json!({"errors":[e.to_string()]})]);
            ResultEvent::Safes(generation, results)
        });
    }

    fn finish(&mut self, result: ResultEvent) {
        match result {
            ResultEvent::Safes(generation, results) => {
                if generation != self.safe_generation {
                    return;
                }
                self.refreshing = false;
                let mut errors = vec![];
                for result in &results {
                    for e in result["errors"].as_array().into_iter().flatten() {
                        errors.push(e.as_str().unwrap_or_default().to_owned());
                    }
                    for chain in result["chains"].as_array().into_iter().flatten() {
                        if chain["queueUnavailable"] == true {
                            errors.push(format!("{}: service unavailable", chain["chain"]));
                        }
                    }
                }
                self.safe_error = errors.join("; ");
                self.safe_results = results;
            }
            ResultEvent::Preview(generation, outcome) => {
                if generation != self.preview_generation {
                    return;
                }
                self.preparing = false;
                self.busy = None;
                let action = match outcome {
                    Ok(action) => action,
                    Err(e) => return self.notify(e.to_string()),
                };
                let current = action.params["id"].as_u64().and_then(|id| self.items.get(&id));
                if !current.is_some_and(|i| action.params["revision"] == i.revision) {
                    self.notify("Request changed · review it again");
                } else if matches!(self.mode, Mode::Browse) {
                    self.mode = Mode::Confirm(action);
                    self.scroll = 0;
                } else {
                    self.notify("Preview cancelled · review the request again");
                }
            }
            ResultEvent::Submitted(outcome) => {
                self.busy = None;
                let submitted = self.submitted.take();
                match outcome {
                    Ok(message) => self.notify(message),
                    Err(e)
                        if submitted.is_some()
                            && e.downcast_ref::<crate::daemon::ControlError>()
                                .is_some_and(|error| error.code == crate::daemon::ControlError::TRANSPORT) =>
                    {
                        if self.instance.is_none() {
                            self.uncertain = submitted;
                            self.notify("Approval outcome unknown · waiting to reconnect");
                        } else if let Some(submission) = submitted {
                            self.notify(format!("#{} outcome unknown · verify before retrying", submission.id));
                        }
                    }
                    Err(e) => self.notify(e.to_string()),
                }
            }
        }
    }

    fn submit(&mut self, paths: &Paths, action: Action) {
        let Some(instance) = self.instance.clone() else { return };
        if !action.passwords.is_empty() {
            self.mode = Mode::Password(action, Zeroizing::default());
            return;
        }
        if matches!(action.method, "lock" | "disconnect_account") {
            let future = action.submit(paths.clone(), instance);
            self.pending_changes.spawn(future);
            return;
        }
        self.submitted = action.params["id"].as_u64().map(|id| Submission { instance: instance.clone(), id });
        self.busy =
            Some(if action.ledger { "Confirm on your Ledger…".into() } else { format!("{}…", action.title) });
        let future = action.submit(paths.clone(), instance);
        self.jobs.spawn(async move { ResultEvent::Submitted(future.await) });
    }

    async fn drain_changes(&mut self) -> Result<()> {
        let mut errors = vec![];
        let drain = async {
            while let Some(result) = self.pending_changes.join_next().await {
                if let Err(e) = result.map_err(anyhow::Error::from).and_then(|r| r) {
                    errors.push(e.to_string());
                }
            }
        };
        if tokio::time::timeout(Duration::from_secs(5), drain).await.is_err() {
            errors.push("timed out waiting for the daemon; verify the wallet state".into());
        }
        ensure!(errors.is_empty(), "Lock or disconnect failed: {}", errors.join("; "));
        Ok(())
    }

    fn select(&mut self, rows: &[Row], index: usize) {
        let page = &mut self.pages[self.tab as usize];
        let index = index.min(rows.len().saturating_sub(1));
        page.key = rows.get(index).map(|row| row.key.clone());
        page.list.select(page.key.as_ref().map(|_| index));
    }

    fn reconcile(&mut self, rows: &[Row]) -> usize {
        let page = &self.pages[self.tab as usize];
        let matched = rows.iter().position(|row| Some(&row.key) == page.key.as_ref());
        let index =
            matched.unwrap_or_else(|| page.list.selected().unwrap_or_default().min(rows.len().saturating_sub(1)));
        if matched.is_none() {
            self.cancel_preview();
        }
        if matched.is_none() && matches!(self.mode, Mode::Details) {
            // Queue actions require confirmation; disconnect acts immediately on the selected row.
            self.mode = match self.tab {
                Tab::Queue | Tab::Safe => Mode::Browse,
                _ => Mode::Interrupted("The selected entry is no longer available"),
            };
            self.scroll = 0;
        }
        self.select(rows, index);
        index
    }

    fn key(&mut self, paths: &Paths, key: KeyCode, rows: &[Row], index: usize) -> bool {
        use KeyCode::{BackTab, Backspace, Char, Down, End, Enter, Esc, Home, PageDown, PageUp, Up};
        if key == Esc {
            self.cancel_preview();
            if matches!(self.mode, Mode::Filter | Mode::Browse) {
                self.pages[self.tab as usize].query.clear();
            }
            self.mode = Mode::Browse;
            self.scroll = 0;
            return false;
        }
        if key == Char('d') && self.tab == Tab::Connections && matches!(self.mode, Mode::Browse | Mode::Details) {
            if self.instance.is_none() {
                self.notify("Disconnected from daemon · waiting to reconnect");
                return false;
            }
            if let Some(Row { target: Target::Connection(c), .. }) = rows.get(index) {
                self.mode = Mode::Browse;
                let action = Action::new(
                    "disconnect_account",
                    json!({"account":c["account"],"origin":c["origin"]}),
                    format!("Disconnect {}", crate::rpc::origin_label(c["origin"].as_str().unwrap_or_default())),
                );
                self.submit(paths, action);
            } else {
                self.notify("No connection selected");
            }
            return false;
        }
        match &mut self.mode {
            Mode::Interrupted(_) => return false,
            Mode::Filter => {
                let query = &mut self.pages[self.tab as usize].query;
                match key {
                    Char(c) => query.push(c),
                    Backspace => {
                        query.pop();
                    }
                    Enter => self.mode = Mode::Browse,
                    _ => {}
                }
                return false;
            }
            Mode::Password(_, input) => {
                match key {
                    Char(c) => input.push(c),
                    Backspace => {
                        input.pop();
                    }
                    Enter => {
                        if let Mode::Password(mut action, mut input) = std::mem::take(&mut self.mode) {
                            action.password(std::mem::take(&mut *input));
                            self.submit(paths, action);
                        }
                    }
                    _ => {}
                }
                return false;
            }
            // Reuse the list's connection, busy and request-kind checks.
            Mode::Details if matches!(self.tab, Tab::Queue | Tab::Safe) && matches!(key, Char('a' | 'r' | 's' | 'e')) => {}
            Mode::Help | Mode::Details | Mode::Confirm(_) => {
                match key {
                    Char('y') if matches!(self.mode, Mode::Confirm(_)) => {
                        if let Mode::Confirm(action) = std::mem::take(&mut self.mode) {
                            self.submit(paths, action);
                        }
                    }
                    Char('q' | 'n') => self.mode = Mode::Browse,
                    Down | Char('j') => self.scroll = self.scroll.saturating_add(1),
                    Up | Char('k') => self.scroll = self.scroll.saturating_sub(1),
                    PageDown => self.scroll = self.scroll.saturating_add(8),
                    PageUp => self.scroll = self.scroll.saturating_sub(8),
                    Home | Char('g') => self.scroll = 0,
                    _ => {}
                }
                return false;
            }
            Mode::Browse => {}
        }
        let count = if self.safes().is_empty() { 3 } else { 4 };
        self.scroll = 0;
        if matches!(
            key,
            Char('1'..='4' | 'j' | 'k' | 'g' | 'G' | '/' | '?')
                | KeyCode::Tab
                | BackTab
                | Up
                | Down
                | Home
                | End
                | PageDown
                | PageUp
        ) {
            self.cancel_preview();
        }
        match key {
            Char('q') => return true,
            Char('?') => self.mode = Mode::Help,
            Char('/') if self.busy.is_none() => self.mode = Mode::Filter,
            Char('U') if self.tab == Tab::Accounts => self.unlocked = !self.unlocked,
            Char('1'..='4') | KeyCode::Tab | BackTab => {
                let next = match key {
                    Char(c) => c as usize - '1' as usize,
                    BackTab => (self.tab as usize + count - 1) % count,
                    _ => (self.tab as usize + 1) % count,
                };
                if next < count {
                    self.tab = TABS[next];
                    if self.tab == Tab::Safe {
                        self.refresh(paths);
                    }
                }
            }
            Char('R') if self.tab == Tab::Safe => self.refresh(paths),
            Down | Char('j') => self.select(rows, index + 1),
            Up | Char('k') => self.select(rows, index.saturating_sub(1)),
            Char('g') | Home => self.select(rows, 0),
            Char('G') | End => self.select(rows, rows.len()),
            PageDown => self.select(rows, index + 10),
            PageUp => self.select(rows, index.saturating_sub(10)),
            _ if self.instance.is_none() => {}
            Char('L') if self.tab == Tab::Accounts => {
                self.mode = Mode::Confirm(Action::new("lock", json!({}), "Lock all signers".into()));
            }
            _ if self.busy.is_some() && !(self.tab == Tab::Accounts && key == Char('l')) => {}
            _ => {
                if let Some(row) = rows.get(index) {
                    self.act(paths, key, row);
                }
            }
        }
        false
    }

    fn act(&mut self, paths: &Paths, key: KeyCode, row: &Row) {
        use KeyCode::{Char, Enter};
        match (&row.target, key) {
            (Target::Account(a), Enter) => {
                self.submit(
                    paths,
                    Action::new(
                        "select",
                        json!({"target":a["address"].as_str().or(a["unit"].as_str())}),
                        "Select account".into(),
                    ),
                );
            }
            (Target::Account(a), Char('u' | 'l')) if a["source"] != "safe" && a["source"] != "ledger" => {
                let unit = a["unit"].as_str().unwrap_or_default();
                if key == Char('u') {
                    let mut action = Action::new(
                        "unlock",
                        json!({"target":unit,"select":a["address"],"lockEpoch":self.wallet["lockEpoch"]}),
                        format!("Unlock {unit}"),
                    );
                    action.passwords.push(unit.to_owned());
                    self.submit(paths, action);
                } else {
                    self.submit(paths, Action::new("lock", json!({"target":unit}), format!("Lock {unit}")));
                }
            }
            (Target::Request(id), Char('r')) if self.tab == Tab::Queue => {
                let mut action = Action::new("queue_reject", json!({"id":id}), format!("Reject #{id}"));
                action.details = row.details.clone();
                self.mode = Mode::Confirm(action);
            }
            (Target::Request(id), Char('a' | 's' | 'e')) => {
                let item = &self.items[id];
                if key != Char('a') && !matches!(item.kind, Kind::SafeQueued | Kind::SafeTx) {
                    return;
                }
                self.mode = Mode::Browse;
                self.busy = Some(format!("Preparing #{id}…"));
                self.preparing = true;
                let generation = self.preview_generation;
                let future =
                    action::preview(paths.clone(), self.instance.clone().unwrap(), item.clone(), key == Char('e'));
                self.jobs.spawn(async move { ResultEvent::Preview(generation, future.await) });
            }
            (_, Enter) => self.mode = Mode::Details,
            _ => {}
        }
    }
}

pub async fn run(paths: Paths) -> Result<()> {
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "the TUI requires a terminal; use `rahakott daemon` for headless operation"
    );
    background::ensure(&paths).await?;
    client::handshake(&mut crate::cli::client(&paths).await?).await?;
    let mut terminal = ratatui::try_init()?;
    let result = event_loop(&mut terminal, paths).await;
    ratatui::restore();
    result
}

async fn event_loop(terminal: &mut ratatui::DefaultTerminal, paths: Paths) -> Result<()> {
    let (tx, mut rx) = mpsc::channel(64);
    tokio::spawn(client::watch(paths.clone(), tx));
    let mut events = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut app = App::default();
    loop {
        let rows = app.rows();
        let index = app.reconcile(&rows);
        terminal.draw(|frame| ui::draw(frame, &mut app, &rows, index))?;
        tokio::select! {
            _ = tick.tick() => {}
            _ = tokio::signal::ctrl_c() => break,
            Some(update) = rx.recv() => {
                if matches!(update, Update::Incompatible) { return Err(client::Incompatible.into()); }
                let generation = app.safe_generation;
                let connected = matches!(update, Update::Connected(..));
                app.update(update);
                if app.tab == Tab::Safe && (connected || generation != app.safe_generation) {
                    app.refresh(&paths);
                }
            }
            Some(result) = app.jobs.join_next() => app.finish(result?),
            Some(result) = app.pending_changes.join_next() => app.notify(result?.unwrap_or_else(|e| e.to_string())),
            event = events.next() => {
                let Some(event) = event else {break};
                if let Event::Key(key) = event? && key.kind == KeyEventKind::Press {
                    if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {break;}
                    if app.key(&paths,key.code,&rows,index) {break;}
                }
            }
        }
    }
    app.drain_changes().await
}

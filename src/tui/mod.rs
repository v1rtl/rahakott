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
    collections::BTreeMap,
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
}

enum ResultEvent {
    Disconnect(Result<String>),
    Preview(Action),
    Done(String),
    Safes(Vec<Value>),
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
    busy: Option<String>,
    notice: Option<(String, Instant)>,
    jobs: JoinSet<Result<ResultEvent>>,
}

impl App {
    fn notify(&mut self, message: impl Into<String>) {
        self.notice = Some((message.into(), Instant::now()));
    }

    fn update(&mut self, update: Update) {
        if let Update::Queue(QueueEvent::Updated { item }) = &update
            && let Mode::Confirm(a) | Mode::Password(a, _) = &self.mode
            && a.params["id"].as_u64() == Some(item.id)
            && self.items.get(&item.id).is_some_and(|old| old.data != item.data || old.details != item.details)
        {
            self.mode = Mode::Browse;
            self.notify("Request changed · review it again");
        }
        match update {
            Update::Connected(id, wallet, items) => {
                self.instance = Some(id);
                self.wallet = wallet;
                self.items = items.into_iter().map(|i| (i.id, i)).collect();
                self.notice = None;
            }
            Update::Offline(error) => {
                self.instance = None;
                self.mode = Mode::Browse;
                self.jobs = JoinSet::new();
                self.busy = None;
                self.refreshing = false;
                self.safe_results.clear();
                self.names.clear();
                self.notify(error);
            }
            Update::Names(names) => self.names = names,
            Update::Wallet(wallet) => {
                let old = self.safes();
                self.wallet = wallet;
                if self.safes() != old {
                    self.safe_results.clear();
                    self.safe_error.clear();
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
                                txs.retain(|tx| tx["safeTxHash"] != *hash);
                            }
                        }
                    }
                }
                self.notify(format!("#{id} {reason}"));
            }
        }
        if self.tab == Tab::Safe && self.safes().is_empty() {
            self.tab = Tab::Queue;
            self.mode = Mode::Browse;
        }
        if let Mode::Confirm(a) | Mode::Password(a, _) = &self.mode
            && let Some(id) = a.params["id"].as_u64()
            && !self.items.contains_key(&id)
        {
            self.mode = Mode::Browse;
        }
    }

    fn refresh(&mut self, paths: &Paths) {
        let Some(instance) = self.instance.clone() else { return };
        if self.refreshing {
            return;
        }
        self.refreshing = true;
        let future = client::refresh(paths.clone(), instance, self.safes());
        self.jobs.spawn(async move {
            let results = future.await.unwrap_or_else(|e| vec![json!({"errors":[e.to_string()]})]);
            Ok(ResultEvent::Safes(results))
        });
    }

    fn finish(&mut self, result: Result<ResultEvent>) {
        if let Ok(ResultEvent::Disconnect(outcome)) = result {
            self.notify(outcome.unwrap_or_else(|e| e.to_string()));
            return;
        }
        if let Ok(ResultEvent::Safes(results)) = result {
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
            return;
        }
        self.busy = None;
        match result {
            Ok(ResultEvent::Preview(action)) => {
                if action.params["id"].as_u64().is_some_and(|id| self.items.contains_key(&id)) {
                    self.mode = Mode::Confirm(action);
                    self.scroll = 0;
                }
            }
            Ok(ResultEvent::Done(message)) => self.notify(message),
            Err(error) => self.notify(error.to_string()),
            _ => unreachable!(),
        }
    }

    fn submit(&mut self, paths: &Paths, action: Action) {
        let Some(instance) = self.instance.clone() else { return };
        if !action.passwords.is_empty() {
            self.mode = Mode::Password(action, Zeroizing::default());
            return;
        }
        self.busy =
            Some(if action.ledger { "Confirm on your Ledger…".into() } else { format!("{}…", action.title) });
        let future = action.submit(paths.clone(), instance);
        self.jobs.spawn(async move { future.await.map(ResultEvent::Done) });
    }

    fn select(&mut self, rows: &[Row], index: usize) {
        let page = &mut self.pages[self.tab as usize];
        let index = index.min(rows.len().saturating_sub(1));
        page.key = rows.get(index).map(|row| row.key.clone());
        page.list.select(page.key.as_ref().map(|_| index));
    }

    fn reconcile(&mut self, rows: &[Row]) -> usize {
        let page = &self.pages[self.tab as usize];
        let index = rows
            .iter()
            .position(|row| Some(&row.key) == page.key.as_ref())
            .unwrap_or_else(|| page.list.selected().unwrap_or_default().min(rows.len().saturating_sub(1)));
        self.select(rows, index);
        index
    }

    fn key(&mut self, paths: &Paths, key: KeyCode, rows: &[Row], index: usize) -> bool {
        use KeyCode::{BackTab, Backspace, Char, Down, End, Enter, Esc, Home, PageDown, PageUp, Up};
        if key == Esc {
            if matches!(self.mode, Mode::Filter | Mode::Browse) {
                self.pages[self.tab as usize].query.clear();
            }
            self.mode = Mode::Browse;
            self.scroll = 0;
            return false;
        }
        if key == Char('d') && self.tab == Tab::Connections && matches!(self.mode, Mode::Browse | Mode::Details) {
            let Some(instance) = self.instance.clone() else {
                self.notify("Disconnected from daemon · waiting to reconnect");
                return false;
            };
            if let Some(Row { target: Target::Connection(c), .. }) = rows.get(index) {
                self.mode = Mode::Browse;
                let action = Action::new(
                    "disconnect_account",
                    json!({"account":c["account"],"origin":c["origin"]}),
                    format!("Disconnect {}", crate::rpc::origin_label(c["origin"].as_str().unwrap_or_default())),
                );
                // Revocation must remain available while another request waits for a signer.
                self.notify(format!("{}…", action.title));
                let future = action.submit(paths.clone(), instance);
                self.jobs.spawn(async move { Ok(ResultEvent::Disconnect(future.await)) });
            } else {
                self.notify("No connection selected");
            }
            return false;
        }
        match &mut self.mode {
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
                    if self.tab == Tab::Safe && self.safe_results.is_empty() {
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
            _ if self.instance.is_none() || self.busy.is_some() => {}
            Char('L') if self.tab == Tab::Accounts => {
                self.mode = Mode::Confirm(Action::new("lock", json!({}), "Lock all signers".into()));
            }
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
                    let mut action =
                        Action::new("unlock", json!({"target":unit,"select":a["address"]}), format!("Unlock {unit}"));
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
                self.busy = Some(format!("Preparing #{id}…"));
                let future =
                    action::preview(paths.clone(), self.instance.clone().unwrap(), item.clone(), key == Char('e'));
                self.jobs.spawn(async move { future.await.map(ResultEvent::Preview) });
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
            Some(update) = rx.recv() => app.update(update),
            Some(result) = app.jobs.join_next() => app.finish(result?),
            event = events.next() => {
                let Some(event) = event else {break};
                if let Event::Key(key) = event? && key.kind == KeyEventKind::Press {
                    if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {break;}
                    if app.key(&paths,key.code,&rows,index) {break;}
                }
            }
        }
    }
    Ok(())
}

use super::{App, Mode, Row, Tab, rows::Target};
use ratatui::{
    Frame,
    layout::{Constraint::*, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, List, ListItem, Paragraph, Tabs, Wrap},
};

const HELP: &str = "\
Tab / Shift-Tab    Next / previous tab
1–4                Jump to tab
j/k or ↓/↑         Navigate or scroll details
g/G                First / last row
PgUp / PgDn        Scroll a page
/                  Search · Enter keeps the filter · Esc clears it
Enter              Select account or inspect row
Esc                Back / cancel
q or Ctrl-C        Quit · daemon stays running

Accounts
u   Unlock signer and select address
l   Lock the entire signer (including sibling addresses)
L   Lock all signers
U   Show unlocked only

Connections
d   Revoke this origin's access to this account

Queue
a   Review approval · y confirms
r   Reject request

Safe transactions
s   Sign with suggested owners
e   Sign if needed and execute using a funded account or relay
R   Refresh Safe Queue from the service";

fn accent() -> Style {
    let style = Style::default().add_modifier(Modifier::BOLD);
    if console::colors_enabled() { style.fg(Color::Cyan) } else { style }
}

fn panel(frame: &mut Frame, area: Rect, title: &str, body: &str, scroll: &mut u16) {
    let block = Block::bordered().title(format!(" {title} ")).title_style(accent());
    let inner = block.inner(area);
    let paragraph = Paragraph::new(body).wrap(Wrap { trim: false });
    if *scroll != 0 {
        let last = paragraph.line_count(inner.width).saturating_sub(inner.height as usize);
        *scroll = (*scroll).min(last.try_into().unwrap_or(u16::MAX));
    }
    frame.render_widget(paragraph.block(block).scroll((*scroll, 0)), area);
}

pub fn draw(frame: &mut Frame, app: &mut App, rows: &[Row], index: usize) {
    let [header, tabs, body, progress, status, footer] =
        Layout::vertical([Length(1), Length(1), Min(1), Length(u16::from(app.busy.is_some())), Length(1), Length(1)])
            .areas(frame.area());
    if let Some(busy) = &app.busy {
        frame.render_widget(Paragraph::new(busy.as_str()).style(accent()), progress);
    }
    let selected = app
        .accounts()
        .find(|a| a["selected"] == true)
        .and_then(|a| a["address"].as_str())
        .unwrap_or("no account selected");
    let state = if app.instance.is_some() { "● connected" } else { "○ reconnecting" };
    frame.render_widget(Paragraph::new(format!(" rahakott   {state}   {selected}")).style(accent()), header);
    let connections = app.wallet["connections"].as_array().map_or(0, Vec::len);
    let queue = app.queue_items().count();
    let mut titles = vec!["Accounts".to_owned(), format!("Connections {connections}"), format!("Queue {queue}")];
    if !app.safes().is_empty() {
        titles.push(format!("Safe Queue {}", app.safe_rows().len()));
    }
    frame.render_widget(
        Tabs::new(titles).select(app.tab as usize).highlight_style(accent().add_modifier(Modifier::REVERSED)),
        tabs,
    );
    let row = rows.get(index);
    let hints = match &app.mode {
        Mode::Help => {
            panel(frame, body, "Keyboard shortcuts", HELP, &mut app.scroll);
            "↑↓ scroll   Esc back"
        }
        Mode::Details => {
            panel(frame, body, "Details", row.map_or("No selection", |r| &r.details), &mut app.scroll);
            match app.tab {
                Tab::Connections => "d disconnect   Esc back",
                Tab::Queue if matches!(row.map(|r| &r.target), Some(Target::ReadOnly)) => "Read only   ↑↓ scroll   Esc back",
                Tab::Queue => "a approve   r reject   e execute Safe   ↑↓ scroll   Esc back",
                Tab::Safe if matches!(row.map(|r| &r.target), Some(Target::Request(_))) => {
                    "s sign   e execute   ↑↓ scroll   Esc back"
                }
                _ => "↑↓ scroll   Esc back",
            }
        }
        Mode::Confirm(action) => {
            panel(frame, body, &format!("{}?", action.title), &action.details, &mut app.scroll);
            "y confirm   n / Esc cancel   ↑↓ scroll"
        }
        Mode::Password(action, input) => {
            let area = body.centered(Max(72), Max(7));
            let prompt = format!("\n {}\n Password: {}", action.passwords[0], "•".repeat(input.chars().count()));
            panel(frame, area, &action.title, &prompt, &mut 0);
            "Enter submit   Esc cancel"
        }
        Mode::Interrupted(reason) => {
            panel(frame, body, "Cancelled", reason, &mut 0);
            "Esc dismiss"
        }
        Mode::Filter | Mode::Browse => {
            let split = matches!(app.tab, Tab::Queue | Tab::Safe) && body.height >= 14 && row.is_some();
            let [top, bottom] = Layout::vertical([Percentage(if split { 45 } else { 100 }), Min(0)]).areas(body);
            let page = &mut app.pages[app.tab as usize];
            let title = match app.tab {
                Tab::Accounts if app.unlocked => "Unlocked accounts",
                Tab::Accounts => "Address · status · signer · source · ENS",
                Tab::Connections => "Origin · chain · account",
                Tab::Queue => "Request · origin · chain · method",
                Tab::Safe => "Safe · chain · nonce · signatures",
            };
            if rows.is_empty() {
                let message = match app.tab {
                    _ if !page.query.is_empty() => "No matches",
                    Tab::Accounts => "No accounts to show",
                    Tab::Connections => "No connected dapps",
                    Tab::Queue => "No pending requests",
                    Tab::Safe if app.refreshing => "Loading proposals…",
                    Tab::Safe if !app.safe_error.is_empty() => "Safe queue unavailable · R to retry",
                    Tab::Safe => "No pending proposals · R to refresh",
                };
                panel(frame, top, title, message, &mut 0);
            } else {
                let list = List::new(rows.iter().map(|r| ListItem::new(r.label.replace(['\r', '\n'], " "))))
                    .block(Block::bordered().title(format!(" {title} ")))
                    .highlight_symbol("› ")
                    .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
                frame.render_stateful_widget(list, top, &mut page.list);
            }
            if split && let Some(row) = row {
                panel(frame, bottom, "Details", &row.details, &mut 0);
            }
            match app.tab {
                Tab::Accounts => "Enter select   u unlock   l lock   L lock all   U unlocked",
                Tab::Connections => "Enter details   d disconnect",
                Tab::Safe if matches!(row.map(|r| &r.target), Some(Target::ReadOnly)) => "Enter details   R refresh",
                Tab::Safe => "Enter details   s sign   e execute   R refresh",
                Tab::Queue if matches!(row.map(|r| &r.target), Some(Target::ReadOnly)) => "Enter details   Read only",
                Tab::Queue => "Enter details   a approve   r reject   e execute Safe",
            }
        }
    };
    let message = if matches!(app.mode, Mode::Filter) || status.is_empty() {
        app.shown_since = None;
        format!("Search: {}▏", app.pages[app.tab as usize].query)
    } else if let Some(notice) = app.notice(std::time::Instant::now()) {
        notice.to_owned()
    } else if app.tab == Tab::Safe && app.refreshing {
        "Refreshing proposals…".into()
    } else if app.tab == Tab::Safe && !app.safe_error.is_empty() {
        app.safe_error.clone()
    } else if !app.pages[app.tab as usize].query.is_empty() {
        format!("Filter: {} · Esc clear", app.pages[app.tab as usize].query)
    } else {
        "↑↓ navigate   Tab switch   / search   ? help   q quit".into()
    };
    frame.render_widget(Paragraph::new(message), status);
    frame.render_widget(Paragraph::new(hints).style(accent()), footer);
}

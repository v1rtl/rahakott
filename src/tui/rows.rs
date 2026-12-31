use super::{App, Tab, action};
use crate::{cli, queue::Kind, rpc::origin_label};
use alloy::primitives::U256;
use serde_json::{Value, json};

pub struct Row {
    pub key: String,
    pub label: String,
    pub details: String,
    pub target: Target,
}

pub enum Target {
    Account(Value),
    Connection(Value),
    Request(u64),
    ReadOnly,
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

fn fields(rows: &Value) -> String {
    rows.as_array()
        .into_iter()
        .flatten()
        .map(|r| format!("{}: {}", text(&r[0]), text(&r[1])))
        .collect::<Vec<_>>()
        .join("\n")
}

impl App {
    pub fn accounts(&self) -> impl Iterator<Item = &Value> {
        self.wallet["accounts"].as_array().into_iter().flatten()
    }

    pub fn safes(&self) -> Vec<String> {
        self.accounts().filter(|a| a["source"] == "safe").map(|a| text(&a["address"]).to_owned()).collect()
    }

    pub fn rows(&self) -> Vec<Row> {
        let mut rows = vec![];
        match self.tab {
            Tab::Accounts => {
                for a in self.accounts() {
                    if self.unlocked && a["unlocked"] != true {
                        continue;
                    }
                    let mut a = a.clone();
                    a["ens"] = json!(self.names.get(text(&a["address"])));
                    let label = cli::account_line(&a);
                    rows.push(Row {
                        key: format!("{}:{}:{}", a["unit"], a["index"], a["address"]),
                        details: label.clone(),
                        label,
                        target: Target::Account(a),
                    });
                }
            }
            Tab::Connections => {
                for c in self.wallet["connections"].as_array().into_iter().flatten() {
                    let origin = origin_label(text(&c["origin"]));
                    let chain = text(&c["chain"]);
                    let account = text(&c["account"]);
                    rows.push(Row {
                        key: format!("{account}:{origin}"),
                        label: format!("{origin:<26}  {chain:<12}  {account}"),
                        details: format!("Origin: {origin}\nAccount: {account}\nNetwork: {chain}"),
                        target: Target::Connection(c.clone()),
                    });
                }
            }
            Tab::Queue => {
                for item in self.queue_items() {
                    rows.push(Row {
                        key: item.id.to_string(),
                        label: format!(
                            "#{:<4} {:<20} {:<12} {}  {}",
                            item.id,
                            origin_label(&item.origin),
                            item.chain,
                            item.method,
                            item.summary
                        ),
                        details: action::details(item, &item.details),
                        target: request_target(item),
                    });
                }
            }
            Tab::Safe => rows = self.safe_rows(),
        }
        let query = self.pages[self.tab as usize].query.to_lowercase();
        if !query.is_empty() {
            rows.retain(|row| row.label.to_lowercase().contains(&query) || row.details.to_lowercase().contains(&query));
        }
        rows
    }

    pub fn queue_items(&self) -> impl Iterator<Item = &crate::queue::Item> {
        let mismatches: std::collections::BTreeSet<_> = self.safe_results.iter()
            .flat_map(|s| s["chains"].as_array().into_iter().flatten())
            .flat_map(|c| c["txs"].as_array().into_iter().flatten())
            .filter(|t| t["hashMismatch"] == true)
            .map(|t| text(&t["safeTxHash"]))
            .collect();
        self.items.values().filter(move |item| {
            item.kind != Kind::SafeQueued || !mismatches.contains(text(&item.data["safeTxHash"]))
        })
    }

    // The service also returns proposals we cannot act on. Prefer live queue entries by hash.
    pub fn safe_rows(&self) -> Vec<Row> {
        let mut rows = vec![];
        for item in self.queue_items().filter(|i| i.kind == Kind::SafeQueued) {
            let data = &item.data;
            let nonce = serde_json::from_value::<U256>(data["tx"]["nonce"].clone()).unwrap_or_default();
            let safe = self
                .accounts()
                .find(|a| a["address"] == data["safe"])
                .map(|a| text(&a["unit"]))
                .unwrap_or_else(|| text(&data["safe"]));
            let mut details = action::details(item, &item.details);
            for owner in data["owners"].as_array().into_iter().flatten() {
                let status = if data["signatures"][text(owner)].is_null() { "waiting" } else { "signed" };
                details.push_str(&format!("\n{status}: {}", text(owner)));
            }
            rows.push((
                (safe, item.chain.as_str(), nonce),
                Row {
                    key: text(&data["safeTxHash"]).to_owned(),
                    label: format!("{safe}  {}  {}", item.chain, item.summary),
                    details,
                    target: request_target(item),
                },
            ));
        }
        for result in &self.safe_results {
            let safe = text(&result["label"]);
            for chain in result["chains"].as_array().into_iter().flatten() {
                let name = text(&chain["chain"]);
                for tx in chain["txs"].as_array().into_iter().flatten() {
                    let mismatch = tx["hashMismatch"] == true;
                    if !mismatch && (!tx["queueId"].is_null() || self.items.values().any(|i| i.data["safeTxHash"] == tx["safeTxHash"]))
                    {
                        continue;
                    }
                    let nonce = text(&tx["nonce"]).parse::<U256>().unwrap_or_default();
                    let signed = tx["signed"].as_array().map_or(0, Vec::len);
                    rows.push((
                        (safe, name, nonce),
                        Row {
                            key: if mismatch { format!("warning:{}", text(&tx["safeTxHash"])) } else { text(&tx["safeTxHash"]).to_owned() },
                            label: format!(
                                "{safe}  {name}  nonce {nonce}  {signed}/{}  {}  {}",
                                chain["threshold"],
                                text(&tx["status"]),
                                text(&tx["summary"])
                            ),
                            details: format!("Read only · {}\n{}", text(&tx["status"]), fields(&tx["details"])),
                            target: Target::ReadOnly,
                        },
                    ));
                }
            }
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows.into_iter().map(|(_, row)| row).collect()
    }
}

fn request_target(item: &crate::queue::Item) -> Target {
    if item.waiting_for().is_some() { Target::ReadOnly } else { Target::Request(item.id) }
}

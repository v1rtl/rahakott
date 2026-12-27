use std::{collections::BTreeMap, time::Duration};

use anyhow::{Result, ensure};
use serde_json::{Value, json};
use tokio::sync::mpsc::Sender;

use crate::{
    cli,
    config::Paths,
    control::Client,
    queue::{Item, QueueEvent},
};

pub enum Update {
    Connected(String, Value, Vec<Item>),
    Wallet(Value),
    Names(BTreeMap<String, String>),
    Queue(QueueEvent),
    Offline(String),
}

pub async fn connect(paths: &Paths, instance: &str) -> Result<Client> {
    let mut c = cli::client(paths).await?;
    // Queue IDs start over when a daemon restarts. Check on the same socket as the action.
    ensure!(c.call("instance", json!({})).await? == instance, "daemon restarted; review the request again");
    Ok(c)
}

pub async fn watch(paths: Paths, tx: Sender<Update>) {
    while !tx.is_closed() {
        if let Err(e) = session(&paths, &tx).await {
            let _ = tx.send(Update::Offline(e.to_string())).await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn addresses(wallet: &Value) -> Vec<&str> {
    wallet["accounts"].as_array().into_iter().flatten().filter_map(|a| a["address"].as_str()).collect()
}

async fn names(paths: &Paths) -> Result<BTreeMap<String, String>> {
    let rows = cli::client(paths).await?.call("accounts", json!({})).await?;
    Ok(rows
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| Some((a["address"].as_str()?.to_owned(), a["ens"].as_str()?.to_owned())))
        .collect())
}

async fn session(paths: &Paths, tx: &Sender<Update>) -> Result<()> {
    let mut wallet = cli::client(paths).await?;
    let instance = wallet.call("instance", json!({})).await?;
    let id = instance.as_str().unwrap_or_default();
    let mut queue = connect(paths, id).await?;
    let mut snapshot = wallet.call("wallet_subscribe", json!({})).await?;
    let items = queue.call("queue_subscribe", json!({"resync":true})).await?;
    tx.send(Update::Connected(id.to_owned(), snapshot.clone(), serde_json::from_value(items)?)).await?;
    let mut lookup = Box::pin(names(paths));
    let mut loading = true;
    loop {
        let update = tokio::select! {
            _ = tx.closed() => return Ok(()),
            line = wallet.next_line() => {
                let next = serde_json::from_str(&line?)?;
                if addresses(&snapshot) != addresses(&next) {
                    lookup = Box::pin(names(paths));
                    loading = true;
                }
                snapshot = next;
                Update::Wallet(snapshot.clone())
            }
            line = queue.next_line() => Update::Queue(serde_json::from_str(&line?)?),
            result = &mut lookup, if loading => {
                loading = false;
                Update::Names(result?)
            }
        };
        tx.send(update).await?;
    }
}

pub async fn refresh(paths: Paths, instance: String, safes: Vec<String>) -> Result<Vec<Value>> {
    let mut c = connect(&paths, &instance).await?;
    let mut results = vec![];
    for safe in safes {
        results.push(c.call("safe_queue", json!({"target":safe})).await?);
    }
    Ok(results)
}

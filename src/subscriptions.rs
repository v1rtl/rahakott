//! Chain subscriptions (`newHeads`, `logs`, `newPendingTransactions`, …) for WebSocket clients.
//! A chain with a `ws` URL gets real upstream subscriptions; otherwise `newHeads`, `logs` and
//! `newPendingTransactions` are polled over HTTP.

use std::{sync::Arc, time::Duration};

use alloy::providers::Provider;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use crate::{daemon::Daemon, rpc::RpcError};

/// Most blocks replayed per poll, so a stalled client doesn't flood after a long gap.
const MAX_BLOCKS_PER_POLL: u64 = 32;

/// Starts an upstream subscription. Dropping the returned sender stops it.
pub async fn start(
    d: &Arc<Daemon>,
    chain_id: u64,
    params: Vec<Value>,
    sub_id: String,
    out: mpsc::UnboundedSender<String>,
) -> Result<oneshot::Sender<()>, RpcError> {
    let (cancel, cancelled) = oneshot::channel();
    if d.chain(chain_id).ok_or_else(|| RpcError::unknown_chain(chain_id))?.ws.is_some() {
        let provider = d.ws_provider(chain_id).await?;
        let mut sub = provider
            .subscribe::<_, Value>(params)
            .await
            .map_err(RpcError::from_transport)?;
        tokio::spawn(async move {
            tokio::pin!(cancelled);
            loop {
                tokio::select! {
                    _ = &mut cancelled => break,
                    item = sub.recv() => match item {
                        Ok(result) => {
                            if out.send(notification(&sub_id, result)).is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    },
                }
            }
            let _ = provider.unsubscribe(*sub.local_id()).await;
        });
        return Ok(cancel);
    }

    let kind = params.first().and_then(Value::as_str).unwrap_or_default().to_owned();
    let interval = Duration::from_millis(d.config.poll_interval_ms);
    let poller = match kind.as_str() {
        "newHeads" => Poller::Heads { last: block_number(d, chain_id).await? },
        "logs" => {
            let filter = params.get(1).cloned().unwrap_or_else(|| json!({}));
            if !filter.is_object() {
                return Err(RpcError::invalid_params("logs filter must be an object"));
            }
            Poller::Logs { last: block_number(d, chain_id).await?, filter }
        }
        "newPendingTransactions" => {
            let filter = d.raw(chain_id, "eth_newPendingTransactionFilter", json!([])).await.map_err(|e| {
                RpcError::new(-32601, format!("upstream can't filter pending transactions ({}); set `ws` for chain {chain_id}", e.message))
            })?;
            Poller::Pending { filter }
        }
        other => {
            return Err(RpcError::new(
                -32601,
                format!("subscription `{other}` needs a WebSocket upstream; set `ws` for chain {chain_id}"),
            ));
        }
    };

    let d = d.clone();
    tokio::spawn(async move {
        tokio::pin!(cancelled);
        let mut poller = poller;
        'poll: loop {
            tokio::select! {
                _ = &mut cancelled => break,
                _ = out.closed() => break,
                _ = tokio::time::sleep(interval) => {}
            }
            match poller.poll(&d, chain_id).await {
                Ok(results) => {
                    for result in results {
                        if out.send(notification(&sub_id, result)).is_err() {
                            break 'poll;
                        }
                    }
                }
                Err(err) => tracing::debug!(sub_id, err = err.message, "subscription poll failed"),
            }
        }
        if let Poller::Pending { filter } = poller {
            let _ = d.raw(chain_id, "eth_uninstallFilter", json!([filter])).await;
        }
    });
    Ok(cancel)
}

enum Poller {
    Heads { last: u64 },
    Logs { last: u64, filter: Value },
    Pending { filter: Value },
}

impl Poller {
    async fn poll(&mut self, d: &Daemon, chain_id: u64) -> Result<Vec<Value>, RpcError> {
        match self {
            Self::Heads { last } => {
                let head = block_number(d, chain_id).await?;
                let from = (*last + 1).max(head.saturating_sub(MAX_BLOCKS_PER_POLL - 1));
                let mut heads = vec![];
                for number in from..=head {
                    let mut block = d.raw(chain_id, "eth_getBlockByNumber", json!([format!("{number:#x}"), false])).await?;
                    if let Some(block) = block.as_object_mut() {
                        // newHeads carries the header only.
                        for key in ["transactions", "uncles", "withdrawals", "size", "totalDifficulty"] {
                            block.remove(key);
                        }
                    } else {
                        return Err(RpcError::internal(format!("missing block {number}")));
                    }
                    heads.push(block);
                }
                // A failed poll discards the entire vector, so commit only a complete range.
                *last = (*last).max(head);
                Ok(heads)
            }
            Self::Logs { last, filter } => {
                let head = block_number(d, chain_id).await?;
                if head <= *last {
                    return Ok(vec![]);
                }
                let from = (*last + 1).max(head.saturating_sub(MAX_BLOCKS_PER_POLL - 1));
                let mut query = filter.clone();
                query["fromBlock"] = json!(format!("{from:#x}"));
                query["toBlock"] = json!(format!("{head:#x}"));
                let logs = d.raw(chain_id, "eth_getLogs", json!([query])).await?;
                *last = head;
                Ok(logs.as_array().cloned().unwrap_or_default())
            }
            Self::Pending { filter } => {
                let hashes = d.raw(chain_id, "eth_getFilterChanges", json!([filter])).await?;
                Ok(hashes.as_array().cloned().unwrap_or_default())
            }
        }
    }
}

async fn block_number(d: &Daemon, chain_id: u64) -> Result<u64, RpcError> {
    d.provider(chain_id)?.get_block_number().await.map_err(RpcError::from_transport)
}

fn notification(sub_id: &str, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "method": "eth_subscription",
        "params": { "subscription": sub_id, "result": result }
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn failed_head_range_replays_from_the_first_undelivered_block() {
        let (d, rpc) = Daemon::mock();
        let mut poller = Poller::Heads { last: 10 };
        let first = json!({"number": "0xb"});
        let second = json!({"number": "0xc"});
        rpc.push_success(&"0xc");
        rpc.push_success(&first);
        rpc.push_failure_msg("temporary failure");
        assert!(poller.poll(&d, 1).await.is_err());
        rpc.push_success(&"0xc");
        rpc.push_success(&first);
        rpc.push_success(&second);
        assert_eq!(poller.poll(&d, 1).await.unwrap(), vec![first, second]);
    }

    #[tokio::test]
    async fn closing_output_uninstalls_pending_filter() {
        let (d, rpc) = Daemon::mock();
        let (out, rx) = mpsc::unbounded_channel();
        rpc.push_success(&"0x42");
        rpc.push_success(&true);
        drop(rx);
        let _cancel = start(&d, 1, vec![json!("newPendingTransactions")], "sub".into(), out).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while rpc.requests().len() < 2 {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        let requests = rpc.requests();
        assert_eq!(requests[1].method(), "eth_uninstallFilter");
        assert_eq!(requests[1].params().unwrap().get(), r#"["0x42"]"#);
    }
}

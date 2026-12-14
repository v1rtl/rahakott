//! HTTP and WebSocket on one port, like Frame's `127.0.0.1:1248`.

use std::{collections::HashMap, sync::Arc};

use anyhow::Context;
use axum::{
    Router,
    body::Bytes,
    extract::{
        Query, State,
        ws::{Message, WebSocket, WebSocketUpgrade, rejection::WebSocketUpgradeRejection},
    },
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
    routing::get,
};
use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::{
    sync::{broadcast::error::RecvError, mpsc},
    task::JoinSet,
};
use tower_http::cors::CorsLayer;

use crate::{
    daemon::Daemon,
    rpc::{self, Conn, Source},
};

pub async fn serve(d: Arc<Daemon>) -> anyhow::Result<()> {
    let listen = d.config.listen;
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("can't listen on {listen} (is Frame running?)"))?;
    tracing::info!("JSON-RPC listening on http://{listen} and ws://{listen}");
    let app = Router::new()
        .route("/", get(ws_handler).post(http_handler))
        .layer(CorsLayer::permissive())
        .with_state(d);
    axum::serve(listener, app).await?;
    Ok(())
}

fn origin_header(headers: &HeaderMap) -> Option<String> {
    headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()).map(str::to_owned)
}

async fn http_handler(State(d): State<Arc<Daemon>>, headers: HeaderMap, body: Bytes) -> Response {
    let source = Source { header_origin: origin_header(&headers), extension: None, conn: None };
    let payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return axum::Json(json!({
                "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": "Parse error" }
            }))
            .into_response();
        }
    };
    let response = match payload {
        Value::Array(batch) => {
            let responses = futures::future::join_all(batch.into_iter().map(|p| rpc::handle(&d, &source, p))).await;
            Value::Array(responses.into_iter().flatten().collect())
        }
        single => rpc::handle(&d, &source, single).await.unwrap_or(Value::Null),
    };
    axum::Json(response).into_response()
}

async fn ws_handler(
    State(d): State<Arc<Daemon>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let Ok(ws) = ws else {
        return format!("{} — send JSON-RPC over POST or WebSocket\n", rpc::CLIENT_VERSION).into_response();
    };
    let origin = origin_header(&headers);
    let extension = rpc::parse_extension(origin.as_deref(), query.get("identity").map(String::as_str));
    ws.on_upgrade(move |socket| connection(d, socket, origin, extension))
}

async fn connection(d: Arc<Daemon>, socket: WebSocket, origin: Option<String>, extension: Option<rpc::Extension>) {
    let (mut sink, mut stream) = socket.split();
    let (out, mut outgoing) = mpsc::unbounded_channel::<String>();
    let conn = Arc::new(Conn { subs: Default::default(), upstream: Default::default(), out });
    let source = Arc::new(Source { header_origin: origin, extension, conn: Some(conn.clone()) });

    let writer = tokio::spawn(async move {
        while let Some(msg) = outgoing.recv().await {
            if sink.send(Message::Text(msg.into())).await.is_err() {
                break;
            }
        }
    });

    let notifier = {
        let d = d.clone();
        let conn = conn.clone();
        let mut events = d.events.subscribe();
        tokio::spawn(async move {
            loop {
                let event = match events.recv().await {
                    Ok(event) => event,
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                };
                for msg in rpc::notifications(&d, &conn, &event) {
                    let _ = conn.out.send(msg);
                }
            }
        })
    };

    // Each request runs on its own task so queued requests don't block the socket. Dropping the
    // set when the socket closes cancels them, which removes their queue items.
    let mut requests = JoinSet::new();
    while let Some(Ok(msg)) = stream.next().await {
        while requests.try_join_next().is_some() {}
        let text = match msg {
            Message::Text(text) => text.to_string(),
            Message::Binary(bin) => String::from_utf8_lossy(&bin).into_owned(),
            Message::Close(_) => break,
            _ => continue,
        };
        let Ok(payload) = serde_json::from_str::<Value>(&text) else {
            tracing::warn!("invalid payload over WebSocket");
            continue;
        };
        let (d, source, conn) = (d.clone(), source.clone(), conn.clone());
        requests.spawn(async move {
            if let Some(response) = rpc::handle(&d, &source, payload).await {
                let _ = conn.out.send(response.to_string());
            }
        });
    }
    requests.abort_all();
    conn.upstream.lock().unwrap().clear();
    notifier.abort();
    writer.abort();
}

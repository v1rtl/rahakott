use super::*;
use crate::{config::Config, control::Client, daemon::Daemon};
use alloy::primitives::Address;
use ratatui::{Terminal, backend::TestBackend};

#[tokio::test]
async fn startup_reuses_a_live_socket_and_serializes_daemons_per_home() {
    let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(uuid::Uuid::new_v4().to_string());
    let paths = Paths::new(Some(home.clone())).unwrap();
    let lock = background::lock(&paths).unwrap();
    assert!(background::lock(&paths).is_err());
    let listener = tokio::net::UnixListener::bind(&paths.socket).unwrap();
    background::ensure(&paths).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), listener.accept()).await.unwrap().unwrap();
    assert!(!home.join("daemon.log").exists());
    drop(listener);
    drop(lock);
    assert!(background::lock(&paths).is_ok());
    std::fs::remove_dir_all(home).unwrap();
}

fn request(id: u64, kind: Kind) -> Item {
    Item {
        id,
        kind,
        origin: "app.example".into(),
        method: "eth_sign".into(),
        account: None,
        account_name: None,
        chain_id: 1,
        chain: "ethereum".into(),
        created_at: 1,
        expires_at: u64::MAX,
        summary: format!("Request {id}"),
        details: vec![],
        data: json!({"safeTxHash": format!("hash-{id}")}),
        history: vec![],
    }
}

fn render(app: &mut App, width: u16) -> String {
    let rows = app.rows();
    let index = app.reconcile(&rows);
    let mut term = Terminal::new(TestBackend::new(width, 24)).unwrap();
    term.draw(|frame| ui::draw(frame, app, &rows, index)).unwrap();
    term.backend().buffer().content.iter().map(|cell| cell.symbol()).collect()
}

#[test]
fn queue_selection_survives_removal_and_confirmation_cannot_retarget() {
    let mut app = App::default();
    app.update(Update::Connected(
        "test".into(),
        json!({}),
        vec![request(1, Kind::Sign), request(2, Kind::Sign), request(3, Kind::Sign)],
    ));
    app.tab = Tab::Queue;
    app.select(&app.rows(), 1);
    app.update(Update::Queue(QueueEvent::Removed { id: 1, reason: "expired".into() }));
    let rows = app.rows();
    let index = app.reconcile(&rows);
    assert_eq!(rows[index].key, "2");
    app.key(&Paths::new(Some(".".into())).unwrap(), KeyCode::Char('r'), &rows, index);
    assert!(render(&mut app, 80).contains("Reject #2?"));
    app.update(Update::Queue(QueueEvent::Removed { id: 2, reason: "expired".into() }));
    assert!(matches!(app.mode, Mode::Browse));
    assert!(render(&mut app, 45).contains("Request 3"));
}

#[test]
fn safe_visibility_and_dapp_requests_follow_wallet_updates() {
    let mut app = App::default();
    assert!(!render(&mut app, 90).contains("Safe Queue"));
    app.update(Update::Connected(
        "test".into(),
        json!({"accounts":[{"source":"safe","unit":"safe:test","threshold":"2 of 3","address": Address::ZERO}]}),
        vec![request(1, Kind::SafeTx), request(2, Kind::SafeQueued)],
    ));
    let screen = render(&mut app, 110);
    assert!(screen.contains("Safe Queue 1"));
    assert!(screen.contains("2 of 3"));
    app.tab = Tab::Safe;
    assert_eq!(app.rows()[0].key, "hash-2");
    app.update(Update::Wallet(json!({"accounts":[]})));
    assert!(app.tab == Tab::Queue);
    assert_eq!(app.rows().len(), 1);
    assert_eq!(app.rows()[0].key, "1");
}

#[test]
fn password_is_masked_and_cancellation_drops_the_action() {
    let mut app = App::default();
    let mut action = Action::new("unlock", json!({}), "Unlock".into());
    action.passwords.push("test".into());
    app.mode = Mode::Password(action, Zeroizing::new("secret".to_owned()));
    let screen = render(&mut app, 80);
    assert!(screen.contains("••••••"));
    assert!(!screen.contains("secret"));
    app.key(&Paths::new(Some(".".into())).unwrap(), KeyCode::Esc, &[], 0);
    assert!(matches!(app.mode, Mode::Browse));
    assert!(app.jobs.is_empty());
}

#[tokio::test]
async fn disconnect_only_revokes_the_specified_grant_and_updates_subscribers() {
    let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(uuid::Uuid::new_v4().to_string());
    let paths = Paths::new(Some(home.clone())).unwrap();
    let config = Config {
        offline: true,
        foundry_keystores: vec![],
        frame_signers: Some(home.join("frame")),
        ..Default::default()
    };
    let d = Daemon::new(config, paths).unwrap();
    let first = Address::repeat_byte(1);
    let second = Address::repeat_byte(2);
    for account in [first, second] {
        d.state.lock().unwrap().selected = Some(account);
        d.connect("app.example").unwrap();
    }
    let mut watcher = Client::for_test(d.clone());
    let state = watcher.call("wallet_subscribe", json!({})).await.unwrap();
    assert_eq!(state["connections"].as_array().unwrap().len(), 2);
    let instance = Client::for_test(d.clone()).call("instance", json!({})).await.unwrap();
    let mut app = App::default();
    app.update(Update::Connected(instance.as_str().unwrap().into(), state, vec![]));
    app.tab = Tab::Connections;
    tokio::select! {
        biased;
        result = crate::control::serve(d.clone()) => panic!("control server exited: {result:?}"),
        _ = async {
            for details in [true, false] {
                let rows = app.rows();
                let index = app.reconcile(&rows);
                if details {
                    app.key(&d.paths, KeyCode::Enter, &rows, index);
                    assert!(render(&mut app, 100).contains("d disconnect"));
                }
                app.key(&d.paths, KeyCode::Char('d'), &rows, index);
                assert!(matches!(app.mode, Mode::Browse));
                let result = app.jobs.join_next().await.unwrap().unwrap().unwrap();
                app.finish(Ok(result));
                let line = tokio::time::timeout(Duration::from_secs(3), watcher.next_line()).await.unwrap().unwrap();
                app.update(Update::Wallet(serde_json::from_str(&line).unwrap()));
                if details {
                    assert_eq!(app.rows().len(), 1);
                    assert_eq!(app.wallet["connections"][0]["account"], json!(second));
                }
            }
        } => {}
    }
    assert!(app.rows().is_empty());
    assert_eq!(d.selected(), Some(second));
    std::fs::remove_dir_all(home).unwrap();
}

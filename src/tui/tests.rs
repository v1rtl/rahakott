use super::*;
use crate::{config::Config, control::Client, daemon::Daemon};
use alloy::primitives::Address;
use ratatui::{Terminal, backend::TestBackend};

#[tokio::test]
async fn incompatible_daemon_stops_reconnecting() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir_all(&home).unwrap();
    let paths = Paths::new(Some(home.clone())).unwrap();
    let listener = tokio::net::UnixListener::bind(&paths.socket).unwrap();
    let (tx, mut rx) = mpsc::channel(2);
    let task = tokio::spawn(client::watch(paths, tx));
    let (socket, _) = listener.accept().await.unwrap();
    let (read, mut write) = socket.into_split();
    let line = BufReader::new(read).lines().next_line().await.unwrap().unwrap();
    assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["method"], "tui_v1");
    write.write_all(b"{\"error\":{\"code\":-32000,\"message\":\"unknown method\"}}\n").await.unwrap();
    assert!(matches!(rx.recv().await, Some(Update::Incompatible)));
    task.await.unwrap();
    std::fs::remove_dir_all(home).unwrap();
}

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
        revision: 0,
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

fn press(app: &mut App, key: KeyCode) {
    let rows = app.rows();
    let index = app.reconcile(&rows);
    assert!(!app.key(&Paths::new(Some(".".into())).unwrap(), key, &rows, index));
}

fn pending() -> App {
    let mut app = App::default();
    app.update(Update::Connected("test".into(), json!({}), vec![request(1, Kind::Sign)]));
    app.tab = Tab::Queue;
    app
}

fn approval() -> Action {
    Action::new("queue_approve", json!({"id":1,"revision":0}), "Approve #1".into())
}

#[test]
fn delayed_preview_cannot_confirm_a_revised_request() {
    let mut app = pending();
    let mut changed = request(1, Kind::Sign);
    changed.revision += 1;
    app.update(Update::Queue(QueueEvent::Updated { item: changed }));
    app.finish(ResultEvent::Preview(0, Ok(approval())));
    assert!(matches!(app.mode, Mode::Browse));
    assert!(render(&mut app, 90).contains("Request changed"));
}

#[test]
fn interrupted_password_never_routes_input_to_shortcuts() {
    let mut revised = request(1, Kind::Sign);
    revised.revision += 1;
    for update in [
        Update::Offline("lost connection".into()),
        Update::Queue(QueueEvent::Removed { id: 1, reason: "expired".into() }),
        Update::Queue(QueueEvent::Updated { item: revised }),
    ] {
        let mut app = pending();
        app.mode = Mode::Password(approval(), Zeroizing::new("partial".to_owned()));
        app.update(update);
        for c in "q/1asd".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        press(&mut app, KeyCode::Enter);
        assert!(matches!(app.mode, Mode::Interrupted(_)));
        assert!(app.jobs.is_empty());
        assert!(app.tab == Tab::Queue);
        assert!(app.pages.iter().all(|p| p.query.is_empty()));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.mode, Mode::Browse));
    }
}

#[test]
fn disappearing_connection_cannot_retarget_details_shortcut() {
    let mut app = pending();
    app.tab = Tab::Connections;
    let a = json!({"origin":"one","account":"alice"});
    let b = json!({"origin":"two","account":"bob"});
    app.update(Update::Wallet(json!({"connections":[a,b]})));
    press(&mut app, KeyCode::Enter);
    app.update(Update::Wallet(json!({"connections":[b]})));
    press(&mut app, KeyCode::Char('d'));
    assert!(app.jobs.is_empty());
    assert!(matches!(app.mode, Mode::Interrupted(_)));
}

#[tokio::test]
async fn reconnect_keeps_action_socket_and_reports_lost_responses() {
    let mut app = pending();
    app.submitted = Some(Submission { instance: "test".into(), id: 1 });
    app.jobs.spawn(async { ResultEvent::Submitted(Ok("sent 0x1234".into())) });
    app.update(Update::Offline("stream lost".into()));
    app.update(Update::Connected("test".into(), json!({}), vec![]));
    let event = app.jobs.join_next().await.unwrap().unwrap();
    app.finish(event);
    assert!(app.notices.iter().any(|n| n.contains("sent 0x1234")));

    app.submitted = Some(Submission { instance: "test".into(), id: 1 });
    app.update(Update::Offline("stream lost".into()));
    app.finish(ResultEvent::Submitted(Err(crate::daemon::ControlError::transport("closed").into())));
    app.update(Update::Connected("new".into(), json!({}), vec![request(1, Kind::Sign)]));
    assert!(app.notices.iter().any(|n| n.contains("outcome unknown (daemon restarted)")));
}

#[test]
fn older_safe_refresh_cannot_repopulate_removed_safes() {
    let mut app = pending();
    app.update(Update::Wallet(json!({"accounts":[{"source":"safe","address":"A"}]})));
    let generation = app.safe_generation;
    app.refreshing = true;
    app.update(Update::Wallet(json!({"accounts":[{"source":"safe","address":"B"}]})));
    app.finish(ResultEvent::Safes(generation, vec![json!({"address":"A"})]));
    assert!(app.safe_results.is_empty());
    assert!(!app.refreshing);
}

#[tokio::test]
async fn locks_do_not_replace_an_in_progress_approval() {
    let mut app = pending();
    app.tab = Tab::Accounts;
    app.wallet = json!({"accounts":[{"unit":"foundry:main","source":"foundry","unlocked":true}]});
    app.busy = Some("Confirm on Ledger".into());
    press(&mut app, KeyCode::Char('l'));
    press(&mut app, KeyCode::Char('L'));
    press(&mut app, KeyCode::Char('y'));
    assert_eq!(app.jobs.len(), 2);
    assert_eq!(app.busy.as_deref(), Some("Confirm on Ledger"));
}

#[test]
fn scrolling_stops_at_last_wrapped_line_and_clamps_after_resize() {
    let mut app = pending();
    app.mode = Mode::Help;
    app.scroll = u16::MAX;
    assert!(render(&mut app, 48).contains("service"));
    let narrow = app.scroll;
    assert!(render(&mut app, 120).contains("service"));
    assert!(app.scroll < narrow);
}

#[test]
fn notices_are_timed_from_first_display() {
    let mut app = pending();
    let now = Instant::now();
    app.notify("first");
    app.notify("second");
    assert_eq!(app.notice(now), Some("first"));
    assert_eq!(app.notice(now + Duration::from_secs(30)), Some("second"));
    assert_eq!(app.notice(now + Duration::from_secs(35)), Some("second"));
    assert_eq!(app.notice(now + Duration::from_secs(36)), None);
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
    let instance = client::handshake(&mut Client::for_test(d.clone())).await.unwrap();
    let mut app = App::default();
    app.update(Update::Connected(instance, state, vec![]));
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
                let result = app.jobs.join_next().await.unwrap().unwrap();
                app.finish(result);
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

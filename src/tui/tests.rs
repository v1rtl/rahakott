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
    assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["method"], "tui_v2");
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
        requires_grant: false,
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
fn externally_approved_request_returns_from_details_to_live_queue() {
    let mut app = pending();
    app.update(Update::Queue(QueueEvent::Added { item: request(2, Kind::Transaction) }));
    for id in [1, 2] {
        press(&mut app, KeyCode::Enter);
        assert!(matches!(app.mode, Mode::Details));
        app.update(Update::Queue(QueueEvent::Removed { id, reason: "approved".into() }));
        let screen = render(&mut app, 90);
        assert!(matches!(app.mode, Mode::Browse));
        assert!(screen.contains(if id == 1 { "Request 2" } else { "No pending requests" }));
    }
    press(&mut app, KeyCode::Char('1'));
    assert!(app.tab == Tab::Accounts);
}

#[tokio::test]
async fn transaction_details_preview_then_confirm_before_submitting() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir_all(&home).unwrap();
    let paths = Paths::new(Some(home.clone())).unwrap();
    let listener = tokio::net::UnixListener::bind(&paths.socket).unwrap();
    let mut app = pending();
    app.items.insert(1, request(1, Kind::Transaction));
    press(&mut app, KeyCode::Enter);
    assert!(render(&mut app, 90).contains("a approve"));
    for key in ['a', 'y'] {
        let rows = app.rows();
        assert!(!app.key(&paths, KeyCode::Char(key), &rows, 0));
        assert_eq!(app.jobs.len(), 1);
        let (socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
        let (read, mut write) = socket.into_split();
        let mut lines = BufReader::new(read).lines();
        lines.next_line().await.unwrap().unwrap();
        write.write_all(b"{\"result\":\"test\"}\n").await.unwrap();
        let req: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(req["method"], "queue_approve");
        assert_eq!(req["params"]["id"], 1);
        assert_eq!(req["params"]["revision"], 0);
        assert_eq!(req["params"]["dryRun"] == true, key == 'a');
        if key == 'y' {
            app.update(Update::Queue(QueueEvent::Removed { id: 1, reason: "approved".into() }));
            assert!(render(&mut app, 90).contains("No pending requests"));
        }
        write.write_all(b"{\"result\":{}}\n").await.unwrap();
        let result = app.jobs.join_next().await.unwrap().unwrap();
        app.finish(result);
        if key == 'a' {
            assert!(render(&mut app, 90).contains("Approve #1?"));
            assert!(app.jobs.is_empty());
        }
    }
    assert!(app.busy.is_none());
    assert!(render(&mut app, 90).contains("Approve #1 · done"));
    std::fs::remove_dir_all(home).unwrap();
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
async fn lost_approval_response_checks_the_daemon_instead_of_the_cached_queue() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir_all(&home).unwrap();
    let paths = Paths::new(Some(home.clone())).unwrap();
    let listener = tokio::net::UnixListener::bind(&paths.socket).unwrap();
    let job = tokio::spawn(approval().submit(paths, "test".into()));
    for method in ["queue_approve", "queue_show"] {
        let (socket, _) = listener.accept().await.unwrap();
        let (read, mut write) = socket.into_split();
        let mut lines = BufReader::new(read).lines();
        lines.next_line().await.unwrap().unwrap();
        write.write_all(b"{\"result\":\"test\"}\n").await.unwrap();
        let req: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(req["method"], method);
        assert_eq!(req["params"]["id"], 1);
        if method == "queue_show" {
            let response = json!({"error":crate::daemon::ControlError::not_queued(1)});
            write.write_all(format!("{response}\n").as_bytes()).await.unwrap();
        }
    }
    let mut app = pending();
    app.submitted = Some(Submission { instance: "test".into(), id: 1 });
    app.finish(ResultEvent::Submitted(job.await.unwrap()));
    assert!(app.notices.iter().any(|n| n.contains("outcome unknown (no longer queued)")));
    std::fs::remove_dir_all(home).unwrap();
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
async fn later_lock_invalidates_unlock_during_decryption() {
    let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(uuid::Uuid::new_v4().to_string());
    let paths = Paths::new(Some(home.clone())).unwrap();
    let keys = home.join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::write(keys.join("ring"), crate::keystore::frame::tests::ring_fixture("test")).unwrap();
    let config = Config { offline: true, foundry_keystores: vec![], frame_signers: Some(keys), ..Default::default() };
    let d = Daemon::new(config, paths).unwrap();
    let unlock = d.unlock("frame:c0ffee00", "test".into(), None);
    tokio::pin!(unlock);
    // Poll through the first await (decryption), then lock before letting unlock resume.
    tokio::select! {
        biased;
        result = &mut unlock => panic!("unexpected synchronous unlock: {result:?}"),
        _ = async {} => { d.lock(None).unwrap(); }
    }
    assert!(unlock.await.unwrap_err().message.contains("unlock cancelled"));
    let accounts = d.account_views();
    assert_eq!(accounts.len(), 2);
    assert!(accounts.iter().all(|a| !a.unlocked));
    std::fs::remove_dir_all(home).unwrap();
}

#[tokio::test]
async fn quit_reports_failed_changes_and_drains_other_pending_changes() {
    let mut app = App::default();
    app.pending_changes.spawn(async { anyhow::bail!("daemon unavailable") });
    app.pending_changes.spawn(async { Ok("locked".into()) });
    assert!(app.drain_changes().await.unwrap_err().to_string().contains("daemon unavailable"));
    assert!(app.pending_changes.is_empty());
}

#[tokio::test]
async fn locks_do_not_replace_an_in_progress_approval() {
    let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(uuid::Uuid::new_v4().to_string());
    let paths = Paths::new(Some(home.clone())).unwrap();
    let keys = home.join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    let signer = alloy::signers::local::PrivateKeySigner::random();
    let address = signer.address();
    std::fs::write(keys.join("main"), json!({"version":3,"address":address,"crypto":{}}).to_string()).unwrap();
    let config = Config {
        offline: true,
        foundry_keystores: vec![keys],
        frame_signers: Some(home.join("frame")),
        ..Default::default()
    };
    let d = Daemon::new(config, paths).unwrap();
    let mut app = App::default();
    let instance = client::handshake(&mut Client::for_test(d.clone())).await.unwrap();
    app.update(Update::Connected(instance, json!({"accounts":d.account_views()}), vec![]));
    app.busy = Some("Confirm on Ledger".into());
    tokio::select! {
        biased;
        result = crate::control::serve(d.clone()) => panic!("control server exited: {result:?}"),
        _ = async {
            for key in ['l','L'] {
                let (unit,started) = {
                    let mut ring = d.keyring.lock().unwrap();
                    let unit = ring.resolve("main").unwrap();
                    let epoch = ring.lock_epoch();
                    ring.finish_unlock(&unit,epoch,vec![signer.clone()]).unwrap();
                    (unit,epoch)
                };
                let rows = app.rows();
                app.key(&d.paths,KeyCode::Char(key),&rows,0);
                if key == 'L' {
                    app.key(&d.paths,KeyCode::Char('y'),&rows,0);
                }
                assert!(app.key(&d.paths, KeyCode::Char('q'), &rows, 0));
                app.drain_changes().await.unwrap();
                let mut ring = d.keyring.lock().unwrap();
                assert!(ring.signer(address).is_none());
                assert!(ring.finish_unlock(&unit,started,vec![signer.clone()]).is_err());
                assert!(ring.signer(address).is_none());
                assert_eq!(app.busy.as_deref(),Some("Confirm on Ledger"));
            }
        } => {}
    }
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn navigation_invalidates_a_pending_preview() {
    for key in [KeyCode::Esc, KeyCode::Tab, KeyCode::Char('1'), KeyCode::Down] {
        let mut app = pending();
        app.update(Update::Queue(QueueEvent::Added { item: request(2, Kind::Sign) }));
        app.preparing = true;
        app.busy = Some("Preparing #1".into());
        let generation = app.preview_generation;
        press(&mut app, key);
        app.finish(ResultEvent::Preview(generation, Ok(approval())));
        assert!(app.busy.is_none());
        assert!(matches!(app.mode, Mode::Browse));
    }
}

#[test]
fn mismatched_service_row_overrides_a_stale_actionable_item() {
    let mut app = App::default();
    app.items.insert(2, request(2, Kind::SafeQueued));
    app.safe_results.push(json!({"chains":[{"txs":[{
        "safeTxHash":"hash-2","hashMismatch":true,"status":"hash mismatch — don't sign"
    }]}]}));
    let rows = app.safe_rows();
    assert_eq!(rows.len(), 1);
    assert!(matches!(rows[0].target, Target::ReadOnly));
    assert!(rows[0].details.contains("don't sign"));
    app.update(Update::Queue(QueueEvent::Removed { id: 2, reason: "hash mismatch".into() }));
    assert!(matches!(app.safe_rows()[0].target, Target::ReadOnly));
}

#[test]
fn safe_message_retry_publishes_without_requesting_another_signature() {
    let item = request(1, Kind::Sign);
    let mut preview = json!({"safe":{
        "message":true,"service":true,"signers":[],"unshared":[Address::ZERO]
    }});
    let retry = action::prepare(&item, &preview, false).unwrap();
    assert!(retry.title.contains("Retry publication"));
    assert!(retry.passwords.is_empty());
    assert_eq!(retry.params["signers"], json!([]));
    assert!(action::prepare(&item, &preview, true).is_err());
    preview["safe"]["unshared"] = json!([]);
    assert!(action::prepare(&item, &preview, false).is_err());
}

#[test]
fn proposer_request_never_signs_as_an_owner() {
    let item = request(1, Kind::SafeTx);
    let proposer = Address::repeat_byte(1);
    let owner = Address::repeat_byte(2);
    let preview = json!({"safe":{
        "proposer":{"address":proposer,"registered":true,"needsPassword":true},
        "signers":[owner],"local":[{"address":owner,"needsPassword":true}],"enough":true,
        "executors":[{"funded":true,"address":owner}]
    }});
    let mut action = action::prepare(&item, &preview, false).unwrap();
    assert_eq!(action.params["proposeAs"], json!(proposer));
    assert!(action.params.get("signers").is_none());
    assert!(action.params.get("execute").is_none());
    action.password("test".into());
    assert_eq!(action.params["passwords"][proposer.to_string()], "test");
    assert!(action::prepare(&item, &preview, true).is_err());
}

#[test]
fn notices_cannot_obscure_ledger_progress_or_grow_unbounded() {
    let mut app = pending();
    app.busy = Some("Confirm on your Ledger".into());
    for i in 0..100 {
        app.notify(format!("Notice {i}"));
    }
    let screen = render(&mut app, 90);
    assert!(screen.contains("Confirm on your Ledger"));
    assert!(screen.contains("Notice 0"));
    assert!(app.notices.len() <= 8);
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
    assert!(screen.contains("Queue 2"));
    assert!(screen.contains("2 of 3"));
    app.tab = Tab::Queue;
    assert!(matches!(app.rows()[1].target, Target::Request(2)));
    app.items.get_mut(&2).unwrap().data["waitingFor"] = json!("1");
    assert!(matches!(app.rows()[1].target, Target::ReadOnly));
    app.tab = Tab::Safe;
    assert_eq!(app.rows()[0].key, "hash-2");
    assert!(matches!(app.rows()[0].target, Target::ReadOnly));
    app.update(Update::Wallet(json!({"accounts":[]})));
    assert!(app.tab == Tab::Queue);
    assert_eq!(app.rows().len(), 2);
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
    let mut second_watcher = Client::for_test(d.clone());
    assert_eq!(second_watcher.call("wallet_subscribe", json!({})).await.unwrap(), state);
    assert_eq!(d.wallet_snapshots.lock().unwrap().as_ref().unwrap().receiver_count(), 2);
    assert_eq!(state["connections"].as_array().unwrap().len(), 2);
    let sign = |address| crate::queue::NewItem {
        kind: Kind::Sign, origin: "app.example".into(), method: "personal_sign".into(),
        account: Some(address), chain_id: 1, summary: String::new(), details: vec![], data: Value::Null,
        payload: crate::queue::Payload::Sign { address, message: Default::default() }, dedupe: None,
    };
    let revoked = d.push_dapp(sign(first)).await.unwrap();
    let other = d.push_dapp(sign(second)).await.unwrap();
    let local = d.push(sign(first)).await;
    let stale = d.queue.push_scoped(sign(Address::ZERO), "ethereum".into(), None, true);
    let approval = serde_json::from_value(json!({"id":stale.id})).unwrap();
    assert!(d.approve(approval).await.unwrap_err().message.contains("disconnected"));
    assert_eq!(stale.wait().await.unwrap_err().code, 4100);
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
                app.drain_changes().await.unwrap();
                let line = tokio::time::timeout(Duration::from_secs(3), watcher.next_line()).await.unwrap().unwrap();
                assert_eq!(second_watcher.next_line().await.unwrap(), line);
                app.update(Update::Wallet(serde_json::from_str(&line).unwrap()));
                if details {
                    assert!(d.queue.get(revoked.id).is_none());
                    assert!(d.queue.get(other.id).is_some());
                    assert!(d.push_dapp(sign(first)).await.is_err());
                    assert_eq!(app.rows().len(), 1);
                    assert_eq!(app.wallet["connections"][0]["account"], json!(second));
                }
            }
        } => {}
    }
    assert!(app.rows().is_empty());
    assert_eq!(revoked.wait().await.unwrap_err().code, 4100);
    assert_eq!(other.wait().await.unwrap_err().code, 4100);
    assert!(d.queue.get(local.id).is_some());
    assert_eq!(d.selected(), Some(second));
    std::fs::remove_dir_all(home).unwrap();
}

//! What the gateway does around `DesktopLink::attach` that no desktop is needed for: a
//! revocation during a slow dial, and the bound on making the desktop ready.

mod gateway_common;

use std::time::Duration;

use gateway_common::*;
use hx_agent::gateway::desktop::DetachReason;
use hx_agent::gateway::desktop::recording::Event;
use hx_proto::channel::CloseCode;
use hx_proto::pb::control_message::Message as Ctl;

async fn closed_with(conn: &hx_transport::Connection) -> CloseCode {
    tokio::time::timeout(Duration::from_secs(20), conn.closed())
        .await
        .expect("the connection closes")
        .code
}

/// A device revoked while the desktop is being dialled is cut off before it is given anything:
/// the claim looks at the device again after the link attached it, and detaches it.
#[tokio::test]
async fn a_revocation_during_a_slow_attach_detaches_the_client_again() {
    let env = Env::start().await;
    *env.link.attach_delay.lock().unwrap() = Duration::from_secs(2);
    let a = new_key();
    env.pair(&a, "alice").await;
    env.set_pin(PIN).await;
    let ca = env.login(&a, "alice", PIN).await;
    ca.send_control(&view_config()).await.unwrap();
    // The claim is now inside `attach` (2 s). Revoke the device.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(env.link.log().is_empty(), "still dialling");
    env.gw
        .devices()
        .revoke_by_operator(Env::id_of(&a))
        .await
        .unwrap();
    assert_eq!(closed_with(&ca).await, CloseCode::Unauthorized);
    // The attach finishes, finds the device gone and gives the desktop back.
    assert!(
        eventually(|| async {
            env.link.log()
                == vec![
                    Event::Attach("alice".into()),
                    Event::Detach("alice".into(), DetachReason::Left),
                ]
        })
        .await,
        "{:?}",
        env.link.log()
    );
    assert!(!env.gw.sessions().has_active_client().await);
}

/// Making the desktop ready is bounded: a privd that hangs on `StartDesktop` costs the client
/// "desktop unavailable" after 10 s, never a hang, and the next client is not blocked behind it.
#[tokio::test]
async fn a_hung_start_of_the_desktop_is_bounded() {
    let env = Env::start().await;
    env.privd.with(|s| {
        s.desktop_state = hx_ipc::privd::pb::DesktopState::Stopped as i32;
        s.start_delay_ms = 14_000;
    });
    let a = new_key();
    env.pair(&a, "alice").await;
    env.set_pin(PIN).await;
    let ca = env.login(&a, "alice", PIN).await;
    let started = std::time::Instant::now();
    ca.send_control(&view_config()).await.unwrap();
    let said = recv_until(&ca, |m| match m {
        Ctl::Goodbye(g) => Some(g.clone()),
        _ => None,
    })
    .await;
    assert_eq!(said.code, CloseCode::Busy.code());
    assert_eq!(said.message, "desktop unavailable", "a fixed text");
    assert!(
        started.elapsed() < Duration::from_secs(13),
        "answered after {:?}",
        started.elapsed()
    );
    assert!(env.link.log().is_empty(), "nothing was attached");
}

/// How many `SetClientPresence` calls of `active` the fake privd has seen.
fn presence_count(env: &Env, active: bool) -> usize {
    env.privd.with(|s| {
        s.presence_calls
            .iter()
            .filter(|(d, a)| d == "main" && *a == active)
            .count()
    })
}

/// A claim tells privd a client holds the desktop, a release tells it the client left, and while
/// one is held the call is repeated (refresh) so that privd's 15 minute expiry never runs out.
#[tokio::test]
async fn a_claim_tells_privd_true_a_release_false_and_a_held_desktop_is_refreshed() {
    let env = Env::start_with(EnvOptions {
        presence_refresh_ms: Some(200),
        ..EnvOptions::default()
    })
    .await;
    let a = new_key();
    env.pair(&a, "alice").await;
    env.set_pin(PIN).await;
    // Nobody holds the desktop yet, and nothing was sent: privd's default is inactive.
    assert!(env.privd.with(|s| s.presence_calls.is_empty()));
    let ca = env.login(&a, "alice", PIN).await;
    assert!(
        env.privd.with(|s| s.presence_calls.is_empty()),
        "logging in claims nothing"
    );
    ca.send_control(&view_config()).await.unwrap();
    // The claim installs the session: true.
    assert!(eventually(|| async { presence_count(&env, true) >= 1 }).await);
    assert!(env.gw.sessions().has_active_client().await);
    // While it is held the call is repeated: a refresh, not only the first.
    assert!(
        eventually(|| async { presence_count(&env, true) >= 4 }).await,
        "{:?}",
        env.privd.with(|s| s.presence_calls.clone())
    );
    assert_eq!(presence_count(&env, false), 0);
    // The client leaves: the release tells privd, and the refresh stops.
    ca.close(CloseCode::NoError, "bye").await;
    assert!(eventually(|| async { presence_count(&env, false) == 1 }).await);
    assert!(!env.gw.sessions().has_active_client().await);
    let trues = presence_count(&env, true);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(
        presence_count(&env, true),
        trues,
        "no refresh after the release"
    );
    assert_eq!(presence_count(&env, false), 1);
    // The last call is the `false`.
    assert_eq!(
        env.privd.with(|s| s.presence_calls.last().cloned()),
        Some(("main".to_string(), false))
    );
}

/// A takeover keeps the desktop held: no `false` in between, and the newcomer is served.
#[tokio::test]
async fn a_takeover_keeps_the_desktop_held_without_a_false_in_between() {
    let env = Env::start_with(EnvOptions {
        presence_refresh_ms: Some(10_000),
        ..EnvOptions::default()
    })
    .await;
    let (a, b) = (new_key(), new_key());
    env.pair(&a, "alice").await;
    env.pair(&b, "bob").await;
    env.set_pin(PIN).await;
    let ca = env.login(&a, "alice", PIN).await;
    ca.send_control(&view_config()).await.unwrap();
    assert!(eventually(|| async { presence_count(&env, true) == 1 }).await);
    let cb = env.login(&b, "bob", PIN).await;
    cb.send_control(&view_config()).await.unwrap();
    assert!(
        eventually(|| async {
            env.link
                .log()
                .iter()
                .filter(|e| matches!(e, Event::Attach(_)))
                .count()
                == 2
        })
        .await,
        "{:?}",
        env.link.log()
    );
    assert!(env.gw.sessions().has_active_client().await);
    assert_eq!(presence_count(&env, false), 0, "never released in between");
    assert_eq!(presence_count(&env, true), 1, "no new transition");
}

/// privd failing on `SetClientPresence` never touches a session: the client is served, can
/// leave, and the gateway goes on; a `false` that failed is tried again.
#[tokio::test]
async fn privd_failing_on_presence_never_affects_the_session() {
    let env = Env::start_with(EnvOptions {
        presence_refresh_ms: Some(150),
        ..EnvOptions::default()
    })
    .await;
    env.privd.with(|s| s.presence_fail = true);
    let a = new_key();
    env.pair(&a, "alice").await;
    env.set_pin(PIN).await;
    let ca = env.login(&a, "alice", PIN).await;
    ca.send_control(&view_config()).await.unwrap();
    // The claim goes through whatever privd says; the call is tried again meanwhile.
    assert!(eventually(|| async { env.link.log() == vec![Event::Attach("alice".into())] }).await);
    assert!(eventually(|| async { presence_count(&env, true) >= 3 }).await);
    assert!(env.gw.sessions().has_active_client().await);
    // privd comes back: the next refresh gets through, and the session was never touched.
    env.privd.with(|s| s.presence_fail = false);
    let before = presence_count(&env, true);
    assert!(eventually(|| async { presence_count(&env, true) > before }).await);
    assert!(env.link.log().len() == 1, "{:?}", env.link.log());
    // The client leaves while privd fails again: the release is not blocked by it.
    env.privd.with(|s| s.presence_fail = true);
    ca.close(CloseCode::NoError, "bye").await;
    assert!(eventually(|| async { !env.gw.sessions().has_active_client().await }).await);
    assert!(
        eventually(|| async { presence_count(&env, false) >= 1 }).await,
        "the false is tried"
    );
    // The retries of a `false` are bounded (privd's own expiry covers the rest).
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        presence_count(&env, false) <= 4,
        "{}",
        presence_count(&env, false)
    );
    // The gateway still serves a new client.
    env.privd.with(|s| s.presence_fail = false);
    let cb = env.login(&a, "alice", PIN).await;
    cb.send_control(&view_config()).await.unwrap();
    assert!(eventually(|| async { env.gw.sessions().has_active_client().await }).await);
}

/// A call that times out is followed at once by the current state, without waiting for the
/// refresh or the retry. (This is the immediate resend only: it does not order a stalled `true`
/// behind a later `false`, which ipc.md section 29 records as an accepted residual risk.)
#[tokio::test]
async fn a_timed_out_presence_call_is_resent_at_once_with_the_current_state() {
    let env = Env::start_with(EnvOptions {
        presence_refresh_ms: Some(60_000),
        presence_timeout_ms: Some(150),
        ..EnvOptions::default()
    })
    .await;
    env.privd.with(|s| s.presence_delay_ms = 500);
    let a = new_key();
    env.pair(&a, "alice").await;
    env.set_pin(PIN).await;
    let ca = env.login(&a, "alice", PIN).await;
    ca.send_control(&view_config()).await.unwrap();
    // The first `true` times out; the state is sent again at once (the refresh is a minute away
    // and the retry 30 s).
    assert!(
        eventually(|| async { presence_count(&env, true) >= 2 }).await,
        "{:?}",
        env.privd.with(|s| s.presence_calls.clone())
    );
    // The client leaves while calls stall: the resend carries the new state.
    ca.close(CloseCode::NoError, "bye").await;
    assert!(eventually(|| async { presence_count(&env, false) >= 1 }).await);
    env.privd.with(|s| s.presence_delay_ms = 0);
    assert!(
        eventually(|| async {
            env.privd.with(|s| s.presence_calls.last().cloned())
                == Some(("main".to_string(), false))
        })
        .await
    );
    assert!(!env.gw.sessions().has_active_client().await);
}

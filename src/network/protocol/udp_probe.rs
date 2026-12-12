//! Sockets for the UDP slot bench.
//!
//! Each attempt binds wildcard:0 itself. `resolve_local_bind` would pin every
//! attempt to a configured local port and collapse the port check.
//! The bench never sends DATA or CLOSE. Unconfirmed sessions expire on the board.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use smol::channel::Sender;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

use crate::session_udp::codec::{Body, PacketType, decode, encode};
use crate::session_udp::probe::{
    C01Observation, C02Observation, CLOSE_WINDOW_HI_MS, CheckId, CheckOutcome, ERR_MAX_SESSIONS,
    ERR_RATE_LIMITED, HelloBudget, HelloGate, Observation, ProbeSession, SILENCE_MS, Verdict,
    c02_should_retry, in_close_window, is_timeout_close, judge_c01, judge_c02, judge_c14,
    retry_wait_until, run_c14,
};

const RECV_BUF: usize = 1500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetError {
    EmptyPsk,
    BadAddress,
}

/// Bracket an IPv6 literal, then parse. No DNS.
pub fn parse_target(psk: &str, host: &str, port: u16) -> Result<SocketAddr, TargetError> {
    if psk.is_empty() {
        return Err(TargetError::EmptyPsk);
    }
    let address = if host.contains(':') && !host.contains('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    SocketAddr::from_str(&address).map_err(|_| TargetError::BadAddress)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptId {
    pub round: u8,
    pub index: u8,
}

pub fn c02_attempts(with_retry: bool) -> Vec<AttemptId> {
    let mut ids: Vec<AttemptId> = (0..3).map(|index| AttemptId { round: 0, index }).collect();
    if with_retry {
        ids.extend((0..3).map(|index| AttemptId { round: 1, index }));
    }
    ids
}

#[derive(Debug, Clone)]
pub struct ProbeTarget {
    pub server: SocketAddr,
    pub psk: String,
    pub tab_connected: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeLog {
    Bound { check: CheckId, port: u16 },
    WaitHello { check: CheckId, secs: u64 },
    SentHello { check: CheckId },
    GotChallenge { check: CheckId },
    GotSessionOk { check: CheckId, session_id: u16 },
    GotClose { check: CheckId },
    SessionErr { check: CheckId, code: u8 },
    Silence { check: CheckId },
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeBody {
    Log(ProbeLog),
    Outcome(CheckOutcome),
    Idle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeEvent {
    pub tab_id: String,
    pub body: ProbeBody,
}

struct Cancelled;

struct Attempt {
    session: ProbeSession,
    response_at: Option<Instant>,
    session_err: Option<u8>,
    got_challenge: bool,
    got_ok: bool,
}

struct Live {
    index: u8,
    session: ProbeSession,
    response_at: Option<Instant>,
    session_err: Option<u8>,
    close: bool,
    socket: UdpSocket,
}

/// Start the bench on the UI runtime. The future is not blocked on.
pub fn spawn(
    tab_id: String,
    target: ProbeTarget,
    checks: Vec<CheckId>,
    tx: Sender<ProbeEvent>,
    cancel: CancellationToken,
) {
    tokio::runtime::Handle::current().spawn(async move {
        run(tab_id, target, checks, tx, cancel).await;
    });
}

async fn run(
    tab_id: String,
    target: ProbeTarget,
    checks: Vec<CheckId>,
    tx: Sender<ProbeEvent>,
    cancel: CancellationToken,
) {
    let mut budget = HelloBudget::new();
    for check in checks {
        if cancel.is_cancelled() {
            emit(&tx, &tab_id, ProbeBody::Log(ProbeLog::Cancelled));
            emit(&tx, &tab_id, ProbeBody::Idle);
            return;
        }
        let started = Instant::now();
        let outcome = match check {
            CheckId::C01 => run_c01(&tab_id, &target, &mut budget, &tx, &cancel, started).await,
            CheckId::C02 => run_c02(&tab_id, &target, &mut budget, &tx, &cancel, started).await,
            CheckId::C14 => Ok(finish(
                CheckId::C14,
                {
                    let obs = run_c14(unix_now());
                    let verdict = judge_c14(&obs);
                    (
                        verdict,
                        Observation::C14 {
                            session_id: obs.session_id,
                            key_is_second_challenge: obs.key_is_second_challenge,
                        },
                    )
                },
                started,
            )),
        };
        match outcome {
            Ok(outcome) => emit(&tx, &tab_id, ProbeBody::Outcome(outcome)),
            Err(Cancelled) => {
                emit(&tx, &tab_id, ProbeBody::Log(ProbeLog::Cancelled));
                emit(&tx, &tab_id, ProbeBody::Idle);
                return;
            }
        }
    }
    emit(&tx, &tab_id, ProbeBody::Idle);
}

async fn run_c01(
    tab_id: &str,
    target: &ProbeTarget,
    budget: &mut HelloBudget,
    tx: &Sender<ProbeEvent>,
    cancel: &CancellationToken,
    started: Instant,
) -> Result<CheckOutcome, Cancelled> {
    if target.tab_connected {
        let obs = C01Observation {
            tab_connected: true,
            session_err: None,
            attempt1_ok: false,
            challenge2: false,
            session_ok2: false,
            close_key1: false,
            close_key2: false,
        };
        return Ok(finish_c01(obs, started));
    }
    let socket = match bind_ephemeral(target.server).await {
        Ok(socket) => socket,
        Err(_) => {
            return Ok(finish_c01(empty_c01(), started));
        }
    };
    log_bound(tx, tab_id, CheckId::C01, &socket);
    let first = handshake(
        CheckId::C01,
        &socket,
        &target.psk,
        budget,
        tx,
        tab_id,
        cancel,
    )
    .await?;
    let second = handshake(
        CheckId::C01,
        &socket,
        &target.psk,
        budget,
        tx,
        tab_id,
        cancel,
    )
    .await?;
    let mut obs = C01Observation {
        tab_connected: false,
        session_err: notable_err(&[first.session_err, second.session_err]),
        attempt1_ok: first.got_ok,
        challenge2: second.got_challenge,
        session_ok2: second.got_ok,
        close_key1: false,
        close_key2: false,
    };
    if !matches!(
        judge_c01(&obs),
        Verdict::Inconclusive(crate::session_udp::probe::InconclusiveReason::CloseLost)
    ) {
        return Ok(finish_c01(obs, started));
    }
    let later = match (first.response_at, second.response_at) {
        (Some(a), Some(b)) => a.max(b),
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => Instant::now(),
    };
    let deadline = later + Duration::from_millis(CLOSE_WINDOW_HI_MS);
    loop {
        if Instant::now() >= deadline {
            break;
        }
        let remain = deadline.saturating_duration_since(Instant::now());
        tokio::select! {
            _ = cancel.cancelled() => return Err(Cancelled),
            _ = tokio::time::sleep(remain) => break,
            ready = socket.readable() => {
                if ready.is_err() {
                    break;
                }
                let mut buf = [0u8; RECV_BUF];
                while let Ok(n) = socket.try_recv(&mut buf) {
                    let Ok(frame) = decode(&buf[..n]) else { continue };
                    if note_close(&first.session, first.response_at, &frame) {
                        if !obs.close_key1 {
                            obs.close_key1 = true;
                            emit(tx, tab_id, ProbeBody::Log(ProbeLog::GotClose { check: CheckId::C01 }));
                        }
                    }
                    if note_close(&second.session, second.response_at, &frame) {
                        if !obs.close_key2 {
                            obs.close_key2 = true;
                            emit(tx, tab_id, ProbeBody::Log(ProbeLog::GotClose { check: CheckId::C01 }));
                        }
                    }
                }
            }
        }
    }
    Ok(finish_c01(obs, started))
}

async fn run_c02(
    tab_id: &str,
    target: &ProbeTarget,
    budget: &mut HelloBudget,
    tx: &Sender<ProbeEvent>,
    cancel: &CancellationToken,
    started: Instant,
) -> Result<CheckOutcome, Cancelled> {
    if target.tab_connected {
        let obs = C02Observation {
            tab_connected: true,
            session_err: None,
            closes: [false; 3],
            attempt: 1,
        };
        return Ok(finish_c02(obs, false, started));
    }
    let first = round(CheckId::C02, target, budget, tx, tab_id, cancel, false).await?;
    let mut obs = c02_obs(&first, 1);
    let retried = if c02_should_retry(&obs) {
        if let Some(until) = retry_wait_until(budget, unix_now()) {
            let secs = u64::from(until.saturating_sub(unix_now()));
            emit(
                tx,
                tab_id,
                ProbeBody::Log(ProbeLog::WaitHello {
                    check: CheckId::C02,
                    secs,
                }),
            );
            if sleep_cancel(cancel, Duration::from_secs(secs)).await {
                return Err(Cancelled);
            }
        }
        let second = round(CheckId::C02, target, budget, tx, tab_id, cancel, true).await?;
        obs = c02_obs(&second, 2);
        true
    } else {
        false
    };
    Ok(finish_c02(obs, retried, started))
}

async fn round(
    check: CheckId,
    target: &ProbeTarget,
    budget: &mut HelloBudget,
    tx: &Sender<ProbeEvent>,
    tab_id: &str,
    cancel: &CancellationToken,
    retry: bool,
) -> Result<Vec<Live>, Cancelled> {
    let ids: Vec<AttemptId> = c02_attempts(retry)
        .into_iter()
        .filter(|id| id.round == u8::from(retry))
        .collect();
    let mut lives = Vec::with_capacity(ids.len());
    let mut stop = false;
    for id in ids {
        if stop {
            break;
        }
        let socket = match bind_ephemeral(target.server).await {
            Ok(socket) => socket,
            Err(_) => continue,
        };
        log_bound(tx, tab_id, check, &socket);
        let attempt = handshake(check, &socket, &target.psk, budget, tx, tab_id, cancel).await?;
        if matches!(
            attempt.session_err,
            Some(ERR_MAX_SESSIONS | ERR_RATE_LIMITED)
        ) {
            stop = true;
        }
        lives.push(Live {
            index: id.index,
            session: attempt.session,
            response_at: attempt.response_at,
            session_err: attempt.session_err,
            close: false,
            socket,
        });
    }
    watch_closes(check, &mut lives, tx, tab_id, cancel).await?;
    Ok(lives)
}

async fn watch_closes(
    check: CheckId,
    lives: &mut [Live],
    tx: &Sender<ProbeEvent>,
    tab_id: &str,
    cancel: &CancellationToken,
) -> Result<(), Cancelled> {
    loop {
        let now = Instant::now();
        let live: Vec<bool> = lives.iter().map(|slot| slot.waiting(now)).collect();
        if !live.iter().any(|on| *on) {
            return Ok(());
        }
        let remain = lives
            .iter()
            .filter(|slot| slot.waiting(now))
            .map(|slot| slot.response_at.unwrap() + Duration::from_millis(CLOSE_WINDOW_HI_MS) - now)
            .min()
            .unwrap_or(Duration::from_millis(1));
        let fired = {
            let s0 = lives.get(0).map(|slot| &slot.socket);
            let s1 = lives.get(1).map(|slot| &slot.socket);
            let s2 = lives.get(2).map(|slot| &slot.socket);
            tokio::select! {
                _ = cancel.cancelled() => return Err(Cancelled),
                _ = tokio::time::sleep(remain) => None,
                _ = ready(s0), if live.first().copied().unwrap_or(false) => Some(0usize),
                _ = ready(s1), if live.get(1).copied().unwrap_or(false) => Some(1),
                _ = ready(s2), if live.get(2).copied().unwrap_or(false) => Some(2),
            }
        };
        if let Some(index) = fired {
            drain_close(check, &mut lives[index], tx, tab_id);
        }
    }
}

fn drain_close(check: CheckId, slot: &mut Live, tx: &Sender<ProbeEvent>, tab_id: &str) {
    let mut buf = [0u8; RECV_BUF];
    while let Ok(n) = slot.socket.try_recv(&mut buf) {
        let Ok(frame) = decode(&buf[..n]) else {
            continue;
        };
        if note_close(&slot.session, slot.response_at, &frame) && !slot.close {
            slot.close = true;
            emit(tx, tab_id, ProbeBody::Log(ProbeLog::GotClose { check }));
        }
    }
}

impl Live {
    fn waiting(&self, now: Instant) -> bool {
        match self.response_at {
            Some(at) if !self.close => now < at + Duration::from_millis(CLOSE_WINDOW_HI_MS),
            _ => false,
        }
    }
}

async fn ready(socket: Option<&UdpSocket>) {
    if let Some(socket) = socket {
        let _ = socket.readable().await;
    } else {
        std::future::pending::<()>().await;
    }
}

async fn handshake(
    check: CheckId,
    socket: &UdpSocket,
    psk: &str,
    budget: &mut HelloBudget,
    tx: &Sender<ProbeEvent>,
    tab_id: &str,
    cancel: &CancellationToken,
) -> Result<Attempt, Cancelled> {
    let Some(nonce_a) = fresh_nonce() else {
        return Ok(empty_attempt());
    };
    loop {
        match budget.before_hello(unix_now()) {
            HelloGate::Send => break,
            HelloGate::Wait { until } => {
                let secs = u64::from(until.saturating_sub(unix_now()));
                emit(
                    tx,
                    tab_id,
                    ProbeBody::Log(ProbeLog::WaitHello { check, secs }),
                );
                if sleep_cancel(cancel, Duration::from_secs(secs)).await {
                    return Err(Cancelled);
                }
            }
        }
    }
    let session = ProbeSession::new(nonce_a, psk.to_string());
    let hello = session.hello_frame(unix_now());
    if socket.send(&encode(&hello)).await.is_err() {
        return Ok(empty_attempt());
    }
    emit(tx, tab_id, ProbeBody::Log(ProbeLog::SentHello { check }));
    let mut attempt = Attempt {
        session,
        response_at: None,
        session_err: None,
        got_challenge: false,
        got_ok: false,
    };
    if !await_challenge(check, socket, &mut attempt, tx, tab_id, cancel).await? {
        return Ok(attempt);
    }
    let _ = await_session_ok(check, socket, &mut attempt, tx, tab_id, cancel).await?;
    Ok(attempt)
}

async fn await_challenge(
    check: CheckId,
    socket: &UdpSocket,
    attempt: &mut Attempt,
    tx: &Sender<ProbeEvent>,
    tab_id: &str,
    cancel: &CancellationToken,
) -> Result<bool, Cancelled> {
    let deadline = Instant::now() + Duration::from_millis(SILENCE_MS);
    loop {
        if attempt.got_challenge || attempt.session_err.is_some() {
            return Ok(attempt.got_challenge);
        }
        if Instant::now() >= deadline {
            emit(tx, tab_id, ProbeBody::Log(ProbeLog::Silence { check }));
            return Ok(false);
        }
        match recv_frame(
            socket,
            cancel,
            deadline.saturating_duration_since(Instant::now()),
        )
        .await?
        {
            None => {
                emit(tx, tab_id, ProbeBody::Log(ProbeLog::Silence { check }));
                return Ok(false);
            }
            Some(frame) => match &frame.body {
                Body::SessionErr { code } => {
                    let code = *code;
                    attempt.session_err = Some(code);
                    emit(
                        tx,
                        tab_id,
                        ProbeBody::Log(ProbeLog::SessionErr { check, code }),
                    );
                }
                Body::Challenge { .. } => {
                    if let Ok(response) = attempt.session.accept_challenge(&frame) {
                        if socket.send(&encode(&response)).await.is_err() {
                            return Ok(false);
                        }
                        attempt.response_at = Some(Instant::now());
                        attempt.got_challenge = true;
                        emit(tx, tab_id, ProbeBody::Log(ProbeLog::GotChallenge { check }));
                    }
                }
                _ => {}
            },
        }
    }
}

async fn await_session_ok(
    check: CheckId,
    socket: &UdpSocket,
    attempt: &mut Attempt,
    tx: &Sender<ProbeEvent>,
    tab_id: &str,
    cancel: &CancellationToken,
) -> Result<(), Cancelled> {
    let deadline = Instant::now() + Duration::from_millis(SILENCE_MS);
    loop {
        if attempt.got_ok || attempt.session_err.is_some() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            emit(tx, tab_id, ProbeBody::Log(ProbeLog::Silence { check }));
            return Ok(());
        }
        match recv_frame(
            socket,
            cancel,
            deadline.saturating_duration_since(Instant::now()),
        )
        .await?
        {
            None => {
                emit(tx, tab_id, ProbeBody::Log(ProbeLog::Silence { check }));
                return Ok(());
            }
            Some(frame) => match &frame.body {
                Body::SessionErr { code } => {
                    let code = *code;
                    attempt.session_err = Some(code);
                    emit(
                        tx,
                        tab_id,
                        ProbeBody::Log(ProbeLog::SessionErr { check, code }),
                    );
                }
                Body::SessionOk => {
                    if attempt.session.accept_session_ok(&frame).is_ok() {
                        attempt.got_ok = true;
                        emit(
                            tx,
                            tab_id,
                            ProbeBody::Log(ProbeLog::GotSessionOk {
                                check,
                                session_id: frame.header.session_id,
                            }),
                        );
                    }
                }
                _ => {}
            },
        }
    }
}

async fn recv_frame(
    socket: &UdpSocket,
    cancel: &CancellationToken,
    timeout: Duration,
) -> Result<Option<crate::session_udp::codec::Frame>, Cancelled> {
    let sleep = tokio::time::sleep(timeout);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Err(Cancelled),
            _ = &mut sleep => return Ok(None),
            ready = socket.readable() => {
                if ready.is_err() {
                    return Ok(None);
                }
                let mut buf = [0u8; RECV_BUF];
                match socket.try_recv(&mut buf) {
                    Ok(n) => {
                        if let Ok(frame) = decode(&buf[..n]) {
                            return Ok(Some(frame));
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => return Ok(None),
                }
            }
        }
    }
}

fn note_close(
    session: &ProbeSession,
    response_at: Option<Instant>,
    frame: &crate::session_udp::codec::Frame,
) -> bool {
    let Some(sent) = response_at else {
        return false;
    };
    if frame.header.packet_type != PacketType::Close {
        return false;
    }
    let Ok(plain) = session.decrypt(frame) else {
        return false;
    };
    let elapsed = u64::try_from(sent.elapsed().as_millis()).unwrap_or(u64::MAX);
    is_timeout_close(&plain) && in_close_window(elapsed)
}

async fn bind_ephemeral(server: SocketAddr) -> std::io::Result<UdpSocket> {
    let bind = if server.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(server).await?;
    Ok(socket)
}

async fn sleep_cancel(cancel: &CancellationToken, dur: Duration) -> bool {
    tokio::select! {
        _ = cancel.cancelled() => true,
        _ = tokio::time::sleep(dur) => false,
    }
}

fn fresh_nonce() -> Option<[u8; 32]> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).ok()?;
    Some(nonce)
}

fn unix_now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| u32::try_from(dur.as_secs()).unwrap_or(u32::MAX))
        .unwrap_or(0)
}

fn notable_err(errs: &[Option<u8>]) -> Option<u8> {
    let vals: Vec<u8> = errs.iter().copied().flatten().collect();
    vals.iter()
        .copied()
        .find(|code| *code == ERR_RATE_LIMITED || *code == ERR_MAX_SESSIONS)
        .or_else(|| vals.first().copied())
}

fn empty_attempt() -> Attempt {
    Attempt {
        session: ProbeSession::new([0; 32], String::new()),
        response_at: None,
        session_err: None,
        got_challenge: false,
        got_ok: false,
    }
}

fn empty_c01() -> C01Observation {
    C01Observation {
        tab_connected: false,
        session_err: None,
        attempt1_ok: false,
        challenge2: false,
        session_ok2: false,
        close_key1: false,
        close_key2: false,
    }
}

fn c02_obs(lives: &[Live], attempt: u8) -> C02Observation {
    let mut closes = [false; 3];
    for live in lives {
        if let Some(slot) = closes.get_mut(live.index as usize) {
            *slot = live.close;
        }
    }
    C02Observation {
        tab_connected: false,
        session_err: notable_err(
            &lives
                .iter()
                .map(|live| live.session_err)
                .collect::<Vec<_>>(),
        ),
        closes,
        attempt,
    }
}

fn finish_c01(obs: C01Observation, started: Instant) -> CheckOutcome {
    let verdict = judge_c01(&obs);
    finish(
        CheckId::C01,
        (
            verdict,
            Observation::C01 {
                challenge2: obs.challenge2,
                session_ok2: obs.session_ok2,
                close_key1: obs.close_key1,
                close_key2: obs.close_key2,
            },
        ),
        started,
    )
}

fn finish_c02(obs: C02Observation, retried: bool, started: Instant) -> CheckOutcome {
    let verdict = judge_c02(&obs);
    finish(
        CheckId::C02,
        (
            verdict,
            Observation::C02 {
                closes: obs.closes,
                retried,
            },
        ),
        started,
    )
}

fn finish(id: CheckId, judged: (Verdict, Observation), started: Instant) -> CheckOutcome {
    CheckOutcome {
        id,
        verdict: judged.0,
        observation: judged.1,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

fn log_bound(tx: &Sender<ProbeEvent>, tab_id: &str, check: CheckId, socket: &UdpSocket) {
    let port = socket.local_addr().map(|addr| addr.port()).unwrap_or(0);
    emit(tx, tab_id, ProbeBody::Log(ProbeLog::Bound { check, port }));
}

fn emit(tx: &Sender<ProbeEvent>, tab_id: &str, body: ProbeBody) {
    let _ = tx.try_send(ProbeEvent {
        tab_id: tab_id.to_string(),
        body,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_target_rejects_empty_psk_and_bad_address() {
        assert!(matches!(
            parse_target("", "127.0.0.1", 9),
            Err(TargetError::EmptyPsk)
        ));
        assert!(matches!(
            parse_target("s", "board.local", 9),
            Err(TargetError::BadAddress)
        ));
        assert_eq!(
            parse_target("s", "127.0.0.1", 9).unwrap().to_string(),
            "127.0.0.1:9"
        );
        assert_eq!(
            parse_target("s", "2001:db8::1", 9).unwrap().to_string(),
            "[2001:db8::1]:9"
        );
    }

    #[test]
    fn c02_attempts_use_a_fresh_round() {
        let once = c02_attempts(false);
        assert_eq!(once.len(), 3);
        assert!(once.iter().all(|a| a.round == 0));
        let twice = c02_attempts(true);
        assert_eq!(twice.len(), 6);
        assert_eq!(twice[3].round, 1);
        assert_ne!(twice[0], twice[3]);
    }
}

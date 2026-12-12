//! Pure UDP-session slot bench: frames, the hello budget, and verdicts.
//!
//! No socket, clock, or random source. The runner supplies time and nonces.
//! Secrets stay in memory: nothing here formats a PSK, nonce, proof, or tag.

use std::fmt;

use crate::session_udp::codec::{
    Body, DIRECTION_ESP_TO_APP, Frame, HANDSHAKE_NONCE_LEN, HKDF_INFO, Header, PacketType,
    build_nonce, header_bytes, nonce_matches, proof_a_input, proof_b_input,
};
use crate::session_udp::crypto::{
    aes_gcm_decrypt, aes_gcm_encrypt, hkdf_sha256, hmac_sha256, hmac_verify,
};
use crate::session_udp::machine::{Action, Command, Machine};

/// Inclusive window, in milliseconds after RESPONSE, in which a timeout CLOSE counts.
pub const CLOSE_WINDOW_LO_MS: u64 = 29_000;
pub const CLOSE_WINDOW_HI_MS: u64 = 35_000;
/// How long a handshake waits for the next datagram before calling the line silent.
pub const SILENCE_MS: u64 = 3_000;
/// Server hello limiter: this many HELLOs, then wait.
pub const HELLO_LIMIT: u8 = 5;
/// The limiter window starts at the first HELLO and does not slide.
pub const HELLO_WINDOW_SECS: u32 = 60;

pub const ERR_MAX_SESSIONS: u8 = 0x02;
pub const ERR_RATE_LIMITED: u8 = 0x04;

const TIMEOUT_CLOSE: &[u8] = br#"{"reason":"timeout"}"#;

const C14_PSK: &str = "probe-psk";
const C14_NONCE_A: [u8; 32] = [0xA1; 32];
const C14_NONCE_B1: [u8; 32] = [0xB1; 32];
const C14_NONCE_B2: [u8; 32] = [0xB2; 32];
const C14_SESSION: u16 = 0x1111;

/// One handshake attempt. The key appears only after SESSION_OK.
#[derive(Debug, Clone)]
pub struct ProbeSession {
    nonce_a: [u8; HANDSHAKE_NONCE_LEN],
    nonce_b: Option<[u8; HANDSHAKE_NONCE_LEN]>,
    psk: String,
    session_id: Option<u16>,
    key: Option<[u8; 32]>,
}

/// Why a frame was not accepted. The text is the variant name only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeError {
    BadFrame,
    BadProof,
    NoChallenge,
    Decrypt,
}

impl ProbeSession {
    pub fn new(nonce_a: [u8; 32], psk: String) -> Self {
        Self {
            nonce_a,
            nonce_b: None,
            psk,
            session_id: None,
            key: None,
        }
    }

    pub fn hello_frame(&self, now: u32) -> Frame {
        Frame {
            header: Header {
                packet_type: PacketType::Hello,
                session_id: 0,
                seq_num: 0,
                timestamp: now,
            },
            body: Body::Hello {
                nonce_a: self.nonce_a,
            },
        }
    }

    /// Verify `proof_b` and answer with `proof_a`. A bad proof stores nothing.
    pub fn accept_challenge(&mut self, frame: &Frame) -> Result<Frame, ProbeError> {
        let Body::Challenge { nonce_b, proof_b } = &frame.body else {
            return Err(ProbeError::BadFrame);
        };
        let input = proof_b_input(&self.nonce_a, nonce_b);
        if !hmac_verify(self.psk.as_bytes(), &input, proof_b) {
            return Err(ProbeError::BadProof);
        }
        self.nonce_b = Some(*nonce_b);
        let proof_a = hmac_sha256(self.psk.as_bytes(), &proof_a_input(nonce_b, &self.nonce_a));
        Ok(Frame {
            header: Header {
                packet_type: PacketType::Response,
                session_id: 0,
                seq_num: 0,
                timestamp: frame.header.timestamp,
            },
            body: Body::Response { proof_a },
        })
    }

    /// Remember the session id and derive the key from the stored challenge.
    pub fn accept_session_ok(&mut self, frame: &Frame) -> Result<(), ProbeError> {
        if !matches!(frame.body, Body::SessionOk) {
            return Err(ProbeError::BadFrame);
        }
        let Some(nonce_b) = self.nonce_b else {
            return Err(ProbeError::NoChallenge);
        };
        let mut salt = Vec::with_capacity(HANDSHAKE_NONCE_LEN * 2);
        salt.extend_from_slice(&self.nonce_a);
        salt.extend_from_slice(&nonce_b);
        self.session_id = Some(frame.header.session_id);
        self.key = Some(hkdf_sha256(self.psk.as_bytes(), &salt, HKDF_INFO));
        Ok(())
    }

    /// Decrypt a device frame. The nonce must name this session and the header seq.
    pub fn decrypt(&self, frame: &Frame) -> Result<Vec<u8>, ProbeError> {
        let (Some(session_id), Some(key)) = (self.session_id, self.key) else {
            return Err(ProbeError::Decrypt);
        };
        let Body::Encrypted { nonce, ciphertext } = &frame.body else {
            return Err(ProbeError::Decrypt);
        };
        if !nonce_matches(
            nonce,
            session_id,
            DIRECTION_ESP_TO_APP,
            frame.header.seq_num,
        ) {
            return Err(ProbeError::Decrypt);
        }
        aes_gcm_decrypt(&key, nonce, &header_bytes(&frame.header), ciphertext)
            .map_err(|_| ProbeError::Decrypt)
    }
}

pub fn challenge_frame(nonce_a: &[u8; 32], nonce_b: &[u8; 32], psk: &str, now: u32) -> Frame {
    let proof_b = hmac_sha256(psk.as_bytes(), &proof_b_input(nonce_a, nonce_b));
    Frame {
        header: Header {
            packet_type: PacketType::Challenge,
            session_id: 0,
            seq_num: 0,
            timestamp: now,
        },
        body: Body::Challenge {
            nonce_b: *nonce_b,
            proof_b,
        },
    }
}

pub fn session_ok_frame(id: u16, now: u32) -> Frame {
    Frame {
        header: Header {
            packet_type: PacketType::SessionOk,
            session_id: id,
            seq_num: 0,
            timestamp: now,
        },
        body: Body::SessionOk,
    }
}

pub fn in_close_window(elapsed_ms: u64) -> bool {
    (CLOSE_WINDOW_LO_MS..=CLOSE_WINDOW_HI_MS).contains(&elapsed_ms)
}

pub fn is_timeout_close(plain: &[u8]) -> bool {
    plain == TIMEOUT_CLOSE
}

/// HELLOs already spent in the current server window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloBudget {
    first: Option<u32>,
    count: u8,
}

/// Whether the next HELLO may leave now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloGate {
    Send,
    Wait { until: u32 },
}

impl HelloBudget {
    pub fn new() -> Self {
        Self {
            first: None,
            count: 0,
        }
    }

    /// Count a HELLO, or report when the window frees a slot. A wait does not move `first`.
    pub fn before_hello(&mut self, now: u32) -> HelloGate {
        if let Some(first) = self.first {
            if now >= first.saturating_add(HELLO_WINDOW_SECS) {
                self.first = None;
                self.count = 0;
            }
        }
        if self.count >= HELLO_LIMIT {
            let until = self.first.unwrap_or(now).saturating_add(HELLO_WINDOW_SECS);
            return HelloGate::Wait { until };
        }
        if self.first.is_none() {
            self.first = Some(now);
        }
        self.count += 1;
        HelloGate::Send
    }
}

impl Default for HelloBudget {
    fn default() -> Self {
        Self::new()
    }
}

/// When a C02 retry must wait for the current window. `None` means it may start now.
pub fn retry_wait_until(budget: &HelloBudget, now: u32) -> Option<u32> {
    let first = budget.first?;
    let end = first.saturating_add(HELLO_WINDOW_SECS);
    if now < end { Some(end) } else { None }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckId {
    C01,
    C02,
    C14,
}

impl fmt::Display for CheckId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CheckId::C01 => "C01",
            CheckId::C02 => "C02",
            CheckId::C14 => "C14",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InconclusiveReason {
    TabConnected,
    RateLimited,
    MaxSessions,
    CloseLost,
    NoHandshake,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
    Inconclusive(InconclusiveReason),
    Reproduced,
    NotReproduced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckSpec {
    pub id: CheckId,
    pub title_key: &'static str,
    pub expect_key: &'static str,
    pub needs_board: bool,
}

pub const CHECKS: [CheckSpec; 3] = [
    CheckSpec {
        id: CheckId::C01,
        title_key: "udp_probe.c01_title",
        expect_key: "udp_probe.c01_expect",
        needs_board: true,
    },
    CheckSpec {
        id: CheckId::C02,
        title_key: "udp_probe.c02_title",
        expect_key: "udp_probe.c02_expect",
        needs_board: true,
    },
    CheckSpec {
        id: CheckId::C14,
        title_key: "udp_probe.c14_title",
        expect_key: "udp_probe.c14_expect",
        needs_board: false,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct C01Observation {
    pub tab_connected: bool,
    pub session_err: Option<u8>,
    pub attempt1_ok: bool,
    pub challenge2: bool,
    pub session_ok2: bool,
    pub close_key1: bool,
    pub close_key2: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct C02Observation {
    pub tab_connected: bool,
    pub session_err: Option<u8>,
    pub closes: [bool; 3],
    pub attempt: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct C14Observation {
    pub session_id: Option<u16>,
    pub key_is_second_challenge: bool,
}

/// What the panel shows. The judge sees the richer observation structs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    C01 {
        challenge2: bool,
        session_ok2: bool,
        close_key1: bool,
        close_key2: bool,
    },
    C02 {
        closes: [bool; 3],
        retried: bool,
    },
    C14 {
        session_id: Option<u16>,
        key_is_second_challenge: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckOutcome {
    pub id: CheckId,
    pub verdict: Verdict,
    pub observation: Observation,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeRow {
    pub id: CheckId,
    pub verdict: Option<Verdict>,
    pub observation: Option<Observation>,
    pub elapsed_ms: Option<u64>,
}

/// First match wins. A missing witness is not a failure while the handshake itself failed.
pub fn judge_c01(obs: &C01Observation) -> Verdict {
    if obs.tab_connected {
        return Verdict::Inconclusive(InconclusiveReason::TabConnected);
    }
    if obs.session_err == Some(ERR_RATE_LIMITED) {
        return Verdict::Inconclusive(InconclusiveReason::RateLimited);
    }
    if obs.session_err == Some(ERR_MAX_SESSIONS) {
        return Verdict::Inconclusive(InconclusiveReason::MaxSessions);
    }
    if !obs.attempt1_ok || (!obs.challenge2 && !obs.session_ok2) {
        return Verdict::Inconclusive(InconclusiveReason::NoHandshake);
    }
    if !obs.session_ok2 || obs.close_key1 {
        return Verdict::Fail;
    }
    if !obs.close_key2 {
        return Verdict::Inconclusive(InconclusiveReason::CloseLost);
    }
    if !obs.challenge2 {
        return Verdict::Fail;
    }
    Verdict::Pass
}

pub fn judge_c02(obs: &C02Observation) -> Verdict {
    if obs.tab_connected {
        return Verdict::Inconclusive(InconclusiveReason::TabConnected);
    }
    if obs.session_err == Some(ERR_RATE_LIMITED) {
        return Verdict::Inconclusive(InconclusiveReason::RateLimited);
    }
    if obs.session_err == Some(ERR_MAX_SESSIONS) {
        return Verdict::Inconclusive(InconclusiveReason::MaxSessions);
    }
    if obs.closes == [true, true, true] {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
}

/// One retry, and only when a missing CLOSE is the thing in doubt.
pub fn c02_should_retry(obs: &C02Observation) -> bool {
    obs.attempt == 1
        && !obs.tab_connected
        && obs.session_err != Some(ERR_RATE_LIMITED)
        && obs.session_err != Some(ERR_MAX_SESSIONS)
        && obs.closes.contains(&false)
}

pub fn judge_c14(obs: &C14Observation) -> Verdict {
    if obs.session_id == Some(C14_SESSION) && obs.key_is_second_challenge {
        Verdict::Reproduced
    } else {
        Verdict::NotReproduced
    }
}

/// Drive the client machine through the late SESSION_OK hole. No socket.
pub fn run_c14(now: u32) -> C14Observation {
    let mut machine = Machine::new();
    machine.handle(
        Command::Start {
            nonce_a: C14_NONCE_A,
            psk: C14_PSK.into(),
            hello_retries: 1,
        },
        now,
    );
    machine.handle(
        Command::Packet(challenge_frame(&C14_NONCE_A, &C14_NONCE_B1, C14_PSK, now)),
        now,
    );
    machine.handle(Command::Tick, now);
    machine.handle(
        Command::Packet(challenge_frame(&C14_NONCE_A, &C14_NONCE_B2, C14_PSK, now)),
        now,
    );
    let opened = machine.handle(Command::Packet(session_ok_frame(C14_SESSION, now)), now);
    let session_id = opened.iter().find_map(|action| match action {
        Action::Established { session_id } if *session_id == C14_SESSION => Some(*session_id),
        _ => None,
    });
    let wrong = device_data(now, key_of(C14_NONCE_B1));
    let wrong_actions = machine.handle(Command::Packet(wrong), now);
    let right = device_data(now, key_of(C14_NONCE_B2));
    let right_actions = machine.handle(Command::Packet(right), now);
    let key_is_second_challenge = !wrong_actions
        .iter()
        .any(|a| matches!(a, Action::Deliver(_)))
        && right_actions
            .iter()
            .any(|a| matches!(a, Action::Deliver(p) if p == b"x"));
    C14Observation {
        session_id,
        key_is_second_challenge,
    }
}

fn key_of(nonce_b: [u8; 32]) -> [u8; 32] {
    let mut salt = Vec::with_capacity(HANDSHAKE_NONCE_LEN * 2);
    salt.extend_from_slice(&C14_NONCE_A);
    salt.extend_from_slice(&nonce_b);
    hkdf_sha256(C14_PSK.as_bytes(), &salt, HKDF_INFO)
}

fn device_data(now: u32, key: [u8; 32]) -> Frame {
    let header = Header {
        packet_type: PacketType::Data,
        session_id: C14_SESSION,
        seq_num: 1,
        timestamp: now,
    };
    let nonce = build_nonce(C14_SESSION, DIRECTION_ESP_TO_APP, 1, [0; 5]);
    let ciphertext = aes_gcm_encrypt(&key, &nonce, &header_bytes(&header), b"x").unwrap();
    Frame {
        header,
        body: Body::Encrypted { nonce, ciphertext },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_udp::codec::{decode, encode};
    use crate::session_udp::crypto::aes_gcm_encrypt;

    #[test]
    fn hello_and_session_ok_round_trip() {
        let session = ProbeSession::new([0xA1; 32], "probe-psk".into());
        let hello = session.hello_frame(1_700_000_000);
        let parsed = decode(&encode(&hello)).unwrap();
        assert!(matches!(parsed.body, Body::Hello { nonce_a } if nonce_a == [0xA1; 32]));
        assert_eq!(parsed.header.session_id, 0);
        assert_eq!(parsed.header.timestamp, 1_700_000_000);
        let ok = session_ok_frame(0x2222, 1_700_000_000);
        let parsed = decode(&encode(&ok)).unwrap();
        assert!(matches!(parsed.body, Body::SessionOk));
        assert_eq!(parsed.header.session_id, 0x2222);
    }

    #[test]
    fn response_proof_and_session_key() {
        let mut session = ProbeSession::new([0xA1; 32], "probe-psk".into());
        let bad = challenge_frame(&[0xA1; 32], &[0xB1; 32], "other", 1_700_000_000);
        assert!(session.accept_challenge(&bad).is_err());
        let challenge = challenge_frame(&[0xA1; 32], &[0xB1; 32], "probe-psk", 1_700_000_000);
        let response = session.accept_challenge(&challenge).unwrap();
        let Body::Response { proof_a } = response.body else {
            panic!("response")
        };
        let expect = hmac_sha256(
            "probe-psk".as_bytes(),
            &proof_a_input(&[0xB1; 32], &[0xA1; 32]),
        );
        assert_eq!(proof_a, expect);
        session
            .accept_session_ok(&session_ok_frame(0x2222, 1_700_000_000))
            .unwrap();
        let mut salt = [0xA1; 32].to_vec();
        salt.extend_from_slice(&[0xB1; 32]);
        let key = hkdf_sha256("probe-psk".as_bytes(), &salt, HKDF_INFO);
        let plain = br#"{"reason":"timeout"}"#;
        let header = Header {
            packet_type: PacketType::Close,
            session_id: 0x2222,
            seq_num: 1,
            timestamp: 1_700_000_000,
        };
        let nonce = build_nonce(0x2222, DIRECTION_ESP_TO_APP, 1, [0; 5]);
        let ciphertext = aes_gcm_encrypt(&key, &nonce, &header_bytes(&header), plain).unwrap();
        let frame = Frame {
            header,
            body: Body::Encrypted { nonce, ciphertext },
        };
        assert_eq!(session.decrypt(&frame).unwrap(), plain);
        let mut broken = frame.clone();
        if let Body::Encrypted { ciphertext, .. } = &mut broken.body {
            ciphertext[0] ^= 0x01;
        }
        assert!(session.decrypt(&broken).is_err());
    }

    #[test]
    fn timeout_close_bytes_and_window_are_exact() {
        assert!(is_timeout_close(br#"{"reason":"timeout"}"#));
        assert!(!is_timeout_close(br#"{"reason": "timeout"}"#));
        assert!(!is_timeout_close(br#"{"reason":"user_disconnect"}"#));
        assert!(!in_close_window(28_999));
        assert!(in_close_window(29_000));
        assert!(in_close_window(35_000));
        assert!(!in_close_window(35_001));
    }

    #[test]
    fn hello_budget_blocks_the_sixth_until_the_window_ends() {
        let mut budget = HelloBudget::new();
        for _ in 0..5 {
            assert_eq!(budget.before_hello(1_000), HelloGate::Send);
        }
        assert_eq!(budget.before_hello(1_059), HelloGate::Wait { until: 1_060 });
        assert_eq!(budget.before_hello(1_059), HelloGate::Wait { until: 1_060 });
        assert_eq!(budget.before_hello(1_060), HelloGate::Send);
        let mut early = HelloBudget::new();
        for _ in 0..3 {
            assert_eq!(early.before_hello(1_000), HelloGate::Send);
        }
        assert_eq!(retry_wait_until(&early, 1_030), Some(1_060));
        assert_eq!(retry_wait_until(&HelloBudget::new(), 1_030), None);
    }

    fn c01(obs: C01Observation) -> Verdict {
        judge_c01(&obs)
    }

    fn ready() -> C01Observation {
        C01Observation {
            tab_connected: false,
            session_err: None,
            attempt1_ok: true,
            challenge2: true,
            session_ok2: true,
            close_key1: false,
            close_key2: true,
        }
    }

    #[test]
    fn judge_c01_pass_fail_and_inconclusive() {
        assert_eq!(c01(ready()), Verdict::Pass);
        let mut key1 = ready();
        key1.close_key1 = true;
        key1.close_key2 = false;
        assert_eq!(c01(key1), Verdict::Fail);
        let mut no_ok = ready();
        no_ok.session_ok2 = false;
        assert_eq!(c01(no_ok), Verdict::Fail);
        let mut no_witness = ready();
        no_witness.close_key2 = false;
        assert_eq!(
            c01(no_witness),
            Verdict::Inconclusive(InconclusiveReason::CloseLost)
        );
        let mut lost = ready();
        lost.challenge2 = false;
        lost.session_ok2 = false;
        lost.close_key2 = false;
        assert_eq!(
            c01(lost),
            Verdict::Inconclusive(InconclusiveReason::NoHandshake)
        );
        let mut tab = ready();
        tab.tab_connected = true;
        tab.close_key1 = true;
        assert_eq!(
            c01(tab),
            Verdict::Inconclusive(InconclusiveReason::TabConnected)
        );
        let mut rate = ready();
        rate.session_err = Some(0x04);
        assert_eq!(
            c01(rate),
            Verdict::Inconclusive(InconclusiveReason::RateLimited)
        );
        let mut full = ready();
        full.session_err = Some(0x02);
        assert_eq!(
            c01(full),
            Verdict::Inconclusive(InconclusiveReason::MaxSessions)
        );
    }

    #[test]
    fn judge_c02_retries_once_then_fails() {
        let pass = C02Observation {
            tab_connected: false,
            session_err: None,
            closes: [true, true, true],
            attempt: 1,
        };
        assert_eq!(judge_c02(&pass), Verdict::Pass);
        assert!(!c02_should_retry(&pass));
        let miss = C02Observation {
            closes: [true, false, true],
            attempt: 1,
            ..pass
        };
        assert!(c02_should_retry(&miss));
        let again = C02Observation { attempt: 2, ..miss };
        assert!(!c02_should_retry(&again));
        assert_eq!(judge_c02(&again), Verdict::Fail);
        let mut tab = miss;
        tab.tab_connected = true;
        assert!(!c02_should_retry(&tab));
        assert_eq!(
            judge_c02(&tab),
            Verdict::Inconclusive(InconclusiveReason::TabConnected)
        );
        let mut rate = miss;
        rate.session_err = Some(ERR_RATE_LIMITED);
        assert_eq!(
            judge_c02(&rate),
            Verdict::Inconclusive(InconclusiveReason::RateLimited)
        );
    }

    #[test]
    fn judge_c14_reproduced_and_not() {
        assert_eq!(
            judge_c14(&C14Observation {
                session_id: Some(0x1111),
                key_is_second_challenge: true,
            }),
            Verdict::Reproduced
        );
        assert_eq!(
            judge_c14(&C14Observation {
                session_id: None,
                key_is_second_challenge: false,
            }),
            Verdict::NotReproduced
        );
        assert_eq!(
            judge_c14(&C14Observation {
                session_id: Some(0x1111),
                key_is_second_challenge: false,
            }),
            Verdict::NotReproduced
        );
    }

    #[test]
    fn run_c14_reproduces_the_late_session_ok() {
        let obs = run_c14(1_700_000_000);
        assert_eq!(obs.session_id, Some(0x1111));
        assert!(obs.key_is_second_challenge);
        assert_eq!(judge_c14(&obs), Verdict::Reproduced);
    }
}

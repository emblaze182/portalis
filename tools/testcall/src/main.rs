//! Test call service behind the daphnis relay, a device
//! of its own (`xx/service/testcall`) on daphnis's MoQT crates, unchanged.
//!
//! - Hearing: SUBSCRIBE_TRACKS on `xx/test` brings every doorbell's outgoing
//!   signal track (`out.<n>`) and, during a test, its voice (`audio-out.<n>`);
//!   other tracks are refused.
//! - A test call (main/app_test.h): on `test <call> <interval_h>` the service
//!   claims the doorbell's incoming track (`in`), answers `answer <call>`,
//!   publishes `audio-in` and sends a 20 ms Opus packet every 20 ms. It
//!   counts the doorbell's voice (loss, jitter). On `test report <call>
//!   {...}` (what the doorbell heard, and its round trip to the relay) it
//!   scores the call, 1..5 with the ITU-T G.107 E-model, and answers `test
//!   result <call> ok <q>` or `test result <call> failed <q|-> <why>`, then
//!   lets the doorbell go. `end <call>` from the doorbell (a ring came)
//!   stops it.
//! - Missing tests: every doorbell heard is kept in `<STATE_DIR>/tests.json`
//!   with its interval and its last passed test. One whose test is overdue
//!   by its interval + 1 h gets `test missing <since> <interval_h>` on
//!   `<doorbell>/testcall`, which the desks hear (again every hour), and
//!   `test ok` once a test passes.
//! - Boot loops: since 2.5.1 a test carries the doorbell's up time
//!   and why it started (`test <call> <interval_h> <up_s> <reset>`). A test
//!   less than 3 minutes after a start is a boot test; three within an hour
//!   are a boot loop: `test bootloop <count> <since> <reset>` on
//!   `<doorbell>/testcall`, again with every further boot test, and `test
//!   bootloop over` after an hour without one. Every test is still answered:
//!   a looping doorbell may carry a real ring in between.
//!
//! The service's certificate is made at start from the test issuer in the
//! data volume, as the firmware service's.

use moqt::session::Role;
use moqt::{KeyValue, Message, Namespace, ObjectContent, ObjectDatagram, Parameters, SubgroupHeader, SubgroupId};
use moqt_quic::moqt::data::SubgroupObject;
use moqt_quic::{implementation_option, Session};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{env, fs};
use time::OffsetDateTime;
use tokio::sync::mpsc;

const RELAY_NAME: &str = "test.core-relay.relay-net";
const NAME: &str = "xx/service/testcall";
const CONNECT_COUNT_OPTION: u64 = 0x3F02; // daphnis moqt-location
const PROP_TIMESTAMP: u64 = 0x06;
/// A 20 ms Opus frame of silence (CELT, mono): the doorbell counts it, it
/// does not play it.
const OPUS_SILENCE: [u8; 3] = [0xF8, 0xFF, 0xFE];
const HOUR_MS: u64 = 3_600_000;
/// A test this soon after a start is a boot test.
const BOOT_TEST_S: u64 = 180;
/// This many boot tests within an hour are a boot loop.
const BOOT_LOOP_AFTER: usize = 3;

fn env_or(key: &str, default: &str) -> String {
    env::var(key).unwrap_or_else(|_| default.to_string())
}

fn ns_text(ns: &Namespace) -> String {
    ns.0.iter().map(|f| String::from_utf8_lossy(f).into_owned()).collect::<Vec<_>>().join("/")
}

fn ns_of(text: &str) -> Namespace {
    Namespace(text.split('/').map(|f| f.as_bytes().to_vec()).collect())
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

fn iso(ms: u64) -> String {
    OffsetDateTime::from_unix_timestamp((ms / 1000) as i64)
        .ok()
        .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_default()
}

/// What we hear of a doorbell's voice during its test.
#[derive(Default)]
struct Heard {
    rx: u64,
    gmin: u64,
    gmax: u64,
    transit: i64,
    jitter: f64, // RFC 3550, in 1/48000 s
}

impl Heard {
    fn add(&mut self, group: u64, ts48: Option<u64>) {
        if self.rx == 0 || group < self.gmin {
            self.gmin = group;
        }
        if self.rx == 0 || group > self.gmax {
            self.gmax = group;
        }
        self.rx += 1;
        if let Some(ts) = ts48 {
            let arrival = START.get_or_init(Instant::now).elapsed().as_micros() as i64;
            let transit = arrival * 48 / 1000 - ts as i64;
            if self.rx > 1 {
                let d = (transit - self.transit).abs() as f64;
                self.jitter += (d - self.jitter) / 16.0;
            }
            self.transit = transit;
        }
    }
    fn lost(&self) -> u64 {
        if self.rx == 0 { 0 } else { (self.gmax - self.gmin + 1).saturating_sub(self.rx) }
    }
}

static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

enum Event {
    Report(String, Value),
    End(String),
}

struct Running {
    call: String,
    tx: mpsc::UnboundedSender<Event>,
    heard: Arc<Mutex<Heard>>,
}

/// One doorbell's test record, kept in tests.json.
#[derive(Clone)]
struct Record {
    interval_h: u64,
    first_seen_ms: u64,
    last_ok_ms: u64,
    last_ms: u64,
    last_ok: bool,
    quality: f64,
    why: String,
    missing_sent_ms: u64,
    /// boot tests within the last hour
    boot_tests: Vec<u64>,
    /// in a boot loop since (0: not), boot tests counted since then
    loop_since_ms: u64,
    loop_count: u64,
    last_reset: String,
}

impl Record {
    fn new(now: u64) -> Record {
        Record {
            interval_h: 24, first_seen_ms: now, last_ok_ms: 0, last_ms: 0, last_ok: false,
            quality: 0.0, why: String::new(), missing_sent_ms: 0,
            boot_tests: Vec::new(), loop_since_ms: 0, loop_count: 0, last_reset: String::new(),
        }
    }
}

struct Service {
    state_file: PathBuf,
    /// alias of a doorbell's track -> (doorbell, is voice)
    aliases: Mutex<HashMap<u64, (String, bool)>>,
    running: Mutex<HashMap<String, Running>>,
    records: Mutex<HashMap<String, Record>>,
    /// doorbell -> channel to its `testcall` note task
    notes: Mutex<HashMap<String, mpsc::UnboundedSender<String>>>,
    next_alias: AtomicU64,
}

impl Service {
    fn load(&self) {
        let Ok(text) = fs::read_to_string(&self.state_file) else { return };
        let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) else { return };
        let mut records = self.records.lock().unwrap();
        for (doorbell, r) in map {
            let n = |k: &str| r.get(k).and_then(Value::as_u64).unwrap_or(0);
            records.insert(doorbell, Record {
                interval_h: n("interval_h").max(1),
                first_seen_ms: n("first_seen_ms"),
                last_ok_ms: n("last_ok_ms"),
                last_ms: n("last_ms"),
                last_ok: r.get("last_ok").and_then(Value::as_bool).unwrap_or(false),
                quality: r.get("quality").and_then(Value::as_f64).unwrap_or(0.0),
                why: r.get("why").and_then(Value::as_str).unwrap_or("").to_string(),
                missing_sent_ms: n("missing_sent_ms"),
                boot_tests: r.get("boot_tests").and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_u64).collect()).unwrap_or_default(),
                loop_since_ms: n("loop_since_ms"),
                loop_count: n("loop_count"),
                last_reset: r.get("last_reset").and_then(Value::as_str).unwrap_or("").to_string(),
            });
        }
        println!("{} doorbells in {}", records.len(), self.state_file.display());
    }

    fn save(&self) {
        let records = self.records.lock().unwrap();
        let map: serde_json::Map<String, Value> = records
            .iter()
            .map(|(d, r)| {
                (d.clone(), json!({
                    "interval_h": r.interval_h, "first_seen_ms": r.first_seen_ms,
                    "last_ok_ms": r.last_ok_ms, "last_ms": r.last_ms, "last_ok": r.last_ok,
                    "quality": r.quality, "why": r.why, "missing_sent_ms": r.missing_sent_ms,
                    "last_ok_at": iso(r.last_ok_ms), "last_at": iso(r.last_ms),
                    "boot_tests": r.boot_tests, "loop_since_ms": r.loop_since_ms,
                    "loop_count": r.loop_count, "last_reset": r.last_reset,
                }))
            })
            .collect();
        let tmp = self.state_file.with_extension("tmp");
        if fs::write(&tmp, serde_json::to_string_pretty(&Value::Object(map)).unwrap()).is_ok() {
            let _ = fs::rename(&tmp, &self.state_file);
        }
    }

    /// A doorbell heard: kept, so a doorbell that never tests is missed too.
    fn seen(&self, doorbell: &str, interval_h: Option<u64>) {
        let mut changed = false;
        {
            let mut records = self.records.lock().unwrap();
            let r = records.entry(doorbell.to_string()).or_insert_with(|| {
                changed = true;
                Record::new(now_ms())
            });
            if let Some(h) = interval_h {
                if r.interval_h != h {
                    r.interval_h = h.clamp(1, 72);
                    changed = true;
                }
            }
        }
        if changed {
            self.save();
        }
    }

    /// This test is over: its entry goes, unless a newer test of the same
    /// doorbell has taken its place meanwhile.
    fn forget(&self, doorbell: &str, call: &str) {
        let mut running = self.running.lock().unwrap();
        if running.get(doorbell).is_some_and(|r| r.call == call) {
            running.remove(doorbell);
        }
    }

    /// A new test call with the doorbell's up time and reset reason.
    /// Returns the note for the desks when a boot loop starts or goes on.
    fn boot_test(&self, doorbell: &str, up_s: u64, reset: &str) -> Option<String> {
        if up_s >= BOOT_TEST_S {
            return None;
        }
        let now = now_ms();
        let text = {
            let mut records = self.records.lock().unwrap();
            let r = records.entry(doorbell.to_string()).or_insert_with(|| Record::new(now));
            r.boot_tests.retain(|&t| now.saturating_sub(t) < HOUR_MS);
            r.boot_tests.push(now);
            r.last_reset = reset.to_string();
            if r.loop_since_ms == 0 && r.boot_tests.len() >= BOOT_LOOP_AFTER {
                r.loop_since_ms = r.boot_tests[0];
                r.loop_count = r.boot_tests.len() as u64;
            } else if r.loop_since_ms != 0 {
                r.loop_count += 1;
            }
            println!("{doorbell}: boot test, up {up_s} s, started by {reset} ({} in the last hour)", r.boot_tests.len());
            (r.loop_since_ms != 0).then(|| format!("test bootloop {} {} {}", r.loop_count, iso(r.loop_since_ms), r.last_reset))
        };
        self.save();
        text
    }
}

/// ITU-T G.107 E-model, simplified: Opus taken as transparent (Ie 0) with a
/// packet loss robustness Bpl of 20; delay = half the round trip through the
/// relay + the jitter buffer (40 ms + twice the jitter) + one frame (20 ms).
fn quality(loss_pct: f64, jitter_ms: f64, rtt_ms: f64) -> f64 {
    let (ie, bpl) = (0.0, 20.0);
    let ie_eff = ie + (95.0 - ie) * loss_pct / (loss_pct + bpl);
    let d = rtt_ms / 2.0 + 40.0 + 2.0 * jitter_ms + 20.0;
    let id = 0.024 * d + if d > 177.3 { 0.11 * (d - 177.3) } else { 0.0 };
    let r = (93.2 - id - ie_eff).clamp(0.0, 100.0);
    if r <= 0.0 {
        1.0
    } else {
        (1.0 + 0.035 * r + r * (r - 60.0) * (100.0 - r) * 7e-6).clamp(1.0, 4.5)
    }
}

/// One text object on a track we publish, as a group of its own.
async fn send_text(session: &Session, alias: u64, group: u64, text: &str) -> Result<(), moqt_quic::Error> {
    let header = SubgroupHeader {
        track_alias: alias,
        group,
        subgroup: SubgroupId::Zero,
        priority: None,
        has_properties: false,
        end_of_group: true,
        first_object: true,
    };
    let mut w = session.open_subgroup(header).await?;
    w.write(&SubgroupObject { object: 0, properties: None, content: ObjectContent::Payload(text.as_bytes()) }).await?;
    w.finish();
    Ok(())
}

/// One signal to the doorbell on its incoming track.
async fn say(session: &Session, doorbell: &str, alias: u64, group: &mut u64, text: String) {
    match send_text(session, alias, *group, &text).await {
        Ok(()) => println!("{doorbell}: sent: {text}"),
        Err(e) => println!("{doorbell}: sending {text}: {e}"),
    }
    *group += 1;
}

/// One test call, from the answer to the result.
async fn test_task(session: Session, service: Arc<Service>, doorbell: String, call: String,
                   mut rx: mpsc::UnboundedReceiver<Event>, heard: Arc<Mutex<Heard>>) {
    let ns = ns_of(&doorbell);
    let in_alias = service.next_alias.fetch_add(1, Ordering::Relaxed);
    // A desk may still hold it for a moment (it just asked for this test).
    let mut tries = 0;
    let in_pub = loop {
        match session.publish(ns.clone(), b"in".to_vec(), in_alias, Parameters::default(), Vec::new()).await {
            Ok(p) => break p,
            Err(e) if tries < 10 => {
                tries += 1;
                if tries == 1 {
                    println!("{doorbell}: test {call}: its incoming track is not free yet ({e})");
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            Err(e) => {
                println!("{doorbell}: test {call}: its incoming track is not free ({e}); not answered");
                service.forget(&doorbell, &call);
                return;
            }
        }
    };
    let mut group = 0u64;
    say(&session, &doorbell, in_alias, &mut group, format!("answer {call}")).await;
    println!("{doorbell}: test {call} answered");

    // Our audio: `audio-in`, once the doorbell subscribes (it does after the
    // answer); then a packet every 20 ms until the result.
    let audio_alias = service.next_alias.fetch_add(1, Ordering::Relaxed);
    let answered = Instant::now();
    let mut audio_pub = None;
    while audio_pub.is_none() && answered.elapsed() < Duration::from_secs(5) {
        match session.publish(ns.clone(), b"audio-in".to_vec(), audio_alias, Parameters::default(), Vec::new()).await {
            Ok(p) => audio_pub = Some(p),
            Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
        }
    }
    if audio_pub.is_none() {
        println!("{doorbell}: test {call}: the doorbell did not take our audio");
    }
    let mut seq = 0u64;
    let mut tick = tokio::time::interval(Duration::from_millis(20));
    let deadline = tokio::time::sleep(Duration::from_secs(25));
    tokio::pin!(deadline);
    let outcome: Option<(String, Value)> = loop {
        tokio::select! {
            _ = tick.tick() => {
                if audio_pub.is_some() {
                    let mut props = Vec::new();
                    moqt::varint::put(&mut props, PROP_TIMESTAMP);
                    moqt::varint::put(&mut props, seq * 960);
                    let d = ObjectDatagram {
                        track_alias: audio_alias, group: seq, object: 0, priority: None,
                        properties: Some(&props), end_of_group: true,
                        content: ObjectContent::Payload(&OPUS_SILENCE),
                    };
                    let _ = session.send_object(&d);
                    seq += 1;
                }
            }
            ev = rx.recv() => match ev {
                Some(Event::Report(id, v)) if id == call => break Some((id, v)),
                Some(Event::End(id)) if id == call => break None,
                Some(_) => {}
                None => break None,
            },
            _ = &mut deadline => {
                println!("{doorbell}: test {call}: no report in 25 s");
                break None;
            }
        }
    };

    if let Some((_, report)) = outcome {
        let (svc_rx, svc_lost, svc_jitter) = {
            let h = heard.lock().unwrap();
            (h.rx, h.lost(), h.jitter / 48.0)
        };
        let n = |k: &str| report.get(k).and_then(Value::as_f64).unwrap_or(0.0);
        let (bell_rx, bell_lost, bell_jitter, bell_rtt) = (n("rx"), n("lost"), n("jitter_ms"), n("rtt_ms"));
        let pct = |rx: f64, lost: f64| if rx + lost > 0.0 { 100.0 * lost / (rx + lost) } else { 100.0 };
        let loss = pct(svc_rx as f64, svc_lost as f64).max(pct(bell_rx, bell_lost));
        let jitter = svc_jitter.max(bell_jitter);
        let rtt = bell_rtt + session.connection().rtt().as_secs_f64() * 1000.0;
        let q = quality(loss, jitter, rtt);
        let why = if svc_rx == 0 {
            Some("no audio from the doorbell".to_string())
        } else if bell_rx == 0.0 {
            Some("no audio at the doorbell".to_string())
        } else if loss > 20.0 {
            Some(format!("audio loss {loss:.0}%"))
        } else if q < 2.5 {
            Some("quality too low".to_string())
        } else {
            None
        };
        println!("{doorbell}: test {call}: from it {svc_rx} packets, {svc_lost} lost, jitter {svc_jitter:.1} ms; \
                  at it {bell_rx} packets, {bell_lost} lost, jitter {bell_jitter:.1} ms; round trip {rtt:.0} ms; \
                  quality {q:.2}{}", why.as_ref().map(|w| format!(", failed: {w}")).unwrap_or_default());
        let text = match &why {
            None => format!("test result {call} ok {q:.2}"),
            Some(w) => format!("test result {call} failed {q:.2} {w}"),
        };
        say(&session, &doorbell, in_alias, &mut group, text).await;
        let now = now_ms();
        let back = {
            let mut records = service.records.lock().unwrap();
            let r = records.entry(doorbell.clone()).or_insert_with(|| Record::new(now));
            r.last_ms = now;
            r.last_ok = why.is_none();
            r.quality = (q * 100.0).round() / 100.0;
            r.why = why.clone().unwrap_or_default();
            let back = why.is_none() && r.missing_sent_ms != 0;
            if why.is_none() {
                r.last_ok_ms = now;
                r.missing_sent_ms = 0;
            }
            back
        };
        service.save();
        if back {
            note(&session, &service, &doorbell, "test ok".to_string());
        }
    } else {
        println!("{doorbell}: test {call} ended without a result");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;   // the result first
    if let Some(p) = audio_pub {
        let _ = p.done(moqt::publish_done::TRACK_ENDED, 0, "test over").await;
    }
    let _ = in_pub.done(moqt::publish_done::TRACK_ENDED, 0, "test over").await;
    service.forget(&doorbell, &call);
}

/// Keeps `<doorbell>/testcall` published while there is something to say.
async fn note_task(session: Session, service: Arc<Service>, doorbell: String, mut rx: mpsc::UnboundedReceiver<String>) {
    let alias = service.next_alias.fetch_add(1, Ordering::Relaxed);
    let publication = match session.publish(ns_of(&doorbell), b"testcall".to_vec(), alias, Parameters::default(), Vec::new()).await {
        Ok(p) => p,
        Err(e) => {
            println!("{doorbell}: testcall track not taken ({e}): no desk hears it now; again later");
            service.notes.lock().unwrap().remove(&doorbell);
            // a missing note is sent again at the next check
            if let Some(r) = service.records.lock().unwrap().get_mut(&doorbell) {
                r.missing_sent_ms = 0;
            }
            return;
        }
    };
    let mut publication = publication;
    let mut group = 0u64;
    loop {
        let text = tokio::select! {
            t = rx.recv() => match t { Some(t) => t, None => break },
            _ = publication.ended() => break,
        };
        match send_text(&session, alias, group, &text).await {
            Ok(()) => println!("{doorbell}: to the desks: {text}"),
            Err(e) => {
                println!("{doorbell}: note failed: {e}");
                break;
            }
        }
        group += 1;
    }
    service.notes.lock().unwrap().remove(&doorbell);
    let _ = publication.done(moqt::publish_done::TRACK_ENDED, 0, "notes over").await;
}

fn note(session: &Session, service: &Arc<Service>, doorbell: &str, text: String) {
    let mut notes = service.notes.lock().unwrap();
    if let Some(tx) = notes.get(doorbell) {
        if tx.send(text.clone()).is_ok() {
            return;
        }
    }
    let (tx, rx) = mpsc::unbounded_channel();
    let _ = tx.send(text);
    notes.insert(doorbell.to_string(), tx);
    tokio::spawn(note_task(session.clone(), service.clone(), doorbell.to_string(), rx));
}

/// A text on a doorbell's outgoing track.
fn on_signal(session: &Session, service: &Arc<Service>, doorbell: &str, text: &str) {
    let f: Vec<&str> = text.splitn(4, ' ').collect();
    match f.as_slice() {
        ["test", "report", call, json] => {
            let v = serde_json::from_str(json).unwrap_or(Value::Null);
            if let Some(r) = service.running.lock().unwrap().get(doorbell) {
                let _ = r.tx.send(Event::Report(call.to_string(), v));
            }
        }
        ["test", call, rest @ ..] if call.len() == 8 => {
            let interval = rest.first().and_then(|h| h.parse::<u64>().ok());
            service.seen(doorbell, interval);
            let mut running = service.running.lock().unwrap();
            if running.get(doorbell).is_some_and(|r| r.call == *call) {
                return; // the same test asked again: answered already
            }
            // since 2.5.1: `<up_s> <reset>` (the reset reason may hold spaces)
            if let Some((up, reset)) = rest.get(1).and_then(|t| t.split_once(' ')) {
                if let Ok(up_s) = up.parse::<u64>() {
                    if let Some(text) = service.boot_test(doorbell, up_s, reset) {
                        println!("{doorbell}: {text}");
                        note(session, service, doorbell, text);
                    }
                }
            }
            let (tx, rx) = mpsc::unbounded_channel();
            let heard = Arc::new(Mutex::new(Heard::default()));
            if let Some(old) = running.insert(doorbell.to_string(), Running { call: call.to_string(), tx, heard: heard.clone() }) {
                let _ = old.tx.send(Event::End(old.call.clone()));
            }
            println!("{doorbell}: test {call} (every {} h)", interval.unwrap_or(24));
            tokio::spawn(test_task(session.clone(), service.clone(), doorbell.to_string(), call.to_string(), rx, heard));
        }
        ["end", call, ..] => {
            if let Some(r) = service.running.lock().unwrap().get(doorbell) {
                let _ = r.tx.send(Event::End(call.to_string()));
            }
        }
        _ => service.seen(doorbell, None),
    }
}

/// Every minute: doorbells whose test is overdue by their interval + 1 h.
async fn watch_missing(session: Session, service: Arc<Service>) {
    loop {
        // Ends with its session (it is spawned, so aborting `run` does not
        // stop it).
        tokio::select! {
            _ = session.closed() => return,
            _ = tokio::time::sleep(Duration::from_secs(60)) => {}
        }
        let now = now_ms();
        let mut due = Vec::new();
        {
            let mut records = service.records.lock().unwrap();
            for (doorbell, r) in records.iter_mut() {
                let since = if r.last_ok_ms != 0 { r.last_ok_ms } else { r.first_seen_ms };
                let overdue = now > since + r.interval_h * HOUR_MS + HOUR_MS;
                if overdue && (r.missing_sent_ms == 0 || now - r.missing_sent_ms >= HOUR_MS) {
                    r.missing_sent_ms = now;
                    due.push((doorbell.clone(), format!("test missing {} {}", iso(since), r.interval_h)));
                }
                // a boot loop is over after an hour without a boot test
                let last_boot = r.boot_tests.last().copied().unwrap_or(0);
                if r.loop_since_ms != 0 && now.saturating_sub(last_boot) >= HOUR_MS {
                    r.loop_since_ms = 0;
                    r.loop_count = 0;
                    r.boot_tests.clear();
                    due.push((doorbell.clone(), "test bootloop over".to_string()));
                }
            }
        }
        if !due.is_empty() {
            service.save();
        }
        for (doorbell, text) in due {
            println!("{doorbell}: {text}");
            note(&session, &service, &doorbell, text);
        }
    }
}

/// The timestamp property (0x06) of a datagram, if any.
fn timestamp(props: Option<&[u8]>) -> Option<u64> {
    let mut p = props?;
    let mut key = 0u64;
    while !p.is_empty() {
        let (delta, n) = moqt::varint::get(p)?;
        p = &p[n..];
        key += delta;
        if key & 1 == 1 {
            let (len, n) = moqt::varint::get(p)?;
            p = p.get(n + len as usize..)?;
        } else {
            let (v, n) = moqt::varint::get(p)?;
            p = &p[n..];
            if key == PROP_TIMESTAMP {
                return Some(v);
            }
        }
    }
    None
}

async fn run(session: Session, service: Arc<Service>) {
    let _watch = match session.subscribe_tracks(Namespace::new(["xx", "test"]), Parameters::default()).await {
        Ok(w) => w,
        Err(e) => {
            println!("SUBSCRIBE_TRACKS refused: {e}");
            return;
        }
    };
    tokio::spawn(watch_missing(session.clone(), service.clone()));
    // The doorbells' voice during their test, as datagrams.
    {
        let session = session.clone();
        let service = service.clone();
        tokio::spawn(async move {
            while let Ok(bytes) = session.read_datagram().await {
                let Ok(d) = ObjectDatagram::decode(&bytes) else { continue };
                let Some((doorbell, true)) = service.aliases.lock().unwrap().get(&d.track_alias).cloned() else { continue };
                if let Some(r) = service.running.lock().unwrap().get(&doorbell) {
                    r.heard.lock().unwrap().add(d.group, timestamp(d.properties));
                }
            }
        });
    }
    // Objects on the doorbells' outgoing tracks.
    {
        let session = session.clone();
        let service = service.clone();
        tokio::spawn(async move {
            loop {
                let Ok(mut stream) = session.accept_subgroup().await else { return };
                let session = session.clone();
                let service = service.clone();
                tokio::spawn(async move {
                    let alias = stream.header.track_alias;
                    let mut doorbell = None;
                    for _ in 0..20 {
                        doorbell = service.aliases.lock().unwrap().get(&alias).cloned();
                        if doorbell.is_some() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    let Some((doorbell, false)) = doorbell else { return };
                    while let Ok(Some(received)) = stream.next().await {
                        if let ObjectContent::Payload(p) = received.object.content {
                            on_signal(&session, &service, &doorbell, &String::from_utf8_lossy(p));
                        }
                    }
                });
            }
        });
    }
    // The doorbells' PUBLISH (from SUBSCRIBE_TRACKS).
    loop {
        let Ok(incoming) = session.accept_request().await else { return };
        let service = service.clone();
        tokio::spawn(async move {
            let Ok(Some(request)) = incoming.request().await else { return };
            let Message::Publish { namespace, name, track_alias, .. } = &request.message else {
                let _ = request.reject(moqt_quic::refusal(moqt::request_error::NOT_SUPPORTED, "not here")).await;
                return;
            };
            let doorbell = ns_text(namespace);
            let track = String::from_utf8_lossy(name).into_owned();
            let alias = *track_alias;
            let voice = track.starts_with("audio-out.");
            let wanted = track.starts_with("out.") || (voice && service.running.lock().unwrap().contains_key(&doorbell));
            if !wanted {
                let _ = request.reject(moqt_quic::refusal(moqt::request_error::UNINTERESTED, "signals and test audio only")).await;
                return;
            }
            match request.accept_publish(Parameters::default()).await {
                Ok(mut sub) => {
                    service.aliases.lock().unwrap().insert(alias, (doorbell.clone(), voice));
                    let _ = sub.done().await;
                    service.aliases.lock().unwrap().remove(&alias);
                }
                Err(e) => println!("{doorbell}/{track}: {e}"),
            }
        });
    }
}

/// Our own certificate, from the test issuer (as the firmware service's).
fn identity(data: &Path) -> (CertificateDer<'static>, PrivateKeyDer<'static>, CertificateDer<'static>) {
    let issuer_key = KeyPair::from_pem(&fs::read_to_string(data.join("issuer.key.pem")).expect("issuer key")).unwrap();
    let issuer_der = fs::read(data.join("issuer.der")).expect("issuer certificate");
    let issuer = CertificateParams::from_ca_cert_der(&CertificateDer::from(issuer_der.clone()))
        .unwrap()
        .self_signed(&issuer_key)
        .unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, NAME);
    params.is_ca = IsCa::NoCa;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.not_before = OffsetDateTime::now_utc() - time::Duration::hours(1);
    params.not_after = OffsetDateTime::now_utc() + time::Duration::days(30);
    let cert = params.signed_by(&key, &issuer, &issuer_key).unwrap();
    (cert.der().clone(), PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
     CertificateDer::from(issuer_der))
}

#[tokio::main]
async fn main() {
    START.get_or_init(Instant::now);
    let data = PathBuf::from(env_or("DATA_DIR", "/data"));
    let relay = env_or("RELAY", "comrelay:17443");
    let state_dir = PathBuf::from(env_or("STATE_DIR", "/state"));
    let _ = fs::create_dir_all(&state_dir);
    let service = Arc::new(Service {
        state_file: state_dir.join("tests.json"),
        aliases: Mutex::new(HashMap::new()),
        running: Mutex::new(HashMap::new()),
        records: Mutex::new(HashMap::new()),
        notes: Mutex::new(HashMap::new()),
        next_alias: AtomicU64::new(100),
    });
    service.load();

    loop {
        let (cert, key, issuer) = identity(&data);
        let mut roots = RootCertStore::empty();
        roots.add(issuer).unwrap();
        let transport = moqt_quic::transport(1024, 1024, Duration::from_secs(30), Some(Duration::from_secs(5))).unwrap();
        let cfg = moqt_quic::device_client_config(roots, transport, cert, key).unwrap();
        let mut ep = quinn::Endpoint::client("[::]:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(cfg);
        let Some(addr) = relay.to_socket_addrs().ok().and_then(|mut a| a.next()) else {
            println!("relay {relay}: no address; retrying");
            tokio::time::sleep(Duration::from_secs(3)).await;
            continue;
        };
        let conn = match ep.connect(addr, RELAY_NAME).unwrap().await {
            Ok(c) => c,
            Err(e) => {
                println!("relay {relay}: {e}; retrying");
                tokio::time::sleep(Duration::from_secs(3)).await;
                continue;
            }
        };
        let count = now_ms();
        let options = vec![implementation_option(), KeyValue::Int(CONNECT_COUNT_OPTION, count)];
        let session = match Session::start(conn, Role::Client, options).await {
            Ok(s) => s,
            Err(e) => {
                println!("session: {e}; retrying");
                tokio::time::sleep(Duration::from_secs(3)).await;
                continue;
            }
        };
        println!("connected to the relay as {NAME}");
        service.aliases.lock().unwrap().clear();
        service.running.lock().unwrap().clear();
        service.notes.lock().unwrap().clear();
        let task = tokio::spawn(run(session.clone(), service.clone()));
        println!("session ended: {}", session.closed().await);
        task.abort();
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

//! Firmware service behind the daphnis relay, a device of its own
//! (`xx/service/firmware`) on daphnis's MoQT crates, unchanged.
//!
//! - Images: `<FW_DIR>/<setup>/<version>.bin`, signed builds, read again
//!   every 30 s. Each setup's namespace `fw/<setup>` is announced
//!   (PUBLISH_NAMESPACE); a FETCH of `fw/<setup>` / `<version>` is answered
//!   from memory, one 16 KB piece per group (object 0), as daphnis measured it.
//!   The relay keeps what it fetched (`--cache fw/**`).
//! - Hello: SUBSCRIBE_TRACKS on `xx/test` brings every doorbell's outgoing
//!   signal track (`out.<count>`; other tracks are refused); the service
//!   reads `hello fw <version> <hash8> board <setup>` from it.
//! - Offer: `<FW_DIR>/rollout.txt` says, per setup, which version goes to
//!   whom: `<setup> <version> canary` (only the doorbells in
//!   `<FW_DIR>/canary.txt`) or `<setup> <version> all`. A doorbell that runs
//!   another version gets `update <version> <size> <sha256> <pieces>` on
//!   `<doorbell>/system`, which it holds a waiting SUBSCRIBE for. Doorbells
//!   do not know whether they are canaries. `<FW_DIR>/push.txt`,
//!   `<doorbell name or serial> <version>`, sends one doorbell a version
//!   whatever the rollout says (selective push).
//! - Offers go out on a hello and when these files change, never the same
//!   one twice to a doorbell between two of its hellos.
//!
//! The service's certificate is made at start from the test issuer in the
//! data volume, as the web relay makes the desks'.

use moqt::session::Role;
use moqt::{
    FetchItem, FetchKind, FetchObject, KeyValue, Location, Message, Namespace, ObjectContent,
    Parameters, SubgroupHeader, SubgroupId,
};
use moqt_quic::moqt::data::SubgroupObject;
use moqt_quic::Request;
use moqt_quic::{implementation_option, Session};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use std::collections::{HashMap, HashSet};
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{env, fs};
use time::OffsetDateTime;
use tokio::sync::mpsc;

const RELAY_NAME: &str = "test.core-relay.relay-net";
const NAME: &str = "xx/service/firmware";
const CHUNK: usize = 16 * 1024;
const CONNECT_COUNT_OPTION: u64 = 0x3F02; // daphnis moqt-location

fn env_or(key: &str, default: &str) -> String {
    env::var(key).unwrap_or_else(|_| default.to_string())
}

fn ns_text(ns: &Namespace) -> String {
    ns.0.iter().map(|f| String::from_utf8_lossy(f).into_owned()).collect::<Vec<_>>().join("/")
}

fn ns_of(text: &str) -> Namespace {
    Namespace(text.split('/').map(|f| f.as_bytes().to_vec()).collect())
}

struct Image {
    data: Arc<Vec<u8>>,
    sha_hex: String,
}

struct Service {
    fw_dir: PathBuf,
    /// (setup, version) -> image
    images: Mutex<HashMap<(String, String), Arc<Image>>>,
    /// alias of a doorbell's outgoing track -> doorbell name
    aliases: Mutex<HashMap<u64, String>>,
    /// doorbell name -> channel to its offer task
    offers: Mutex<HashMap<String, mpsc::UnboundedSender<String>>>,
    /// doorbell name -> (setup, version) from its last hello
    seen: Mutex<HashMap<String, (String, String)>>,
    /// doorbell name -> the last offer sent since its hello: never twice
    sent: Mutex<HashMap<String, String>>,
    next_alias: AtomicU64,
}

impl Service {
    /// Reads `<fw_dir>/<setup>/<version>.bin`; returns the setups.
    fn scan(&self) -> Vec<String> {
        let mut setups = Vec::new();
        let Ok(dirs) = fs::read_dir(&self.fw_dir) else { return setups };
        let mut images = self.images.lock().unwrap();
        for dir in dirs.flatten() {
            if !dir.path().is_dir() {
                continue;
            }
            let setup = dir.file_name().to_string_lossy().into_owned();
            setups.push(setup.clone());
            for file in fs::read_dir(dir.path()).into_iter().flatten().flatten() {
                let path = file.path();
                if path.extension().and_then(|e| e.to_str()) != Some("bin") {
                    continue;
                }
                let version = path.file_stem().unwrap().to_string_lossy().into_owned();
                if images.contains_key(&(setup.clone(), version.clone())) {
                    continue;
                }
                let Ok(data) = fs::read(&path) else { continue };
                let sha = ring::digest::digest(&ring::digest::SHA256, &data);
                let sha_hex: String = sha.as_ref().iter().map(|b| format!("{b:02x}")).collect();
                println!("image fw/{setup}/{version}: {} bytes, {} pieces, sha256 {sha_hex}",
                         data.len(), data.len().div_ceil(CHUNK));
                images.insert((setup.clone(), version), Arc::new(Image { data: Arc::new(data), sha_hex }));
            }
        }
        setups
    }

    /// When the rollout files last changed.
    fn stamp(&self) -> Vec<Option<SystemTime>> {
        ["rollout.txt", "canary.txt", "push.txt"]
            .iter()
            .map(|f| fs::metadata(self.fw_dir.join(f)).and_then(|m| m.modified()).ok())
            .collect()
    }

    fn canaries(&self) -> HashSet<String> {
        fs::read_to_string(self.fw_dir.join("canary.txt"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect()
    }

    /// A selective push: `<FW_DIR>/push.txt`, `<doorbell name or serial>
    /// <version>`; it comes before the rollout.
    fn pushed(&self, doorbell: &str) -> Option<String> {
        let serial = doorbell.rsplit('-').next().unwrap_or("");
        fs::read_to_string(self.fw_dir.join("push.txt"))
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .map(str::split_whitespace)
            .filter_map(|mut f| Some((f.next()?.to_string(), f.next()?.to_string())))
            .find(|(who, _)| who == doorbell || who == serial)
            .map(|(_, version)| version)
    }

    /// The offer for a doorbell running `version` of `setup`, if any: a
    /// push for it, else the rollout.
    fn offer_for(&self, doorbell: &str, setup: &str, version: &str) -> Option<String> {
        let target = match self.pushed(doorbell) {
            Some(v) => v,
            None => {
                let rollout = fs::read_to_string(self.fw_dir.join("rollout.txt")).unwrap_or_default();
                let line = rollout
                    .lines()
                    .map(str::split_whitespace)
                    .map(|mut f| (f.next(), f.next(), f.next()))
                    .find(|(s, _, _)| *s == Some(setup))?;
                let (Some(_), Some(target), Some(stage)) = line else { return None };
                if stage == "canary" {
                    let canaries = self.canaries();
                    let serial = doorbell.rsplit('-').next().unwrap_or("");
                    if !canaries.contains(doorbell) && !canaries.contains(serial) {
                        return None;
                    }
                } else if stage != "all" {
                    return None;
                }
                target.to_string()
            }
        };
        let target = target.as_str();
        if target == version {
            return None;
        }
        let images = self.images.lock().unwrap();
        let Some(image) = images.get(&(setup.to_string(), target.to_string())) else {
            println!("rollout names fw/{setup}/{target}, but there is no such image");
            return None;
        };
        Some(format!("update {target} {} {} {}", image.data.len(), image.sha_hex,
                     image.data.len().div_ceil(CHUNK)))
    }
}

/// Answers one FETCH from memory: pieces [start.group, end] as groups.
async fn serve_fetch(service: Arc<Service>, request: Request) {
    let Message::Fetch { kind: FetchKind::Standalone { namespace, name, start, end }, .. } =
        request.message.clone()
    else {
        let _ = request.reject(moqt_quic::refusal(moqt::request_error::NOT_SUPPORTED, "standalone fetch only")).await;
        return;
    };
    let ns = ns_text(&namespace);
    let version = String::from_utf8_lossy(&name).into_owned();
    let setup = ns.strip_prefix("fw/").unwrap_or("").to_string();
    let image = service.images.lock().unwrap().get(&(setup.clone(), version.clone())).cloned();
    let Some(image) = image else {
        println!("FETCH {ns}/{version}: no such image");
        let _ = request.reject(moqt_quic::refusal(moqt::request_error::DOES_NOT_EXIST, "no such image")).await;
        return;
    };
    let total = image.data.len().div_ceil(CHUNK) as u64;
    let last = (if end.object == 0 { end.group + 1 } else { end.group }).min(total);
    if last <= start.group {
        let _ = request.reject(moqt_quic::refusal(moqt::request_error::INVALID_RANGE, "past the end")).await;
        return;
    }
    let reply_end = Location { group: last - 1, object: 0 };
    let mut writer = match request.accept_fetch(last == total, reply_end, Parameters::default(), vec![]).await {
        Ok(w) => w,
        Err(e) => {
            println!("FETCH {ns}/{version}: {e}");
            return;
        }
    };
    println!("FETCH {ns}/{version}: pieces {}..{}", start.group, last - 1);
    for group in start.group..last {
        let from = group as usize * CHUNK;
        let payload = &image.data[from..(from + CHUNK).min(image.data.len())];
        let item = FetchItem::Object(FetchObject {
            group,
            subgroup: Some(0),
            object: 0,
            priority: 128,
            properties: None,
            payload,
        });
        if let Err(e) = writer.write(&item).await {
            println!("FETCH {ns}/{version}: stopped at piece {group}: {e}");
            return;
        }
    }
    writer.finish();
}

/// Keeps `<doorbell>/system` published while the doorbell waits for it, and
/// writes each offer as a group of its own.
async fn offer_task(session: Session, service: Arc<Service>, doorbell: String, mut rx: mpsc::UnboundedReceiver<String>) {
    let alias = service.next_alias.fetch_add(1, Ordering::Relaxed);
    let result = session.publish(ns_of(&doorbell), b"system".to_vec(), alias, Parameters::default(), Vec::new()).await;
    let mut publication = match result {
        Ok(p) => p,
        Err(e) => {
            println!("{doorbell}: system track not taken: {e}; again later");
            service.offers.lock().unwrap().remove(&doorbell);
            service.sent.lock().unwrap().remove(&doorbell);
            return;
        }
    };
    let mut group = 0u64;
    loop {
        let text = tokio::select! {
            t = rx.recv() => match t { Some(t) => t, None => break },
            _ = publication.ended() => break,
        };
        let header = SubgroupHeader {
            track_alias: alias,
            group,
            subgroup: SubgroupId::Zero,
            priority: None,
            has_properties: false,
            end_of_group: true,
            first_object: true,
        };
        group += 1;
        let sent = async {
            let mut w = session.open_subgroup(header).await?;
            w.write(&SubgroupObject { object: 0, properties: None, content: ObjectContent::Payload(text.as_bytes()) }).await?;
            w.finish();
            Ok::<_, moqt_quic::Error>(())
        };
        match sent.await {
            Ok(()) => println!("{doorbell}: sent: {text}"),
            Err(e) => {
                println!("{doorbell}: offer failed: {e}");
                break;
            }
        }
    }
    service.offers.lock().unwrap().remove(&doorbell);
    let _ = publication.done(moqt::publish_done::TRACK_ENDED, 0, "offer over").await;
}

fn on_hello(session: &Session, service: &Arc<Service>, doorbell: &str, text: &str) {
    // hello fw <version> <hash8> board <setup>
    let f: Vec<&str> = text.split_whitespace().collect();
    if f.len() < 6 || f[0] != "hello" || f[1] != "fw" || f[4] != "board" {
        return;
    }
    let (version, setup) = (f[2], f[5]);
    println!("{doorbell}: hello, runs {version} ({}) on {setup}", f[3]);
    service.seen.lock().unwrap().insert(doorbell.to_string(), (setup.to_string(), version.to_string()));
    service.sent.lock().unwrap().remove(doorbell);     // a new hello may take the offer again
    offer(session, service, doorbell, setup, version);
}

/// Asks a doorbell for its hello on its system track.
fn ask_hello(session: &Session, service: &Arc<Service>, doorbell: &str) {
    send_system(session, service, doorbell, "hello?".to_string());
}

/// Sends the offer for this doorbell, if there is one.
fn offer(session: &Session, service: &Arc<Service>, doorbell: &str, setup: &str, version: &str) {
    let Some(offer) = service.offer_for(doorbell, setup, version) else { return };
    {
        let mut sent = service.sent.lock().unwrap();
        if sent.get(doorbell) == Some(&offer) {
            return;                                       // sent already, no hello since
        }
        sent.insert(doorbell.to_string(), offer.clone());
    }
    send_system(session, service, doorbell, offer);
}

/// One text on `<doorbell>/system`, publishing the track if needed.
fn send_system(session: &Session, service: &Arc<Service>, doorbell: &str, offer: String) {
    let mut offers = service.offers.lock().unwrap();
    if let Some(tx) = offers.get(doorbell) {
        if tx.send(offer.clone()).is_ok() {
            return;
        }
    }
    let (tx, rx) = mpsc::unbounded_channel();
    let _ = tx.send(offer);
    offers.insert(doorbell.to_string(), tx);
    tokio::spawn(offer_task(session.clone(), service.clone(), doorbell.to_string(), rx));
}

async fn run(session: Session, service: Arc<Service>) {
    // Hear the doorbells' outgoing tracks.
    let _watch = match session.subscribe_tracks(Namespace::new(["xx", "test"]), Parameters::default()).await {
        Ok(w) => w,
        Err(e) => {
            println!("SUBSCRIBE_TRACKS refused: {e}");
            return;
        }
    };
    // Announce every setup's images, now and when a new setup appears.
    {
        let session = session.clone();
        let service = service.clone();
        tokio::spawn(async move {
            let mut announced = HashMap::new();
            let mut last_stamp = service.stamp();
            loop {
                for setup in service.scan() {
                    if announced.contains_key(&setup) {
                        continue;
                    }
                    match session.publish_namespace(Namespace::new(["fw", setup.as_str()]), Parameters::default()).await {
                        Ok(a) => {
                            println!("announced fw/{setup}");
                            announced.insert(setup, a);
                        }
                        Err(e) => println!("PUBLISH_NAMESPACE fw/{setup}: {e}"),
                    }
                }
                // A changed rollout, canary list or push reaches the
                // doorbells heard so far; nothing is sent otherwise.
                let stamp = service.stamp();
                if stamp != last_stamp {
                    last_stamp = stamp;
                    let seen: Vec<_> = service.seen.lock().unwrap().iter().map(|(d, (s, v))| (d.clone(), s.clone(), v.clone())).collect();
                    for (doorbell, setup, version) in seen {
                        offer(&session, &service, &doorbell, &setup, &version);
                    }
                }
                // Doorbells there but not heard yet (our restart, or their
                // system track still held by our last session): ask again.
                let unheard: Vec<String> = {
                    let seen = service.seen.lock().unwrap();
                    let offers = service.offers.lock().unwrap();
                    service.aliases.lock().unwrap().values()
                        .filter(|d| !seen.contains_key(*d) && !offers.contains_key(*d)).cloned().collect()
                };
                for doorbell in unheard {
                    ask_hello(&session, &service, &doorbell);
                }
                // Ends with its session: `run` is aborted then, but a task
                // it spawned is not, and kept retrying on the dead session
                // after every relay restart (log spam, 2026-11-27).
                tokio::select! {
                    _ = session.closed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(30)) => {}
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
                    let Some(doorbell) = doorbell else { return };
                    while let Ok(Some(received)) = stream.next().await {
                        if let ObjectContent::Payload(p) = received.object.content {
                            on_hello(&session, &service, &doorbell, &String::from_utf8_lossy(p));
                        }
                    }
                });
            }
        });
    }
    // Requests: the doorbells' PUBLISH (from SUBSCRIBE_TRACKS) and FETCH.
    loop {
        let Ok(incoming) = session.accept_request().await else { return };
        let service = service.clone();
        let session = session.clone();
        tokio::spawn(async move {
            let Ok(Some(request)) = incoming.request().await else { return };
            match &request.message {
                Message::Fetch { .. } => serve_fetch(service, request).await,
                Message::Publish { namespace, name, track_alias, .. } => {
                    let doorbell = ns_text(namespace);
                    let track = String::from_utf8_lossy(name).into_owned();
                    let alias = *track_alias;
                    if !track.starts_with("out.") {
                        let _ = request.reject(moqt_quic::refusal(moqt::request_error::UNINTERESTED, "signals only")).await;
                        return;
                    }
                    match request.accept_publish(Parameters::default()).await {
                        Ok(mut sub) => {
                            service.aliases.lock().unwrap().insert(alias, doorbell.clone());
                            // Ask for its hello if we do not know it (our
                            // restart); a new session brings its own hello.
                            if !service.seen.lock().unwrap().contains_key(&doorbell) {
                                ask_hello(&session, &service, &doorbell);
                            }
                            let _ = sub.done().await;
                            service.aliases.lock().unwrap().remove(&alias);
                        }
                        Err(e) => println!("{doorbell}/{track}: {e}"),
                    }
                }
                _ => {
                    let _ = request.reject(moqt_quic::refusal(moqt::request_error::NOT_SUPPORTED, "not here")).await;
                }
            }
        });
    }
}

/// Our own certificate, from the test issuer (as the web relay's desks).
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
    let data = PathBuf::from(env_or("DATA_DIR", "/data"));
    let relay = env_or("RELAY", "comrelay:17443");
    let service = Arc::new(Service {
        fw_dir: PathBuf::from(env_or("FW_DIR", "/fw")),
        images: Mutex::new(HashMap::new()),
        aliases: Mutex::new(HashMap::new()),
        offers: Mutex::new(HashMap::new()),
        seen: Mutex::new(HashMap::new()),
        sent: Mutex::new(HashMap::new()),
        next_alias: AtomicU64::new(100),
    });
    service.scan();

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
        let count = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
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
        service.offers.lock().unwrap().clear();
        service.sent.lock().unwrap().clear();
        service.aliases.lock().unwrap().clear();
        let task = tokio::spawn(run(session.clone(), service.clone()));
        println!("session ended: {}", session.closed().await);
        task.abort();
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

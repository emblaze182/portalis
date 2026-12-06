//! Test web relay for the doorbell.
//!
//! - Serves the test web page over HTTP (`WEB_DIR`, port `HTTP_PORT`) for
//!   this computer, and over HTTPS (`HTTPS_PORT`) for others on the LAN:
//!   WebTransport needs a secure context, which plain HTTP is only on
//!   localhost. The HTTPS certificate is self-signed (a year, kept in
//!   `STATE_DIR`); a browser on the LAN asks once to accept it.
//! - Test login: `POST /login` with a user and password from
//!   `WEB_USERS` (`user:password,...`) returns a token, the WebTransport
//!   port and the hash of the WebTransport certificate. The certificate is
//!   self-signed and valid for 13 days; the browser trusts it by its hash.
//! - State that survives a restart (Docker restarts its containers when
//!   the computer wakes up) lives in `STATE_DIR`: the WebTransport
//!   certificate, made again when less than 2 days of its 13 are left, at
//!   a start or while running (checked every hour, `CERT_CHECK_S`; the
//!   sessions running keep theirs, new ones get the new certificate), and
//!   the login tokens. `GET /info` gives the current port and certificate
//!   hash, so an open page can reconnect by itself.
//! - WebTransport on `WT_PORT`: a session whose path carries a valid token
//!   is forwarded, unchanged, to the daphnis relay over its own QUIC
//!   connection: every stream the browser opens becomes a stream to the
//!   daphnis relay and back, every stream the daphnis relay opens becomes one to
//!   the browser, and datagrams go both ways. MoQT runs end to end between
//!   the web page and the daphnis relay; the web relay reads none of it.
//! - Towards the daphnis relay, each user is a device of its own,
//!   `xx/desk/<user>-<token start>` (one per login), with a certificate the web relay makes from
//!   the test issuer at first use. The daphnis relay's rules file lets
//!   operators reach the doorbells.

use quinn::crypto::rustls::QuicClientConfig;
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::RootCertStore;
use std::collections::HashMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::{env, fs};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use wtransport::endpoint::IncomingSession;
use wtransport::tls::{Certificate, CertificateChain, PrivateKey};
use wtransport::{Endpoint, Identity, ServerConfig};

const ALPN: &[u8] = b"moqt-18";
const RELAY_NAME: &str = "test.core-relay.relay-net";
const NAME_PREFIX: &str = "xx/desk/";
const TOKEN_LIFE: Duration = Duration::from_secs(12 * 3600);

fn env_or(key: &str, default: &str) -> String {
    env::var(key).unwrap_or_else(|_| default.to_string())
}

struct Issuer {
    cert: rcgen::Certificate,
    key: KeyPair,
    der: Vec<u8>,
}

/// The test issuer that `tools/devtest` made and keeps in the data volume.
fn load_issuer(dir: &Path) -> Issuer {
    let key = KeyPair::from_pem(&fs::read_to_string(dir.join("issuer.key.pem")).expect("issuer key"))
        .expect("issuer key");
    let der = fs::read(dir.join("issuer.der")).expect("issuer certificate");
    let params = CertificateParams::from_ca_cert_der(&CertificateDer::from(der.clone())).unwrap();
    let cert = params.self_signed(&key).unwrap();
    Issuer { cert, key, der }
}

struct State {
    issuer: Issuer,
    roots: RootCertStore,
    relay: String,
    users: HashMap<String, String>,
    web_dir: PathBuf,
    doorbell: String,
    wt_port: u16,
    /// The hash of the WebTransport certificate in use (renewed while running).
    cert_hash: Mutex<[u8; 32]>,
    quic: quinn::Endpoint,
    /// Client configuration per user, with that user's certificate.
    clients: Mutex<HashMap<String, quinn::ClientConfig>>,
    /// Login tokens: token to user and expiry (unix seconds), kept in
    /// `state_dir` too.
    tokens: Mutex<HashMap<String, (String, u64)>>,
    state_dir: PathBuf,
    /// Wrong logins in the current minute: (minute, count). Over
    /// `LOGIN_FAILS_PER_MIN`, logins wait until the next minute.
    login_fails: Mutex<(u64, u32)>,
}

/// Wrong passwords allowed per minute, from all clients together (a test
/// tool: it may sit behind a proxy, so not per address).
const LOGIN_FAILS_PER_MIN: u32 = 10;

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

const CERT_DAYS: u64 = 13;      // browsers accept at most 14 for a hash-trusted certificate
const CERT_RENEW_DAYS: u64 = 2;

/// The WebTransport identity from `dir`, or a new one stored there, and
/// when it ends (unix seconds).
fn load_or_make_identity(dir: &Path) -> (Identity, u64) {
    let (cert_p, key_p, until_p) = (dir.join("wt.cert.der"), dir.join("wt.key.der"), dir.join("wt.until"));
    let until: u64 = fs::read_to_string(&until_p).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    if until > unix_now() + CERT_RENEW_DAYS * 86400 {
        if let (Ok(c), Ok(k)) = (fs::read(&cert_p), fs::read(&key_p)) {
            if let Ok(cert) = Certificate::from_der(c) {
                println!("WebTransport certificate loaded, valid {} more days", (until - unix_now()) / 86400);
                return (Identity::new(CertificateChain::single(cert), PrivateKey::from_der_pkcs8(k)), until);
            }
        }
    }
    make_identity(dir)
}

/// A new WebTransport identity, stored in `dir`, and when it ends.
fn make_identity(dir: &Path) -> (Identity, u64) {
    let (cert_p, key_p, until_p) = (dir.join("wt.cert.der"), dir.join("wt.key.der"), dir.join("wt.until"));
    let until = unix_now() + CERT_DAYS * 86400;
    let identity = Identity::self_signed_builder()
        .subject_alt_names(["localhost", "127.0.0.1", "::1"])
        .from_now_utc()
        .validity_days(CERT_DAYS as u32)
        .build()
        .unwrap();
    let _ = fs::create_dir_all(dir);
    let saved = fs::write(&cert_p, identity.certificate_chain().as_slice()[0].der())
        .and_then(|_| fs::write(&key_p, identity.private_key().secret_der()))
        .and_then(|_| fs::write(&until_p, until.to_string()));
    match saved {
        Ok(()) => println!("WebTransport certificate made and stored in {}", dir.display()),
        Err(e) => println!("WebTransport certificate made, not stored: {e}"),
    }
    (identity, until)
}

fn identity_hash(identity: &Identity) -> [u8; 32] {
    *identity.certificate_chain().as_slice()[0].hash().as_ref()
}

fn wt_server_config(port: u16, identity: Identity) -> ServerConfig {
    ServerConfig::builder()
        .with_bind_default(port)
        .with_identity(identity)
        .keep_alive_interval(Some(Duration::from_secs(3)))
        // A browser that vanishes without closing is noticed after 10 s, and
        // its session at the daphnis relay ended with it.
        .max_idle_timeout(Some(Duration::from_secs(10)))
        .unwrap()
        .build()
}

/// Renews the WebTransport certificate while running, `CERT_RENEW_DAYS`
/// before it ends: browsers refuse a hash-trusted certificate past its end,
/// and a web relay that ran 11 days without a restart had no desk left
/// (2026-12-06). The sessions running keep the old one; new ones get the
/// new one, and a page takes its hash from `/info` before it reconnects.
async fn renew_certificate(state: Arc<State>, endpoint: Arc<Endpoint<wtransport::endpoint::endpoint_side::Server>>,
                           mut until: u64) {
    let check = Duration::from_secs(env_or("CERT_CHECK_S", "3600").parse().unwrap_or(3600));
    loop {
        tokio::time::sleep(check).await;
        if unix_now() + CERT_RENEW_DAYS * 86400 < until {
            continue;
        }
        let (identity, new_until) = make_identity(&state.state_dir);
        let hash = identity_hash(&identity);
        match endpoint.reload_config(wt_server_config(state.wt_port, identity), false) {
            Ok(()) => {
                *state.cert_hash.lock().unwrap() = hash;
                until = new_until;
                println!("WebTransport certificate renewed while running, valid {CERT_DAYS} days");
            }
            Err(e) => println!("WebTransport certificate not renewed: {e}; again in {} s", check.as_secs()),
        }
    }
}

impl State {
    /// The device name of one login: user and the start of its token, so two
    /// browsers of the same user are two devices at the daphnis relay.
    fn desk_name(user: &str, token: &str) -> String {
        format!("{NAME_PREFIX}{user}-{}", &token[..6.min(token.len())])
    }

    fn client_for(&self, name: &str) -> quinn::ClientConfig {
        let mut clients = self.clients.lock().unwrap();
        if let Some(c) = clients.get(name) {
            return c.clone();
        }
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::NoCa;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.not_before = OffsetDateTime::now_utc() - time::Duration::hours(1);
        params.not_after = OffsetDateTime::now_utc() + time::Duration::days(30);
        let cert = params.signed_by(&key, &self.issuer.cert, &self.issuer.key).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(self.roots.clone())
            .with_client_auth_cert(vec![cert.der().clone()], key)
            .unwrap();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(5)));
        transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
        let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        config.transport_config(Arc::new(transport));
        println!("certificate made for {name}");
        clients.insert(name.to_string(), config.clone());
        config
    }

    fn new_token(&self, user: &str) -> String {
        let mut raw = [0u8; 16];
        SystemRandom::new().fill(&mut raw).unwrap();
        let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let mut tokens = self.tokens.lock().unwrap();
        let now = unix_now();
        tokens.retain(|_, (_, until)| *until > now);
        tokens.insert(token.clone(), (user.to_string(), now + TOKEN_LIFE.as_secs()));
        let text: String = tokens.iter().map(|(t, (u, until))| format!("{t} {u} {until}\n")).collect();
        let _ = fs::write(self.state_dir.join("tokens"), text);
        token
    }

    fn user_of(&self, token: &str) -> Option<String> {
        let tokens = self.tokens.lock().unwrap();
        match tokens.get(token) {
            Some((user, until)) if *until > unix_now() => Some(user.clone()),
            _ => None,
        }
    }
}

// --- HTTP: the page and the login --------------------------------------------

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn form_field(body: &str, key: &str) -> String {
    body.split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| url_decode(v))
        .unwrap_or_default()
}

fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 32
        && user.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

async fn respond<S: AsyncWrite + Unpin>(s: &mut S, status: &str, kind: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = s.write_all(head.as_bytes()).await;
    let _ = s.write_all(body).await;
}

async fn http_request<S: AsyncRead + AsyncWrite + Unpin>(state: Arc<State>, mut s: S) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(10), s.read(&mut chunk)).await else { return };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 16384 {
            return;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.lines();
    let mut first = lines.next().unwrap_or("").split(' ');
    let (method, target) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    // The query only for /info (`?token=`); every other route takes none.
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let length: usize = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse().ok())
        .unwrap_or(0)
        .min(4096);
    while buf.len() < head_end + length {
        let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(10), s.read(&mut chunk)).await else { return };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8_lossy(&buf[head_end..head_end + length]).into_owned();

    match (method, path) {
        ("POST", "/login") => {
            let user = form_field(&body, "user");
            let password = form_field(&body, "password");
            let minute = unix_now() / 60;
            let blocked = {
                let f = state.login_fails.lock().unwrap();
                f.0 == minute && f.1 >= LOGIN_FAILS_PER_MIN
            };
            if blocked {
                respond(&mut s, "429 Too Many Requests", "application/json",
                        b"{\"error\":\"too many wrong logins: try again in a minute\"}").await;
                return;
            }
            let ok = valid_user(&user) && state.users.get(&user).is_some_and(|p| *p == password);
            if !ok {
                {
                    let mut f = state.login_fails.lock().unwrap();
                    if f.0 != minute {
                        *f = (minute, 0);
                    }
                    f.1 += 1;
                }
                println!("login refused for {user:?}");
                tokio::time::sleep(Duration::from_secs(1)).await;     // slows guessing
                respond(&mut s, "403 Forbidden", "application/json", b"{\"error\":\"wrong user or password\"}").await;
                return;
            }
            let token = state.new_token(&user);
            let cert_hash = *state.cert_hash.lock().unwrap();
            let hash: Vec<String> = cert_hash.iter().map(|b| b.to_string()).collect();
            let json = format!(
                "{{\"token\":\"{token}\",\"port\":{},\"certHash\":[{}],\"name\":\"{}\",\"doorbell\":\"{}\"}}",
                state.wt_port,
                hash.join(","),
                State::desk_name(&user, &token),
                state.doorbell
            );
            println!("login: {user} as {}", State::desk_name(&user, &token));
            respond(&mut s, "200 OK", "application/json", json.as_bytes()).await;
        }
        ("POST", "/log") => {
            // The page's voice and error lines, so problems in a browser on
            // the LAN show up here (debug).
            let agent = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("user-agent:"))
                .map(|l| l[11..].trim())
                .unwrap_or("?");
            let browser = if agent.contains("Edg/") { "Edge" } else if agent.contains("Chrome/") { "Chrome" }
                else if agent.contains("Firefox/") { "Firefox" } else if agent.contains("Safari/") { "Safari" } else { "?" };
            for line in body.lines().take(20) {
                println!("page [{browser}]: {}", line.chars().take(300).collect::<String>());
            }
            respond(&mut s, "204 No Content", "text/plain", b"").await;
        }
        ("GET", "/info") => {
            // With `?token=`: whether that login still holds, so a desk that
            // cannot connect knows whether to log in again or only wait for
            // the web relay.
            let cert_hash = *state.cert_hash.lock().unwrap();
            let hash: Vec<String> = cert_hash.iter().map(|b| b.to_string()).collect();
            let token = query.split('&').find_map(|kv| kv.strip_prefix("token=")).unwrap_or("");
            let login = if token.is_empty() { String::new() }
                else { format!(",\"login\":{}", state.user_of(token).is_some()) };
            let json = format!("{{\"port\":{},\"certHash\":[{}]{login}}}", state.wt_port, hash.join(","));
            respond(&mut s, "200 OK", "application/json", json.as_bytes()).await;
        }
        ("GET", path) => {
            let (file, kind) = match path {
                "/" | "/index.html" => ("index.html", "text/html; charset=utf-8"),
                "/manual" | "/manual.html" => ("manual.html", "text/html; charset=utf-8"),
                "/moqt.js" => ("moqt.js", "text/javascript; charset=utf-8"),
                "/app.js" => ("app.js", "text/javascript; charset=utf-8"),
                "/voice.js" => ("voice.js", "text/javascript; charset=utf-8"),
                "/video.js" => ("video.js", "text/javascript; charset=utf-8"),
                "/webcam.js" => ("webcam.js", "text/javascript; charset=utf-8"),
                _ => {
                    respond(&mut s, "404 Not Found", "text/plain", b"not found").await;
                    return;
                }
            };
            match fs::read(state.web_dir.join(file)) {
                Ok(data) => respond(&mut s, "200 OK", kind, &data).await,
                Err(_) => respond(&mut s, "404 Not Found", "text/plain", b"not found").await,
            }
        }
        _ => respond(&mut s, "405 Method Not Allowed", "text/plain", b"method not allowed").await,
    }
}

async fn http_service(state: Arc<State>, port: u16) {
    let listener = TcpListener::bind(("::", port)).await.expect("http port");
    println!("web page on http port {port}");
    loop {
        if let Ok((s, _)) = listener.accept().await {
            tokio::spawn(http_request(state.clone(), s));
        }
    }
}

/// The HTTPS certificate from `dir`, or a new self-signed one stored there.
fn https_config(dir: &Path) -> Arc<rustls::ServerConfig> {
    let (cert_p, key_p) = (dir.join("https.cert.der"), dir.join("https.key.der"));
    let (cert, key) = match (fs::read(&cert_p), fs::read(&key_p)) {
        (Ok(c), Ok(k)) => (c, k),
        _ => {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec!["localhost".to_string(), "doorbell-desk".to_string()]).unwrap();
            params.distinguished_name.push(DnType::CommonName, "doorbell test desk");
            params.not_before = OffsetDateTime::now_utc() - time::Duration::days(1);
            params.not_after = OffsetDateTime::now_utc() + time::Duration::days(365);
            let cert = params.self_signed(&key).unwrap();
            let (c, k) = (cert.der().to_vec(), key.serialize_der());
            let _ = fs::create_dir_all(dir);
            let _ = fs::write(&cert_p, &c).and_then(|_| fs::write(&key_p, &k));
            println!("HTTPS certificate made and stored in {}", dir.display());
            (c, k)
        }
    };
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert)], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)))
        .expect("HTTPS certificate");
    Arc::new(config)
}

async fn https_service(state: Arc<State>, port: u16, tls: Arc<rustls::ServerConfig>) {
    let listener = TcpListener::bind(("::", port)).await.expect("https port");
    let acceptor = tokio_rustls::TlsAcceptor::from(tls);
    println!("web page on https port {port} (for the LAN)");
    loop {
        if let Ok((s, _)) = listener.accept().await {
            let (state, acceptor) = (state.clone(), acceptor.clone());
            tokio::spawn(async move {
                if let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(s)).await {
                    http_request(state, tls).await;
                }
            });
        }
    }
}

// --- forwarding --------------------------------------------------------------

/// The quinn stream inside a stream object: quinn's own, or the one
/// wtransport wraps. The forwarder reads and writes quinn's streams
/// directly, so a reset or stop carries its code through unchanged.
trait QuicRecv: std::marker::Send + 'static {
    fn q(&mut self) -> &mut quinn::RecvStream;
}
trait QuicSend: std::marker::Send + 'static {
    fn q(&mut self) -> &mut quinn::SendStream;
}
impl QuicRecv for quinn::RecvStream {
    fn q(&mut self) -> &mut quinn::RecvStream {
        self
    }
}
impl QuicSend for quinn::SendStream {
    fn q(&mut self) -> &mut quinn::SendStream {
        self
    }
}
impl QuicRecv for wtransport::RecvStream {
    fn q(&mut self) -> &mut quinn::RecvStream {
        self.quic_stream_mut()
    }
}
impl QuicSend for wtransport::SendStream {
    fn q(&mut self) -> &mut quinn::SendStream {
        self.quic_stream_mut()
    }
}

/// Copies one direction of a stream; a reset or stop is passed on.
async fn pump(mut from: impl QuicRecv, mut to: impl QuicSend) {
    let mut buf = vec![0u8; 16384];
    loop {
        let read = tokio::select! {
            read = from.q().read(&mut buf) => read,
            stopped = to.q().stopped() => {
                let code = stopped.ok().flatten().unwrap_or(0u32.into());
                let _ = from.q().stop(code);
                return;
            }
        };
        match read {
            Ok(Some(n)) => {
                if to.q().write_all(&buf[..n]).await.is_err() {
                    let _ = from.q().stop(0u32.into());
                    return;
                }
            }
            Ok(None) => {
                let _ = to.q().finish();
                return;
            }
            Err(quinn::ReadError::Reset(code)) => {
                let _ = to.q().reset(code);
                return;
            }
            Err(_) => {
                let _ = to.q().reset(0u32.into());
                return;
            }
        }
    }
}

/// Both directions of a pair of bidirectional streams.
fn pump_pair<S1: QuicSend, R1: QuicRecv, S2: QuicSend, R2: QuicRecv>(
    tasks: &mut JoinSet<()>,
    a: (S1, R1),
    b: (S2, R2),
) {
    tasks.spawn(pump(a.1, b.0));
    tasks.spawn(pump(b.1, a.0));
}

async fn forward(wt: wtransport::Connection, relay: quinn::Connection, who: String) {
    let mut tasks = JoinSet::new();
    // Streams are opened on the other side in the order they arrive.
    let (w, r) = (wt.clone(), relay.clone());
    tasks.spawn(async move {
        let mut pumps = JoinSet::new();
        while let Ok((send, recv)) = w.accept_bi().await {
            let Ok(other) = r.open_bi().await else { break };
            pump_pair(&mut pumps, (send, recv), other);
        }
        pumps.join_all().await;
    });
    let (w, r) = (wt.clone(), relay.clone());
    tasks.spawn(async move {
        let mut pumps = JoinSet::new();
        while let Ok(recv) = w.accept_uni().await {
            let Ok(send) = r.open_uni().await else { break };
            pumps.spawn(pump(recv, send));
        }
        pumps.join_all().await;
    });
    let (w, r) = (wt.clone(), relay.clone());
    tasks.spawn(async move {
        let mut pumps = JoinSet::new();
        while let Ok(other) = r.accept_bi().await {
            let Ok(opening) = w.open_bi().await else { break };
            let Ok((send, recv)) = opening.await else { break };
            pump_pair(&mut pumps, other, (send, recv));
        }
        pumps.join_all().await;
    });
    let (w, r) = (wt.clone(), relay.clone());
    tasks.spawn(async move {
        let mut pumps = JoinSet::new();
        while let Ok(recv) = r.accept_uni().await {
            let Ok(opening) = w.open_uni().await else { break };
            let Ok(send) = opening.await else { break };
            pumps.spawn(pump(recv, send));
        }
        pumps.join_all().await;
    });
    let (w, r) = (wt.clone(), relay.clone());
    tasks.spawn(async move {
        while let Ok(d) = w.receive_datagram().await {
            let _ = r.send_datagram(d.payload());
        }
    });
    let (w, r) = (wt.clone(), relay.clone());
    tasks.spawn(async move {
        while let Ok(d) = r.read_datagram().await {
            let _ = w.send_datagram(d);
        }
    });

    tokio::select! {
        e = wt.closed() => {
            println!("{who}: browser left ({e})");
            relay.close(0u32.into(), b"browser left");
        }
        e = relay.closed() => {
            println!("{who}: daphnis relay ended the session ({e})");
            let (code, reason) = match &e {
                quinn::ConnectionError::ApplicationClosed(c) => (c.error_code.into_inner(), c.reason.to_vec()),
                other => (0, other.to_string().into_bytes()),
            };
            wt.close(wtransport::VarInt::try_from_u64(code).unwrap_or(wtransport::VarInt::from_u32(0)), &reason);
        }
    }
    tasks.abort_all();
}

async fn session(state: Arc<State>, incoming: IncomingSession) {
    let request = match incoming.await {
        Ok(r) => r,
        Err(e) => {
            println!("WebTransport handshake failed: {e}");
            return;
        }
    };
    let token = request.path().split_once("token=").map(|(_, t)| t.to_string()).unwrap_or_default();
    let Some(user) = state.user_of(&token) else {
        println!("WebTransport session without a valid token refused");
        request.forbidden().await;
        return;
    };
    let who = State::desk_name(&user, &token);
    let addr: SocketAddr = match state.relay.to_socket_addrs().ok().and_then(|mut a| a.next()) {
        Some(a) => a,
        None => {
            println!("{who}: cannot resolve the daphnis relay {}", state.relay);
            request.not_found().await;
            return;
        }
    };
    let relay = match state.quic.connect_with(state.client_for(&who), addr, RELAY_NAME) {
        Ok(connecting) => match tokio::time::timeout(Duration::from_secs(10), connecting).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                println!("{who}: daphnis relay refused: {e}");
                request.not_found().await;
                return;
            }
            Err(_) => {
                println!("{who}: daphnis relay did not answer");
                request.not_found().await;
                return;
            }
        },
        Err(e) => {
            println!("{who}: {e}");
            request.not_found().await;
            return;
        }
    };
    let wt = match request.accept().await {
        Ok(c) => c,
        Err(e) => {
            println!("{who}: WebTransport accept failed: {e}");
            relay.close(0u32.into(), b"browser gone");
            return;
        }
    };
    println!("{who}: browser connected, forwarding to the daphnis relay");
    forward(wt, relay, who).await;
}

#[tokio::main]
async fn main() {
    let data = PathBuf::from(env_or("DATA_DIR", "/data"));
    let http_port: u16 = env_or("HTTP_PORT", "8080").parse().unwrap();
    let wt_port: u16 = env_or("WT_PORT", "17433").parse().unwrap();
    let users = env_or("WEB_USERS", "desk:doorbell")
        .split(',')
        .filter_map(|p| p.split_once(':'))
        .map(|(u, p)| (u.to_string(), p.to_string()))
        .collect::<HashMap<_, _>>();

    let issuer = load_issuer(&data);
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(issuer.der.clone())).unwrap();

    let state_dir = PathBuf::from(env_or("STATE_DIR", "/state"));
    let (identity, cert_until) = load_or_make_identity(&state_dir);
    let tokens: HashMap<String, (String, u64)> = fs::read_to_string(state_dir.join("tokens"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut f = l.split(' ');
            Some((f.next()?.to_string(), (f.next()?.to_string(), f.next()?.parse().ok()?)))
        })
        .filter(|(_, (_, until))| *until > unix_now())
        .collect();
    println!("{} login tokens kept from before", tokens.len());
    let cert_hash = identity_hash(&identity);
    let wt_endpoint = Arc::new(Endpoint::server(wt_server_config(wt_port, identity)).expect("WebTransport port"));

    let state = Arc::new(State {
        issuer,
        roots,
        relay: env_or("RELAY", "comrelay:17443"),
        users,
        web_dir: PathBuf::from(env_or("WEB_DIR", "/web")),
        doorbell: env_or("DOORBELL", "xx/test/doorbell"),
        wt_port,
        cert_hash: Mutex::new(cert_hash),
        quic: quinn::Endpoint::client("[::]:0".parse().unwrap()).unwrap(),
        clients: Mutex::new(HashMap::new()),
        tokens: Mutex::new(tokens),
        login_fails: Mutex::new((0, 0)),
        state_dir,
    });
    tokio::spawn(http_service(state.clone(), http_port));
    let https_port: u16 = env_or("HTTPS_PORT", "8443").parse().unwrap();
    tokio::spawn(https_service(state.clone(), https_port, https_config(&state.state_dir)));
    tokio::spawn(renew_certificate(state.clone(), wt_endpoint.clone(), cert_until));
    println!("WebTransport on udp port {wt_port}, forwarding to {}", state.relay);
    loop {
        let incoming = wt_endpoint.accept().await;
        tokio::spawn(session(state.clone(), incoming));
    }
}

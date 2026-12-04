//! Test services for the doorbell firmware, run in local Docker.
//!
//! - The test issuer, made once and kept in the data directory, shared with
//!   daphnis's issuer service (tools/issuer), which enrolls and renews
//!   the doorbells; here it signs the servers' certificates: the relays, the
//!   call server stand-in, the TLS and QUIC test peers. Every server name ends
//!   in the network's name, `relay-net`.
//! - `devtest birth <dir> <serial>...`: the factory tool. Makes the factory
//!   CA in <dir> once and a birth key and certificate per doorbell serial,
//!   written as <dir>/<serial>.bin for the doorbell's `birth` partition.
//! - `devtest enroll-check <host:port> <data dir> <factory dir>`: requests
//!   daphnis's enrollment door must refuse (other names, foreign CAs, a relay's
//!   or a working certificate, a reused key), and one it must accept.
//! - A TLS peer on TCP: a rustls QUIC server connection (the TLS stack the
//!   daphnis relay uses). TCP carries only the handshake bytes per encryption
//!   level; then one message each way proves both sides have the same 1-RTT
//!   keys.
//!
//! Frames on the TLS port: type (1 byte), level (1 byte), length (2 bytes),
//! data. Types: 1 handshake bytes, 2 key check, 3 report, 4 error.

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, DnValue,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::quic::{self, KeyChange, Keys};
use rustls::server::WebPkiClientVerifier;
use rustls::{HandshakeKind, RootCertStore, ServerConfig};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use std::{env, fs, thread};
use time::OffsetDateTime;

const ALPN: &[u8] = b"moqt-18";
/// The network's name: the last label of every server's name.
const NETWORK: &str = "relay-net";
const SERVER_HOST: &str = "relay.test";

/// A server's name on the network: `<name>.<role>.relay-net`.
fn server_name(name: &str, role: &str) -> String {
    format!("{name}.{role}.{NETWORK}")
}

struct Issuer {
    cert: Certificate,
    key: KeyPair,
    der: Vec<u8>,
}

fn load_or_make_issuer(dir: &Path) -> Issuer {
    let key_path = dir.join("issuer.key.pem");
    let der_path = dir.join("issuer.der");
    if key_path.exists() && der_path.exists() {
        let key = KeyPair::from_pem(&fs::read_to_string(&key_path).unwrap()).unwrap();
        let der = fs::read(&der_path).unwrap();
        // Rebuild the issuer for signing from its own certificate: same name
        // and key, so leaves verify against the stored certificate.
        let params = CertificateParams::from_ca_cert_der(&CertificateDer::from(der.clone())).unwrap();
        let cert = params.self_signed(&key).unwrap();
        println!("issuer loaded from {}", dir.display());
        return Issuer { cert, key, der };
    }
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.distinguished_name.push(DnType::CommonName, "doorbell test issuer");
    params.not_before = OffsetDateTime::now_utc() - time::Duration::days(1);
    params.not_after = OffsetDateTime::now_utc() + time::Duration::days(3650);
    let cert = params.self_signed(&key).unwrap();
    let der = cert.der().to_vec();
    fs::create_dir_all(dir).unwrap();
    fs::write(&key_path, key.serialize_pem()).unwrap();
    fs::write(&der_path, &der).unwrap();
    println!("issuer created in {}", dir.display());
    Issuer { cert, key, der }
}

/// A server certificate: `cn` as its role and name, `hosts` as DNS names.
fn server_identity(
    issuer: &Issuer,
    cn: &str,
    hosts: &[&str],
    not_after: OffsetDateTime,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    server_identity_with(issuer, cn, hosts, &[], not_after)
}

/// As server_identity, with URIs among the alternative names, such as a
/// relay's `relay-net-serves:PATTERN`.
fn server_identity_with(
    issuer: &Issuer,
    cn: &str,
    hosts: &[&str],
    uris: &[&str],
    not_after: OffsetDateTime,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(hosts.iter().map(|h| h.to_string()).collect::<Vec<_>>()).unwrap();
    params.distinguished_name.push(DnType::CommonName, cn);
    params.subject_alt_names = hosts
        .iter()
        .map(|h| SanType::DnsName((*h).try_into().unwrap()))
        .chain(uris.iter().map(|u| SanType::URI((*u).try_into().unwrap())))
        .collect();
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    params.not_before = OffsetDateTime::now_utc() - time::Duration::days(2);
    params.not_after = not_after;
    let cert = params.signed_by(&key, &issuer.cert, &issuer.key).unwrap();
    (
        cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

/// Certificate and key for the daphnis relay (tools/comrelay), from the test
/// issuer: a core relay named `test`, so `test.core-relay.relay-net` as
/// host and as role and name (the relay refuses anything else).
fn write_relay_identity(issuer: &Issuer, dir: &Path) {
    let core = server_name("test", "core-relay");
    let (cert, key) = server_identity(
        issuer,
        &core,
        &[&core],
        OffsetDateTime::now_utc() + time::Duration::days(30),
    );
    fs::write(dir.join("relay.der"), cert.as_ref()).unwrap();
    fs::write(dir.join("relay.key.der"), key.secret_der()).unwrap();
    // The call server stand-in (tools/rsstub) connects to the relay as a
    // server of role call-server named `test`.
    let rs = server_name("test", "call-server");
    let (cert, key) = server_identity(
        issuer,
        &rs,
        &[&rs],
        OffsetDateTime::now_utc() + time::Duration::days(30),
    );
    fs::write(dir.join("call-server.der"), cert.as_ref()).unwrap();
    fs::write(dir.join("call-server.key.der"), key.secret_der()).unwrap();
    // The "local" relay between the doorbells and the core relay
    // (tools/localrelay), as on a gateway: a relay named `gw`, which may
    // serve the test doorbells and the firmware they fetch.
    let gw = server_name("gw", "relay");
    let serves = [format!("{NETWORK}-serves:xx/test/**"), format!("{NETWORK}-serves:fw/**")];
    let (cert, key) = server_identity_with(
        issuer,
        &gw,
        &[&gw],
        &[&serves[0], &serves[1]],
        OffsetDateTime::now_utc() + time::Duration::days(30),
    );
    fs::write(dir.join("gwrelay.der"), cert.as_ref()).unwrap();
    fs::write(dir.join("gwrelay.key.der"), key.secret_der()).unwrap();
    // The director (tools/director), which tells a doorbell where to
    // connect when it finds no local relay: `test.director.relay-net`.
    let director = server_name("test", "director");
    let (cert, key) = server_identity(
        issuer,
        &director,
        &[&director],
        OffsetDateTime::now_utc() + time::Duration::days(30),
    );
    fs::write(dir.join("director.der"), cert.as_ref()).unwrap();
    fs::write(dir.join("director.key.der"), key.secret_der()).unwrap();
    println!("relay, call server, local relay and director identities written to {}", dir.display());
}

fn tls_config(issuer: &Issuer) -> Arc<ServerConfig> {
    let identity = server_identity(
        issuer,
        &server_name("test", "relay"),
        &[SERVER_HOST],
        OffsetDateTime::now_utc() + time::Duration::days(30),
    );
    tls_config_with(issuer, identity)
}

/// The broken peers for the doorbell's rejection tests: (port, what is wrong).
fn broken_configs(issuer: &Issuer) -> Vec<(u16, &'static str, Arc<ServerConfig>)> {
    let in_30_days = OffsetDateTime::now_utc() + time::Duration::days(30);
    let cn = server_name("test", "relay");
    let cn = cn.as_str();
    let stranger = {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.distinguished_name.push(DnType::CommonName, "some other issuer");
        let cert = params.self_signed(&key).unwrap();
        let der = cert.der().to_vec();
        Issuer { cert, key, der }
    };
    vec![
        (17004, "unknown issuer",
         tls_config_with(issuer, server_identity(&stranger, cn, &[SERVER_HOST], in_30_days))),
        (17005, "wrong host name",
         tls_config_with(issuer, server_identity(issuer, cn, &["other.test"], in_30_days))),
        (17006, "wrong role",
         tls_config_with(issuer, server_identity(issuer, &server_name("test", "location"), &[SERVER_HOST], in_30_days))),
        (17007, "expired",
         tls_config_with(issuer, server_identity(issuer, cn, &[SERVER_HOST],
                                                 OffsetDateTime::now_utc() - time::Duration::days(1)))),
    ]
}

fn tls_config_with(
    issuer: &Issuer,
    (cert, key): (CertificateDer<'static>, PrivateKeyDer<'static>),
) -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(issuer.der.clone())).unwrap();
    // As the daphnis relay: a client may show a certificate from the issuer.
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .allow_unauthenticated()
        .build()
        .unwrap();
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert], key)
        .unwrap();
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    cfg.ticketer = rustls::crypto::ring::Ticketer::new().unwrap();
    cfg.send_tls13_tickets = 1;
    cfg.max_early_data_size = 0;
    Arc::new(cfg)
}

// --- enrollment check (daphnis's issuer) ----------------------------------

/// The enrollment door's protocol name (ALPN) and server name.
fn enroll_alpn() -> Vec<u8> {
    format!("{NETWORK}-enroll-1").into_bytes()
}

// --- factory tool: birth certificates ---------------------------------

const BIRTH_YEARS: i64 = 20;

fn birth(dir: &Path, serials: &[String]) {
    fs::create_dir_all(dir).unwrap();
    let key_path = dir.join("factory.key.pem");
    let der_path = dir.join("factory.der");
    let ca = if key_path.exists() && der_path.exists() {
        let key = KeyPair::from_pem(&fs::read_to_string(&key_path).unwrap()).unwrap();
        let der = fs::read(&der_path).unwrap();
        let params = CertificateParams::from_ca_cert_der(&CertificateDer::from(der.clone())).unwrap();
        let cert = params.self_signed(&key).unwrap();
        Issuer { cert, key, der }
    } else {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.distinguished_name.push(DnType::CommonName, "doorbell test factory CA");
        params.not_before = OffsetDateTime::now_utc() - time::Duration::days(1);
        params.not_after = OffsetDateTime::now_utc() + time::Duration::days(365 * 30);
        let cert = params.self_signed(&key).unwrap();
        let der = cert.der().to_vec();
        fs::write(&key_path, key.serialize_pem()).unwrap();
        fs::write(&der_path, &der).unwrap();
        println!("factory CA created in {}", dir.display());
        Issuer { cert, key, der }
    };
    for arg in serials {
        // `<serial>` or `<serial>/<unique id>`: the chip's OPTIONAL_UNIQUE_ID
        // (eFuse, 128 bit), recorded for later checks; absent if the chip has none.
        let (serial, uid) = match arg.split_once('/') {
            Some((s, u)) => (s.to_string(), u.to_ascii_lowercase()),
            None => (arg.clone(), String::new()),
        };
        let serial = serial.to_ascii_lowercase().replace(':', "");
        if serial.len() != 12 || !serial.bytes().all(|b| b.is_ascii_hexdigit()) {
            eprintln!("{serial}: a serial is 12 hex digits (the Ethernet MAC)");
            std::process::exit(2);
        }
        if !uid.is_empty() && (uid.len() != 32 || !uid.bytes().all(|b| b.is_ascii_hexdigit())) {
            eprintln!("{uid}: a unique ID is 32 hex digits");
            std::process::exit(2);
        }
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, serial.as_str());
        // X.520 serialNumber (2.5.4.5): the chip's unique ID. Readers that
        // look for the common name only (doorbell, enrollment) are unaffected.
        if !uid.is_empty() {
            params.distinguished_name.push(
                DnType::CustomDnType(vec![2, 5, 4, 5]),
                DnValue::PrintableString(uid.as_str().try_into().unwrap()),
            );
        }
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.not_before = OffsetDateTime::now_utc() - time::Duration::days(1);
        params.not_after = OffsetDateTime::now_utc() + time::Duration::days(365 * BIRTH_YEARS);
        let cert = params.signed_by(&key, &ca.cert, &ca.key).unwrap();
        // The raw 32-byte private key, from ring's fixed PKCS#8 layout.
        let pkcs8 = key.serialize_der();
        let at = pkcs8.windows(5).position(|w| w == [0x02, 0x01, 0x01, 0x04, 0x20]).expect("P-256 key") + 5;
        let mut out = b"DBBIRTH1".to_vec();
        out.extend(&pkcs8[at..at + 32]);
        out.extend((cert.der().len() as u16).to_be_bytes());
        out.extend(cert.der().as_ref());
        fs::write(dir.join(format!("{serial}.bin")), &out).unwrap();
        println!("birth certificate for {serial}{}: {}/{serial}.bin ({} bytes)",
                 if uid.is_empty() { String::new() } else { format!(", unique ID {uid}") }, dir.display(), out.len());
    }
}

// --- TLS peer ----------------------------------------------------------------

fn send_frame(s: &mut TcpStream, kind: u8, level: u8, data: &[u8]) -> std::io::Result<()> {
    let mut f = vec![kind, level];
    f.extend((data.len() as u16).to_be_bytes());
    f.extend(data);
    s.write_all(&f)
}

fn read_frame(s: &mut TcpStream) -> std::io::Result<(u8, u8, Vec<u8>)> {
    let mut h = [0u8; 4];
    s.read_exact(&mut h)?;
    let mut data = vec![0u8; u16::from_be_bytes([h[2], h[3]]) as usize];
    s.read_exact(&mut data)?;
    Ok((h[0], h[1], data))
}

/// Send everything rustls has to say, at the level it belongs to.
fn flush(
    conn: &mut quic::ServerConnection,
    s: &mut TcpStream,
    level: &mut u8,
    one_rtt: &mut Option<Keys>,
) -> std::io::Result<()> {
    loop {
        let mut buf = Vec::new();
        let change = conn.write_hs(&mut buf);
        if !buf.is_empty() {
            send_frame(s, 1, *level, &buf)?;
        }
        match change {
            Some(KeyChange::Handshake { .. }) => *level = 2,
            Some(KeyChange::OneRtt { keys, .. }) => {
                *level = 3;
                *one_rtt = Some(keys);
            }
            None if buf.is_empty() => return Ok(()),
            None => {}
        }
    }
}

fn tls_session(cfg: Arc<ServerConfig>, mut s: TcpStream) -> Result<(), String> {
    let peer = s.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    s.set_read_timeout(Some(Duration::from_secs(20))).ok();
    s.set_nodelay(true).ok();
    // Our transport parameters, opaque to TLS: max_idle_timeout = 10 s.
    let params = vec![0x01, 0x02, 0x67, 0x10];
    let mut conn = quic::ServerConnection::new(cfg, quic::Version::V1, params)
        .map_err(|e| e.to_string())?;
    let mut level = 0u8;
    let mut one_rtt: Option<Keys> = None;
    let mut reported = false;
    loop {
        let (kind, lvl, data) = match read_frame(&mut s) {
            Ok(f) => f,
            Err(_) => return Ok(()),
        };
        match kind {
            1 => {
                if let Err(e) = conn.read_hs(&data) {
                    let msg = format!("rustls: {e} (level {lvl})");
                    let _ = send_frame(&mut s, 4, 0, msg.as_bytes());
                    return Err(msg);
                }
                flush(&mut conn, &mut s, &mut level, &mut one_rtt).map_err(|e| e.to_string())?;
                if !conn.is_handshaking() && !reported {
                    reported = true;
                    let report = format!(
                        "kind={:?} alpn={} client_cert={} client_params={}",
                        conn.handshake_kind().unwrap_or(HandshakeKind::Full),
                        conn.alpn_protocol().map(|a| String::from_utf8_lossy(a).to_string()).unwrap_or_default(),
                        conn.peer_certificates().map(|c| c.len()).unwrap_or(0),
                        conn.quic_transport_parameters().map(|p| p.len()).unwrap_or(0),
                    );
                    println!("{peer}: {report}");
                    send_frame(&mut s, 3, 0, report.as_bytes()).map_err(|e| e.to_string())?;
                }
            }
            2 => {
                let keys = one_rtt.as_ref().ok_or("key check before 1-RTT keys")?;
                let mut p = data.clone();
                let plain = keys
                    .remote
                    .packet
                    .decrypt_in_place(0, b"doorbell", &mut p)
                    .map_err(|e| format!("key check: {e}"))?
                    .to_vec();
                println!("{peer}: 1-RTT key check ok: {}", String::from_utf8_lossy(&plain));
                let mut msg = b"hello from rustls".to_vec();
                let tag = keys
                    .local
                    .packet
                    .encrypt_in_place(0, b"relay", &mut msg)
                    .map_err(|e| e.to_string())?;
                msg.extend_from_slice(tag.as_ref());
                send_frame(&mut s, 2, 3, &msg).map_err(|e| e.to_string())?;
            }
            _ => return Ok(()),
        }
    }
}

fn tls_service(cfg: Arc<ServerConfig>, port: u16, what: &str) {
    let listener = TcpListener::bind(("0.0.0.0", port)).unwrap();
    println!("TLS peer on tcp {port}: {what}");
    for stream in listener.incoming().flatten() {
        let cfg = cfg.clone();
        thread::spawn(move || {
            if let Err(e) = tls_session(cfg, stream) {
                println!("session failed: {e}");
            }
        });
    }
}

// --- QUIC echo peer (Stage 3) -------------------------------------------------

/// A quinn server, as the daphnis relay uses: echoes every bidirectional stream
/// and every datagram, and greets each connection on a stream of its own.
fn quic_echo_service(tls: Arc<ServerConfig>, port: u16) {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    rt.block_on(async move {
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let mut sc = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let mut tc = quinn::TransportConfig::default();
        tc.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
        tc.datagram_receive_buffer_size(Some(1 << 16));
        sc.transport_config(Arc::new(tc));
        let ep = quinn::Endpoint::server(sc, (std::net::Ipv6Addr::UNSPECIFIED, port).into()).unwrap();
        println!("QUIC echo on udp {port}");
        while let Some(incoming) = ep.accept().await {
            tokio::spawn(async move {
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(e) => {
                        println!("QUIC handshake failed: {e}");
                        return;
                    }
                };
                let peer = conn.remote_address();
                let certs = conn
                    .peer_identity()
                    .and_then(|i| i.downcast::<Vec<CertificateDer<'static>>>().ok())
                    .map(|v| v.len())
                    .unwrap_or(0);
                println!("{peer}: QUIC connected, client certificates {certs}");
                if let Ok(mut s) = conn.open_uni().await {
                    let _ = s.write_all(b"hello from quinn").await;
                    let _ = s.finish();
                }
                let dg = conn.clone();
                tokio::spawn(async move {
                    let mut n = 0u64;
                    while let Ok(d) = dg.read_datagram().await {
                        n += 1;
                        let _ = dg.send_datagram(d);
                    }
                    println!("{peer}: echoed {n} datagrams");
                });
                loop {
                    match conn.accept_bi().await {
                        Ok((mut send, mut recv)) => {
                            tokio::spawn(async move {
                                if let Ok(data) = recv.read_to_end(1 << 20).await {
                                    println!("{peer}: stream echo {} bytes", data.len());
                                    let _ = send.write_all(&data).await;
                                    let _ = send.finish();
                                }
                            });
                        }
                        Err(e) => {
                            let s = conn.stats();
                            println!(
                                "{peer}: closed: {e}; rtt {:?}, sent {} lost {} packets",
                                s.path.rtt, s.path.sent_packets, s.path.lost_packets
                            );
                            break;
                        }
                    }
                }
            });
        }
    });
}

// --- enrollment check: requests that must be refused -----------------

fn birth_pair(factory_dir: &Path, cn: &str, own_ca: bool) -> (Vec<u8>, KeyPair) {
    let (ca_cert, ca_key) = if own_ca {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.distinguished_name.push(DnType::CommonName, "doorbell test factory CA");
        (params.self_signed(&key).unwrap(), key)
    } else {
        let key = KeyPair::from_pem(&fs::read_to_string(factory_dir.join("factory.key.pem")).unwrap()).unwrap();
        let der = fs::read(factory_dir.join("factory.der")).unwrap();
        let params = CertificateParams::from_ca_cert_der(&CertificateDer::from(der)).unwrap();
        (params.self_signed(&key).unwrap(), key)
    };
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, cn);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cert = params.signed_by(&key, &ca_cert, &ca_key).unwrap();
    (cert.der().to_vec(), key)
}

fn request(name: &str, key: &KeyPair) -> Vec<u8> {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    params.serialize_request(key).unwrap().der().to_vec()
}

/// One enrollment attempt; Ok(certificate) or Err(why).
async fn try_enroll(server: std::net::SocketAddr, issuer_der: &[u8], cert: Vec<u8>, key: &KeyPair,
                    csr: Vec<u8>) -> Result<Vec<u8>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(issuer_der.to_vec())).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![CertificateDer::from(cert)],
                               PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())))
        .unwrap();
    tls.alpn_protocols = vec![enroll_alpn()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls)).unwrap();
    let mut ep = quinn::Endpoint::client((std::net::Ipv6Addr::UNSPECIFIED, 0).into()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let conn = ep.connect(server, &server_name("test", "enroll")).map_err(|e| e.to_string())?.await
        .map_err(|e| format!("handshake: {e}"))?;
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    send.write_all(&csr).await.map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    let r = tokio::time::timeout(Duration::from_secs(10), recv.read_to_end(8192)).await
        .map_err(|_| "no answer".to_string())?
        .map_err(|e| format!("answer: {e}"))?;
    conn.close(0u32.into(), b"");
    match r.split_first() {
        Some((0, cert)) => Ok(cert.to_vec()),
        Some((_, why)) => Err(String::from_utf8_lossy(why).to_string()),
        None => Err("empty answer".into()),
    }
}

fn enroll_check(server: &str, data: &Path, factory: &Path) {
    use std::net::ToSocketAddrs;
    let addr = server.to_socket_addrs().unwrap().next().unwrap();
    let issuer = fs::read(data.join("issuer.der")).unwrap();
    let a = "0000000000a1";
    let b = "0000000000b2";
    let prefix = "xx/test/doorbell-";
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let mut failed = 0;
    let mut expect = |what: &str, r: Result<Vec<u8>, String>, ok: bool| {
        let good = r.is_ok() == ok;
        if !good { failed += 1; }
        println!("{} {what}: {}", if good { "PASS" } else { "FAIL" },
                 match &r { Ok(c) => format!("certificate {} bytes", c.len()), Err(e) => e.clone() });
        r.ok()
    };
    rt.block_on(async {
        let (bc, bk) = birth_pair(factory, a, false);
        let nk = KeyPair::generate().unwrap();
        let working = expect("birth certificate, own name", try_enroll(addr, &issuer, bc.clone(), &bk,
            request(&format!("{prefix}{a}"), &nk)).await, true);
        tokio::time::sleep(Duration::from_millis(200)).await;
        expect("birth certificate, another doorbell's name", try_enroll(addr, &issuer, bc.clone(), &bk,
            request(&format!("{prefix}{b}"), &KeyPair::generate().unwrap())).await, false);
        expect("birth certificate, a desk name", try_enroll(addr, &issuer, bc.clone(), &bk,
            request("xx/desk/someone", &KeyPair::generate().unwrap())).await, false);
        expect("birth certificate, the same key again", try_enroll(addr, &issuer, bc.clone(), &bk,
            request(&format!("{prefix}{a}"), &bk)).await, false);
        // Renewal goes over MoQT through the relays: the door
        // takes birth certificates only.
        if let Some(w) = working {
            expect("a working certificate at the door", try_enroll(addr, &issuer, w, &nk,
                request(&format!("{prefix}{a}"), &KeyPair::generate().unwrap())).await, false);
        }
        let (fc, fk) = birth_pair(factory, a, true);
        expect("birth certificate from a foreign factory CA", try_enroll(addr, &issuer, fc, &fk,
            request(&format!("{prefix}{a}"), &KeyPair::generate().unwrap())).await, false);
        let (dc, dk) = birth_pair(factory, "xx/test/doorbell-0000000000a1", false);
        expect("birth certificate with a name, not a serial", try_enroll(addr, &issuer, dc, &dk,
            request(&format!("{prefix}{a}"), &KeyPair::generate().unwrap())).await, false);
        if let (Ok(rc), Ok(rk)) = (fs::read(data.join("relay.der")), fs::read(data.join("relay.key.der"))) {
            let rk = KeyPair::try_from(&PrivatePkcs8KeyDer::from(rk)).unwrap();
            expect("the relay's certificate", try_enroll(addr, &issuer, rc, &rk,
                request(&format!("{prefix}{a}"), &KeyPair::generate().unwrap())).await, false);
        }
    });
    println!("{}", if failed == 0 { "all checks passed".to_string() } else { format!("{failed} checks FAILED") });
    std::process::exit(if failed == 0 { 0 } else { 1 });
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("birth") && args.len() >= 4 {
        return birth(Path::new(&args[2]), &args[3..]);
    }
    if args.get(1).map(String::as_str) == Some("enroll-check") && args.len() == 5 {
        return enroll_check(&args[2], Path::new(&args[3]), Path::new(&args[4]));
    }
    let dir = env::var("DATA_DIR").unwrap_or_else(|_| "/data".into());
    let issuer = Arc::new(load_or_make_issuer(Path::new(&dir)));
    write_relay_identity(&issuer, Path::new(&dir));
    let cfg = tls_config(&issuer);
    for (port, what, broken) in broken_configs(&issuer) {
        thread::spawn(move || tls_service(broken, port, what));
    }
    let q = cfg.clone();
    thread::spawn(move || quic_echo_service(q, 17444));
    let what = format!("good server {} for {SERVER_HOST}", server_name("test", "relay"));
    tls_service(cfg, 17003, &what);
}

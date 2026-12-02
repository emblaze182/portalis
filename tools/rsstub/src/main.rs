//! Stands in for a call server at the daphnis relay, for the doorbell's Stage 4
//! test. Uses daphnis's own MoQT crates (moqt, moqt-quic) unchanged.
//!
//! - Hears devices: SUBSCRIBE_TRACKS on the prefix `xx/test`, so a device's
//!   PUBLISH of its outgoing track reaches us; prints every object.
//! - Reaches the doorbell: PUBLISH of `<device>/in`, which the relay joins
//!   to the device's waiting SUBSCRIBE, then one object every
//!   10 s. While the device is not there, the relay answers UNINTERESTED.

use moqt::session::Role;
use moqt::{Namespace, ObjectContent, Parameters, SubgroupHeader, SubgroupId};
use moqt_quic::moqt::data::SubgroupObject;
use moqt_quic::{implementation_option, Session};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use std::net::ToSocketAddrs;
use std::time::Duration;
use std::{env, fs};

const RELAY_NAME: &str = "test.core-relay.relay-net";

fn env_or(key: &str, default: &str) -> String {
    env::var(key).unwrap_or_else(|_| default.to_string())
}

async fn hear_devices(session: Session) {
    let prefix = Namespace::new(["xx", "test"]);
    let _watch = match session.subscribe_tracks(prefix, Parameters::default()).await {
        Ok(w) => w,
        Err(e) => {
            println!("SUBSCRIBE_TRACKS refused: {e}");
            return;
        }
    };
    println!("listening for devices under xx/test");
    let reader = session.clone();
    tokio::spawn(async move {
        loop {
            let Ok(mut stream) = reader.accept_subgroup().await else { return };
            tokio::spawn(async move {
                let header = stream.header;
                while let Ok(Some(received)) = stream.next().await {
                    if let ObjectContent::Payload(p) = received.object.content {
                        println!(
                            "heard from a device (alias {}, group {}): {}",
                            header.track_alias,
                            header.group,
                            String::from_utf8_lossy(p)
                        );
                    }
                }
            });
        }
    });
    loop {
        let Ok(incoming) = session.accept_request().await else { return };
        tokio::spawn(async move {
            let Ok(Some(request)) = incoming.request().await else { return };
            if let moqt::Message::Publish { namespace, name, .. } = &request.message {
                println!("device publishes {namespace}/{}", String::from_utf8_lossy(name));
            }
            match request.accept_publish(Parameters::default()).await {
                Ok(mut sub) => {
                    let _ = sub.done().await;
                }
                Err(e) => println!("accept_publish: {e}"),
            }
        });
    }
}

async fn reach_device(session: Session, device: String) {
    let namespace = Namespace(device.split('/').map(|f| f.as_bytes().to_vec()).collect());
    let mut ring = 0u64;
    loop {
        match session
            .publish(namespace.clone(), b"in".to_vec(), 7, Parameters::default(), Vec::new())
            .await
        {
            Ok(mut publication) => {
                println!("reached {device}: the relay joined our PUBLISH to its waiting SUBSCRIBE");
                loop {
                    ring += 1;
                    let header = SubgroupHeader {
                        track_alias: 7,
                        group: ring,
                        subgroup: SubgroupId::Zero,
                        priority: None,
                        has_properties: false,
                        end_of_group: true,
                        first_object: true,
                    };
                    let text = format!("ring check {ring}");
                    let sent = async {
                        let mut w = session.open_subgroup(header).await?;
                        w.write(&SubgroupObject {
                            object: 0,
                            properties: None,
                            content: ObjectContent::Payload(text.as_bytes()),
                        })
                        .await?;
                        w.finish();
                        Ok::<_, moqt_quic::Error>(())
                    };
                    match sent.await {
                        Ok(()) => println!("sent to {device}: {text}"),
                        Err(e) => {
                            println!("sending to {device} failed: {e}");
                            break;
                        }
                    }
                    // Wait for the next ring, unless the subscriber goes away
                    // (the device's session ended): then PUBLISH again, so the
                    // device's next waiting SUBSCRIBE is joined.
                    let ended = tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(10)) => false,
                        end = publication.ended() => {
                            println!("{device} left ({end:?}); publishing again");
                            true
                        }
                    };
                    if ended {
                        break;
                    }
                }
                let _ = publication.done(moqt::publish_done::TRACK_ENDED, 0, "stand-in restarts").await;
            }
            Err(e) => {
                println!("cannot reach {device} yet: {e}");
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    }
}

#[tokio::main]
async fn main() {
    let data = env_or("DATA_DIR", "/data");
    let relay = env_or("RELAY", "comrelay:17443");
    let device = env_or("DEVICE", "xx/test/doorbell-0123456789ab");

    let issuer = CertificateDer::from(fs::read(format!("{data}/issuer.der")).unwrap());
    let cert = CertificateDer::from(fs::read(format!("{data}/call-server.der")).unwrap());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(fs::read(format!("{data}/call-server.key.der")).unwrap()));
    let mut roots = RootCertStore::empty();
    roots.add(issuer).unwrap();
    let transport = moqt_quic::transport(1024, 1024, Duration::from_secs(30), Some(Duration::from_secs(5))).unwrap();
    let cfg = moqt_quic::server_client_config(roots, transport, cert, key).unwrap();
    let mut ep = quinn::Endpoint::client("[::]:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(cfg);

    loop {
        let addr = relay.to_socket_addrs().unwrap().next().unwrap();
        let conn = match ep.connect(addr, RELAY_NAME).unwrap().await {
            Ok(c) => c,
            Err(e) => {
                println!("relay {relay}: {e}; retrying");
                tokio::time::sleep(Duration::from_secs(3)).await;
                continue;
            }
        };
        let session = match Session::start(conn, Role::Client, vec![implementation_option()]).await {
            Ok(s) => s,
            Err(e) => {
                println!("session: {e}; retrying");
                tokio::time::sleep(Duration::from_secs(3)).await;
                continue;
            }
        };
        println!("connected to the relay as test.call-server.relay-net");
        tokio::spawn(hear_devices(session.clone()));
        tokio::spawn(reach_device(session.clone(), device.clone()));
        println!("session ended: {}", session.closed().await);
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

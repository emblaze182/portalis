<p align="center"><img src="docs/img/portalis.png" alt="portalis" width="320"></p>

# portalis

A video doorbell that speaks QUIC. One small board with a camera, a touch screen, a microphone and a speaker rings a browser anywhere in the world, with two-way voice and live video, over a network stack written from scratch for the chip it runs on.

It is quite possibly the most over-engineered doorbell on this planet. That was the point.

**New here?** [The overview in twelve slides](docs/overview.pdf) shows the idea, the architecture and the measured numbers of portalis and of the [daphnis](https://github.com/emblaze182/daphnis) network it runs on.

> **Status: a proof of concept, nowhere near a product.** It runs on one family of boards on a bench. Interfaces, settings and the protocol change without notice, and nothing here has been installed at a real door. It is published to be read, built and taken apart.

## What makes it different

- **No cloud account, no app, no SIP.** The doorbell opens one outgoing QUIC connection to a relay of the [daphnis](https://github.com/emblaze182/daphnis) network. Whoever answers does so in a browser tab. Nothing listens at the door, so there is nothing to port-forward and nothing to scan.
- **Its own TLS 1.3, QUIC and MoQT.** The whole client side, from the UDP packet to the media track, is about 7,000 lines of C in this repository, written against the RFCs and the MoQT draft. It uses the chip's crypto hardware for SHA and elliptic curves; AES-GCM runs in software, which during a call costs less than the chip's AES unit.
- **An identity, not a password.** Every doorbell has a certificate. It makes its own keys, enrols with a birth certificate, and renews its working certificate every few weeks over the same connection it rings on.
- **Hardened like a server.** Everything the doorbell reads from the network is fuzzed with libFuzzer under the address and undefined-behaviour sanitizers. A chaos rig cuts, delays and reorders its network on a real board while it takes calls.
- **Voice that sounds like a phone call.** Opus at 16 kHz, with echo cancellation, neural noise suppression and voice detection on the device.
- **Video from the hardware encoder.** 1280 x 960 H.264 at 15 frames a second, with the bit rate following what the line can carry.
- **It looks after itself.** Signed firmware updates fetched through the relays with staged rollout, a periodic test call that checks the whole path including the audio, and settings changed from the desk.

## The system

```mermaid
flowchart LR
    subgraph door["At the door"]
        bell["portalis doorbell<br/>ESP32-P4"]
    end
    subgraph net["daphnis relay network"]
        relay["relay"]
        iss["issuer<br/>certificates"]
        fw["firmware service"]
        tc["test call service"]
    end
    subgraph desk["Whoever answers"]
        wr["web relay"]
        br["browser<br/>desk page"]
    end
    bell -->|"one QUIC connection, MoQT"| relay
    br -->|"WebTransport"| wr
    wr -->|"QUIC, MoQT"| relay
    iss --- relay
    fw --- relay
    tc --- relay
```

- **The doorbell** connects to a relay and waits. It holds one waiting subscription, so an idle doorbell costs the relay a few dozen kilobytes and nearly no CPU.
- **The relay** is daphnis, unchanged. It knows where every doorbell is and passes voice, video and signals between the two sides.
- **The desk** is a web page. It speaks MoQT itself, in JavaScript, over WebTransport; the small web relay in this repository only forwards its packets to the relay. Many desks can watch many doorbells, and the first to answer a ring owns the call.

## A ring, step by step

```mermaid
sequenceDiagram
    participant V as visitor
    participant B as doorbell
    participant R as relay
    participant D as desk (browser)
    V->>B: holds the bell
    B->>R: ring, with what it can send and take
    R->>D: ring
    D-->>B: ringing
    Note over B: yellow: "Call received, please wait"
    D->>B: answer, with what the desk can send and take
    Note over B: green: "Speak now"
    B-->>D: voice (Opus) and video (H.264)
    D-->>B: voice, and the operator's picture
    D->>B: end
    Note over B: idle again
```

A call carries no state from before. Every ring and every answer says what its side can send and take, so a desk that has just been opened can answer a doorbell it has never seen.

## Inside the firmware

```mermaid
flowchart TB
    app["Doorbell app<br/>ring flow, call state, settings, updates, test call"]
    ui["Screen<br/>LVGL, touch, status symbols, backlight by ambient light"]
    voice["Voice<br/>echo cancellation, noise suppression, voice detection, Opus 16 kHz"]
    video["Video<br/>camera, image pipeline, H.264 hardware encoder"]
    moqt["MoQT client, draft 18<br/>signal tracks, media tracks, fetch, local relay discovery, reconnect"]
    quic["QUIC client<br/>streams, datagrams, keep-alive, session tickets"]
    tls["TLS 1.3 client<br/>one fixed profile, certificates, renewal requests"]
    crypto["Crypto<br/>AES-GCM in software<br/>SHA-256, ECDH and ECDSA on P-256 on the chip's hardware"]
    udp["UDP on lwIP's raw API, IPv4 and IPv6<br/>Ethernet"]
    app --> ui
    app --> voice
    app --> video
    app --> moqt
    voice --> moqt
    video --> moqt
    moqt --> quic --> tls --> crypto
    quic --> udp
```

| Component | What it is | Where |
|---|---|---|
| `tls13` | TLS 1.3 client for exactly one profile: AES-128-GCM, ECDHE and ECDSA on P-256, tickets, no 0-RTT. Its handshake is handed to QUIC, which a stock TLS library cannot do | `components/tls13` |
| `quic` | QUIC version 1 client, narrowed to what a doorbell needs: one connection, streams, unreliable datagrams, keep-alives, loss recovery for stream data | `components/quic` |
| `moqt` | MoQT client for draft 18: setup, subscribe, publish, fetch, object datagrams and subgroup streams | `components/moqt` |
| `dcrypto` | AES-128-GCM in software; the chip's SHA and elliptic-curve hardware behind small functions; a self-test at start | `components/dcrypto` |
| `net` | Ethernet, UDP on lwIP's raw API with no copies, and time | `components/net` |
| `main` | The doorbell itself: ring flow, calls, voice, video, screen, button and LEDs, identity, updates, settings, console | `main` |

Why its own stack? The usual TLS library cannot give its handshake to QUIC, and the usual QUIC libraries are built for servers and phones, not for a microcontroller with a hardware crypto engine. A client that does one profile and nothing else is small enough to read in an afternoon and to fuzz in full.

## Features

**At the door**
- A bell on the touch screen, or a ring button on setups without a screen. It must be held, so a brushing sleeve does not ring.
- Status a visitor understands at a glance: calling, call received, speak now, with a yellow and a green symbol on the screen or two LEDs.
- The operator's picture on the screen during a call.
- A backlight that follows the light at the door, measured by the camera.
- A ring that is kept and sent again when the network comes back.

**In a call**
- Two-way voice: Opus, 16 kHz, with echo cancellation, noise suppression and voice detection.
- Video from the door: H.264, 1280 x 960, 15 frames a second, bit rate adapted between 2.5 and 10 Mbit/s.
- Callbacks: a desk can call a doorbell, which answers by itself.
- Monitoring: a desk can watch and listen without taking part.

**On the network**
- One outgoing QUIC connection over IPv4 or IPv6. No inbound port.
- Reconnects with backoff and jitter; follows the relay when it asks the doorbell to move.
- Finds a relay on its local network by itself, and moves to it.
- Short-lived device certificates, renewed by the doorbell with a new key each time.

**Looking after itself**
- Firmware updates signed with ECDSA, fetched through the relays in pieces, with canary and staged rollout and a confirmation before an update is kept.
- A periodic test call over the same path as a real call, audio included, with the result reported and a missing test noticed by the service.
- Settings read and changed from the desk; a serial console with a password for the bench.
- Two hardware setups from one firmware: with screen and camera, or headless with a button and two LEDs. The firmware finds out at start what is connected.

## Measured on the bench

These figures were measured during development on the hardware below, on a local network. They show what the code does there, not what any installation will see.

| What | Result |
|---|---|
| QUIC handshake with a device certificate | 62 ms in full, 31 ms resumed with a ticket |
| Datagram round trip through a relay | 1.9 ms on average |
| A callback answered by the doorbell | 55 ms |
| Voice in headless test calls | no packet lost in either direction |
| Firmware image | 3.0 MB, with every part above in it |

## How it is checked

- **Fuzzing** of the four things that read from the network: the certificate reader, the TLS client, the QUIC client and the MoQT client. Each is built from the firmware's own sources with libFuzzer and sanitizers, with the crypto opened up so random input gets past the doors.
- **Host tests** of the parsers and of the signed renewal request: 88 and 3,604 checks, with 200,000 rounds of damaged input.
- **Chaos on a real board:** the doorbell's network goes through a proxy that cuts, delays, reorders and loses packets while a desk answers ring after ring. After every scenario the doorbell must be back at the relay with no call left and no memory lost. A soak mode runs for hours.
- **A headless desk** in a browser that answers calls and checks what arrives.

See [tools/test](tools/test/README.md).

## The manual

The desk page comes with a manual for users and for the bench: ringing, answering, settings, wiring, the console, certificates, firmware updates and troubleshooting. It is `tools/webrelay/web/manual.html`.

<p align="center"><img src="docs/img/manual.png" alt="The manual shown at the desk" width="720"></p>

Photographs of the hardware and screenshots of a call are still to come.

## Hardware

| Part | First setup | Headless setup |
|---|---|---|
| Board | Waveshare ESP32-P4-NANO: ESP32-P4, 32 MB PSRAM, 16 MB flash, Ethernet | an ESP32-P4 Ethernet board |
| Display | Waveshare 4.3-DSI-TOUCH-A, 480 x 800, touch | none |
| Camera | Raspberry Pi camera with an OV5647 sensor, MIPI CSI | none |
| Audio | the board's ES8311 codec, microphone and speaker | the same |
| At the door | the bell on the screen | a ring button and two LEDs |

It is not meant to run on other boards.

## Building

ESP-IDF v6.1.1, target `esp32p4`.

```
. <esp-idf>/export.sh
idf.py secure-generate-signing-key --scheme ecdsa256 local/release/fw-signing.pem
tools/factory/issuer.sh          # copies the test issuer's certificate to local/issuer.der
idf.py build
idf.py -p <port> flash monitor
```

- **`local/` is yours and is never committed.** It holds the firmware signing key, the issuer's certificate the doorbell trusts, and the addresses of your network.
- **The headless setup** builds with `idf.py -B build-p4-eth -D BOARD=p4-eth build`.
- **The servers** run in Docker: `tools/docker/compose.yaml` starts a daphnis relay, the issuer, the web relay with the desk page and the services. They are built from the [daphnis](https://github.com/emblaze182/daphnis) repository, expected as a folder beside this one.

## What is not built

- Wi-Fi. The network layer is kept apart so it can be added.
- Other boards than the two setups.
- Recording, a mobile app, and anything that needs an account.

## Third-party code

- `components/esp_cam_sensor` is Espressif's camera sensor component (Apache-2.0), kept as a copy with changes for this camera in its OV5647 driver: the timing of the 1280 x 960 mode and a 15 frames a second variant. The changed places are marked `portalis`.
- `main/app_video.c` and `.h` come from an Espressif example and keep their notice.
- The speech front end and the audio codecs are Espressif's libraries, fetched by the build. Parts of them are binary.

## Authorship

The code in this repository was written by Claude, an AI model made by Anthropic, at the direction of a private individual.

## Licence

MIT, see [LICENSE](LICENSE). Third-party parts keep their own licences, as named above.

Doorbell server parts (x86_64, Docker)
======================================

Built by tools/server/pack.sh.

Contents
  images.tar.gz   amd64 Docker images, daphnis @DAPHNIS_COMMIT@: daphnis relay, daphnis's issuer service
                  (enrollment and renewal), firmware service; and ours: server
                  certificates (devtest), web relay + desk page + manual, time service
                  (udp 123, IPv4 and IPv6), test call service
  compose.yaml    the seven services
  install.sh      loads the images, makes .env with a random desk password (first time
                  only), makes the fw/ files if missing, starts everything
  rules.txt       relay rules: desks reach and hear xx/test/**; the firmware service
                  announces fw/** and reaches the doorbells; doorbells fetch fw/**
  data/           the test issuer (certificate + PRIVATE KEY) and the factory CA's
                  certificate - the ones the doorbells trust. Keep this folder private.
  state/          web relay certificates and login tokens (filled at first start)
  testcall/       the test call service's record of every doorbell's tests (tests.json)
  fw/             firmware images fw/<setup>/<version>.bin, rollout.txt, canary.txt,
                  push.txt (see the manual at the desk, "Firmware updates")

Install, and upgrade over an older package
  Use this folder's compose.yaml (not tools/docker/compose.yaml from the
  repository: that one is for local Docker and builds its own images).
  1. Copy the tar to the server, next to the old com-server folder if there is one,
     and unpack:  tar xzf com-server.tar.gz && cd com-server
     (.env, state/ and the fw/ files of an earlier install are kept)
  2. sudo ./install.sh
  3. Firewall / cloud security group, inbound:
        udp 17443   daphnis relay (the doorbell)       - was udp 4443: close 4443
        udp 17002   doorbell enrollment (QUIC; only doorbells with a birth
                    certificate get one; renewal goes over the relay)
        udp 123     time for the doorbells
        tcp 443     desk page (HTTPS; tcp 8443 still works)
        udp 443     desk page WebTransport
  4. Browser: https://<server address>, accept the certificate, log in
     with the user and password from .env. "Manual" next to the title.

Doorbell
  In sdkconfig.defaults.local: CONFIG_APP_SERVER_V4 (relay and provisioning)
  and CONFIG_APP_SERVER_V6 (relay) as IP addresses, not names; empty
  CONFIG_APP_NET_TEST_SERVER_V4/V6; CONFIG_NET_SNTP_SERVER_LOCAL and
  CONFIG_NET_SNTP_SERVER_LOCAL_V6 to the server's IPv4 and IPv6 address.
  The relay port is CONFIG_APP_RELAY_PORT, 17443. Rebuild
  and flash. With a global IPv6 address the doorbell uses IPv6 first and
  falls back to IPv4. With the same issuer here it keeps its key
  and certificate.

Notes
  - daphnis's issuer service signs only for doorbells: at the
    door on udp 17002 for a birth certificate from the factory CA
    (data/factory.der; the CA's key is not here), over the relay for a
    doorbell with a valid certificate (renewal from day 20 of 30, a new key
    each time). A doorbell gets only its own name. To shut one out, add its
    serial (12 hex digits) to data/blocked.txt. Every certificate is listed
    in data/enrolled.log; see  docker compose logs issuer.
  - Server names end in the network's name: the relay is
    test.core-relay.relay-net. Doorbells before 2.2.0 expect the old
    name; give them 2.3.1 or later from the old server first.
  - Change logins: edit WEB_USERS in .env, then  docker compose up -d
  - Update: unpack a newer tar over this folder (keeps .env, data, state),
    run ./install.sh again.

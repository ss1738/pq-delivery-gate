# pq-delivery-gate

A reproducible compatibility and regression harness for post-quantum hybrid TLS on nginx and HAProxy. It replays real client hellos against the old and new config and shows whether a change makes any client lose hybrid key exchange or get cut off. It does not claim a config is secure. It runs offline, so you can use it as a pre-change gate.

```
client                   old                new                verdict
chrome                   X25519MLKEM768     x25519             LOST PQ
debian12-openssl-3.0     x25519             x25519             never PQ
macos-curl               x25519             x25519             never PQ
node-22                  x25519             x25519             never PQ
openssl-3.6              X25519MLKEM768     x25519             LOST PQ
```

That is the bundled demo: a new nginx default server block silently moves Chrome from X25519MLKEM768 to x25519. The config passes `nginx -t`.

```
docker run --rm --network=none -v "$PWD:/work" ghcr.io/ss1738/pq-delivery-gate old.nginx.conf new.nginx.conf
```

In GitHub Actions:

```yaml
- uses: actions/checkout@v4
- uses: ss1738/pq-delivery-gate@main
  with:
    old-config: infra/old.nginx.conf
    new-config: infra/new.nginx.conf
    hellos: traffic.pcap   # optional
```

**Example on a public config (induced change).** I took `docker/proxy/haproxy/haproxy.cfg` from EOSIO/patroneos and added one line, `ssl-default-bind-curves X25519:P-256:P-384`, after its `ssl-default-bind-ciphers` line. The edit is mine. Nothing was found wrong in that repo.

```
client                   old                new                verdict
chrome                   X25519MLKEM768     x25519             LOST PQ
openssl-3.6              X25519MLKEM768     x25519             LOST PQ
```

Gateway images with an older OpenSSL cannot offer hybrid at all (the nginx 1.25 and 1.27 images ship OpenSSL 3.0), and the gate shows that as "never PQ".

Run it with no arguments to see the three bundled demos. Exit status is 1 when a client regresses, and the old and new packet captures for each regressed client land in `results/`.

It catches silent origin-leg and config-pinning regressions (nginx default-server and HAProxy curve-list changes are tested here) where hybrid is offered at the edge but dropped with no error. Java `jdk.tls.namedGroups`, Go `CurvePreferences` and OpenSSL DEFAULT group pinning are the same class, but no bundled scenario covers them yet.

Configs must be named `*.nginx.conf` or `*.haproxy.cfg`. `--hellos` takes a pcap/pcapng or a folder of ClientHello `.bin` files, and the default is five bundled clients. To build the image yourself: `docker build -t pq-delivery-gate .` (needs network once; running it never does). More options and how to capture your own traffic: [DETAILS.md](DETAILS.md).

## Non-goals

- It does not prove a config is secure, and it is not a general security scanner.
- A completed handshake is not production safety. It checks the gateway's first reply only: not certificates, client authentication, QUIC or later hops.
- "Not caught" can mean the client never had post-quantum protection to lose. Those rows show `never PQ`.

Apache-2.0, see [LICENSE](LICENSE). To report a problem privately, see [SECURITY.md](SECURITY.md).

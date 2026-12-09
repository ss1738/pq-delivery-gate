# PQ delivery gate (prototype): full notes

Offline Docker usage is in README.md. The notes below cover the host (non-offline) mode and running on your own traffic.

Would a gateway config change take post-quantum key exchange away from a client, or cut it off?

    python3 gate.py                  # run the three demo changes
    python3 gate.py OLD NEW          # compare two configs (*.nginx.conf or *.haproxy.cfg)
    python3 gate.py OLD NEW --hellos traffic.pcapng      # with your own clients

Needs Python 3 and a running Docker. Exit status is non-zero on a regression (or if the tool
itself fails). Results land in `results/<name>/`: `report.json` and, for each client that
regressed, an `old` and `new` packet capture.

## How it works

Each config runs in the real nginx or HAProxy image. Every recorded ClientHello in `clients/`
is replayed at it, and the key-exchange group is read from the server's unencrypted reply.
The packets are captured and re-parsed, and the run fails if they disagree with the replay.

## Demo changes

1. nginx: a new default server block changes the group for an untouched virtual host.
2. HAProxy: a curve list from an older hardening guide removes the hybrid group.
3. nginx: "post-quantum only" cuts off every classical client.

All three pass the gateway's own syntax check.

## Client captures

Recorded on 9 December 2026 from Chrome 158, OpenSSL 3.6.4, macOS curl 8.7.1, OpenSSL 3.0.22
(Debian 12) and Node 22.19. To add one:

    python3 capture.py clients/NAME.bin -- some-client https://127.0.0.1:{port}/

## Running it on your own traffic

**1. Capture** on the machine that terminates TLS, with full packets:

    sudo tcpdump -i any -s 0 -w traffic.pcap 'tcp port 443'

Capture the client-facing side, and stop after a representative period. Step 2 needs only
`pcap.py` and `tls.py` and Python 3.

**2. Keep only the ClientHellos** (run this yourself; nothing leaves your machine):

    python3 pcap.py traffic.pcap --out hellos/

`hellos/` has one ClientHello per distinct client and a connection count for each. It has no IP
addresses and no application traffic. It **does still contain server names**, and a hello from a
resumed session contains its session ticket. Check that before sharing.

**3. Copy the two configs** and name them `old.nginx.conf` / `new.nginx.conf` (or
`*.haproxy.cfg`). Remove secrets. No port or certificate edits are needed: a throwaway
certificate is mounted at the paths the config names.

**4. Run:**

    python3 gate.py old.nginx.conf new.nginx.conf --hellos hellos/

| If the config | Add |
|---|---|
| uses an ECDSA certificate | `--key ecdsa` (default is RSA) |
| runs on another version | `--image nginx:1.28` |
| includes other files | `--mount /local/conf.d:/etc/nginx/conf.d` |
| names upstream hosts | `--add-host backend:127.0.0.1` |
| listens on several TLS ports | `--port 443` |

## What it does not do yet

- Detect failures after the server's first reply (certificates, client authentication).
- Cover more than one hop, network middleboxes, or QUIC.
- Run configs that bind a specific IP address or build certificate paths from variables.
- Keep extra modules or custom OpenSSL builds unless `--image` supplies them.

Tests for the capture importer: `python3 -m unittest test_pcap`

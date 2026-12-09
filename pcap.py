#!/usr/bin/env python3
"""Pull TLS-over-TCP ClientHellos out of pcap and pcapng files (stdlib only).

Usage: python3 pcap.py capture.pcapng               list the distinct clients in it
       python3 pcap.py capture.pcapng --out DIR     also write only the ClientHellos to DIR
"""
import argparse
import json
import struct
from collections import Counter
from pathlib import Path

from tls import fingerprint, handshake_messages

SUFFIXES = (".pcap", ".pcapng", ".cap")


def frames(path, stats):
    """Yield (linktype, packet bytes) from either capture format."""
    data = path.read_bytes()
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        at, order, links = 0, "<", []
        while at + 12 <= len(data):
            if data[at:at + 4] == b"\x0a\x0d\x0d\x0a":
                order = "<" if data[at + 8:at + 12] == b"\x4d\x3c\x2b\x1a" else ">"
                links = []
            kind, length = struct.unpack_from(order + "II", data, at)
            if length < 12 or at + length > len(data):
                stats["file_truncated"] += 1
                return
            body = data[at + 8:at + length - 4]
            if kind == 1:
                links.append(struct.unpack_from(order + "H", body)[0])
            elif kind == 6:
                iface, _, _, captured, original = struct.unpack_from(order + "IIIII", body)
                stats["packets_cut_short"] += captured < original
                yield links[iface], body[20:20 + captured]
            elif kind == 3:
                yield links[0], body[4:4 + struct.unpack_from(order + "I", body)[0]]
            at += length
        return
    magic = data[:4]
    if magic not in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1",
                     b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        raise SystemExit(f"{path}: not a pcap or pcapng file")
    order = "<" if magic[0] in (0xD4, 0x4D) else ">"
    link = struct.unpack_from(order + "I", data, 20)[0] & 0xFFFF
    at = 24
    while at + 16 <= len(data):
        _, _, captured, original = struct.unpack_from(order + "IIII", data, at)
        stats["packets_cut_short"] += captured < original
        yield link, data[at + 16:at + 16 + captured]
        at += 16 + captured


def network_layer(link, frame):
    if link == 1:                                   # Ethernet, with VLAN tags
        at = 12
        while frame[at:at + 2] in (b"\x81\x00", b"\x88\xa8"):
            at += 4
        return frame[at + 2:] if frame[at:at + 2] in (b"\x08\x00", b"\x86\xdd") else None
    if link == 113:                                 # Linux cooked v1
        return frame[16:]
    if link == 276:                                 # Linux cooked v2
        return frame[20:]
    if link == 0:                                   # BSD loopback
        return frame[4:]
    if link in (12, 14, 101, 228, 229):             # raw IP
        return frame
    raise SystemExit(f"unsupported capture link type {link}")


def transport(ip):
    """(protocol, source, destination, payload) or None."""
    if len(ip) >= 20 and ip[0] >> 4 == 4:
        if int.from_bytes(ip[6:8], "big") & 0x3FFF:  # fragment
            return None
        total = int.from_bytes(ip[2:4], "big") or len(ip)  # 0 with segmentation offload
        return ip[9], ip[12:16], ip[16:20], ip[(ip[0] & 15) * 4:total]
    if len(ip) >= 40 and ip[0] >> 4 == 6:
        proto, at = ip[6], 40
        end = 40 + int.from_bytes(ip[4:6], "big")
        while proto in (0, 43, 60):
            proto, at = ip[at], at + (ip[at + 1] + 1) * 8
        return proto, ip[8:24], ip[24:40], ip[at:end]
    return None


def connections(path, stats):
    """Group TCP payload by connection direction: [{seq: payload}, ...]."""
    current, done = {}, []
    for link, frame in frames(path, stats):
        ip = network_layer(link, frame)
        parts = transport(ip) if ip else None
        if not parts:
            continue
        proto, src, dst, segment = parts
        if proto == 17 and len(segment) > 8:
            stats["udp_443_packets"] += segment[2:4] == b"\x01\xbb"
        if proto != 6 or len(segment) < 20:
            continue
        key = (src, dst, segment[:4])
        seq = int.from_bytes(segment[4:8], "big")
        syn = segment[13] & 0x12 == 0x02
        conn = current.get(key)
        if conn is None or (syn and conn["isn"] != seq):
            conn = current[key] = {"isn": seq if syn else None, "segments": {}}
            done.append(conn)
        payload = segment[(segment[12] >> 4) * 4:]
        if payload:
            at = (seq + syn) & 0xFFFFFFFF
            if len(payload) > len(conn["segments"].get(at, b"")):
                conn["segments"][at] = payload
    return [c["segments"] for c in done]


def looks_like_hello(payload):
    return len(payload) >= 6 and payload[:2] == b"\x16\x03" and payload[5] == 1


def first_hello(segments, stats):
    """Reassemble the first ClientHello of a connection, or None."""
    starts = [s for s, p in segments.items() if looks_like_hello(p)]
    if not starts:
        return None
    # "Earliest" in sequence space, which may wrap around.
    start = min(starts, key=lambda s: (s - starts[0] + 2**31) % 2**32)
    offsets = sorted(((s - start) % 2**32, p) for s, p in segments.items()
                     if (s - start) % 2**32 < 2**20)
    stream = b""
    for offset, payload in offsets:
        if offset > len(stream):
            break
        stream += payload[len(stream) - offset:]
    # Keep only the records that carry the ClientHello (not early data).
    end = 0
    while end + 5 <= len(stream):
        end += 5 + int.from_bytes(stream[end + 3:end + 5], "big")
        if end <= len(stream) and handshake_messages(stream[:end])[0]:
            return stream[:end]
    stats["incomplete_hellos"] += 1
    return None


def extract(paths):
    """Distinct clients across the captures, most frequent first."""
    stats, seen = Counter(), {}
    for path in paths:
        for segments in connections(path, stats):
            try:
                raw = first_hello(segments, stats)
                if raw is None:
                    continue
                key, info = fingerprint(raw)
            except (IndexError, ValueError, struct.error, AssertionError):
                stats["malformed_hellos"] += 1
                continue
            entry = seen.setdefault(key, {**info, "raw": raw, "connections": 0})
            entry["connections"] += 1
            if entry["resumption"] and not info["resumption"]:
                entry.update(info, raw=raw)         # prefer a fresh handshake to replay
    return sorted(seen.values(), key=lambda e: -e["connections"]), stats


def warnings(stats):
    text = {
        "incomplete_hellos": "ClientHellos had missing bytes and were skipped",
        "malformed_hellos": "ClientHellos could not be parsed and were skipped",
        "packets_cut_short": "packets were cut short (capture with: tcpdump -s 0)",
        "udp_443_packets": "UDP 443 packets ignored (QUIC is not supported)",
        "file_truncated": "capture files end mid-block",
    }
    return [f"{stats[k]} {v}" for k, v in text.items() if stats[k]]


def export(clients, directory):
    """Write one hello per distinct client, plus counts. No addresses or traffic."""
    directory.mkdir(parents=True, exist_ok=True)
    if any(directory.iterdir()):
        raise SystemExit(f"{directory} is not empty")
    details = {}
    for number, client in enumerate(clients, 1):
        label = f"c{number:03}"
        (directory / f"{label}.bin").write_bytes(client["raw"])
        details[label] = {"sni": client["sni"], "connections": client["connections"]}
    (directory / "counts.json").write_text(json.dumps(details, indent=2) + "\n")
    return details


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("captures", nargs="+", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    clients, stats = extract(args.captures)
    if args.out:
        export(clients, args.out)
    for c in clients:
        print(f"{c['connections']:7}  sni={c['sni']}  groups={','.join(c['groups'][:4])}")
    print(f"{sum(c['connections'] for c in clients)} ClientHellos, {len(clients)} distinct")
    for line in warnings(stats):
        print("warning:", line)


if __name__ == "__main__":
    main()

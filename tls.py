"""The small part of TLS parsing the gate needs: ClientHello in, server's choice out."""
import struct

GROUPS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
    0x001D: "x25519", 0x001E: "x448",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
}
POST_QUANTUM = {GROUPS[c] for c in (0x0200, 0x0201, 0x0202, 0x11EB, 0x11EC, 0x11ED)}
HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def name(code):
    return GROUPS.get(code, f"0x{code:04x}")


def handshake_messages(stream):
    """Return (messages, alert) from the complete records in a byte stream."""
    data, at = b"", 0
    alert = None
    while at + 5 <= len(stream):
        kind, length = stream[at], struct.unpack_from(">H", stream, at + 3)[0]
        body = stream[at + 5:at + 5 + length]
        if len(body) < length:
            break
        if kind == 22:
            data += body
        elif kind == 21 and length >= 2:
            alert = body[1]
        else:
            break  # anything after ChangeCipherSpec is encrypted
        at += 5 + length
    messages, at = [], 0
    while at + 4 <= len(data):
        length = int.from_bytes(data[at + 1:at + 4], "big")
        if at + 4 + length > len(data):
            break
        messages.append((data[at], data[at + 4:at + 4 + length]))
        at += 4 + length
    return messages, alert


def extensions(block):
    found, at = {}, 0
    while at + 4 <= len(block):
        kind, length = struct.unpack_from(">HH", block, at)
        found[kind] = block[at + 4:at + 4 + length]
        at += 4 + length
    return found


def values(block):
    """16-bit values without the random GREASE placeholders."""
    return tuple(v for (v,) in struct.iter_unpack(">H", block[:len(block) & ~1])
                 if v & 0x0F0F != 0x0A0A)


def client_hello(raw):
    messages, _ = handshake_messages(raw)
    kind, body = messages[0]
    assert kind == 1, "not a ClientHello"
    at = 34
    at += 1 + body[at]                                   # session id
    length = struct.unpack_from(">H", body, at)[0]
    ciphers = values(body[at + 2:at + 2 + length])
    at += 2 + length
    at += 1 + body[at]                                   # compression
    return body[:2], ciphers, extensions(body[at + 2:])


def client_offer(raw):
    """SNI and offered groups of a captured ClientHello."""
    _, _, ext = client_hello(raw)
    sni = ext[0][5:].decode() if 0 in ext else None
    return sni, [name(g) for g in values(ext.get(10, b"\0\0")[2:])]


def fingerprint(raw):
    """(identity of this kind of client, readable summary).

    Ignores what changes between connections of one client: randoms, key
    material, resumption extensions and (as Chrome shuffles it) extension order.
    """
    version, ciphers, ext = client_hello(raw)
    sni, groups = client_offer(raw)
    shares, block, at = [], ext.get(51, b"\0\0")[2:], 0
    while at + 4 <= len(block):
        group, length = struct.unpack_from(">HH", block, at)
        if group & 0x0F0F != 0x0A0A:
            shares.append(group)
        at += 4 + length
    kinds = tuple(sorted(k for k in ext if k & 0x0F0F != 0x0A0A and k not in (21, 35, 41, 42)))
    key = (sni, version, ciphers, kinds, tuple(groups), tuple(shares),
           values(ext.get(13, b"\0\0")[2:]), values(ext.get(43, b"\0")[1:]), ext.get(16))
    return key, {"sni": sni, "groups": groups, "resumption": 41 in ext}


def server_choice(stream):
    """What the server picked, or None if more bytes are needed."""
    messages, alert = handshake_messages(stream)
    if alert is not None and not messages:
        return {"ok": False, "result": f"alert {alert}"}
    if not messages or messages[0][0] != 2:
        return None
    body = messages[0][1]
    random = body[2:34]
    at = 34 + 1 + body[34] + 3
    ext = extensions(body[at + 2:])
    if 43 in ext:                                        # TLS 1.3
        group = struct.unpack_from(">H", ext[51])[0]
        return {"ok": True, "result": name(group), "tls": "1.3",
                "retry": random == HRR_RANDOM}
    for kind, msg in messages[1:]:                       # TLS 1.2 ECDHE
        if kind == 12 and msg[0] == 3:
            return {"ok": True, "result": name(struct.unpack_from(">H", msg, 1)[0]),
                    "tls": "1.2", "retry": False}
        if kind == 14:
            return {"ok": True, "result": "no-ECDHE", "tls": "1.2", "retry": False}
    return None

"""python3 -m unittest -v test_pcap"""
import struct
import tempfile
import unittest
from pathlib import Path

from pcap import export, extract

HELLOS = Path(__file__).with_name("clients")
CHROME = (HELLOS / "chrome.bin").read_bytes()
CURL = (HELLOS / "macos-curl.bin").read_bytes()


def tcp(seq, payload, flags=0x18, sport=50000, v6=False):
    segment = struct.pack(">HHIIBBHHH", sport, 443, seq % 2**32, 0, 5 << 4, flags, 65535, 0, 0)
    segment += payload
    if v6:
        return struct.pack(">IHBB", 6 << 28, len(segment), 6, 64) + bytes(32) + segment
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 0, 0x4000, 64, 6, 0,
                       b"\x0a\0\0\1", b"\x0a\0\0\2") + segment


def pieces(raw, size, seq=1000, **kw):
    return [tcp(seq + i, raw[i:i + size], **kw) for i in range(0, len(raw), size)]


def link(kind, ip):
    ethertype = b"\x86\xdd" if ip[0] >> 4 == 6 else b"\x08\x00"
    return {1: bytes(12) + ethertype, 113: bytes(14) + ethertype,
            276: ethertype + bytes(18), 101: b"", 0: b"\2\0\0\0"}[kind] + ip


def write_pcap(path, frames, kind=1, cut=None):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, kind)
    for frame in frames:
        kept = frame[:cut]
        out += struct.pack("<IIII", 0, 0, len(kept), len(frame)) + kept
    path.write_bytes(out)


class Import(unittest.TestCase):
    def run_import(self, ips, kind=1, cut=None):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "t.pcap"
            write_pcap(path, [link(kind, ip) for ip in ips], kind, cut)
            return extract([path])

    def only(self, ips, expected=CHROME, **kw):
        clients, stats = self.run_import(ips, **kw)
        self.assertEqual([c["raw"] for c in clients], [expected], stats)
        return clients[0], stats

    def test_every_link_type_and_ipv6(self):
        for kind in (1, 113, 276, 101, 0):
            self.only(pieces(CHROME, 5000), kind=kind)
        self.only(pieces(CHROME, 5000, v6=True))

    def test_vlan_tag(self):
        frame = bytes(12) + b"\x81\x00\x00\x07\x08\x00" + tcp(1, CHROME)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "t.pcap"
            write_pcap(path, [frame])
            self.assertEqual(extract([path])[0][0]["raw"], CHROME)

    def test_split_reordered_and_retransmitted(self):
        parts = pieces(CHROME, 500)
        self.only(parts)
        self.only(parts[::-1])
        self.only([parts[1], parts[0], parts[1], *parts[2:], parts[0]])

    def test_sequence_number_wraps(self):
        self.only(pieces(CHROME, 500, seq=2**32 - 700)[::-1])

    def test_trailing_early_data_is_dropped(self):
        self.only(pieces(CHROME + b"\x17\x03\x03\x00\x02hi", 500))

    def test_missing_segment_is_reported_not_guessed(self):
        parts = pieces(CHROME, 500)
        clients, stats = self.run_import([parts[0], *parts[2:]])
        self.assertEqual((clients, stats["incomplete_hellos"]), ([], 1))

    def test_short_snaplen_is_reported(self):
        clients, stats = self.run_import(pieces(CHROME, 5000), cut=200)
        self.assertEqual(clients, [])
        self.assertTrue(stats["packets_cut_short"])

    def test_second_hello_on_one_connection_is_not_a_second_client(self):
        self.only([tcp(1000, CHROME), tcp(1000 + len(CHROME), CURL)])

    def test_port_reuse_is_a_new_connection(self):
        clients, _ = self.run_import([
            tcp(999, b"", flags=0x02), tcp(1000, CHROME),
            tcp(49999, b"", flags=0x02), tcp(50000, CHROME)])
        self.assertEqual([c["connections"] for c in clients], [2])

    def test_same_client_counted_once_per_connection(self):
        again = bytearray(CHROME)
        again[11] ^= 0xFF                       # a different ClientHello random
        clients, _ = self.run_import(
            [tcp(1, CHROME, sport=1), tcp(1, bytes(again), sport=2), tcp(1, CURL, sport=3)])
        self.assertEqual([c["connections"] for c in clients], [2, 1])

    def test_export_holds_only_hellos_and_counts(self):
        clients, _ = self.run_import([tcp(1, CHROME, sport=1), tcp(1, CURL, sport=2)])
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "send"
            export(clients, out)
            self.assertEqual(sorted(p.name for p in out.iterdir()),
                             ["c001.bin", "c002.bin", "counts.json"])
            self.assertEqual((out / "c001.bin").read_bytes(), CHROME)
            with self.assertRaises(SystemExit):
                export(clients, out)

    def test_not_a_capture(self):
        with self.assertRaises(SystemExit):
            extract([HELLOS / "chrome.bin"])


if __name__ == "__main__":
    unittest.main()

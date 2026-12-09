#!/usr/bin/env python3
"""Runs inside the probe container, in the gateway's network namespace.

Replays each ClientHello, reads the server's choice and records the real packets.
"""
import json
import os
import signal
import socket
import subprocess
import time
from pathlib import Path

from tls import server_choice

PORT = int(os.environ.get("PORT", "8443"))
HELLOS = Path(os.environ.get("HELLOS", "/hellos"))
OUT = Path(os.environ.get("OUT", "/out"))


def wait_for_server():
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", PORT), 1).close()
            return
        except OSError:
            time.sleep(0.1)
    raise SystemExit("gateway never started listening")


def replay(raw):
    with socket.create_connection(("127.0.0.1", PORT), 5) as conn:
        conn.settimeout(5)
        conn.sendall(raw)
        received = b""
        while True:
            try:
                chunk = conn.recv(65536)
            except OSError as error:
                return {"ok": False, "result": type(error).__name__}
            if not chunk:
                return {"ok": False, "result": "closed"}
            received += chunk
            choice = server_choice(received)
            if choice:
                return choice


def server_bytes(pcap):
    """Reassemble what the server sent from an Ethernet/IPv4 capture."""
    data, at, segments = pcap.read_bytes(), 24, {}
    while at + 16 <= len(data):
        length = int.from_bytes(data[at + 8:at + 12], "little")
        packet = data[at + 16:at + 16 + length]
        at += 16 + length
        ip = packet[14:]
        tcp = ip[(ip[0] & 0x0F) * 4:int.from_bytes(ip[2:4], "big")]
        payload = tcp[(tcp[12] >> 4) * 4:]
        if payload and int.from_bytes(tcp[:2], "big") == PORT:
            segments[int.from_bytes(tcp[4:8], "big")] = payload
    return b"".join(segments[seq] for seq in sorted(segments))


def main():
    wait_for_server()
    results = {}
    for hello in sorted(HELLOS.glob("*.bin")):
        pcap = OUT / f"{hello.stem}.pcap"
        dump = subprocess.Popen(
            ["tcpdump", "-i", "lo", "-U", "--immediate-mode", "-Z", "root", "-w", str(pcap),
             f"tcp port {PORT}"], stderr=subprocess.PIPE, text=True)
        for line in dump.stderr:
            if "listening on" in line:
                break
        results[hello.stem] = replay(hello.read_bytes())
        time.sleep(0.3)
        dump.send_signal(signal.SIGINT)
        dump.communicate()
        seen = server_bytes(pcap)
        recorded = server_choice(seen) if seen else None
        live = results[hello.stem]
        if live["result"] not in ("closed", "TimeoutError", "ConnectionResetError") \
                and recorded != live:
            raise SystemExit(f"{hello.stem}: capture shows {recorded}, replay saw {live}")
    print(json.dumps(results))


if __name__ == "__main__":
    main()

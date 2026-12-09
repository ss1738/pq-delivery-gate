#!/usr/bin/env python3
"""Record the ClientHello that a client program really sends.

Usage: python3 capture.py clients/NAME.bin -- command with {port} in it
"""
import socket
import subprocess
import sys
from pathlib import Path

from tls import client_offer, handshake_messages


def main():
    out, command = Path(sys.argv[1]), sys.argv[sys.argv.index("--") + 1:]
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        client = subprocess.Popen([a.replace("{port}", str(port)) for a in command],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
        try:
            server.settimeout(30)
            conn, _ = server.accept()
            with conn:
                conn.settimeout(10)
                raw = b""
                while not handshake_messages(raw)[0]:
                    chunk = conn.recv(65536)
                    if not chunk:
                        raise SystemExit("client closed before sending a full ClientHello")
                    raw += chunk
        finally:
            client.kill()
    out.parent.mkdir(exist_ok=True)
    out.write_bytes(raw)
    print(out.name, len(raw), "bytes", *client_offer(raw))


if __name__ == "__main__":
    main()

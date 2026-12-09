#!/usr/bin/env python3
"""Would this gateway config change take post-quantum key exchange from any client?

  python3 gate.py                      run every scenario in scenarios/
  python3 gate.py OLD NEW              compare two configs (*.nginx.conf or *.haproxy.cfg)
  python3 gate.py OLD NEW --hellos traffic.pcapng
                                       use the clients found in a packet capture

--hellos takes a pcap/pcapng file, or a directory of them or of *.bin hellos
(for example one written by: python3 pcap.py capture.pcapng --out DIR).
Configs run unedited: a throwaway certificate is mounted at the paths they name.

Exit status 1 means at least one client lost post-quantum protection or broke.
"""
import argparse
import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

from pcap import SUFFIXES, export, extract, warnings
from tls import POST_QUANTUM, client_offer

HERE = Path(__file__).resolve().parent
PROBE = "pq-gate-probe"
# Set in the offline image: nginx and HAProxy run as local processes, no Docker involved.
LOCAL = os.environ.get("PQG_LOCAL") == "1"
GATEWAYS = {
    ".nginx.conf": {
        "image": "nginx:1.29", "path": "/etc/nginx/nginx.conf",
        "check": ["nginx", "-t"], "run": ["nginx", "-g", "daemon off;"],
    },
    ".haproxy.cfg": {
        "image": "haproxy:3.2", "path": "/usr/local/etc/haproxy/haproxy.cfg",
        "check": ["haproxy", "-c", "-f", "/usr/local/etc/haproxy/haproxy.cfg"],
        "run": ["haproxy", "-db", "-f", "/usr/local/etc/haproxy/haproxy.cfg"],
    },
}


def docker(*args, check=True):
    done = subprocess.run(["docker", *args], capture_output=True, text=True)
    if check and done.returncode:
        raise SystemExit(f"docker {' '.join(args)}\n{done.stderr}")
    return done


def prepare(certs, key, images):
    if LOCAL:
        certs.mkdir(parents=True, exist_ok=True)
        if not (certs / "site.pem").exists():
            kind = "rsa:2048" if key == "rsa" else "ec -pkeyopt ec_paramgen_curve:P-256"
            subprocess.run(
                f"openssl req -x509 -newkey {kind} -nodes -days 30 -subj /CN=app.test "
                f"-keyout {certs}/key.pem -out {certs}/crt.pem 2>/dev/null && "
                f"cat {certs}/crt.pem {certs}/key.pem > {certs}/site.pem && chmod 644 {certs}/*",
                shell=True, check=True)
        return
    if docker("info", check=False).returncode:
        raise SystemExit("Docker is not running. Start it and try again.")
    for image in images:
        if docker("image", "inspect", image, check=False).returncode:
            docker("pull", "-q", image)
    if docker("image", "inspect", PROBE, check=False).returncode:
        print("building the probe image (first run only)...", flush=True)
        docker("build", "-q", "-t", PROBE, "-f", str(HERE / "Dockerfile.probe"), str(HERE))
    certs.mkdir(parents=True, exist_ok=True)
    if not (certs / "site.pem").exists():
        kind = "rsa:2048" if key == "rsa" else "ec -pkeyopt ec_paramgen_curve:P-256"
        docker("run", "--rm", "-v", f"{certs}:/c", "nginx:1.29", "sh", "-c",
               f"openssl req -x509 -newkey {kind} -nodes -days 30 -subj /CN=app.test "
               "-keyout /c/key.pem -out /c/crt.pem && "
               "cat /c/crt.pem /c/key.pem > /c/site.pem && chmod 644 /c/*")


def uncommented(config):
    return "\n".join(line.split("#")[0] for line in config.read_text().splitlines())


def listen_port(config, text):
    if config.name.endswith(".nginx.conf"):
        found = re.findall(r"\blisten\s+(?:\S*:)?(\d+)\b[^;]*\bssl\b", text)
    else:
        found = re.findall(r"^\s*bind\s+\S*:(\d+)\b.*\sssl\b", text, re.M)
    if len(set(found)) != 1:
        raise SystemExit(f"{config.name}: found TLS ports {sorted(set(found))}; pass --port")
    return int(found[0])


def certificate_mounts(config, text, certs):
    """Put the throwaway certificate wherever the config expects a real one."""
    wanted = {}
    if config.name.endswith(".nginx.conf"):
        for directive, value in re.findall(
                r"\b(ssl_certificate|ssl_certificate_key|ssl_client_certificate|"
                r"ssl_trusted_certificate)\s+([^;]+);", text):
            path = posixpath.join("/etc/nginx", value.strip().strip("\"'"))
            wanted[path] = "key.pem" if directive.endswith("_key") else "crt.pem"
    else:
        for keyword, path in re.findall(r"\s(crt|ca-file)\s+(/\S+)", text):
            # crt may name a file or a directory of certificates
            if keyword == "crt" and (path.endswith("/") or "." not in posixpath.basename(path)):
                path = posixpath.join(path, "site.pem")
            wanted[path] = "site.pem" if keyword == "crt" else "crt.pem"
    mounts = []
    for path, source in wanted.items():
        if "$" in path:
            raise SystemExit(f"{config.name}: certificate path with a variable: {path}")
        if not path.startswith("/etc/pqg/"):
            mounts += ["-v", f"{certs / source}:{path}:ro"]
    return mounts


def probe_local(gateway, mounts, port, config, hellos, out):
    """Same as probe(), with the gateway as a local process (offline image)."""
    # Install every "-v SRC:DST:ro" pair the container version would have mounted.
    for spec in mounts[1::2]:
        source, target = spec.split(":")[:2]
        target = Path(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        if Path(source).is_dir():
            shutil.copytree(source, target, dirs_exist_ok=True)
        else:
            shutil.copyfile(source, target)
    checked = subprocess.run(gateway["check"], capture_output=True, text=True)
    if checked.returncode:
        raise SystemExit(f"{config} is rejected by the gateway:\n{checked.stdout}{checked.stderr}")
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    command = gateway["run"]
    if command[0] == "nginx" and re.search(r"^\s*daemon\s", uncommented(config), re.M):
        command = ["nginx"]  # the config already sets daemon; passing it again is an error
    server = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True)
    try:
        done = subprocess.run(
            [sys.executable, str(HERE / "replay.py")], capture_output=True, text=True,
            env={**os.environ, "PORT": str(port), "HELLOS": str(hellos), "OUT": str(out),
                 "PYTHONDONTWRITEBYTECODE": "1"})
        if done.returncode:
            server.terminate()
            log = server.communicate(timeout=10)[0][-2000:]
            raise SystemExit(f"replay against {config.name} failed:\n{done.stderr}"
                             f"gateway log:\n{log}")
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
    version = subprocess.run([gateway["check"][0], "-v"], capture_output=True, text=True)
    banner = (version.stdout + version.stderr).splitlines()[0]
    return json.loads(done.stdout), {"image": "local: " + banner, "image_id": None,
                                     "port": port, "config_sha256": sha256(config)}


def probe(config, hellos, certs, out, args):
    """Start the real gateway with this config and replay every hello against it."""
    suffix = next((s for s in GATEWAYS if config.name.endswith(s)), None)
    if not suffix:
        raise SystemExit(f"{config}: name must end in {' or '.join(GATEWAYS)}")
    gateway = GATEWAYS[suffix]
    image = args.image or gateway["image"]
    text = uncommented(config)
    port = args.port or listen_port(config, text)
    mounts = ["-v", f"{config}:{gateway['path']}:ro", "-v", f"{certs}:/etc/pqg:ro",
              *certificate_mounts(config, text, certs)]
    if LOCAL:
        if args.mount or args.add_host or args.image:
            raise SystemExit("--mount, --add-host and --image are not used in the offline image: "
                             "pass -v / --add-host to `docker run`, and build for another version")
        return probe_local(gateway, mounts, port, config, hellos, out)
    for extra in args.mount:
        mounts += ["-v", extra]
    for host in args.add_host:
        mounts += ["--add-host", host]
    checked = docker("run", "--rm", *mounts, image, *gateway["check"], check=False)
    if checked.returncode:
        raise SystemExit(f"{config} is rejected by {image}:\n{checked.stdout}{checked.stderr}")

    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    server = f"pqg-{uuid.uuid4().hex[:10]}"
    docker("run", "-d", "--name", server, *mounts, image)
    try:
        done = docker("run", "--rm", "--network", f"container:{server}", "--cap-add", "NET_RAW",
                      "-v", f"{HERE}:/app:ro", "-v", f"{hellos}:/hellos:ro", "-v", f"{out}:/out",
                      "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", f"PORT={port}",
                      PROBE, "python3", "/app/replay.py", check=False)
        if done.returncode:
            logs = docker("logs", "--tail", "20", server, check=False)
            raise SystemExit(f"replay against {config.name} failed:\n{done.stderr}"
                             f"gateway log:\n{logs.stdout}{logs.stderr}")
    finally:
        docker("rm", "-f", server, check=False)
    image_id = docker("image", "inspect", "-f", "{{.Id}}", image).stdout.strip()
    return json.loads(done.stdout), {"image": image, "image_id": image_id, "port": port,
                                     "config_sha256": sha256(config)}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verdict(before, after):
    was_pq = before["result"] in POST_QUANTUM
    is_pq = after["result"] in POST_QUANTUM
    if before["ok"] and not after["ok"]:
        return "BROKEN"
    if was_pq and not is_pq:
        return "LOST PQ"
    if not before["ok"]:
        return "fixed" if after["ok"] else "failing both"
    if is_pq:
        return "ok" if was_pq else "gained PQ"
    return "never PQ"


def load_clients(source, results):
    """Return (directory of *.bin hellos, per-client details from a packet capture)."""
    if source.is_dir() and list(source.glob("*.bin")):
        counts = source / "counts.json"
        return source, json.loads(counts.read_text()) if counts.exists() else {}
    files = [source] if source.is_file() else sorted(
        p for p in source.glob("*") if p.suffix in SUFFIXES)
    if not files:
        raise SystemExit(f"no *.bin hellos or packet captures in {source}")
    found, stats = extract(files)
    for line in warnings(stats):
        print("warning:", line)
    if not found:
        raise SystemExit("no complete TLS ClientHello found in the capture")
    directory = results / "imported-hellos"
    shutil.rmtree(directory, ignore_errors=True)
    details = export(found, directory)
    total = sum(d["connections"] for d in details.values())
    print(f"imported {total} ClientHellos, {len(details)} distinct clients")
    return directory, details


def compare(title, old, new, hellos, results, details, args):
    out = results / title
    certs = results / f"certs-{args.key}"
    before, old_meta = probe(old, hellos, certs, out / "old", args)
    after, new_meta = probe(new, hellos, certs, out / "new", args)

    rows = []
    for client in sorted(before):
        rows.append({"client": client, **details.get(client, {}),
                     "before": before[client], "after": after[client],
                     "verdict": verdict(before[client], after[client]),
                     "hello_sha256": sha256(hellos / f"{client}.bin"),
                     "offered": client_offer((hellos / f"{client}.bin").read_bytes())[1]})
    bad = [r for r in rows if r["verdict"] in ("LOST PQ", "BROKEN")]

    print(f"\n{title}   (new config passes the gateway's own syntax check)")
    extra = f"{'conns':>7}  {'server name':22} " if details else ""
    print(f"  {'client':24} {extra}{'old':18} {'new':18} verdict")
    for r in rows:
        extra = f"{r['connections']:7}  {str(r['sni'])[:22]:22} " if details else ""
        print(f"  {r['client']:24} {extra}{r['before']['result']:18} "
              f"{r['after']['result']:18} {r['verdict']}")
    if details:
        total = sum(r["connections"] for r in rows)
        for label in ("LOST PQ", "BROKEN", "never PQ", "failing both"):
            count = sum(r["connections"] for r in rows if r["verdict"] == label)
            if count:
                print(f"  {label}: {count} of {total} captured connections")
    if bad:
        print(f"  evidence: {out}/{{old,new}}/<client>.pcap")

    # Keep packet captures only for the clients that regressed.
    for side in ("old", "new"):
        for pcap in (out / side).glob("*.pcap"):
            if pcap.stem not in {r["client"] for r in bad}:
                pcap.unlink()
    (out / "report.json").write_text(json.dumps(
        {"old": old_meta, "new": new_meta, "clients": rows}, indent=2) + "\n")
    return bad


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("configs", nargs="*", type=Path)
    parser.add_argument("--hellos", type=Path, default=HERE / "clients")
    parser.add_argument("--port", type=int, help="TLS port, if the config has several")
    parser.add_argument("--key", choices=("rsa", "ecdsa"), default="rsa",
                        help="key type of the production certificate (default: rsa)")
    parser.add_argument("--image", help="gateway image matching production, e.g. nginx:1.28")
    parser.add_argument("--mount", action="append", default=[], metavar="HOST:CONTAINER",
                        help="extra file or directory the config includes")
    parser.add_argument("--add-host", action="append", default=[], metavar="NAME:IP",
                        help="resolve an upstream name, e.g. backend:127.0.0.1")
    args = parser.parse_args()
    source = args.hellos.resolve()
    results = Path(os.environ.get("PQG_RESULTS", HERE / "results"))
    if not source.exists():
        parser.error(f"{source} does not exist")

    if len(args.configs) == 2:
        pairs = [("custom", *(c.resolve() for c in args.configs))]
    elif not args.configs:
        pairs = [(d.name, next(d.glob("old.*")), next(d.glob("new.*")))
                 for d in sorted((HERE / "scenarios").iterdir()) if d.is_dir()]
    else:
        parser.error("give both OLD and NEW, or neither")

    images = {args.image} if args.image else {g["image"] for g in GATEWAYS.values()}
    prepare(results / f"certs-{args.key}", args.key, images | {"nginx:1.29"})
    hellos, details = load_clients(source, results)
    failed = [t for t, old, new in pairs
              if compare(t, old, new, hellos, results, details, args)]
    print(f"\n{len(failed)} of {len(pairs)} changes would weaken or break a client"
          + (": " + ", ".join(failed) if failed else ""))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

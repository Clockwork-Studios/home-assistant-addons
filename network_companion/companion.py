"""Read-only, opt-in network diagnostics and an authenticated HA ingress dashboard."""
import concurrent.futures
import datetime
import html
import http.client
import ipaddress
import json
import os
import re
import math
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LAYERS = ("local", "internet", "tailnet", "service")
KINDS = ("dns", "tcp", "http", "https")
PORTS = {"http": 80, "https": 443}
SUPERVISOR = "172.30.32.2"
MAX_TARGETS = 24

def validate(options):
    interval = options.get("interval", 60)
    timeout = options.get("timeout", 5)
    if type(interval) is not int or not 15 <= interval <= 3600:
        raise ValueError("interval must be 15–3600 seconds")
    if type(timeout) is not int or not 1 <= timeout <= 20:
        raise ValueError("timeout must be 1–20 seconds")
    raw = options.get("targets", [])
    if not isinstance(raw, list) or len(raw) > MAX_TARGETS:
        raise ValueError(f"targets must be a list of at most {MAX_TARGETS} checks")
    targets, names = [], set()
    for row in raw:
        if not isinstance(row, dict):
            raise ValueError("Each target must be a mapping")
        name, layer, kind, host = (row.get(k) for k in ("name", "layer", "kind", "host"))
        if not isinstance(name, str) or not name.strip() or len(name) > 80 or name in names or not name.isprintable():
            raise ValueError("check names must be unique, nonempty and at most 80 characters")
        if layer not in LAYERS or kind not in KINDS:
            raise ValueError(f"invalid layer or kind for {name}")
        if not isinstance(host, str) or len(host) > 253 or "%" in host:
            raise ValueError(f"invalid host for {name}")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.?", host):
                raise ValueError(f"use only a hostname or IP address for {name}")
            if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
                   for label in host.rstrip(".").split(".")):
                raise ValueError(f"invalid DNS hostname for {name}")
        port = row.get("port", PORTS.get(kind))
        if port is None:
            port = PORTS.get(kind)
        if kind != "dns" and (type(port) is not int or not 1 <= port <= 65535):
            raise ValueError(f"valid port required for {name}")
        path = row.get("path") or "/"
        if not isinstance(path, str) or len(path) > 512 or not path.startswith("/") or not path.isascii() or any(
            ord(ch) <= 32 or ord(ch) == 127 or ch in "?#" for ch in path
        ) or path.startswith("//"):
            raise ValueError(f"use a plain HTTP path without query, fragment or credentials for {name}")
        expected = row.get("expected_status")
        if expected is not None and (type(expected) is not int or not 100 <= expected <= 599):
            raise ValueError(f"invalid expected_status for {name}")
        names.add(name)
        targets.append(dict(name=name, layer=layer, kind=kind, host=host,
                            port=port, path=path, expected_status=expected))
    return interval, timeout, targets

def probe(target, timeout, progress=lambda phase: None):
    """Run one check. The parent also enforces a hard deadline, including DNS."""
    start = time.monotonic()
    phase = "dns"
    timings = {}
    sock = None
    def remaining():
        return max(0.001, timeout - (time.monotonic() - start))
    def advance(next_phase):
        nonlocal phase
        phase = next_phase
        progress(phase)
    def result(ok, detail, status=None):
        return dict(ok=ok, phase=phase, detail=detail, status=status,
                    elapsed_ms=round((time.monotonic()-start)*1000), timings=timings)
    try:
        advance("dns")
        addresses = socket.getaddrinfo(target["host"], target["port"] or 0, type=socket.SOCK_STREAM)
        timings["dns_ms"] = round((time.monotonic()-start)*1000)
        if not addresses:
            return result(False, "No address returned")
        if target["kind"] == "dns":
            return result(True, f"{len({a[4][0] for a in addresses})} address(es) resolved")
        advance("connect")
        step = time.monotonic()
        last_error = None
        for family, socktype, proto, _, address in addresses:
            # Bound each attempt so an unavailable IPv6 address cannot consume the whole budget.
            candidate = socket.socket(family, socktype, proto)
            try:
                candidate.settimeout(min(remaining(), max(0.5, timeout / len(addresses))))
                candidate.connect(address)
                sock = candidate
                break
            except OSError as exc:
                candidate.close()
                last_error = exc
                if remaining() <= 0.001:
                    break
        if sock is None:
            raise last_error or OSError("No usable address")
        timings["connect_ms"] = round((time.monotonic()-step)*1000)
        if target["kind"] == "tcp":
            return result(True, "TCP connection established")
        if target["kind"] == "https":
            advance("tls")
            step = time.monotonic()
            sock.settimeout(remaining())
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=target["host"])
            timings["tls_ms"] = round((time.monotonic()-step)*1000)
        advance("http")
        step = time.monotonic()
        host = target["host"]
        if ":" in host:
            host = f"[{host}]"
        if target["port"] != PORTS[target["kind"]]:
            host += f':{target["port"]}'
        sock.settimeout(remaining())
        sock.sendall((f'GET {target["path"]} HTTP/1.1\r\nHost: {host}\r\n'
                      'User-Agent: Network-Companion/0.1\r\nConnection: close\r\n\r\n').encode("ascii"))
        response = http.client.HTTPResponse(sock)
        try:
            response.begin()
            status = response.status
        finally:
            response.close()
        timings["http_ms"] = round((time.monotonic()-step)*1000)
        expected = target["expected_status"]
        ok = status == expected if expected is not None else 200 <= status < 400
        return result(ok, f"HTTP {status}" + ("" if ok else " (unexpected response)"), status)
    except ssl.SSLCertVerificationError:
        return result(False, "TLS certificate verification failed")
    except (socket.timeout, TimeoutError):
        return result(False, "Timed out")
    except socket.gaierror:
        return result(False, "Name resolution failed")
    except ConnectionRefusedError:
        return result(False, "Connection refused")
    except (OSError, http.client.HTTPException, ValueError):
        return result(False, f"{phase.upper()} request failed")
    finally:
        if sock is not None:
            sock.close()

def run_check(target, timeout):
    """Isolate slow libc resolution and TLS/HTTP peers in a bounded child process."""
    start = time.monotonic()
    proc = subprocess.Popen([sys.executable, __file__, "--probe"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        output, _ = proc.communicate(json.dumps([target, timeout]), timeout=timeout + 0.75)
    except subprocess.TimeoutExpired:
        proc.kill()
        output, _ = proc.communicate()
        phases = [line[6:] for line in output.splitlines() if line.startswith("phase:")]
        phase = phases[-1] if phases else "unknown"
        return dict(ok=False, phase=phase, detail="Check exceeded deadline", status=None,
                    elapsed_ms=round((time.monotonic()-start)*1000), timings={})
    try:
        return json.loads(output.splitlines()[-1])
    except (ValueError, IndexError):
        return dict(ok=False, phase="unknown", detail="Check worker failed", status=None,
                    elapsed_ms=round((time.monotonic()-start)*1000), timings={})

def timestamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")

def diagnosis(rows):
    """Only report hypotheses supported by the explicitly configured checks."""
    if not rows:
        return "No checks yet. Add targets in the Configuration tab."
    groups = {layer: [r for r in rows if r["layer"] == layer] for layer in LAYERS}
    failed = [r for r in rows if not r["ok"]]
    if not failed:
        return "All configured checks are passing."
    if groups["local"] and all(not r["ok"] for r in groups["local"]):
        return "All local checks failed. Check the site LAN, gateway or bridge first; local targets themselves may also be down."
    if any(r["phase"] == "dns" for r in failed):
        return "At least one name could not be resolved. Compare a direct-IP local or internet check with DNS."
    if groups["internet"] and all(not r["ok"] for r in groups["internet"]):
        return "All internet checks failed. Inspect the uplink or upstream connectivity before remote services."
    if groups["tailnet"] and all(not r["ok"] for r in groups["tailnet"]):
        return "All tailnet checks failed. Compare internet results and inspect VPN routes, ACLs or remote hosts."
    if any(r["phase"] == "tls" for r in failed):
        return "A TLS check failed. Review certificate validity, trust and hostname."
    if any(r["phase"] == "http" for r in failed):
        return "An HTTP check failed after connection. Inspect the service or reverse proxy."
    return "One or more configured endpoints failed. Compare their layers and the failing stage."

class Monitor:
    def __init__(self, interval, timeout, targets):
        self.interval, self.timeout, self.targets = interval, timeout, targets
        self.lock = threading.Lock()
        self.rows = []
        self.events = deque(maxlen=100)
        self.checked = None
        self.last_cycle = time.monotonic()

    def once(self):
        def check(target):
            return {**target, **run_check(target, self.timeout)}
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            rows = list(pool.map(check, self.targets))
        now = timestamp()
        with self.lock:
            prior = {row["name"]: (row["ok"], row["phase"]) for row in self.rows}
            for row in rows:
                state = row["ok"], row["phase"]
                if prior.get(row["name"]) != state:
                    self.events.appendleft(dict(time=now, name=row["name"], ok=row["ok"], detail=row["detail"]))
                    print(f'{now} {row["name"]}: {row["detail"]}', flush=True)
            self.rows, self.checked = rows, now
            self.last_cycle = time.monotonic()

    def run(self):
        while True:
            start = time.monotonic()
            self.once()
            time.sleep(max(1, self.interval-(time.monotonic()-start)))

    def healthy(self):
        with self.lock:
            max_cycle = math.ceil(len(self.targets) / 4) * (self.timeout + 2)
            return time.monotonic() - self.last_cycle < self.interval + max_cycle + 20

    def snapshot(self):
        with self.lock:
            return dict(checked=self.checked, interval=self.interval, rows=list(self.rows),
                        events=list(self.events), diagnosis=diagnosis(self.rows))

def render(data):
    e = lambda value: html.escape(str(value), quote=True)
    rows = "".join(
        f'<tr><td><b>{e(r["name"])}</b><small>{e(r["host"])}</small></td>'
        f'<td>{e(r["layer"])}</td><td>{e(r["kind"].upper())}</td>'
        f'<td><span class="{"up" if r["ok"] else "down"}">{"✓ Up" if r["ok"] else "✕ Down"}</span></td>'
        f'<td>{e(r["phase"])}</td><td>{e(r["elapsed_ms"])} ms</td><td>{e(r["detail"])}</td></tr>'
        for r in data["rows"]
    ) or '<tr><td colspan="7">No results yet. Add checks in Configuration or wait for the first cycle.</td></tr>'
    events = "".join(f'<li><time>{e(r["time"])}</time> • <b>{e(r["name"])}</b>: {e(r["detail"])}</li>'
                     for r in data["events"]) or "<li>No transitions yet.</li>"
    cards = ""
    for layer in LAYERS:
        group = [r for r in data["rows"] if r["layer"] == layer]
        good = sum(r["ok"] for r in group)
        state = "unconfigured" if not group else "up" if good == len(group) else "down"
        cards += f'<div class="card"><small>{e(layer.title())}</small><strong class="{state}">{good}/{len(group)}</strong><span>passing</span></div>'
    return f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="15"><title>Network Companion</title>
<style>:root{{color-scheme:light dark;font:15px system-ui;--panel:light-dark(#f3f5f7,#252a30);--border:light-dark(#d5dbe1,#464d56);--up:light-dark(#17693a,#86e9aa);--down:light-dark(#a52924,#ffaaa0)}}body{{margin:0 auto;padding:clamp(16px,3vw,36px);max-width:1100px}}h1{{margin:0}}h2{{margin-top:28px}}p,li{{line-height:1.5}}small,time{{font-size:.85rem;opacity:.8}}small{{display:block}}.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px}}.card,aside{{border:1px solid var(--border);border-radius:12px;background:var(--panel);padding:16px}}.card strong{{display:block;font-size:1.7rem;margin:3px 0}}.up{{color:var(--up);font-weight:700}}.down{{color:var(--down);font-weight:700}}aside{{margin:18px 0}}.table{{overflow-x:auto}}table{{border-collapse:collapse;width:100%}}th,td{{padding:11px;text-align:left;border-bottom:1px solid var(--border)}}ul{{padding-left:20px}}.muted{{opacity:.8}}</style>
<header><small>Clockwork Studios • site diagnostics</small><h1>Network Companion</h1><p class="muted">Last cycle: {e(data["checked"] or "pending")} · every {e(data["interval"])} seconds · refreshes automatically</p></header><main>
<div class="cards">{cards}</div><aside><b>Diagnosis</b><p>{e(data["diagnosis"])}</p></aside>
<h2>Configured checks</h2><div class="table"><table><thead><tr><th>Target</th><th>Layer</th><th>Type</th><th>State</th><th>Stage</th><th>Time</th><th>Detail</th></tr></thead><tbody>{rows}</tbody></table></div>
<h2>Recent transitions</h2><ul>{events}</ul><p class="muted">Checks originate inside this add-on. An unreachable target does not establish that the entire network is down. History resets after restart.</p></main></html>'''

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        ip = self.client_address[0]
        if self.path == "/health" and ip == "127.0.0.1":
            healthy = self.server.monitor.healthy()
            self.respond(200 if healthy else 503, "text/plain", "ok" if healthy else "stale")
            return
        if ip != SUPERVISOR:
            self.respond(403, "text/plain", "Forbidden")
            return
        if self.path in ("/", "/index.html"):
            self.respond(200, "text/html; charset=utf-8", render(self.server.monitor.snapshot()))
        elif self.path == "/api/status":
            self.respond(200, "application/json", json.dumps(self.server.monitor.snapshot()))
        else:
            self.respond(404, "text/plain", "Not found")

    def respond(self, status, content_type, content):
        body = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass

def main():
    with open("/data/options.json", encoding="utf-8") as stream:
        settings = validate(json.load(stream))
    # Reads its options as root then drops privileges; no privileged networking or mounts.
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(65534)
        os.setuid(65534)
    monitor = Monitor(*settings)
    server = ThreadingHTTPServer(("0.0.0.0", 8099), Handler)
    server.monitor = monitor
    threading.Thread(target=monitor.run, daemon=True).start()
    print(f"Network Companion started with {len(monitor.targets)} opt-in checks", flush=True)
    server.serve_forever()

if __name__ == "__main__":
    if sys.argv[1:] == ["--probe"]:
        target, timeout = json.load(sys.stdin)
        print(json.dumps(probe(target, timeout, lambda phase: print("phase:" + phase, flush=True))), flush=True)
    else:
        main()

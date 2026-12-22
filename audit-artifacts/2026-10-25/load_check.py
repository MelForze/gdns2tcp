#!/usr/bin/env python3
"""Sustained load against an existing gdns2tcp deployment.

Run on the test VPS. Uses unique fixtures, removes completed downloads,
checks every byte, and never modifies services or host network settings.
Write --work-dir outside the repository or under audit-artifacts/raw/.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import subprocess
import threading
import time
import urllib.request


def exact(conn, count):
    data = bytearray()
    while len(data) < count:
        piece = conn.recv(count-len(data))
        if not piece:
            raise EOFError("short socket read")
        data.extend(piece)
    return bytes(data)


def sha(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


class Direction:
    def __init__(self):
        # Repeated at 64 KiB, far beyond one proxy compression frame. Every
        # frame remains incompressible; the receiver checks the entire stream.
        self.fixture = os.urandom(65536)
        self.sent = self.received = 0
        self.tx = hashlib.sha256()
        self.rx = hashlib.sha256()
        self.cv = threading.Condition()
        self.error = None

    def fail(self, exc):
        with self.cv:
            self.error = str(exc)
            self.cv.notify_all()

    def send(self, conn, deadline):
        try:
            while time.monotonic() < deadline:
                with self.cv:
                    while self.sent-self.received >= 65536 and not self.error:
                        if time.monotonic() >= deadline:
                            break
                        self.cv.wait(.1)
                    if self.error or time.monotonic() >= deadline:
                        break
                    start = self.sent % len(self.fixture)
                    data = (self.fixture+self.fixture)[start:start+16384]
                conn.sendall(data)
                self.tx.update(data)
                with self.cv:
                    self.sent += len(data)
            conn.shutdown(socket.SHUT_WR)
        except Exception as exc:
            self.fail(exc)

    def receive(self, conn):
        try:
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                start = self.received % len(self.fixture)
                if data != (self.fixture+self.fixture)[start:start+len(data)]:
                    raise AssertionError("stream byte mismatch")
                self.rx.update(data)
                with self.cv:
                    self.received += len(data)
                    self.cv.notify_all()
        except Exception as exc:
            self.fail(exc)

    def result(self, allow_empty=False):
        return {"sent": self.sent, "received": self.received,
                "sha256": self.rx.hexdigest(), "error": self.error,
                "ok": not self.error and self.sent == self.received
                and self.tx.digest() == self.rx.digest() and (self.sent > 0 or allow_empty)}


class Load:
    def __init__(self, args):
        self.a = args
        self.root = Path(args.work_dir).resolve()
        self.root.mkdir(parents=True, exist_ok=False)
        self.secret = Path(args.secret_file).read_text().strip()
        self.source = Path(args.data_dir)/("load-"+secrets.token_hex(6)+".bin")
        self.client = Path(args.bin_dir)/"gdclient"
        self.lock = threading.Lock()
        self.children = set()
        self.samples = []
        self.results = []
        self.stop = threading.Event()
        self.label = "setup"
        self.cpu_prev = {}
        self.serial = 0
        self.pids = {name: int(subprocess.check_output(
            ["systemctl", "show", unit, "-p", "MainPID", "--value"]))
            for name, unit in [("server", "gdns2tcp"), ("agent", "gdns2tcp-agent")]}
        self.trace = open(self.root/"events.jsonl", "a", buffering=1)

    def event(self, row):
        with self.lock:
            self.trace.write(json.dumps(row)+"\n")
        print(json.dumps(row), flush=True)

    def metrics(self):
        with urllib.request.urlopen(self.a.metrics, timeout=10) as r:
            text = r.read().decode()
        return {name: float(value) for name, value in re.findall(
            r"^(gdns2tcp_[a-z_]+) ([0-9.]+)$", text, re.M)}

    def process(self, pid):
        base = Path("/proc")/str(pid)
        status = (base/"status").read_text()
        stat = (base/"stat").read_text().rsplit(")", 1)[1].split()
        ticks = int(stat[11])+int(stat[12])
        now = time.monotonic()
        prev = self.cpu_prev.get(pid)
        cpu = 0 if prev is None else (ticks-prev[0])/os.sysconf("SC_CLK_TCK")/(now-prev[1])*100
        self.cpu_prev[pid] = ticks, now
        return {"rss_kib": int(re.search(r"VmRSS:\s+(\d+)", status)[1]),
                "fds": len(list((base/"fd").iterdir())), "cpu_percent": round(cpu, 1)}

    def monitor(self):
        started = time.monotonic()
        while not self.stop.is_set():
            try:
                row = {"seconds": round(time.monotonic()-started, 2), "phase": self.label,
                       **{name: self.process(pid) for name, pid in self.pids.items()}}
                with self.lock:
                    children = list(self.children)
                row["download_clients_rss_kib"] = 0
                for proc in children:
                    try:
                        row["download_clients_rss_kib"] += self.process(proc.pid)["rss_kib"]
                    except (OSError, ProcessLookupError, TypeError):
                        pass
                with urllib.request.urlopen(self.a.pprof+"/goroutine?debug=1", timeout=10) as r:
                    row["server_goroutines"] = int(r.readline().decode().strip().rsplit(" ", 1)[1])
                mem = Path("/proc/meminfo").read_text()
                row["mem_available_kib"] = int(re.search(r"MemAvailable:\s+(\d+)", mem)[1])
                row["metrics"] = self.metrics()
                self.samples.append(row)
                with self.lock:
                    self.trace.write(json.dumps({"sample": row})+"\n")
                if row["mem_available_kib"] < 512*1024:
                    self.stop.set()
                    self.event({"fatal": "available RAM fell below 512 MiB"})
            except Exception as exc:
                self.event({"monitor_error": str(exc)})
            self.stop.wait(5)

    def download(self, tcp):
        with self.lock:
            self.serial += 1
            number = self.serial
        output = self.root/("download-%06d.bin" % number)
        started = time.monotonic()
        cmd = [str(self.client), "-d", self.a.domain, "-p", self.secret,
               "-ds", self.a.server, "-retries", "5", "-no-resume", "-parallelism", "64",
               "-download", self.source.name, "-out", str(output), *(["-tcp"] if tcp else [])]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        with self.lock:
            self.children.add(proc)
        try:
            try:
                _, err = proc.communicate(timeout=getattr(self.a, "download_timeout", 240))
            except subprocess.TimeoutExpired:
                proc.kill(); proc.communicate()
                raise RuntimeError("download exceeded its configured deadline") from None
            if proc.returncode:
                raise RuntimeError(err.decode(errors="replace")[-1800:])
            if output.stat().st_size != self.source.stat().st_size or sha(output) != self.digest:
                raise AssertionError("download size/SHA256 mismatch")
            return {"seconds": round(time.monotonic()-started, 3), "bytes": self.source.stat().st_size, "ok": True}
        except Exception as exc:
            return {"seconds": round(time.monotonic()-started, 3), "ok": False, "error": str(exc)}
        finally:
            with self.lock:
                self.children.discard(proc)
            output.unlink(missing_ok=True)

    def downloads(self, workers, seconds, tcp=True):
        deadline = time.monotonic()+seconds
        started = time.monotonic()
        rows = []
        def worker():
            local = []
            while time.monotonic() < deadline and not self.stop.is_set():
                row = self.download(tcp)
                local.append(row)
                if not row["ok"]:
                    break
            return local
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(worker) for _ in range(workers)]
            for future in futures:
                rows.extend(future.result())
        elapsed = time.monotonic()-started
        good = [row for row in rows if row["ok"]]
        return {"workers": workers, "requested_seconds": seconds, "seconds": round(elapsed, 3),
                "transfers": len(rows), "successful": len(good), "bytes": sum(r["bytes"] for r in good),
                "mbps": round(sum(r["bytes"] for r in good)*8/elapsed/1e6, 3),
                "errors": [row for row in rows if not row["ok"]], "transfers_detail": rows}

    def operator(self, port):
        conn = socket.create_connection((self.a.server, self.a.socks_port), timeout=30)
        conn.settimeout(90)
        conn.sendall(b"\x05\x01\x00")
        if exact(conn, 2) != b"\x05\x00":
            raise RuntimeError("load harness expects the deployment's no-auth SOCKS method")
        conn.sendall(b"\x05\x01\x00\x01"+socket.inet_aton("127.0.0.1")+struct.pack("!H", port))
        answer = exact(conn, 10)
        if answer[1] != 0:
            conn.close(); raise RuntimeError("SOCKS CONNECT rejected: %d" % answer[1])
        return conn

    def socks(self, count, seconds, direction="duplex"):
        sockets = []
        target = {}
        accepted = threading.Event()
        failures = []
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0)); listener.listen(count)
            listener.settimeout(30)
            def accept():
                try:
                    for _ in range(count):
                        conn, _ = listener.accept()
                        conn.settimeout(90)
                        index = struct.unpack("!I", exact(conn, 4))[0]
                        target[index] = conn
                except Exception as exc:
                    failures.append(str(exc))
                finally:
                    accepted.set()
            accept_thread = threading.Thread(target=accept, daemon=True); accept_thread.start()
            try:
                for index in range(count):
                    conn = self.operator(listener.getsockname()[1]); sockets.append(conn)
                    conn.sendall(struct.pack("!I", index))
                if not accepted.wait(40) or failures or len(target) != count:
                    raise RuntimeError("SOCKS target setup failed: "+str(failures))
                started = time.monotonic(); deadline = started+seconds
                directions = []
                threads = []
                for index, op in enumerate(sockets):
                    peer = target[index]
                    outbound, inbound = Direction(), Direction()
                    directions.append((outbound, inbound))
                    for fn, conn, enabled in [(outbound.send, op, direction != "download"),
                                              (outbound.receive, peer, True),
                                              (inbound.send, peer, direction != "upload"),
                                              (inbound.receive, op, True)]:
                        if not enabled:
                            conn.shutdown(socket.SHUT_WR)
                            continue
                        params = (conn, deadline) if fn.__name__ == "send" else (conn,)
                        thread = threading.Thread(target=fn, args=params, daemon=True)
                        thread.start(); threads.append(thread)
                join_deadline = deadline+120
                for thread in threads:
                    thread.join(max(0, join_deadline-time.monotonic()))
                stuck = sum(t.is_alive() for t in threads)
                elapsed = time.monotonic()-started
                flows = [{"operator_to_target": out.result(direction == "download"),
                          "target_to_operator": inc.result(direction == "upload")}
                         for out, inc in directions]
                out_bytes = sum(flow["operator_to_target"]["received"] for flow in flows)
                in_bytes = sum(flow["target_to_operator"]["received"] for flow in flows)
                return {"connections": count, "direction": direction, "requested_seconds": seconds, "seconds": round(elapsed, 3),
                        "stuck_threads": stuck, "operator_to_target_bytes": out_bytes,
                        "target_to_operator_bytes": in_bytes,
                        "mbps": round((out_bytes+in_bytes)*8/elapsed/1e6, 3), "flows": flows,
                        "ok": not stuck and all(x["operator_to_target"]["ok"] and x["target_to_operator"]["ok"] for x in flows)}
            finally:
                for conn in sockets+list(target.values()):
                    try: conn.close()
                    except OSError: pass

    def phase(self, label, fn):
        self.label = label
        before = self.metrics()
        started = time.monotonic()
        result = fn()
        after = self.metrics()
        row = {"phase": label, "seconds": round(time.monotonic()-started, 3), "result": result,
               "metric_delta": {name: value-before.get(name, 0) for name, value in after.items()}}
        self.results.append(row); self.event(row)
        (self.root/"results.json").write_text(json.dumps(self.results, indent=2)+"\n")

    def run(self):
        with open(self.source, "xb") as f:
            for _ in range(self.a.file_mib):
                f.write(os.urandom(1<<20))
        self.digest = sha(self.source)
        monitor = threading.Thread(target=self.monitor, daemon=True); monitor.start()
        try:
            self.phase("cold-udp", lambda: self.download(False))
            self.phase("warm-udp", lambda: self.download(False))
            self.phase("warm-tcp", lambda: self.download(True))
            self.phase("downloads-only", lambda: self.downloads(self.a.download_workers, self.a.download_seconds))
            self.phase("socks-upload", lambda: self.socks(self.a.socks_connections, self.a.one_way_seconds, "upload"))
            self.phase("socks-download", lambda: self.socks(self.a.socks_connections, self.a.one_way_seconds, "download"))
            self.phase("socks-only", lambda: self.socks(self.a.socks_connections, self.a.socks_seconds))
            def mixed():
                with ThreadPoolExecutor(max_workers=2) as pool:
                    downloads = pool.submit(self.downloads, self.a.mixed_download_workers, self.a.mixed_seconds)
                    socks = pool.submit(self.socks, self.a.socks_connections, self.a.mixed_seconds)
                    return {"downloads": downloads.result(), "socks": socks.result()}
            self.phase("mixed", mixed)
            self.label = "cooldown"
            self.stop.wait(20)
        finally:
            self.stop.set(); monitor.join(30)
            with self.lock:
                children = list(self.children)
            for proc in children:
                if proc.poll() is None: proc.kill(); proc.wait()
            self.source.unlink(missing_ok=True)
            self.trace.close()
            (self.root/"samples.json").write_text(json.dumps(self.samples, indent=2)+"\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--server", required=True)
    p.add_argument("--domain", required=True)
    p.add_argument("--bin-dir", default="/opt/gdns2tcp")
    p.add_argument("--data-dir", default="/opt/gdns2tcp/data")
    p.add_argument("--secret-file", default="/opt/gdns2tcp/secret")
    p.add_argument("--work-dir", required=True)
    p.add_argument("--socks-port", type=int, default=9050)
    p.add_argument("--metrics", default="http://127.0.0.1:9153/metrics")
    p.add_argument("--pprof", default="http://127.0.0.1:6060/debug/pprof")
    p.add_argument("--file-mib", type=int, default=64)
    p.add_argument("--download-workers", type=int, default=16)
    p.add_argument("--download-seconds", type=int, default=120)
    p.add_argument("--download-timeout", type=int, default=240)
    p.add_argument("--socks-connections", type=int, default=8)
    p.add_argument("--socks-seconds", type=int, default=180)
    p.add_argument("--one-way-seconds", type=int, default=60)
    p.add_argument("--mixed-download-workers", type=int, default=8)
    p.add_argument("--mixed-seconds", type=int, default=180)
    load = Load(p.parse_args())
    load.run()
    def failed(value):
        if isinstance(value, dict):
            return value.get("ok") is False or bool(value.get("errors")) or any(failed(x) for x in value.values())
        if isinstance(value, list):
            return any(failed(x) for x in value)
        return False
    raise SystemExit(int(failed(load.results)))

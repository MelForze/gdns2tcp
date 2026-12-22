#!/usr/bin/env python3
"""Verify exact decimal-MB files and concurrent downloads on an existing VPS.

One MB = 1,000,000 bytes. Uses the unchanged deployed binaries and services.
Outputs belong outside the repository or under audit-artifacts/raw/.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import statistics
import threading
import time

from load_check import Load, sha


class LargeDownloads(Load):
    def wave(self, workers, tcp):
        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(self.download, tcp) for _ in range(workers)]
            rows = [future.result() for future in futures]
        elapsed = time.monotonic()-started
        good = [row for row in rows if row["ok"]]
        durations = [row["seconds"] for row in good]
        return {"workers": workers, "transport": "TCP" if tcp else "UDP",
                "seconds": round(elapsed, 3), "successful": len(good),
                "transfers": len(rows), "bytes": sum(row["bytes"] for row in good),
                "MB_per_second": round(sum(row["bytes"] for row in good)/elapsed/1e6, 4),
                "median_seconds": statistics.median(durations) if durations else None,
                "maximum_seconds": max(durations) if durations else None,
                "errors": [row for row in rows if not row["ok"]], "details": rows}

    def run(self):
        monitor = threading.Thread(target=self.monitor, daemon=True)
        monitor.start()
        try:
            for size_mb in self.a.sizes_mb:
                size = size_mb*1_000_000
                remaining = size
                with open(self.source, "xb") as output:
                    while remaining:
                        chunk = os.urandom(min(1_000_000, remaining))
                        output.write(chunk)
                        remaining -= len(chunk)
                self.digest = sha(self.source)
                self.event({"fixture_MB": size_mb, "bytes": size, "sha256": self.digest})
                self.phase(str(size_mb)+"MB-cold-UDP", lambda: self.wave(1, False))
                self.phase(str(size_mb)+"MB-warm-TCP", lambda: self.wave(1, True))
                for workers in ([8, 16] if size_mb == 100 else [4, 8]):
                    self.phase(str(size_mb)+"MB-TCP-"+str(workers), lambda n=workers: self.wave(n, True))
                self.phase(str(size_mb)+"MB-UDP-4", lambda: self.wave(4, False))
                self.source.unlink(missing_ok=True)
                self.source = self.source.with_name("large-"+os.urandom(6).hex()+".bin")
            self.label = "cooldown"
            self.stop.wait(20)
        finally:
            self.stop.set()
            monitor.join(30)
            with self.lock:
                children = list(self.children)
            for proc in children:
                if proc.poll() is None:
                    proc.kill(); proc.wait()
            self.source.unlink(missing_ok=True)
            self.trace.close()
            (self.root/"samples.json").write_text(json.dumps(self.samples, indent=2)+"\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--domain", required=True)
    parser.add_argument("--bin-dir", default="/opt/gdns2tcp")
    parser.add_argument("--data-dir", default="/opt/gdns2tcp/data")
    parser.add_argument("--secret-file", default="/opt/gdns2tcp/secret")
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--metrics", default="http://127.0.0.1:9153/metrics")
    parser.add_argument("--pprof", default="http://127.0.0.1:6060/debug/pprof")
    parser.add_argument("--sizes-mb", type=int, nargs="+", default=[100, 200])
    parser.add_argument("--download-timeout", type=int, default=600)
    args = parser.parse_args()
    if any(n <= 0 or n > 250 for n in args.sizes_mb):
        parser.error("file sizes must be between 1 and 250 decimal MB")
    run = LargeDownloads(args)
    run.run()
    raise SystemExit(int(any(row["result"]["errors"] for row in run.results)))

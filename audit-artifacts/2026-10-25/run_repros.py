#!/usr/bin/env python3
"""Run audit reproductions without changing production or ordinary test files.

Exit 1 means at least one reproduction failed its correctness assertion.
The fallback-lock check executes that implementation on Linux via a Go
overlay; it does not emulate Windows filesystem semantics.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def main():
    here = Path(__file__).resolve().parent
    root = here.parents[1]
    go = shutil.which("go")
    if go is None:
        candidate = Path.home() / ".local/go/bin/go"
        if not candidate.is_file():
            raise SystemExit("Go is required; add its bin directory to PATH")
        go = str(candidate)
    env = dict(os.environ)
    env["PATH"] = str(Path(go).parent) + os.pathsep + env.get("PATH", "")
    failed = False
    with tempfile.TemporaryDirectory(prefix="gdns2tcp-audit-") as tmp:
        temp = Path(tmp)
        overlay = temp / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(root / "internal/dnsserver/audit_regression_test.go"):
                str(here / "server_test.go.txt"),
            str(root / "tests/e2e/target_half_close_test.go"):
                str(here / "e2e_test.go.txt"),
        }}))
        commands = [[go, "test", "-overlay", str(overlay),
                     "./internal/dnsserver", "./tests/e2e", "-run", "^TestAudit|^TestMetricsScrape",
                     "-count=1", "-timeout", "30s"]]
        # Compile the portable implementation in place of the Unix flock
        # implementation. Only remove its build constraint; preserve logic.
        fallback = temp / "fallback.go"
        original = (root / "cmd/gdns2tcp-client/resume_lock_fallback.go").read_text()
        fallback.write_text(original.split("\n", 1)[1])
        lock_overlay = temp / "fallback-overlay.json"
        lock_overlay.write_text(json.dumps({"Replace": {
            str(root / "cmd/gdns2tcp-client/resume_lock_unix.go"): str(fallback),
            str(root / "cmd/gdns2tcp-client/audit_fallback_test.go"):
                str(here / "fallback_test.go.txt"),
        }}))
        if sys.platform in ("linux", "darwin"):
            commands.append([go, "test", "-overlay", str(lock_overlay),
                             "./cmd/gdns2tcp-client", "-run", "^TestAuditFallback",
                             "-count=1", "-timeout", "35s"])
        else:
            commands.append([go, "test", "./cmd/gdns2tcp-client", "-run",
                             "^TestAuditFallback", "-count=1", "-timeout", "35s"])
        for command in commands:
            print("Running:", " ".join(command), flush=True)
            result = subprocess.run(command, cwd=root, env=env, check=False)
            failed |= result.returncode != 0
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())

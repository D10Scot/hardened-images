#!/usr/bin/env python3
"""smoke: run a loaded image under the hardening contract from hardening.yaml (STANDARD 9.3).

The docker run line is built from hardening.yaml only. Passing requires the readiness probe, a
still-running container, and `docker inspect` confirming the flags actually applied.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import yaml


def run_line(h: dict, image: str, name: str) -> list[str]:
    user = h["user"]
    cmd = ["docker", "run", "-d", "--name", name]
    if h.get("read_only", True):
        cmd.append("--read-only")
    n = 0
    for w in h.get("writable") or []:
        if w["type"] == "tmpfs":
            cmd += ["--tmpfs", f"{w['path']}:{w.get('options', 'size=64m')}"]
        elif w["type"] == "volume":
            n += 1
            cmd += ["-v", f"{name}-vol{n}:{w['path']}"]
        else:
            raise SystemExit(f"unknown writable type {w['type']!r}")
    cmd += ["--cap-drop", "ALL"]
    for c in h.get("cap_add") or []:
        cmd += ["--cap-add", c["cap"]]
    cmd += ["--security-opt", "no-new-privileges=true", "--user", user, "--pids-limit", "512", "--memory", "1g"]
    for k, v in ((h.get("smoke") or {}).get("env") or {}).items():
        cmd += ["-e", f"{k}={v}"]
    for p in h.get("ports") or []:
        cmd += ["-p", f"127.0.0.1:{p}:{p}"]
    cmd.append(image)
    return cmd


def probe(ready: dict, timeout: int, name: str) -> str | None:
    deadline = time.time() + timeout
    last = "no attempt"
    while time.time() < deadline:
        st = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", name], capture_output=True, text=True).stdout.strip()
        if st != "true":
            return "container not running (exited before the readiness probe succeeded)"
        try:
            if "http" in ready:
                with urllib.request.urlopen(ready["http"], timeout=3) as r:
                    if r.status == ready.get("expect_status", 200):
                        return None
                    last = f"status {r.status}"
            elif "tcp" in ready:
                import socket
                host, port = ready["tcp"].rsplit(":", 1)
                socket.create_connection((host, int(port)), timeout=3).close()
                return None
            elif "log" in ready:
                if ready["log"] in subprocess.run(["docker", "logs", name], capture_output=True, text=True).stdout:
                    return None
                last = "log line not seen"
        except urllib.error.HTTPError as e:
            last = f"status {e.code}"
            if e.code == ready.get("expect_status", 200):
                return None
        except Exception as e:  # noqa: BLE001
            last = str(e)
        time.sleep(1)
    return f"readiness probe timed out after {timeout}s (last: {last})"


def inspect_assert(h: dict, name: str) -> list[str]:
    info = json.loads(subprocess.run(["docker", "inspect", name], capture_output=True, text=True, check=True).stdout)[0]
    errs = assert_info(h, info)
    errs += proc_uid_errors(info)
    return errs


def proc_uid_errors(info: dict) -> list[str]:
    """Best effort on a Linux host: the running process's real/effective UID from /proc must not be 0."""
    pid = (info.get("State") or {}).get("Pid")
    try:
        status = Path(f"/proc/{pid}/status").read_text()
    except (OSError, TypeError):
        print("smoke: note: /proc/<pid>/status not readable here; UID asserted from docker inspect only")
        return []
    m = re.search(r"^Uid:\s+(\d+)\s+(\d+)", status, re.M)
    if not m:
        return ["could not parse Uid from /proc status"]
    if 0 in (int(m.group(1)), int(m.group(2))):
        return [f"container process runs as UID {m.group(1)}/{m.group(2)} (root)"]
    return []


def assert_info(h: dict, info: dict) -> list[str]:
    hc, cfg = info["HostConfig"], info["Config"]
    errs = []
    user = str(cfg.get("User") or "")
    if user != str(h["user"]):
        errs.append(f"effective User {cfg.get('User')!r} != declared {h['user']!r}")
    if not re.fullmatch(r"\d+(:\d+)?", user) or int(user.split(":")[0]) == 0:
        errs.append(f"effective User {user!r} is root or not numeric (UID must be non-zero)")
    if bool(hc.get("ReadonlyRootfs")) != bool(h.get("read_only", True)):
        errs.append(f"ReadonlyRootfs={hc.get('ReadonlyRootfs')} but hardening.yaml read_only={h.get('read_only', True)}")
    if sorted(hc.get("CapDrop") or []) != ["ALL"]:
        errs.append(f"CapDrop={hc.get('CapDrop')} != ['ALL']")
    want_add = sorted(c["cap"] for c in h.get("cap_add") or [])
    got_add = sorted(c.replace("CAP_", "") for c in hc.get("CapAdd") or [])
    if got_add != want_add:
        errs.append(f"CapAdd={got_add} != declared {want_add}")
    if "no-new-privileges=true" not in (hc.get("SecurityOpt") or []) and "no-new-privileges" not in (hc.get("SecurityOpt") or []):
        errs.append(f"SecurityOpt={hc.get('SecurityOpt')} lacks no-new-privileges")
    return errs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hardening", required=True)
    ap.add_argument("--image", required=True)
    ap.add_argument("--smoke-script")
    ap.add_argument("--name", default="smoke")
    ap.add_argument("--print-only", action="store_true")
    a = ap.parse_args()
    h = yaml.safe_load(Path(a.hardening).read_text())
    cmd = run_line(h, a.image, a.name)
    print("smoke run line:\n  " + " \\\n  ".join(cmd))
    if a.print_only:
        return 0
    subprocess.run(["docker", "rm", "-f", a.name], capture_output=True)
    subprocess.run(cmd, check=True)
    rc = 0
    try:
        timeout = int((h.get("smoke") or {}).get("timeout_seconds", 60))
        err = probe((h.get("smoke") or {}).get("ready") or {}, timeout, a.name)
        if err:
            print(f"::error::smoke: {err}")
            print(subprocess.run(["docker", "logs", "--tail", "50", a.name], capture_output=True, text=True).stdout)
            return 1
        running = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", a.name], capture_output=True, text=True).stdout.strip()
        if running != "true":
            print("::error::smoke: container not running after probe")
            return 1
        errs = inspect_assert(h, a.name)
        for e in errs:
            print(f"::error::smoke: docker inspect: {e}")
        if errs:
            return 1
        if a.smoke_script and Path(a.smoke_script).exists():
            env = {"PATH": os.environ["PATH"], "IMAGE": a.image, "CONTAINER": a.name, "PORTS": ",".join(str(p) for p in h.get("ports") or [])}
            r = subprocess.run(["bash", a.smoke_script], env=env)
            if r.returncode != 0:
                print(f"::error::smoke: tests/smoke.sh exited {r.returncode}")
                return 1
        print("smoke: PASS (readiness, still running, flags confirmed by docker inspect)")
        return rc
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", a.name], capture_output=True)


if __name__ == "__main__":
    sys.exit(main())

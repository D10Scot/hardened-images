"""Ignore-file rules (STANDARD 7.1), shared by the scan job and checker C09."""
from __future__ import annotations

import datetime as dt
from pathlib import Path

import yaml


def _date(v):
    if isinstance(v, dt.datetime):
        return v.date()
    if isinstance(v, dt.date):
        return v
    try:
        return dt.date.fromisoformat(str(v))
    except ValueError:
        return None


def check(trivy: Path, grype: Path, today: dt.date) -> list[tuple[str, str, int, str]]:
    """Return findings as (file, rule, 0, message). Rules: missing-file, schema, expired, mismatch."""
    out: list[tuple[str, str, int, str]] = []
    tdata = gdata = None
    for path, label in ((trivy, "trivy"), (grype, "grype")):
        if not path.exists():
            out.append((path.name, "missing-file", 0, f"{path.name} is required (empty form: vulnerabilities: [] / ignore: [])"))
            continue
        try:
            d = yaml.safe_load(path.read_text())
        except yaml.YAMLError as e:
            out.append((path.name, "schema", 0, f"invalid YAML: {e}"))
            continue
        if label == "trivy":
            tdata = d
        else:
            gdata = d
    tids: set[str] = set()
    if tdata is not None:
        if isinstance(tdata, dict) and set(tdata) - {"vulnerabilities"}:
            out.append((trivy.name, "schema", 0, f"unknown top-level key(s) {sorted(map(str, set(tdata) - {'vulnerabilities'}))}: only `vulnerabilities:` is allowed (other Trivy ignore sections would suppress findings the expiry and consistency rules do not see)"))
        entries = (tdata or {}).get("vulnerabilities") if isinstance(tdata, dict) else None
        if entries is None:
            out.append((trivy.name, "schema", 0, "top-level `vulnerabilities:` list is required"))
            entries = []
        for e in entries:
            cid = str(e.get("id", "?"))
            tids.add(cid)
            if not e.get("statement"):
                out.append((trivy.name, "schema", 0, f"{cid}: missing `statement` (reason)"))
            exp = _date(e.get("expired_at"))
            if exp is None:
                out.append((trivy.name, "schema", 0, f"{cid}: missing or invalid `expired_at`"))
            elif exp < today:
                out.append((trivy.name, "expired", 0, f"{cid}: exception expired on {exp} (today {today}); Trivy would silently stop honouring it"))
    gids: set[str] = set()
    if gdata is not None:
        if isinstance(gdata, dict) and set(gdata) - {"ignore"}:
            out.append((grype.name, "schema", 0, f"unknown top-level key(s) {sorted(map(str, set(gdata) - {'ignore'}))}: only `ignore:` is allowed (other Grype config keys, for example `fail-on-severity` or `only-fixed`, would change the gate itself)"))
        rules = (gdata or {}).get("ignore") if isinstance(gdata, dict) else None
        if rules is None:
            out.append((grype.name, "schema", 0, "top-level `ignore:` list is required"))
            rules = []
        for r in rules:
            gid = str(r.get("vulnerability", "?"))
            gids.add(gid)
            if not r.get("reason"):
                out.append((grype.name, "schema", 0, f"{gid}: missing `reason`"))
    if tdata is not None and gdata is not None and tids != gids:
        out.append((grype.name, "mismatch", 0, f"Grype ids and Trivy ids differ: only in Trivy {sorted(tids - gids)}, only in Grype {sorted(gids - tids)}"))
    return out

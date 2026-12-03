#!/usr/bin/env python3
"""verify-bases: the DHI attestation gate (STANDARD 6.3) plus declared non-DHI build bases (6.1).

Reads DHI_USERNAME / DHI_TOKEN from the environment (never printed). Needs `cosign` on PATH and a
docker config logged in to dhi.io (cosign reads it for the referrer manifests).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "checker"))
import yaml  # noqa: E402

REG = "https://dhi.io"
ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
PRED_PROV = "https://slsa.dev/provenance/v1"
PRED_VSA = "https://slsa.dev/verification_summary/v1"
REF_RE = re.compile(r"^dhi\.io/([a-z0-9][a-z0-9._/-]*):[A-Za-z0-9._-]+@(sha256:[0-9a-f]{64})$")
summary: list[str] = []


class Gate(Exception):
    pass


def _origin(u: str) -> tuple[str, str]:
    p = urllib.parse.urlsplit(u)
    return (p.scheme, p.netloc.lower())


class _DropAuthOffOrigin(urllib.request.HTTPRedirectHandler):
    """urllib forwards Authorization on every redirect. Registries redirect blob GETs to a signed CDN URL; the
    registry token must not go there (it leaks, and a signed URL plus a second credential can be refused with 400).
    curl and Go's net/http drop it on a change of origin; so does this."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and _origin(newurl) != _origin(req.full_url):
            new.remove_header("Authorization")
        return new


_OPENER = urllib.request.build_opener(_DropAuthOffOrigin)


def http(url: str, token: str | None = None, basic: str | None = None, accept: str | None = None) -> bytes:
    req = urllib.request.Request(url)
    if accept:
        req.add_header("Accept", accept)
    if basic:
        req.add_header("Authorization", "Basic " + basic)
    elif token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with _OPENER.open(req, timeout=60) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        # name the host that answered: after a redirect it is the CDN, not the registry (query stripped: it may be signed)
        answered = urllib.parse.urlsplit(e.url or url).netloc
        raise Gate(f"HTTP {e.code} for {url.split('?')[0]} (answered by {answered}, code {_error_code(e)})") from None


def _error_code(e: urllib.error.HTTPError) -> str:
    """Only the server's symbolic error code (registry JSON errors[0].code or storage XML <Code>), never the body:
    some back ends echo the rejected header, i.e. the token."""
    try:
        body = e.read(4096).decode("utf-8", "replace")
    except Exception:
        return "?"
    code = None
    try:
        code = ((json.loads(body).get("errors") or [{}])[0]).get("code")
    except Exception:
        m = re.search(r"<Code>([^<]{1,64})</Code>", body)
        code = m.group(1) if m else None
    return code if isinstance(code, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", code) else "?"


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def cosign_verify(image: str, key: str, allow_missing_tlog: bool) -> str:
    """Return "tlog" or "key-only". Key-only is accepted only when the single failure is a missing Rekor entry."""
    v = subprocess.run(["cosign", "verify", image, "--key", key], capture_output=True, text=True)
    if v.returncode == 0:
        return "tlog"
    if allow_missing_tlog and "not found in transparency log" in v.stderr:
        v2 = subprocess.run(["cosign", "verify", image, "--key", key, "--insecure-ignore-tlog"], capture_output=True, text=True)
        if v2.returncode == 0:
            return "key-only"
    tail = (v.stderr.strip().splitlines() or ["?"])[0]
    raise Gate(f"cosign verify of {image} failed: {tail}")


def fetch_manifest(repo: str, digest: str, tok: str, what: str) -> dict:
    """Fetch a manifest by digest and require its bytes to hash to that digest (a registry is not trusted to honour it)."""
    raw = http(f"{REG}/v2/{repo}/manifests/{digest}", tok, accept=ACCEPT)
    if "sha256:" + sha256_hex(raw) != digest:
        raise Gate(f"{what} {digest}: served bytes hash to sha256:{sha256_hex(raw)}, not the requested digest")
    return json.loads(raw)


def fetch_diff_ids(repo: str, platform_digest: str, tok: str, what: str) -> list[str]:
    """rootfs.diff_ids of a platform manifest. Manifest and config blob bytes are each hash-checked against the digest asked for."""
    mf = fetch_manifest(repo, platform_digest, tok, f"{what} platform manifest")
    cfg = mf.get("config") or {}
    cdig = cfg.get("digest", "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", cdig):
        raise Gate(f"{what}: platform manifest {platform_digest} has no usable config digest")
    blob = http(f"{REG}/v2/{repo}/blobs/{cdig}", tok)
    if "sha256:" + sha256_hex(blob) != cdig:
        raise Gate(f"{what}: config blob digest mismatch: served bytes hash to sha256:{sha256_hex(blob)}, not {cdig}")
    ids = ((json.loads(blob).get("rootfs") or {}).get("diff_ids"))
    if not isinstance(ids, list) or not ids or not all(isinstance(x, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", x) for x in ids):
        raise Gate(f"{what}: config {cdig} has no usable rootfs.diff_ids")
    return ids


def gate_dhi(ref: str, platforms: list[str], key: str, builder_prefix: str, level: str, basic: str, allow_missing_tlog: bool, diff_ids: dict[str, list[str]] | None = None) -> None:
    m = REF_RE.match(ref)
    if not m:
        raise Gate(f"not a pinned dhi.io ref: {ref}")
    repo, index_digest = m.group(1), m.group(2)
    tok = json.loads(http(f"{REG}/token?service=registry.docker.io&scope=repository:{repo}:pull", basic=basic))["token"]
    idx = fetch_manifest(repo, index_digest, tok, "index")
    if "manifests" not in idx:
        raise Gate(f"{ref}: pinned digest is a single manifest, not an index; pin the index digest")
    for plat in platforms:
        os_, arch = plat.split("/")
        cands = [x for x in idx["manifests"] if x.get("platform", {}).get("os") == os_ and x.get("platform", {}).get("architecture") == arch]
        if len(cands) != 1:
            raise Gate(f"{ref}: expected one {plat} manifest, found {len(cands)}")
        p = cands[0]["digest"]
        if diff_ids is not None:
            diff_ids[plat] = fetch_diff_ids(repo, p, tok, f"{ref} {plat}")
        refs = json.loads(http(f"{REG}/v2/{repo}/referrers/{p}", tok, accept=ACCEPT)).get("manifests", [])
        found: dict[str, str] = {}
        for r in refs:
            if r.get("artifactType") != "application/vnd.in-toto+json":
                continue
            pt = (r.get("annotations") or {}).get("in-toto.io/predicate-type")
            if pt in (PRED_PROV, PRED_VSA):
                found.setdefault(pt, r["digest"])
        for pt, label in ((PRED_PROV, "SLSA provenance"), (PRED_VSA, "verification summary (VSA)")):
            if pt not in found:
                raise Gate(f"{ref} {plat}: no {label} referrer on platform manifest {p}")
        stmts = {}
        tl: dict[str, str] = {}
        for pt, a in found.items():
            tl[pt] = cosign_verify(f"dhi.io/{repo}@{a}", key, allow_missing_tlog)
            mf = fetch_manifest(repo, a, tok, "attestation manifest")
            if (mf.get("subject") or {}).get("digest") != p:
                raise Gate(f"{ref} {plat}: attestation {a} subject {mf.get('subject')} != platform manifest {p}")
            layer = mf["layers"][0]
            blob = http(f"{REG}/v2/{repo}/blobs/{layer['digest']}", tok)
            if "sha256:" + sha256_hex(blob) != layer["digest"]:
                raise Gate(f"{ref} {plat}: attestation blob digest mismatch")
            st = json.loads(blob)
            if st.get("predicateType") != pt:
                raise Gate(f"{ref} {plat}: statement predicateType {st.get('predicateType')} != {pt}")
            if p.split(":")[1] not in {s.get("digest", {}).get("sha256") for s in st.get("subject", [])}:
                raise Gate(f"{ref} {plat}: statement subjects do not contain {p}")
            stmts[pt] = st["predicate"]
        bid = stmts[PRED_PROV]["runDetails"]["builder"]["id"]
        if not bid.startswith(builder_prefix):
            raise Gate(f"{ref} {plat}: builder id {bid} does not start with {builder_prefix}")
        vsa = stmts[PRED_VSA]
        if vsa.get("verificationResult") != "PASSED":
            raise Gate(f"{ref} {plat}: VSA verificationResult is {vsa.get('verificationResult')}, not PASSED")
        if level not in (vsa.get("verifiedLevels") or []):
            raise Gate(f"{ref} {plat}: VSA verifiedLevels {vsa.get('verifiedLevels')} lacks {level}")
        summary.append(f"| {ref} | {plat} | {p} | {found[PRED_PROV][:19]}.. / {found[PRED_VSA][:19]}.. | {bid} | PASSED {level}; signature: {'+'.join(sorted(set(tl.values())))} |")


def gate_non_dhi(bases: list[dict], hardening: Path) -> None:
    declared = {}
    if hardening.exists():
        declared = {b["image"]: b for b in (yaml.safe_load(hardening.read_text()) or {}).get("build_bases") or []}
    for b in bases:
        if b["role"] == "final":
            raise Gate(f"Dockerfile:{b['line']} final stage base must be dhi.io, got {b['ref']}")
        d = declared.get(b["ref"])
        if not d:
            raise Gate(f"Dockerfile:{b['line']} non-DHI base {b['ref']} is not declared in hardening.yaml build_bases")
        how = d.get("verify")
        if how == "none":
            if not d.get("reason"):
                raise Gate(f"build_bases {b['ref']}: verify none needs a reason")
            summary.append(f"| {b['ref']} | - | - | - | - | UNVERIFIED (deviation: {d['reason']}) |")
        elif how == "cosign-keyless":
            v = subprocess.run(["cosign", "verify", b["ref"], "--certificate-identity", d["identity"], "--certificate-oidc-issuer", d["issuer"]], capture_output=True, text=True)
            if v.returncode != 0:
                raise Gate(f"build_bases {b['ref']}: cosign keyless verify failed")
            summary.append(f"| {b['ref']} | - | - | - | {d['identity']} | cosign keyless OK |")
        else:
            raise Gate(f"build_bases {b['ref']}: verify method {how!r} is not implemented (fails closed)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dhi-bases", required=True, help="JSON list of dhi.io refs")
    ap.add_argument("--non-dhi-bases", default="[]", help="JSON list of base objects")
    ap.add_argument("--platforms", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--expected-key-sha256", required=True)
    ap.add_argument("--builder-prefix", default="https://github.com/docker-hardened-images/")
    ap.add_argument("--level", default="SLSA_BUILD_LEVEL_3")
    ap.add_argument("--allow-missing-tlog", action="store_true", help="accept key-verified signatures with no Rekor entry (known defect KD-001)")
    ap.add_argument("--final-base", help="the final stage's pinned dhi.io ref; its per-platform rootfs.diff_ids are written to --diff-ids-out")
    ap.add_argument("--diff-ids-out", help="file for {platform: [diff_ids]} of --final-base (consumed by scan_tools buildcheck)")
    ap.add_argument("--hardening", default="hardening.yaml")
    ap.add_argument("--summary-file")
    a = ap.parse_args()
    try:
        actual = sha256_hex(Path(a.key).read_bytes())
        if actual != a.expected_key_sha256:
            raise Gate(f"keys/dhi.pub sha256 {actual} != pinned {a.expected_key_sha256} (key changed; rotation needs a reviewed PR)")
        basic = base64.b64encode(f"{os.environ['DHI_USERNAME']}:{os.environ['DHI_TOKEN']}".encode()).decode()
        plats = [p for p in a.platforms.split(",") if p]
        if bool(a.final_base) != bool(a.diff_ids_out):
            raise Gate("--final-base and --diff-ids-out go together")
        dhi_bases = json.loads(a.dhi_bases)
        if a.final_base and a.final_base not in dhi_bases:
            raise Gate(f"final base {a.final_base} is not among the verified dhi.io bases")
        final_ids: dict[str, list[str]] = {}
        for ref in dhi_bases:
            gate_dhi(ref, plats, a.key, a.builder_prefix, a.level, basic, a.allow_missing_tlog, final_ids if ref == a.final_base else None)
        gate_non_dhi(json.loads(a.non_dhi_bases), Path(a.hardening))
        if a.diff_ids_out:
            Path(a.diff_ids_out).write_text(json.dumps(final_ids, sort_keys=True))
        rc = 0
    except Gate as e:
        print(f"::error::verify-bases: {e}")
        summary.append(f"| FAILED | | | | | {e} |")
        rc = 1
    except KeyError as e:
        print(f"::error::verify-bases: missing {e}")
        rc = 1
    head = "### verify-bases\n\n| base | platform | platform manifest | attestations | builder | result |\n| --- | --- | --- | --- | --- | --- |\n"
    text = head + "\n".join(summary) + "\n"
    if a.summary_file:
        with open(a.summary_file, "a") as f:
            f.write(text)
    print(text)
    return rc


if __name__ == "__main__":
    sys.exit(main())

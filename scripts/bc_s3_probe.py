"""THROWAWAY (never merged): fetch one dhi.io blob N times through verify_bases' opener and log the answering host (KD-021)."""
import base64, collections, json, os, sys, urllib.error, urllib.parse, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verify_bases as vb  # noqa: E402

REPO = "static"
INDEX = "sha256:a8b4393a4c9022a9cd165ccb713bb5bb9cd6c847e5e93015c9b37c82cd6ef83c"  # fixture/Dockerfile final base
n = int(sys.argv[1])
basic = base64.b64encode(f"{os.environ['DHI_USERNAME']}:{os.environ['DHI_TOKEN']}".encode()).decode()
tok = json.loads(vb.http(f"{vb.REG}/token?service=registry.docker.io&scope=repository:{REPO}:pull", basic=basic))["token"]
idx = vb.fetch_manifest(REPO, INDEX, tok, "index")
plat = next(m["digest"] for m in idx["manifests"] if m.get("platform", {}).get("architecture") == "amd64")
mf = vb.fetch_manifest(REPO, plat, tok, "platform")
blobs = [mf["config"]["digest"]] + [l["digest"] for l in mf["layers"]]
hosts, bad = collections.Counter(), 0
for i in range(n):
    blob = blobs[i % len(blobs)]
    req = urllib.request.Request(f"{vb.REG}/v2/{REPO}/blobs/{blob}", headers={"Authorization": "Bearer " + tok})
    try:
        with vb._OPENER.open(req, timeout=60) as r:
            body = r.read()
            h = urllib.parse.urlsplit(r.geturl()).netloc
            good = "sha256:" + vb.sha256_hex(body) == blob
            hosts[h] += 1; bad += not good
            print(f"{i:02d} 200 via {h} digest_ok={good}")
    except urllib.error.HTTPError as e:
        h = urllib.parse.urlsplit(e.url or "").netloc
        hosts[f"ERR {e.code} {h} {vb._error_code(e)}"] += 1; bad += 1
        print(f"{i:02d} HTTP {e.code} via {h} code {vb._error_code(e)}")
print("SUMMARY", dict(hosts), "bad", bad)
sys.exit(1 if bad else 0)

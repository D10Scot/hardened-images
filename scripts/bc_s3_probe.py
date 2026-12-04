"""THROWAWAY (never merged): fetch one dhi.io blob N times through verify_bases' opener and log the answering host."""
import base64, collections, json, os, sys, urllib.request
sys.path.insert(0, os.path.dirname(__file__))
import verify_bases as vb  # noqa: E402
repo, blob, n = "static", "sha256:038cce5b20af04affb4aa7e7469af44dbfe5864b9d3f5a783a4791766dd31c4f", int(sys.argv[1])
basic = base64.b64encode(f"{os.environ['DHI_USERNAME']}:{os.environ['DHI_TOKEN']}".encode()).decode()
tok = json.loads(vb.http(f"{vb.REG}/token?service=registry.docker.io&scope=repository:{repo}:pull", basic=basic))["token"]
hosts, ok = collections.Counter(), collections.Counter()
for i in range(n):
    req = urllib.request.Request(f"{vb.REG}/v2/{repo}/blobs/{blob}", headers={"Authorization": "Bearer " + tok})
    try:
        with vb._OPENER.open(req, timeout=60) as r:
            body = r.read(); h = urllib.parse.urlsplit(r.geturl()).netloc
            good = "sha256:" + vb.sha256_hex(body) == blob
            hosts[h] += 1; ok[h] += good
            print(f"{i:02d} 200 via {h} digest_ok={good}")
    except Exception as e:  # noqa: BLE001
        h = urllib.parse.urlsplit(getattr(e, "url", "") or "").netloc
        hosts[f"ERR {h}"] += 1; print(f"{i:02d} ERROR {type(e).__name__} {getattr(e, 'code', '')} via {h}")
print("SUMMARY", dict(hosts), "digest_ok", dict(ok))
sys.exit(0 if all(not k.startswith("ERR") for k in hosts) else 1)

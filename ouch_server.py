#!/usr/bin/env python3
"""
The Ouch List - local live CVE feed server.

Pulls newly published CVEs from the NVD API, flags anything on CISA's
Known Exploited Vulnerabilities (KEV) catalogue as "in the wild", checks
nomi-sec/PoC-in-GitHub for public proof-of-concept code, and fills gaps
(score / platform) from the official CVE List (cvelistV5).

Standard library only - no pip installs needed. Python 3.8+.

    python ouch_server.py            # live data, http://127.0.0.1:8666
    python ouch_server.py --demo     # fake data, works offline
    python ouch_server.py --help     # all options

Optional: set NVD_API_KEY for faster/more reliable NVD polling
(free key: https://nvd.nist.gov/developers/request-an-api-key).
"""
import argparse
import json
import os
import random
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
]
POC_URL = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{year}/{cve}.json"
CVELIST_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{cve}.json"
USER_AGENT = "TheOuchList/1.0 (local CVE dashboard)"
HTML_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "the_ouch_list.html")
CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,})$")

# --------------------------------------------------------------------------- state
LOCK = threading.Lock()
STORE = {}          # cve id -> item dict
KEV = {}            # cve id -> kev info
META = {"mode": "live", "last_nvd": None, "last_kev": None, "errors": [], "started": None}
CFG = None


def now_utc():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def log_error(msg):
    stamp = now_utc().strftime("%H:%M:%S")
    line = f"[{stamp}Z] {msg}"
    print(line, file=sys.stderr, flush=True)
    with LOCK:
        META["errors"] = (META["errors"] + [line])[-8:]


def http_json(url, headers=None, timeout=30):
    """GET a URL and return parsed JSON, or None on 404."""
    h = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


# --------------------------------------------------------------------------- parsing helpers
BOILER = re.compile(
    r"^(a|an)\s+(\w+\s+)?vulnerability\s+(was|has been)\s+(found|identified|detected|discovered)\s+in\b.*?"
    r"(classified|rated|declared)\s+as\s+\w+\.?$", re.I)


def tldr(desc, limit=190):
    d = re.sub(r"\s+", " ", (desc or "")).strip()
    if not d:
        return "No description yet."
    sentences = re.split(r"(?<=[.!?])\s+(?=[A-Z])", d)
    first = sentences[0]
    # VulDB-style boilerplate first sentence -> use the more useful second one
    if BOILER.match(first) and len(sentences) > 1:
        first = sentences[1]
    if len(first) > limit:
        first = first[:limit].rsplit(" ", 1)[0].rstrip(",;:") + "…"
    return first


def pretty(token):
    t = urllib.parse.unquote(token or "").replace("\\", "").replace("_", " ").strip()
    return " ".join(w[:1].upper() + w[1:] for w in t.split()) if t and t not in ("*", "-") else ""


def cpe_platforms(configs, cap=3):
    seen, out = set(), []
    for cfg in configs or []:
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable", True):
                    continue
                parts = m.get("criteria", "").split(":")
                if len(parts) < 5:
                    continue
                vendor, product = pretty(parts[3]), pretty(parts[4])
                name = product if vendor.lower() in product.lower() else f"{vendor} {product}".strip()
                if name and name.lower() not in seen:
                    seen.add(name.lower())
                    out.append(name)
    return out


def cap_list(names, cap=3):
    extra = max(0, len(names) - cap)
    return names[:cap] + ([f"+{extra} more"] if extra else [])


def pick_nvd_score(metrics):
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV40", "4.0"),
                     ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        arr = metrics.get(key) or []
        if not arr:
            continue
        arr = sorted(arr, key=lambda m: 0 if m.get("type") == "Primary" else 1)
        m = arr[0]
        data = m.get("cvssData", {})
        if data.get("baseScore") is None:
            continue
        return {"score": float(data["baseScore"]),
                "severity": (data.get("baseSeverity") or m.get("baseSeverity") or "").upper(),
                "cvss_version": ver,
                "vector": data.get("vectorString", ""),
                "score_source": m.get("source", "NVD")}
    return None


def parse_nvd(v):
    c = v.get("cve", {})
    cid = c.get("id", "")
    desc = next((d.get("value", "") for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    cwes = sorted({d.get("value") for w in c.get("weaknesses", []) for d in w.get("description", [])
                   if d.get("value", "").startswith("CWE-")})
    item = {
        "id": cid,
        "published": (c.get("published") or "")[:19] + "Z",
        "modified": (c.get("lastModified") or "")[:19] + "Z",
        "status": c.get("vulnStatus", ""),
        "description": desc,
        "tldr": tldr(desc),
        "platforms": [],
        "all_platforms": cpe_platforms(c.get("configurations")),
        "cwe": cwes[:3],
        "score": None, "severity": "", "cvss_version": "", "vector": "", "score_source": "",
    }
    item["platforms"] = cap_list(item["all_platforms"])
    s = pick_nvd_score(c.get("metrics", {}))
    if s:
        item.update(s)
    return item


def parse_cvelist(doc):
    """Return (score dict or None, platforms list) from a CVE JSON 5 record."""
    score, platforms = None, []
    containers = (doc or {}).get("containers", {})
    blocks = [containers.get("cna", {})] + list(containers.get("adp", []) or [])
    for blk in blocks:
        for m in blk.get("metrics", []) or []:
            for key, ver in (("cvssV3_1", "3.1"), ("cvssV4_0", "4.0"), ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0")):
                d = m.get(key)
                if d and d.get("baseScore") is not None and score is None:
                    score = {"score": float(d["baseScore"]),
                             "severity": (d.get("baseSeverity") or "").upper(),
                             "cvss_version": ver, "vector": d.get("vectorString", ""),
                             "score_source": "CNA"}
    seen = set()
    for a in containers.get("cna", {}).get("affected", []) or []:
        vendor, product = (a.get("vendor") or "").strip(), (a.get("product") or "").strip()
        if vendor.lower() in ("n/a", "unknown"):
            vendor = ""
        if product.lower() in ("n/a", "unknown"):
            product = ""
        name = product if vendor and vendor.lower() in product.lower() else f"{vendor} {product}".strip()
        if name and name.lower() not in seen:
            seen.add(name.lower())
            platforms.append(name)
    return score, platforms


def severity_for(score):
    if score is None:
        return ""
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW" if score > 0 else "NONE"


# --------------------------------------------------------------------------- pollers
def fetch_nvd_window(hours):
    end = now_utc()
    start = end - timedelta(hours=hours)
    fmt = "%Y-%m-%dT%H:%M:%S.000+00:00"
    headers = {"apiKey": CFG.nvd_key} if CFG.nvd_key else {}
    results, idx = [], 0
    while True:
        q = urllib.parse.urlencode({"pubStartDate": start.strftime(fmt), "pubEndDate": end.strftime(fmt),
                                    "resultsPerPage": 2000, "startIndex": idx})
        data = http_json(f"{NVD_URL}?{q}", headers=headers, timeout=60) or {}
        vulns = data.get("vulnerabilities", [])
        results.extend(vulns)
        idx += len(vulns)
        if not vulns or idx >= data.get("totalResults", 0):
            break
        time.sleep(6 if not CFG.nvd_key else 1)   # respect NVD rate limits
    return results


def nvd_loop():
    while True:
        try:
            vulns = fetch_nvd_window(CFG.lookback)
            with LOCK:
                for v in vulns:
                    item = parse_nvd(v)
                    if not CVE_RE.match(item["id"]) or item["status"] == "Rejected":
                        continue
                    old = STORE.get(item["id"])
                    if old:
                        # keep enrichment we already have
                        for k in ("poc_count", "poc_url", "poc_checked", "cvelist_checked"):
                            item[k] = old.get(k)
                        if item["score"] is None and old.get("score") is not None:
                            for k in ("score", "severity", "cvss_version", "vector", "score_source"):
                                item[k] = old[k]
                        if not item["platforms"] and old.get("platforms"):
                            item["platforms"] = old["platforms"]
                            item["all_platforms"] = old.get("all_platforms", old["platforms"])
                    STORE[item["id"]] = item
                trim_store()
                META["last_nvd"] = iso(now_utc())
            print(f"[nvd] {len(vulns)} CVEs in last {CFG.lookback}h, {len(STORE)} tracked", flush=True)
        except Exception as e:  # noqa: BLE001
            log_error(f"NVD poll failed: {e}")
        time.sleep(CFG.poll)


def trim_store():
    if len(STORE) > CFG.max_items:
        keep = sorted(STORE.values(), key=lambda i: i["published"], reverse=True)[:CFG.max_items]
        STORE.clear()
        STORE.update({i["id"]: i for i in keep})


def kev_loop():
    while True:
        for url in KEV_URLS:
            try:
                data = http_json(url, timeout=60)
                if not data:
                    continue
                kev = {}
                for v in data.get("vulnerabilities", []):
                    kev[v.get("cveID")] = {
                        "added": v.get("dateAdded", ""),
                        "ransomware": (v.get("knownRansomwareCampaignUse") or "").lower() == "known",
                        "name": v.get("vulnerabilityName", ""),
                        "due": v.get("dueDate", ""),
                    }
                with LOCK:
                    KEV.clear()
                    KEV.update(kev)
                    META["last_kev"] = iso(now_utc())
                print(f"[kev] {len(kev)} known-exploited CVEs loaded", flush=True)
                break
            except Exception as e:  # noqa: BLE001
                log_error(f"KEV fetch failed ({url.split('/')[2]}): {e}")
        time.sleep(3600)


def check_poc(cid):
    year = CVE_RE.match(cid).group(1)
    try:
        data = http_json(POC_URL.format(year=year, cve=cid), timeout=20)
    except Exception as e:  # noqa: BLE001
        log_error(f"PoC check failed for {cid}: {e}")
        return
    count, url = 0, None
    if isinstance(data, list) and data:
        repos = sorted(data, key=lambda r: r.get("stargazers_count", 0), reverse=True)
        count = len(repos)
        u = repos[0].get("html_url", "")
        url = u if u.startswith("https://github.com/") else None
    with LOCK:
        it = STORE.get(cid)
        if it:
            it["poc_count"], it["poc_url"], it["poc_checked"] = count, url, time.time()


def check_cvelist(cid):
    m = CVE_RE.match(cid)
    year, num = m.group(1), int(m.group(2))
    try:
        doc = http_json(CVELIST_URL.format(year=year, bucket=num // 1000, cve=cid), timeout=20)
    except Exception as e:  # noqa: BLE001
        log_error(f"CVE List lookup failed for {cid}: {e}")
        return
    score, platforms = parse_cvelist(doc)
    with LOCK:
        it = STORE.get(cid)
        if not it:
            return
        it["cvelist_checked"] = time.time()
        if it.get("score") is None and score:
            it.update(score)
            if not it["severity"]:
                it["severity"] = severity_for(it["score"])
        if not it.get("platforms") and platforms:
            it["platforms"] = cap_list(platforms)
            it["all_platforms"] = platforms


def enrich_loop():
    pool = ThreadPoolExecutor(max_workers=6)
    while True:
        t = time.time()
        with LOCK:
            items = sorted(STORE.values(), key=lambda i: i["published"], reverse=True)
            poc_todo = [i["id"] for i in items
                        if not i.get("poc_checked")
                        or (not i.get("poc_count") and t - i["poc_checked"] > CFG.poc_recheck)][:40]
            cl_todo = [i["id"] for i in items
                       if (i.get("score") is None or not i.get("platforms"))
                       and (not i.get("cvelist_checked") or t - i["cvelist_checked"] > 1800)][:40]
        list(pool.map(check_poc, poc_todo))
        list(pool.map(check_cvelist, cl_todo))
        time.sleep(15)


# --------------------------------------------------------------------------- demo mode
DEMO_PLATFORMS = ["Microsoft Windows Server 2022", "Microsoft Exchange Server", "Microsoft SharePoint Server",
                  "Microsoft SQL Server", "Microsoft Windows 11", "Fortinet FortiOS", "Ivanti Connect Secure", "Microsoft Windows", "Apache Struts",
                  "Cisco IOS XE", "WordPress Plugin", "Atlassian Confluence", "VMware ESXi",
                  "Palo Alto PAN-OS", "Citrix NetScaler ADC", "Linux Kernel", "Google Chrome",
                  "SonicWall SMA", "Siemens SIMATIC", "Schneider Modicon", "Rockwell ControlLogix"]
DEMO_BUGS = ["allows unauthenticated remote code execution via crafted HTTP requests",
             "lets a local user escalate privileges to SYSTEM",
             "permits SQL injection through the search parameter",
             "contains a stored XSS in the admin dashboard",
             "allows authentication bypass via path traversal",
             "exposes sensitive configuration files to unauthenticated users",
             "is vulnerable to a heap overflow when parsing malformed packets",
             "allows denial of service through resource exhaustion"]


def demo_item(n, when):
    plat = random.choice(DEMO_PLATFORMS)
    score = random.choice([None] + [round(random.uniform(2.0, 10.0), 1) for _ in range(9)])
    cid = f"CVE-0000-{n:05d}"
    desc = f"DEMO DATA: {plat} {random.choice(DEMO_BUGS)}. This is a fake record for testing the layout."
    poc = random.random() < 0.3
    return {"id": cid, "published": iso(when), "modified": iso(when), "status": "Demo",
            "description": desc, "tldr": tldr(desc), "platforms": [plat], "all_platforms": [plat], "cwe": ["CWE-787"],
            "score": score, "severity": severity_for(score), "cvss_version": "3.1" if score else "",
            "vector": "", "score_source": "demo", "poc_count": random.randint(1, 9) if poc else 0,
            "poc_url": None, "poc_checked": time.time(), "demo_kev": random.random() < 0.15}


def demo_loop():
    n = 1
    base = now_utc() - timedelta(hours=6)
    with LOCK:
        for i in range(40):
            it = demo_item(n, base + timedelta(minutes=i * 9))
            STORE[it["id"]] = it
            if it.pop("demo_kev"):
                KEV[it["id"]] = {"added": iso(now_utc())[:10], "ransomware": random.random() < 0.3,
                                 "name": "Demo", "due": ""}
            n += 1
        META["last_nvd"] = META["last_kev"] = iso(now_utc())
    while True:
        time.sleep(random.uniform(4, 9))
        with LOCK:
            it = demo_item(n, now_utc())
            STORE[it["id"]] = it
            if it.pop("demo_kev"):
                KEV[it["id"]] = {"added": iso(now_utc())[:10], "ransomware": False, "name": "Demo", "due": ""}
            n += 1
            META["last_nvd"] = iso(now_utc())
            trim_store()


# --------------------------------------------------------------------------- http
def snapshot():
    with LOCK:
        items = []
        for it in sorted(STORE.values(), key=lambda i: i["published"], reverse=True):
            out = {k: v for k, v in it.items() if k not in ("poc_checked", "cvelist_checked", "description")}
            out["description"] = it.get("description", "")[:1200]
            k = KEV.get(it["id"])
            out["kev"] = k
            out["poc_known"] = it.get("poc_checked") is not None
            items.append(out)
        return {"mode": META["mode"], "generated": iso(now_utc()), "last_nvd": META["last_nvd"],
                "last_kev": META["last_kev"], "kev_total": len(KEV), "lookback_hours": CFG.lookback,
                "errors": META["errors"][-3:], "items": items}


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        if path in ("/", "/index.html"):
            try:
                with open(HTML_FILE, "rb") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")
            except FileNotFoundError:
                self._send(500, b"the_ouch_list.html must sit next to ouch_server.py", "text/plain")
        elif path == "/api/cves":
            self._send(200, json.dumps(snapshot()).encode(), "application/json")
        elif path == "/api/health":
            self._send(200, b'{"ok":true}', "application/json")
        else:
            self._send(404, b"not found", "text/plain")

    def log_message(self, *args):  # keep the console quiet
        pass


def main():
    global CFG
    ap = argparse.ArgumentParser(description="The Ouch List - live CVE dashboard server")
    ap.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1 = this PC only)")
    ap.add_argument("--port", type=int, default=8666)
    ap.add_argument("--lookback", type=int, default=48, help="hours of newly published CVEs to show (default 48)")
    ap.add_argument("--poll", type=int, default=120, help="seconds between NVD polls (default 120)")
    ap.add_argument("--poc-recheck", type=int, default=3600, help="seconds before re-checking a CVE with no PoC")
    ap.add_argument("--max-items", type=int, default=1500)
    ap.add_argument("--demo", action="store_true", help="fake data, no internet needed")
    CFG = ap.parse_args()
    CFG.nvd_key = os.environ.get("NVD_API_KEY", "").strip()
    CFG.lookback = max(1, min(CFG.lookback, 24 * 120))
    CFG.poll = max(30, CFG.poll)
    META["started"] = iso(now_utc())

    if CFG.demo:
        META["mode"] = "demo"
        threading.Thread(target=demo_loop, daemon=True).start()
    else:
        for fn in (kev_loop, nvd_loop, enrich_loop):
            threading.Thread(target=fn, daemon=True).start()

    srv = ThreadingHTTPServer((CFG.host, CFG.port), Handler)
    print(f"\n  THE OUCH LIST  //  ViBe C0ded by sL4sha  ->  http://{'localhost' if CFG.host in ('127.0.0.1', '0.0.0.0') else CFG.host}:{CFG.port}"
          f"\n  mode: {META['mode']}   lookback: {CFG.lookback}h   NVD poll: {CFG.poll}s   "
          f"NVD key: {'yes' if CFG.nvd_key else 'no'}\n  Ctrl+C to stop\n", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("bye")


if __name__ == "__main__":
    main()

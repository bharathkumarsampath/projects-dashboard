"""Collect private-repo activity with read-only calls and write it encrypted.
This repository is public: never print names, URLs or data here."""
import csv, datetime as dt, gzip, io, json, os, re, subprocess, sys, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

TOKEN = os.environ["DASH_TOKEN"].strip()
PASS = os.environ["DASH_PASSPHRASE"].strip().encode()
LANES = json.loads(os.environ["DASH_CONFIG"])
API = "https://api.github.com"
ITER = 600_000
NOW = dt.datetime.now(dt.timezone.utc)
csv.field_size_limit(10**8)

def call(path, raw=False, body=None):
    h = {"Authorization": "Bearer " + TOKEN, "User-Agent": "dashboard",
         "Accept": "application/vnd.github.raw" if raw else "application/vnd.github+json"}
    req = urllib.request.Request(API + path, data=json.dumps(body).encode() if body else None, headers=h)
    with urllib.request.urlopen(req, timeout=60) as r:
        b = r.read()
    return b.decode("utf-8-sig", "replace") if raw else json.loads(b or b"null")

def soft(path, **kw):
    try:
        return call(path, **kw)
    except Exception:
        return None

def key(salt):
    return PBKDF2HMAC(hashes.SHA256(), 32, salt, ITER).derive(PASS)

def seal(obj):
    salt, iv = os.urandom(16), os.urandom(12)
    return salt + iv + AESGCM(key(salt)).encrypt(iv, gzip.compress(json.dumps(obj, separators=(",", ":")).encode()), None)

def unseal(blob):
    return json.loads(gzip.decompress(AESGCM(key(blob[:16])).decrypt(blob[16:28], blob[28:], None)))

def git(*a, data=None):
    return subprocess.run(["git", *a], input=data, capture_output=True, check=True).stdout

def load_state():
    if not git("ls-remote", "--heads", "origin", "data").strip():
        return {}
    git("fetch", "-q", "--depth=1", "origin", "data")
    return unseal(git("show", "FETCH_HEAD:data.enc"))  # fail rather than lose history

def save_state(blob):
    h = git("hash-object", "-w", "--stdin", data=blob).decode().strip()
    tree = git("mktree", data=f"100644 blob {h}\tdata.enc\n".encode()).decode().strip()
    c = git("-c", "user.name=github-actions[bot]", "-c",
            "user.email=41898282+github-actions[bot]@users.noreply.github.com",
            "commit-tree", tree, "-m", "update data").decode().strip()
    git("push", "-q", "-f", "origin", f"{c}:refs/heads/data")

QUERY = """query($cursor:String,$d1:GitTimestamp!,$d7:GitTimestamp!){viewer{login
repositories(first:40,after:$cursor,privacy:PRIVATE,ownerAffiliations:OWNER,orderBy:{field:PUSHED_AT,direction:DESC}){
pageInfo{hasNextPage endCursor} nodes{name url pushedAt stargazerCount forkCount isArchived
primaryLanguage{name} issues(states:OPEN){totalCount} pullRequests(states:OPEN){totalCount}
defaultBranchRef{target{... on Commit{messageHeadline committedDate
day:history(since:$d1){totalCount} week:history(since:$d7){totalCount}}}}}}}}"""

def repos():
    out, cur = [], None
    iso = lambda d: (NOW - dt.timedelta(days=d)).strftime("%Y-%m-%dT%H:%M:%SZ")
    while True:
        r = call("/graphql", body={"query": QUERY, "variables": {"cursor": cur, "d1": iso(1), "d7": iso(7)}})
        if r.get("errors"):
            raise RuntimeError("query error")
        v = r["data"]["viewer"]
        page = v["repositories"]
        out += page["nodes"]
        if not page["pageInfo"]["hasNextPage"]:
            return v["login"], out
        cur = page["pageInfo"]["endCursor"]

def extras(owner, n):
    t = (n.get("defaultBranchRef") or {}).get("target") or {}
    base = f"/repos/{owner}/{n['name']}"
    run = (soft(base + "/actions/runs?per_page=1") or {}).get("workflow_runs") or []
    return {"name": n["name"], "url": n["url"], "pushed": n["pushedAt"], "stars": n["stargazerCount"],
            "forks": n["forkCount"], "archived": n["isArchived"], "lang": (n["primaryLanguage"] or {}).get("name"),
            "issues": n["issues"]["totalCount"], "prs": n["pullRequests"]["totalCount"],
            "msg": t.get("messageHeadline"), "day": (t.get("day") or {}).get("totalCount", 0),
            "week": (t.get("week") or {}).get("totalCount", 0),
            "run": ({"result": run[0]["conclusion"] or run[0]["status"], "url": run[0]["html_url"]} if run else None),
            "_views": soft(base + "/traffic/views"), "_clones": soft(base + "/traffic/clones")}

def domain(s):
    s = re.sub(r"^https?://", "", (s or "").strip().lower())
    s = re.sub(r"^www\.", "", s).rstrip("/")
    host = s.split("/")[0]
    shared = ("facebook.com", "instagram.com", "sites.google.com", "linkedin.com", "google.com")
    return s if host.endswith(shared) else host

def pick(row, *names):
    for n in names:
        if row.get(n):
            return row[n].strip()
    return ""

def latest_section(text):
    best = None
    for i, s in enumerate(re.split(r"(?m)^(?=## )", text or "")):
        if not s.startswith("## "):
            continue
        head = s.split("\n", 1)[0]
        d = re.search(r"\d{4}-\d\d-\d\d", head)
        stamp = d.group() if d else ""
        m = re.search(r"(\d{1,2}) ([A-Z][a-z]+) (\d{4})", head)
        if not stamp and m:
            try:
                stamp = dt.datetime.strptime(" ".join(m.groups()), "%d %B %Y").strftime("%Y-%m-%d")
            except ValueError:
                pass
        n = re.search(r"(?:batch|cycle)\s+(\d+)", head, re.I)
        rank = (stamp, int(n.group(1)) if n else 0, -i)
        if best is None or rank > best[0]:
            best = (rank, s.strip()[:1800])
    return best[1] if best else ""

def lane(owner, cfg):
    base = f"/repos/{owner}/{cfg['repo']}"
    commits = call(base + "/commits?per_page=15")
    out = {"id": cfg["id"], "title": cfg["title"], "repo": cfg["repo"], "kind": cfg.get("kind", "leads"),
           "url": f"https://github.com/{owner}/{cfg['repo']}",
           "commits": [{"at": c["commit"]["committer"]["date"], "msg": c["commit"]["message"].split("\n")[0][:200],
                        "url": c["html_url"]} for c in commits]}
    file = lambda p: call(f"{base}/contents/{p}", raw=True)
    if out["kind"] == "render":
        pub = json.loads(file("published.json")).get("published", [])
        out["published"] = len(pub)
        out["built"] = len(json.loads(file("built.json")).get("built", []))
        out["recent"] = sorted(({"title": p.get("title") or p.get("project"), "date": p.get("published_date"),
                                 "url": p.get("url")} for p in pub), key=lambda p: p["date"] or "", reverse=True)[:10]
        return out, {}
    read = lambda p: list(csv.DictReader(io.StringIO(file(p))))
    rows, reviews = read(cfg["rows"]), read(cfg["reviews"])
    items, keys = {}, []
    for r in rows:
        company = pick(r, "company", "business", "site", "mailbox")
        k = domain(pick(r, "domain", "site")) or domain(pick(r, "mailbox")) or company.lower()
        keys.append(k)
        items[k] = {"company": company, "verdict": ""}
    seen = {}
    for r in reviews:
        k = domain(pick(r, "lead domain", "lead_domain", "lead site/domain"))
        v = {"company": pick(r, "company", "business") or k, "domain": k, "verdict": pick(r, "verdict").upper(),
             "date": pick(r, "reviewed_on"), "reason": pick(r, "reason")[:500], "next": pick(r, "next_step", "next step")[:300]}
        seen.pop(k, None)  # a re-review moves to the end
        seen[k] = v
    by_name = {v["company"].lower(): k for k, v in seen.items()}
    for i, k in enumerate(keys):
        alt = by_name.get(items[k]["company"].lower()) if k not in seen and k in items else None
        if alt:
            keys[i] = alt
            items[alt] = items.pop(k)
    days, counts = {}, {}
    for k, v in seen.items():
        items.setdefault(k, {"company": v["company"]})["verdict"] = v["verdict"]
        counts[v["verdict"]] = counts.get(v["verdict"], 0) + 1
        d = days.setdefault(v["date"][:10], {})
        d[v["verdict"]] = d.get(v["verdict"], 0) + 1
    out.update(total=len(rows), reviewed=len(seen), waiting=max(0, len(rows) - len(seen)),
               counts=counts, days=days, latest=list(seen.values())[-30:][::-1],
               feedback=latest_section(soft(f"{base}/contents/{cfg['feedback']}", raw=True)),
               status=latest_section(soft(f"{base}/contents/{cfg['status']}", raw=True)))
    return out, {k: [i["company"][:120], i["verdict"]] for k, i in items.items()}

def main():
    state = load_state()
    at = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")
    owner, nodes = repos()
    with ThreadPoolExecutor(6) as ex:
        data = list(ex.map(lambda n: extras(owner, n), nodes))
    traffic = state.get("traffic", {})
    traffic_missing = 0
    for r in data:
        hist = traffic.setdefault(r["name"], {})
        for kind, field in (("views", "_views"), ("clones", "_clones")):
            t = r.pop(field)
            if t is None:
                traffic_missing += 1
                continue
            r[kind] = t["count"]
            r[kind + "_unique"] = t["uniques"]
            for d in t[kind]:
                hist.setdefault(d["timestamp"][:10], {})[kind] = d["count"]
    changes, snap, lanes = state.get("changes", []), state.get("snap", {}), []
    for cfg in LANES:
        try:
            out, now = lane(owner, cfg)
        except Exception as e:
            lanes.append({"id": cfg["id"], "title": cfg["title"], "commits": [],
                          "error": "Could not read this repo on the last run (" + type(e).__name__ + ")."})
            continue
        lanes.append(out)
        old = snap.get(cfg["id"])
        if old is not None:
            for k, (company, verdict) in now.items():
                what = None
                if k not in old:
                    what = "new row"
                elif old[k][1] != verdict:
                    what = "verdict" if not old[k][1] else "verdict changed"
                if what:
                    changes.append({"at": at, "lane": cfg["title"], "what": what, "company": company, "domain": k, "verdict": verdict})
        if now:
            snap[cfg["id"]] = now
    changes = changes[-3000:]
    since = state.get("since", at)
    blob = seal({"at": at, "since": since, "lanes": lanes, "repos": data, "traffic": traffic,
                 "changes": changes, "snap": snap})
    os.makedirs("site", exist_ok=True)
    with open("site/data.enc", "wb") as f:
        f.write(blob)
    save_state(blob)
    print(f"ok: {len(data)} repos, {len(lanes)} lanes, {sum('error' in l for l in lanes)} lane errors, {traffic_missing} traffic gaps")

if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as e:
        sys.exit(f"failed: HTTP {e.code}")
    except Exception as e:
        sys.exit(f"failed: {type(e).__name__}")

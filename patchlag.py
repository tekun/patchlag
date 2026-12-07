#!/usr/bin/env python3
"""patchlag - does a fork carry the upstream security fixes?

For each published GitHub security advisory (GHSA) of an upstream repo, find the
fix commit(s) (commits whose message mentions the GHSA id), take the lines each
fix ADDS to non-test source files, and check whether those lines exist in the
fork at a given ref. Output: per advisory -> PATCHED / MISSING / PARTIAL / UNKNOWN.
Read-only: uses the GitHub API via the `gh` CLI. Nothing touches any network node.
"""
import argparse, base64, json, re, subprocess, sys

def gh(path, paginate=False):
    cmd = ["gh", "api", path] + (["--paginate"] if paginate else [])
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf8")
    if r.returncode: return None
    out = r.stdout.strip()
    if paginate and out.startswith("[") and "][" in out: out = out.replace("][", ",")
    try: return json.loads(out)
    except json.JSONDecodeError: return None

SKIP = re.compile(r"(_test\.go|\.md$|CHANGELOG|/test/|/tests?/|\.t\.sol$|mocks?/|\.github/|go\.sum|go\.mod)", re.I)

def fix_commits(upstream, ghsa, adv=None):
    q = gh(f"search/commits?q={ghsa}+repo:{upstream}&per_page=20")
    shas = [i["sha"] for i in (q or {}).get("items", [])]
    if shas or not adv: return shas
    # fallback: commits between the last vulnerable release and the first patched release
    for v in adv.get("vulnerabilities") or []:
        for pv in re.findall(r"v?\d+\.\d+\.\d+", v.get("patched_versions") or ""):
            pv = pv if pv.startswith("v") else "v" + pv
            maj, mi, pa = map(int, pv[1:].split("."))
            if pa == 0: continue
            prev = f"v{maj}.{mi}.{pa-1}"
            cmp_ = gh(f"repos/{upstream}/compare/{prev}...{pv}")
            for c in (cmp_ or {}).get("commits", []):
                m = c["commit"]["message"].lower()
                if not re.search(r"^(merge|chore|release|bump|changelog|docs?)\b", m.splitlines()[0]):
                    shas.append(c["sha"])
            if shas: return shas
    return shas

def added_lines(upstream, sha):
    c = gh(f"repos/{upstream}/commits/{sha}") or {}
    res = {}
    for f in c.get("files", []):
        fn = f["filename"]
        if SKIP.search(fn) or "patch" not in f: continue
        lines = [l[1:].strip() for l in f["patch"].splitlines()
                 if l.startswith("+") and not l.startswith("+++")]
        lines = [l for l in lines if len(l) > 12 and not l.startswith(("//", "#", "*", "/*"))]
        if lines: res[fn] = lines
    return res

_cache = {}
def fork_file(fork, ref, fn):
    k = (fork, ref, fn)
    if k not in _cache:
        d = gh(f"repos/{fork}/contents/{fn}?ref={ref}")
        _cache[k] = base64.b64decode(d["content"]).decode("utf8", "ignore") if d and "content" in d else None
    return _cache[k]

def check(upstream, fork, ref, since="2024-01-01", only=None):
    advs = gh(f"repos/{upstream}/security-advisories?state=published&per_page=100", paginate=True) or []
    rows = []
    for a in advs:
        if (a.get("published_at") or "") < since: continue
        if only and a["ghsa_id"] != only: continue
        shas = fix_commits(upstream, a["ghsa_id"], a)
        want = {}
        for s in shas:
            for fn, ls in added_lines(upstream, s).items(): want.setdefault(fn, set()).update(ls)
        if not want:
            rows.append((a, "UNKNOWN", "no fix commit found by GHSA id", shas)); continue
        hit = tot = 0; missing_files = []
        for fn, ls in want.items():
            src = fork_file(fork, ref, fn)
            if src is None: missing_files.append(fn); continue
            norm = {re.sub(r"\s+", " ", x) for x in src.splitlines()}
            norm = {x.strip() for x in norm}
            tot += len(ls); hit += sum(1 for l in ls if re.sub(r"\s+", " ", l) in norm)
        if tot == 0: st, why = "UNKNOWN", f"fixed files absent in fork: {missing_files[:3]}"
        else:
            r = hit / tot
            st = "PATCHED" if r >= 0.8 else "MISSING" if r <= 0.2 else "PARTIAL"
            why = f"{hit}/{tot} fix lines present"
        rows.append((a, st, why, shas))
    return rows

def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("upstream"); p.add_argument("fork"); p.add_argument("--ref", default=None)
    p.add_argument("--since", default="2024-01-01"); p.add_argument("--ghsa"); p.add_argument("--json", action="store_true")
    a = p.parse_args()
    ref = a.ref or (gh(f"repos/{a.fork}") or {}).get("default_branch", "main")
    rows = check(a.upstream, a.fork, ref, a.since, a.ghsa)
    if a.json:
        print(json.dumps([dict(ghsa=x["ghsa_id"], severity=x["severity"], published=x["published_at"][:10],
              summary=x["summary"], status=s, detail=w, fix_commits=c) for x, s, w, c in rows], indent=1)); return
    print(f"patchlag: {a.fork}@{ref} vs {a.upstream} (advisories since {a.since})")
    for x, s, w, c in rows:
        print(f"  {s:8} {x['ghsa_id']} [{x['severity']}] {x['published_at'][:10]} {x['summary'][:70]}  ({w})")
    sys.exit(1 if any(s in ("MISSING", "PARTIAL") for _, s, _, _ in rows) else 0)

if __name__ == "__main__": main()

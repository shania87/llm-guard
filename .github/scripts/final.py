import re, runpy, sys, collections, concurrent.futures as cf, random, requests, torch
sys.argv = ["compare.py"]; g = runpy.run_path(".github/scripts/compare.py"); sets = g["sets"]
from transformers import pipeline
random.seed(3)
UA = {"User-Agent": "llm-guard-url-model-test/1.0 (https://github.com/shania87/llm-guard)"}
def wiki():
    out = set()
    for _ in range(12):
        r = requests.get("https://en.wikipedia.org/w/api.php", params=dict(action="query", generator="random", grnnamespace=0, grnlimit=20, prop="extlinks", ellimit=200, format="json"), headers=UA, timeout=30)
        for p in r.json()["query"]["pages"].values(): out |= {("https:" + l["*"]) if l["*"].startswith("//") else l["*"] for l in p.get("extlinks", [])[:5]}
    return sorted(out)
try: sets["wiki_links"] = (lambda w: random.sample(w, min(400, len(w))))(wiki())
except Exception as e: print("wiki", repr(e))
https = lambda u: re.sub("^http:", "https:", u); http = lambda u: re.sub("^https:", "http:", u)
print("schemes", {k: collections.Counter(u.split(":")[0] for u in v) for k, v in sets.items()})
T = (.5, .7, .8, .9, .95)
for name, bad in (("CrabInHoney/urlbert-tiny-v4-phishing-classifier", {"LABEL_1"}), ("kmack/malicious-url-detection", {"MALWARE"}), ("ealvaradob/bert-finetuned-phishing", {"phishing"})):
    ml = 64 if "Crab" in name else 128
    pl = pipeline("text-classification", model=name, top_k=None)
    score = lambda us: [max(x["score"] for x in r if x["label"] in bad) for r in pl(us, truncation=True, max_length=ml, batch_size=32, return_token_type_ids=False)]
    print("==", name)
    for k, us in sets.items():
        if not us: continue
        for tag, f in (("as is", str), ("all https", https), ("all http", http)):
            s = score([f(u) for u in us]); print(f"  {k:11} {tag:9} n={len(us)}", {t: round(100*sum(x > t for x in s)/len(s), 1) for t in T}, flush=True)
    for k in ("homepages", "everyday"): print("  flagged", k, [(u, round(s, 3)) for u, s in zip(sets[k], score(sets[k])) if s > .5])
    h = [u.rstrip("/") for u in sets["homepages"]]
    print("  no-slash", [(u, round(s, 3)) for u, s in zip(h, score(h)) if s > .5])
    print("  repo tests", [(u, round(s, 4)) for u, s in zip(g["tests"], score(g["tests"]))])

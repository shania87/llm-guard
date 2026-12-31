import random, runpy, sys, requests
sys.argv = ["compare.py"]; g = runpy.run_path(".github/scripts/compare.py"); sets = g["sets"]
random.seed(5); out = set()
for _ in range(12):
    r = requests.get("https://en.wikipedia.org/w/api.php", params=dict(action="query", generator="random", grnnamespace=0, grnlimit=20, prop="extlinks", ellimit=200, format="json"), headers={"User-Agent": "llm-guard-url-model-test/1.0 (https://github.com/shania87/llm-guard)"}, timeout=30)
    for p in r.json()["query"]["pages"].values(): out |= {("https:" + l["*"]) if l["*"].startswith("//") else l["*"] for l in p.get("extlinks", [])[:5]}
sets["wiki_links"] = random.sample(sorted(out), min(400, len(out)))
more = "airbnb.com adobe.com dropbox.com spotify.com zoom.us slack.com notion.so figma.com cloudflare.com wordpress.org medium.com ebay.com etsy.com walmart.com ikea.com uob.com.sg posb.com.sg singaporeair.com shopee.sg lazada.sg carousell.sg straitstimes.com channelnewsasia.com nus.edu.sg gitlab.com docker.com kubernetes.io rust-lang.org golang.org nodejs.org mozilla.org debian.org ubuntu.com oracle.com ibm.com intel.com nvidia.com samsung.com sony.com hsbc.com citibank.com visa.com mastercard.com stripe.com who.int un.org nasa.gov mit.edu stanford.edu nature.com".split()
sets["homepages_new"] = [f"https://{d}" for d in more]
sets["homepages_bare"] = [u.rstrip("/") for u in sets["homepages"]]
from llm_guard.output_scanners import MaliciousURLs
for t in (None, .5, .9):
    s = MaliciousURLs(**({} if t is None else {"threshold": t})); print("== threshold", t or "default")
    for k, us in sets.items():
        if us:
            bad = [u for u in us if not s.scan("", f"See {u} for details.")[1]]
            print(f"  {k:15} n={len(us)} flagged {100*len(bad)/len(us):.1f}%", bad if "home" in k or k == "everyday" else "", flush=True)

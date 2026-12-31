"""Compares malicious URL models on fresh URLs. URLs are only classified as text, never visited."""
import concurrent.futures as cf, json, random, sys, time, traceback
import requests, torch, transformers
from huggingface_hub import HfApi
from transformers import AutoModelForSequenceClassification, AutoTokenizer
random.seed(7)
def get(u, **k): return requests.get(u, timeout=30, **k)
def benign_links():
    ids = get("https://hacker-news.firebaseio.com/v0/topstories.json").json() + get("https://hacker-news.firebaseio.com/v0/beststories.json").json()
    def one(i):
        try: return (get(f"https://hacker-news.firebaseio.com/v0/item/{i}.json").json() or {}).get("url")
        except Exception: return None
    with cf.ThreadPoolExecutor(24) as p: return sorted({u for u in p.map(one, ids[:700]) if u})
def safe(name, f):
    try: r = f(); print(f"set {name}: {len(r)}", flush=True); return r
    except Exception as e: print(f"set {name}: unavailable ({e!r})", flush=True); return []
sample = lambda x, n: random.sample(x, min(n, len(x)))
phish = safe("phishing", lambda: sample([l.strip() for l in get("https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt").text.splitlines() if l.startswith("http")], 400))
mal = safe("malware", lambda: sample([l.strip() for l in get("https://urlhaus.abuse.ch/downloads/text_recent/").text.splitlines() if l.startswith("http")], 400))
links = safe("benign_links", lambda: sample(benign_links(), 400))
home = [f"https://{d}/" for d in "google.com facebook.com youtube.com github.com microsoft.com apple.com amazon.com wikipedia.org python.org dbs.com.sg ocbc.com gov.sg paypal.com linkedin.com netflix.com stackoverflow.com huggingface.co pypi.org anthropic.com openai.com reddit.com nytimes.com bbc.co.uk singtel.com grab.com".split()]
deep = ["https://docs.python.org/3/library/asyncio.html","https://github.com/protectai/llm-guard/blob/main/README.md","https://en.wikipedia.org/wiki/Phishing","https://www.paypal.com/signin","https://accounts.google.com/o/oauth2/v2/auth?client_id=abc&redirect_uri=https%3A%2F%2Fexample.com","https://pypi.org/project/transformers/","https://stackoverflow.com/questions/11227809/why-is-processing-a-sorted-array-faster","https://www.amazon.com/dp/B08N5WRWNW","http://localhost:8000/healthz","https://learn.microsoft.com/en-us/azure/"]
sets = {"homepages": home, "everyday": deep, "news_links": links, "phishing": phish, "malware": mal}
tests = ["https://google.com/.","https://google.com/","https://facebook.com/.","http://socialsocietyedu.com/components/com_wa/config.bin","http://facebuk.co/signup.html"]
MODELS = sys.argv[1:]
rows = []
for name in MODELS:
    try:
        info = HfApi().model_info(name); lic = (info.card_data or {}).get("license") if info.card_data else None
        files = [s.rfilename for s in info.siblings]
        tok = AutoTokenizer.from_pretrained(name, revision=info.sha)
        if any(f.endswith(".onnx") for f in files) and not any(f.endswith((".safetensors", ".bin")) for f in files):
            import onnxruntime as ort
            from huggingface_hub import hf_hub_download
            from transformers import AutoConfig
            sess = ort.InferenceSession(hf_hub_download(name, "model.onnx", revision=info.sha)); cfg = AutoConfig.from_pretrained(name, revision=info.sha)
            names = {i.name for i in sess.get_inputs()}
            run = lambda b: torch.tensor(sess.run(None, {k: v.numpy() for k, v in b.items() if k in names})[0])
        else:
            m = AutoModelForSequenceClassification.from_pretrained(name, revision=info.sha).eval(); cfg = m.config
            run = lambda b: m(**{k: v for k, v in b.items() if k != "token_type_ids"}).logits
        lab = {int(k): v for k, v in cfg.id2label.items()}
        ben = [i for i, l in lab.items() if l.lower() in ("benign", "safe", "legitimate", "label_0", "0", "good")]
        assert len(ben) == 1, f"unclear labels {lab}"
        def score(us):
            out = []
            with torch.no_grad():
                for i in range(0, len(us), 32):
                    p = run(tok(us[i:i+32], return_tensors="pt", padding=True, truncation=True, max_length=128)).softmax(-1)
                    mask = [j for j in range(p.shape[1]) if j != ben[0]]
                    out += p[:, mask].max(-1).values.tolist()  # same rule as the scanner: highest malicious label
            return out
        t = time.time(); flagged = {}
        for s, us in sets.items():
            sc = score(us); flagged[s] = f"{100*sum(x > .5 for x in sc)/len(us):.1f}%" if us else "n/a"
        ms = 1000*(time.time()-t)/max(1, sum(map(len, sets.values())))
        print(json.dumps({"model": name, "sha": info.sha, "license": lic, "labels": lab, "safetensors": any(f.endswith(".safetensors") for f in files), "downloads": info.downloads, "flagged": flagged, "ms_per_url": round(ms, 1), "tests": dict(zip(tests, [round(x, 3) for x in score(tests)]))}), flush=True)
        rows.append((name, flagged))
    except Exception as e:
        print("FAILED", name, repr(e)[:300], flush=True)
print("torch", torch.__version__, "transformers", transformers.__version__)

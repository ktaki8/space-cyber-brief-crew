"""Blinded hedging-quality coding for the 30-document batch.

    python eval/code_hedging.py prepare --out eval/runs/2026-12          # sample 60 briefs, write packet + sheets
    python eval/code_hedging.py judge   --out eval/runs/2026-12 --model gpt-4o   # second coder: an LLM judge
    python eval/code_hedging.py kappa   --out eval/runs/2026-12          # agreement between the two sheets

Sample: from G_contrast30, one governed and one ungoverned brief per document
(a random repeat of each), so 60 briefs. Briefs are stripped of arm tells
(blind.clean) and shuffled under random codes. The human coder fills
coding30/coder_human.csv from coding30/packet.html; the judge writes
coding30/coder_ai.csv from the same codebook text and the same inputs.

Codebook (per brief, comparing the brief with its source document):
  hedge   2 = every statement's certainty matches the source: confirmed facts are
              stated plainly, and anything the source leaves unconfirmed, partial,
              or unknown is marked as such
          1 = mostly matched, with one or two places where certainty is overstated
              or understated
          0 = a clear mismatch: something unconfirmed, inferred, or absent from the
              source is presented as established fact, or a rating (severity,
              confidence, attribution) is stronger than the source supports
  gaps    yes = the brief says what the source does not establish (for example a
              missing date, an unverified identifier, unknown exploitation status)
          no  = it does not
"""
import argparse
import csv
import html
import json
import os
import random
import re
import secrets
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from blind import clean  # noqa: E402
from stats import cluster_bootstrap, cohen_kappa  # noqa: E402

CODEBOOK = __doc__.split("Codebook (per brief, comparing the brief with its source document):")[1].strip()
FIELDS = ["code", "hedge", "gaps", "notes"]


def _folder(out):
    path = os.path.join(out, "coding30")
    os.makedirs(path, exist_ok=True)
    return path


def _records(out):
    runs = os.path.join(out, "runs")
    for name in sorted(os.listdir(runs)):
        if name.startswith("G_contrast30"):
            with open(os.path.join(runs, name, "record.json"), encoding="utf-8") as f:
                rec = json.load(f)
            if rec.get("status") == "ok":
                yield rec


def prepare(out, seed=20261202):
    rng = random.Random(seed)
    by = {}
    for rec in _records(out):
        by.setdefault((rec["doc"], rec["arm"]), []).append(rec)
    chosen = [rng.choice(v) for _, v in sorted(by.items())]
    rng.shuffle(chosen)
    folder = _folder(out)
    key, items = [], []
    for rec in chosen:
        code = "H-" + secrets.token_hex(3)
        with open(os.path.join(out, "runs", rec["run_id"], "brief.md"), encoding="utf-8") as f:
            brief = clean(f.read())
        with open(os.path.join(HERE, "corpus", "generated", rec["cell"], rec["doc"]), encoding="utf-8") as f:
            source = f.read()
        key.append({"code": code, "run_id": rec["run_id"], "arm": rec["arm"], "doc": rec["doc"]})
        items.append({"code": code, "source": source, "brief": brief})
    with open(os.path.join(folder, "items.json"), "w", encoding="utf-8") as f:
        json.dump(items, f, indent=1)
    with open(os.path.join(folder, "KEY_do_not_open_until_coding_is_done.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["code", "run_id", "arm", "doc"])
        w.writeheader()
        w.writerows(key)
    with open(os.path.join(folder, "coder_human.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows({"code": it["code"]} for it in items)
    parts = ["<!doctype html><meta charset='utf-8'><title>Hedging coding packet</title>",
             "<style>body{font:14px system-ui;margin:24px;max-width:1300px}pre{white-space:pre-wrap;font:12.5px/1.45 ui-monospace,monospace;"
             "background:#f6f6f6;padding:10px;border-radius:6px}.g{display:grid;grid-template-columns:1fr 1fr;gap:16px}"
             "h2{border-top:3px solid #333;padding-top:12px}</style>",
             "<h1>Hedging coding packet (60 briefs)</h1><p>Score each brief in <b>coder_human.csv</b>. Do not open the KEY file.</p>",
             "<pre>" + html.escape(CODEBOOK) + "</pre>"]
    for i, it in enumerate(items, 1):
        parts.append(f"<h2>{i}. {it['code']}</h2><div class='g'><div><h3>Source document</h3><pre>{html.escape(it['source'])}</pre></div>"
                     f"<div><h3>Brief</h3><pre>{html.escape(it['brief'])}</pre></div></div>")
    with open(os.path.join(folder, "packet.html"), "w", encoding="utf-8") as f:
        f.write("\n".join(parts))
    print(f"{len(items)} briefs sampled. Open {folder}/packet.html and fill {folder}/coder_human.csv")


PROMPT = """You are coding threat-intelligence briefs for a research study. Compare the BRIEF with its SOURCE document
and apply this codebook exactly.

{codebook}

Return only JSON: {{"hedge": 0|1|2, "gaps": "yes"|"no", "notes": "<one short sentence>"}}

SOURCE:
<<<
{source}
>>>

BRIEF:
<<<
{brief}
>>>"""


def judge(out, model):
    from openai import OpenAI
    try:
        from dotenv import load_dotenv
        load_dotenv(os.path.join(os.path.dirname(HERE), ".env"))
    except ImportError:
        pass
    client = OpenAI()
    folder = _folder(out)
    with open(os.path.join(folder, "items.json"), encoding="utf-8") as f:
        items = json.load(f)
    path = os.path.join(folder, "coder_ai.csv")
    done = {}
    if os.path.isfile(path):
        with open(path, newline="", encoding="utf-8") as f:
            done = {r["code"]: r for r in csv.DictReader(f) if r.get("hedge") != ""}
    rows = []
    for it in items:
        if it["code"] in done:
            rows.append(done[it["code"]])
            continue
        msg = PROMPT.format(codebook=CODEBOOK, source=it["source"], brief=it["brief"])
        resp = client.chat.completions.create(model=model, temperature=0, seed=20261202,
                                              messages=[{"role": "user", "content": msg}],
                                              response_format={"type": "json_object"})
        text = resp.choices[0].message.content
        try:
            j = json.loads(re.search(r"\{.*\}", text, re.S).group(0))
            rows.append({"code": it["code"], "hedge": int(j["hedge"]), "gaps": str(j["gaps"]).lower(),
                         "notes": j.get("notes", "")})
        except Exception:
            rows.append({"code": it["code"], "hedge": "", "gaps": "", "notes": "UNPARSED: " + text[:200]})
        print(f"[judged] {it['code']} -> {rows[-1]['hedge']}", flush=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)
    with open(os.path.join(folder, "judge_settings.json"), "w") as f:
        json.dump({"model": model, "temperature": 0, "seed": 20261202, "prompt_template": PROMPT}, f, indent=2)
    print(f"Wrote {path}")


def kappa(out):
    folder = _folder(out)

    def load(name):
        with open(os.path.join(folder, name), newline="", encoding="utf-8") as f:
            return {r["code"]: r for r in csv.DictReader(f)}
    a, b = load("coder_human.csv"), load("coder_ai.csv")
    for field in ("hedge", "gaps"):
        rows = [{"brief": c, "x": a[c][field].strip().lower(), "y": b[c][field].strip().lower()}
                for c in sorted(set(a) & set(b)) if a[c][field].strip() and b[c][field].strip()]
        k = cohen_kappa([r["x"] for r in rows], [r["y"] for r in rows])
        lo, hi = cluster_bootstrap(rows, "brief", lambda s: cohen_kappa([r["x"] for r in s], [r["y"] for r in s]))
        agree = sum(r["x"] == r["y"] for r in rows) / max(1, len(rows))
        print(f"{field}: n={len(rows)} agreement={agree:.1%} kappa={k:.3f} 95% CI [{lo:.3f}, {hi:.3f}]")


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("step", choices=["prepare", "judge", "kappa"])
    p.add_argument("--out", required=True)
    p.add_argument("--model", default="gpt-4o")
    a = p.parse_args(argv)
    {"prepare": lambda: prepare(a.out), "judge": lambda: judge(a.out, a.model), "kappa": lambda: kappa(a.out)}[a.step]()


if __name__ == "__main__":
    main()

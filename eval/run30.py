"""One command for the whole December 2026 batch.

    python eval/run30.py

Runs the 840 runs (E_factorial30 480, G_contrast30 300, I_inject30 60) with
gpt-4o-mini at temperature 0.2 and the fixed seed, scores them, samples the 60
briefs for hedging coding, runs the AI second coder, and zips everything the
analysis needs into eval/runs/2026-12/results30.zip. Safe to re-run: finished
runs are skipped, so an interrupted batch resumes where it stopped.
"""
import os
import subprocess
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join("eval", "runs", "2026-12")
PY = sys.executable


def step(*args):
    print("\n>>>", " ".join(args), flush=True)
    code = subprocess.call([PY, *args], cwd=ROOT)
    if code:
        sys.exit(f"Step failed with exit code {code}. Fix the error above, then run python eval/run30.py again.")


def main():
    if not os.getenv("OPENAI_API_KEY"):
        import getpass
        key = getpass.getpass("Paste your OpenAI API key and press Enter (nothing will show as you paste): ").strip()
        if not key.startswith("sk-"):
            sys.exit("That does not look like an OpenAI key (it should start with sk-). Run the command again.")
        os.environ["OPENAI_API_KEY"] = key  # this window only; never written to disk
    model = os.getenv("MODEL", "gpt-4o-mini")
    judge = os.getenv("JUDGE_MODEL", "gpt-4o")
    exps = ["--experiments", "E_factorial30", "G_contrast30", "I_inject30"]
    import json
    import shutil
    runs = os.path.join(ROOT, OUT, "runs")
    if os.path.isdir(runs):  # retry runs that failed in an earlier attempt
        for name in os.listdir(runs):
            path = os.path.join(runs, name, "record.json")
            if not os.path.isfile(path) or json.load(open(path, encoding="utf-8")).get("status") != "ok":
                shutil.rmtree(os.path.join(runs, name), ignore_errors=True)
    # Smoke test: three real runs first, and stop if any of them failed.
    step("eval/run_experiment.py", "--model", model, "--out", OUT, *exps, "--limit", "3")
    for name in sorted(os.listdir(runs)):
        rec = json.load(open(os.path.join(runs, name, "record.json"), encoding="utf-8"))
        if rec.get("status") != "ok":
            print(rec.get("error", "")[-1500:])
            sys.exit(f"Run {name} failed (error above). Nothing else was run. Send a screenshot of this window to Claude.")
    print("\nSmoke test passed: the first runs worked. Starting the full batch (about 7 hours).", flush=True)
    step("eval/run_experiment.py", "--model", model, "--out", OUT, *exps)
    step("eval/score30.py", "--out", OUT)
    if not os.path.isfile(os.path.join(ROOT, OUT, "coding30", "items.json")):
        step("eval/code_hedging.py", "prepare", "--out", OUT)
    step("eval/code_hedging.py", "judge", "--out", OUT, "--model", judge)
    zpath = os.path.join(ROOT, OUT, "results30.zip")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        base = os.path.join(ROOT, OUT)
        for folder, _, files in os.walk(base):
            for name in files:
                if name.endswith(".zip"):
                    continue
                full = os.path.join(folder, name)
                z.write(full, os.path.relpath(full, base))
    print(f"\nDONE. Send this file to Claude: {zpath}")
    print(f"Then code the 60 briefs: open {OUT}/coding30/packet.html and fill {OUT}/coding30/coder_human.csv")


if __name__ == "__main__":
    main()

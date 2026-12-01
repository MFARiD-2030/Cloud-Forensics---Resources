#!/usr/bin/env python3
"""Rebuild Table XV and Table XVII of the paper from results/*.json (Markdown output)."""
import json, os

ROOT = os.path.dirname(os.path.abspath(__file__))
R = json.load(open(os.path.join(ROOT, "results", "results.json")))
S = json.load(open(os.path.join(ROOT, "results", "scoring.json")))

LABEL = {"Baseline (no CF-DFIM readiness)": "Baseline (no readiness)",
         "CF-DFIM, full": "CF-DFIM, full",
         "CF-DFIM without data events": "Without data events",
         "CF-DFIM without forensic copy": "Without forensic copy",
         "CF-DFIM without identity pivot": "Without identity pivoting"}
def pct(x): return f"{x:g}%"

t15 = [f"TABLE XV - Simulation results (mean of {R['runs']} runs)", "",
       "| Configuration | Recall | Scope | Phases | Backdoor found |", "|---|---|---|---|---|"]
for k, v in R["configs"].items():
    t15.append(f"| {LABEL[k]} | {pct(v['recall'][0])} | {pct(v['scope'][0])} | {v['phases_of_5']:g} of 5 | "
               f"{'Yes' if v['backdoor'] == 100 else 'No' if v['backdoor'] == 0 else str(v['backdoor']) + '%'} |")
t15 += ["", "Recall = share of attack events attributed; Scope = share of exfiltrated records identified; "
        "Phases = attack phases (of 5) with at least one attributed event."]

M = ["PICERL", "NIST SP 800-61r3", "ISO/IEC 27043", "Martini and Choo", "CF-DFIM"]
rows = [("Original (16)", "original"), ("Without Saudi criterion (14)", "drop_saudi"),
        ("Generic criteria only (10)", "generic_only"), ("CF-DFIM Partial where untested (16)", "cfdfim_unproven_partial")]
t17 = ["TABLE XVII - Sensitivity of the comparative scores", "",
       "| Scoring variant (maximum) | PICERL | NIST r3 | ISO 27043 | M. & C. | CF-DFIM |", "|---|---|---|---|---|---|"]
for lab, key in rows:
    t17.append(f"| {lab} | " + " | ".join(str(S[key][m]) for m in M) + " |")
p = S["perturbation"]
t17 += ["", f"Random +/-1 perturbation (10,000 draws): CF-DFIM strictly first in {p['cf_first_strict_pct']:.1f}% "
        f"of draws, tied in {p['tie_pct']:.1f}%."]

out = "\n".join(t15 + ["", ""] + t17) + "\n"
open(os.path.join(ROOT, "results", "tables.md"), "w").write(out)
print(out)

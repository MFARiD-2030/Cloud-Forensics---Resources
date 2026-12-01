#!/usr/bin/env python3
"""
Sensitivity analysis of the comparative scores (Table XVII of the paper).

Reads the ratings of Table XVI from ../config/scoring_matrix.json and tests
how much the ranking depends on the authors' scoring:
  1. Original totals (Table XVI).
  2. Without the Saudi regulatory criterion.
  3. Generic criteria only (drops the cloud- and Saudi-specific criteria).
  4. CF-DFIM downgraded to Partial on the criteria not yet tested empirically.
  5. Random perturbation: every rating of every model moves one level down
     (p = 0.25), stays (p = 0.5) or moves one level up (p = 0.25), clamped to
     0..2, over 10,000 seeded draws.

Standard library only. Usage: python3 scoring_sensitivity.py
"""
import json, os, random

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def main():
    C = json.load(open(os.path.join(ROOT, "config", "scoring_matrix.json"), encoding="utf-8"))
    lv, crit = C["levels"], C["criteria"]
    M = {m: [lv[r] for r in rs] for m, rs in C["ratings"].items()}   # insertion order is kept
    V = C["variants"]
    out = {"original": {k: sum(v) for k, v in M.items()}}
    drop = [crit.index(c) for c in V["without_saudi"]]
    out["drop_saudi"] = {k: sum(x for j, x in enumerate(v) if j not in drop) for k, v in M.items()}
    gen = [crit.index(c) for c in V["generic_only_excludes"]]
    out["generic_only"] = {k: sum(x for j, x in enumerate(v) if j not in gen) for k, v in M.items()}
    cf = M["CF-DFIM"][:]
    for c in V["cfdfim_partial_where_untested"]:
        cf[crit.index(c)] = lv["Partial"]
    out["cfdfim_unproven_partial"] = dict(out["original"], **{"CF-DFIM": sum(cf)})
    P = C["perturbation"]
    rng = random.Random(P["seed"]); wins = ties = 0; margins = []
    for _ in range(P["draws"]):
        s = {k: sum(min(2, max(0, x + rng.choice(P["step_choices"]))) for x in v) for k, v in M.items()}
        best = max(v for k, v in s.items() if k != "CF-DFIM")
        if s["CF-DFIM"] > best: wins += 1
        elif s["CF-DFIM"] == best: ties += 1
        margins.append(s["CF-DFIM"] - best)
    n = P["draws"]
    out["perturbation"] = {"cf_first_strict_pct": 100 * wins / n, "tie_pct": 100 * ties / n,
                           "mean_margin": sum(margins) / n, "min_margin": min(margins)}
    os.makedirs(os.path.join(ROOT, "results"), exist_ok=True)
    json.dump(out, open(os.path.join(ROOT, "results", "scoring.json"), "w"), indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()

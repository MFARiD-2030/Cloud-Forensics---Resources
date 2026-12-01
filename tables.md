TABLE XV - Simulation results (mean of 30 runs)

| Configuration | Recall | Scope | Phases | Backdoor found |
|---|---|---|---|---|
| Baseline (no readiness) | 0.8% | 0% | 2 of 5 | No |
| CF-DFIM, full | 100% | 100% | 5 of 5 | Yes |
| Without data events | 1.6% | 0% | 4 of 5 | Yes |
| Without forensic copy | 1.6% | 0% | 4 of 5 | Yes |
| Without identity pivoting | 59.9% | 60% | 3 of 5 | No |

Recall = share of attack events attributed; Scope = share of exfiltrated records identified; Phases = attack phases (of 5) with at least one attributed event.


TABLE XVII - Sensitivity of the comparative scores

| Scoring variant (maximum) | PICERL | NIST r3 | ISO 27043 | M. & C. | CF-DFIM |
|---|---|---|---|---|---|
| Original (16) | 5 | 8 | 6 | 5 | 16 |
| Without Saudi criterion (14) | 5 | 8 | 6 | 5 | 14 |
| Generic criteria only (10) | 5 | 7 | 6 | 3 | 10 |
| CF-DFIM Partial where untested (16) | 5 | 8 | 6 | 5 | 11 |

Random +/-1 perturbation (10,000 draws): CF-DFIM strictly first in 99.6% of draws, tied in 0.3%.

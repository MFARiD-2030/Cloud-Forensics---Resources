# Laboratory protocol (Table XVIII)

**Status: prepared, not yet executed.** No laboratory results are included in this repository or reported in the paper. When the script has been run, its output (`cfdfim_lab_results.zip`) will be added here and the paper's Section VIII-D updated.

`cfdfim_lab.sh` reproduces the reference scenario in a real AWS account from AWS CloudShell, using only synthetic records and a decoy identity whose permissions are capped by a permissions boundary to the lab's own resources. Use a dedicated test account, never a production account. Expected cost is a few cents (one t3.micro for under an hour, a few hundred S3 data events, a few MB of storage).

| Stage | Command | Wait before next stage |
|---|---|---|
| L2 readiness: object-locked forensic bucket, multi-region trail with log-file validation, S3 data events, 200 synthetic records, decoy key | `./cfdfim_lab.sh setup` | 2–3 min |
| Scripted attack; ground truth recorded in `results/ground_truth.jsonl` | `./cfdfim_lab.sh attack` | 15 min |
| L7 containment, L4 acquisition, L5 hash register, L6 analysis → `results/analysis.json`, `results/timeline.csv` | `./cfdfim_lab.sh collect` | until 2 h after the attack |
| CloudTrail digest validation and re-hashing | `./cfdfim_lab.sh validate` | — |
| Package results (secret keys removed) | `./cfdfim_lab.sh package` | — |
| Delete everything the lab created | `./cfdfim_lab.sh cleanup` | — |

Measures and pass criteria are listed in Table XVIII of the paper.

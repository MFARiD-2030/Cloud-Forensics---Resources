#!/usr/bin/env python3
"""
CF-DFIM simulation-based validation (Table XV of the paper).

Generates seven days of synthetic, CloudTrail-style management and data events
for one tenant, injects the reference leaked-key attack, and applies the
CF-DFIM readiness (L2), acquisition/preservation (L4/L5) and analysis (L6)
steps under five configurations. All randomness is seeded, so every number
in Table XV can be reproduced exactly.

Standard library only (verified with Python 3.13.18; no third-party packages).

Examples
  python3 cfdfim_sim.py                          # 30 runs -> ../results/
  python3 cfdfim_sim.py --runs 5                 # quick check (different means)
  python3 cfdfim_sim.py --export-seed 1000       # also write example files -> ../examples/

IMPORTANT: all data produced by this script is synthetic. No real cloud
account, real attacker or real personal data is involved.
"""
import argparse, csv, gzip, hashlib, io, json, os, platform, random, statistics, sys, time, uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DAY = 86400
LEAKED = "AKIALEAKED0001"          # the leaked access key (reference scenario)
BASE_TIME = datetime(2026, 1, 4, tzinfo=timezone.utc)   # arbitrary t=0 used only for example timestamps


def load_config(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


@dataclass
class Event:
    t: int                      # seconds since the start of the 7-day window
    key: str                    # access key ID that made the call
    name: str                   # API action
    kind: str                   # "mgmt" or "data"
    resource: str = ""
    attack: bool = False        # ground-truth label (never visible to the analysis)
    extra: dict = field(default_factory=dict)

    def raw(self):
        return json.dumps(self.__dict__, sort_keys=True).encode()


# ----------------------------------------------------------------- data generation
def gen_run(seed, C):
    """Return (events, backdoor_key, stolen_objects, t_delete).

    The order of random calls is part of the specification: changing it
    changes every number in Table XV.
    """
    rng = random.Random(seed)
    benign_ids = [f"AKIAUSER{i:04d}" for i in range(C["benign_identities"])]
    pii = C["pii_prefix"]
    ev = []
    # Benign background traffic
    for d in range(C["days"]):
        for _ in range(rng.randint(*C["benign_mgmt_events_per_day"])):
            ev.append(Event(d * DAY + rng.randrange(DAY), rng.choice(benign_ids),
                            rng.choice(C["benign_mgmt_actions"]), "mgmt"))
        for _ in range(rng.randint(*C["benign_data_events_per_day"])):
            pfx = rng.choice(C["data_prefixes"])
            ev.append(Event(d * DAY + rng.randrange(DAY), rng.choice(benign_ids),
                            rng.choice(C["benign_data_actions"]), "data",
                            f"{pfx}obj{rng.randrange(C['object_space'])}"))
    # Scripted attack (ground truth)
    lo, hi = C["attack_start_day"]
    t = rng.randint(lo, hi) * DAY + rng.randrange(C["attack_start_offset_max_s"])
    phase = ["enumeration"]

    def a(name, kind="mgmt", res="", key=LEAKED, gap=tuple(C["attack_gap_s"]), **extra):
        nonlocal t
        t += rng.randint(*gap)
        extra["phase"] = phase[0]
        ev.append(Event(t, key, name, kind, res, True, extra))

    for n in C["enumeration_actions"]:
        a(n)
    phase[0] = "persistence"
    backdoor = f"AKIABACK{rng.randrange(10**6):06d}"
    a("CreateUser", res="svc-backup"); a("CreateAccessKey", res="svc-backup", new_key=backdoor)
    a("AttachUserPolicy", res="svc-backup")
    phase[0] = "exfiltration"
    n_obj = rng.randint(*C["exfil_objects"])
    stolen = rng.sample(range(C["object_space"]), n_obj)
    for i, o in enumerate(stolen):
        a("GetObject", "data", f"{pii}obj{o}",
          key=LEAKED if i < n_obj * C["exfil_share_leaked_key"] else backdoor,
          gap=tuple(C["exfil_gap_s"]))
    phase[0] = "resource hijacking"
    for _ in range(rng.randint(*C["mining_instances"])):
        a("RunInstances", res=C["mining_instance_type"], key=backdoor)
    phase[0] = "anti-forensics"
    a("StopLogging", res="org-trail", key=backdoor)
    a("DeleteTrail", res="org-trail", key=backdoor)
    ev.sort(key=lambda e: e.t)
    return ev, backdoor, set(f"{pii}obj{o}" for o in stolen), t


# ----------------------------------------------------------------- CF-DFIM steps
def run_config(ev, backdoor, stolen, t_delete, cfg, C, details=False):
    """Apply one configuration. cfg keys: data_events, forensic_copy, pivot."""
    # L2 readiness - which events survive to be acquired.
    #  * Management events: assumed to survive in the CSP's built-in event history
    #    (e.g. AWS CloudTrail's 90-day event history), which the tenant cannot delete.
    #  * Data events: recorded only if enabled, and stored only in the trail's log
    #    bucket. Without a separate forensic copy, that bucket is in the production
    #    account and the attacker deletes it at t_delete (the DeleteTrail step).
    available = [e for e in ev if e.kind == "mgmt" or
                 (cfg["data_events"] and (cfg["forensic_copy"] or e.t > t_delete))]
    # L4/L5 acquisition and preservation: export in fixed chunks, SHA-256 each chunk
    chunks = {}
    for e in available:
        chunks.setdefault(e.t // C["chunk_seconds"], []).append(e)
    register = {k: hashlib.sha256(b"".join(x.raw() for x in v)).hexdigest() for k, v in chunks.items()}
    # Simulated post-acquisition alteration: drop the last event of N random chunks
    trng = random.Random(len(available))
    tampered = set(trng.sample(sorted(chunks), min(C["tampered_chunks"], len(chunks))))
    for k in tampered:
        chunks[k] = chunks[k][:-1]
    detected = {k for k in chunks
                if hashlib.sha256(b"".join(x.raw() for x in chunks[k])).hexdigest() != register[k]}
    # L6 analysis: attribute by the leaked key, then pivot to keys it created
    keys = {LEAKED}
    if cfg["pivot"]:
        for e in available:
            if e.key in keys and e.name == "CreateAccessKey":
                keys.add(e.extra.get("new_key", ""))
    found = [e for e in available if e.key in keys]
    truth = [e for e in ev if e.attack]
    tp = sum(1 for e in found if e.attack)
    read_objs = {e.resource for e in found if e.name == "GetObject"}
    res = dict(recall=tp / len(truth),
               precision=tp / len(found) if found else 0.0,
               scope=len(read_objs & stolen) / len(stolen),
               backdoor=backdoor in keys,
               tamper_detect=len(detected & tampered) / max(1, len(tampered)),
               false_alarm=len(detected - tampered),
               phases=len({e.extra["phase"] for e in found if e.attack}))
    if details:
        res["_register"] = register
        res["_tampered"] = sorted(tampered)
        res["_detected"] = sorted(detected)
        res["_chunk_sizes"] = {k: len(v) for k, v in chunks.items()}
        res["_keys"] = sorted(keys)
        res["_found"] = found
    return res


# ----------------------------------------------------------------- example export
SOURCES = {"GetObject": "s3", "PutObject": "s3", "ListBuckets": "s3", "GetBucketPolicy": "s3",
           "DescribeInstances": "ec2", "RunInstances": "ec2", "CreateTags": "ec2", "DescribeRegions": "ec2",
           "ListUsers": "iam", "ListRoles": "iam", "CreateUser": "iam", "CreateAccessKey": "iam",
           "AttachUserPolicy": "iam", "AssumeRole": "sts", "GetCallerIdentity": "sts",
           "PutMetricData": "monitoring", "StopLogging": "cloudtrail", "DeleteTrail": "cloudtrail"}


def to_cloudtrail(e, seed, i):
    """Map an Event to a CloudTrail-style record (ground-truth label removed)."""
    ts = (BASE_TIME + timedelta(seconds=e.t)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rec = {"eventVersion": "1.10", "eventTime": ts,
           "eventSource": f"{SOURCES.get(e.name, 'unknown')}.amazonaws.com",
           "eventName": e.name, "awsRegion": "me-central-1",
           "userIdentity": {"type": "IAMUser", "accessKeyId": e.key},
           "eventCategory": "Data" if e.kind == "data" else "Management",
           "eventID": str(uuid.uuid5(uuid.NAMESPACE_URL, f"cfdfim/{seed}/{i}"))}
    if e.kind == "data":
        rec["requestParameters"] = {"bucketName": "tenant-data", "key": e.resource}
    elif e.resource:
        rec["requestParameters"] = {"resource": e.resource}
    if e.name == "CreateAccessKey" and e.extra.get("new_key"):
        rec["responseElements"] = {"accessKey": {"accessKeyId": e.extra["new_key"], "status": "Active"}}
    return rec


def export_examples(seed, C, outdir):
    os.makedirs(outdir, exist_ok=True)
    ev, backdoor, stolen, t_del = gen_run(seed, C)
    idx = {id(e): i for i, e in enumerate(ev)}
    # 1) Full labelled dataset for one run (JSON Lines, gzip)
    gz_path = os.path.join(outdir, f"dataset_seed{seed}.jsonl.gz")
    with open(gz_path, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz, \
            io.TextIOWrapper(gz, encoding="utf-8") as fh:   # mtime=0 keeps the file byte-identical across runs
        for i, e in enumerate(ev):
            fh.write(json.dumps({"i": i, "t": e.t, "key": e.key, "name": e.name, "kind": e.kind,
                                 "resource": e.resource, "attack": e.attack,
                                 "phase": e.extra.get("phase", ""), "new_key": e.extra.get("new_key", "")}) + "\n")
    # 2) Ground truth for that run
    atk = [e for e in ev if e.attack]
    json.dump({"seed": seed, "leaked_key": LEAKED, "backdoor_key": backdoor,
               "attack_start_t": atk[0].t, "attack_end_t": t_del, "attack_events": len(atk),
               "events_total": len(ev),
               "events_by_phase": {p: sum(1 for e in atk if e.extra["phase"] == p)
                                   for p in ["enumeration", "persistence", "exfiltration",
                                             "resource hijacking", "anti-forensics"]},
               "stolen_objects": sorted(stolen)},
              open(os.path.join(outdir, f"ground_truth_seed{seed}.json"), "w"), indent=1)
    # 3) One example log file: the hour in which the attack starts, as a CloudTrail-style file
    hour = atk[0].t // 3600
    recs = [to_cloudtrail(e, seed, idx[id(e)]) for e in ev if e.t // 3600 == hour]
    json.dump({"_note": f"SYNTHETIC CloudTrail-style log generated by cfdfim_sim.py (seed {seed}, hour {hour}). "
                        "Not real AWS data. Timestamps use an arbitrary start of 2026-01-04T00:00:00Z.",
               "Records": recs},
              open(os.path.join(outdir, f"cloudtrail_log_example_seed{seed}_hour{hour}.json"), "w"), indent=1)
    # 4) Outputs for every configuration on that run, incl. the L5 hash register
    out = {}
    for name, cfg in C["configurations"].items():
        r = run_config(ev, backdoor, stolen, t_del, cfg, C, details=True)
        if name == "CF-DFIM, full":
            with open(os.path.join(outdir, f"hash_register_seed{seed}_full.csv"), "w", newline="") as fh:
                w = csv.writer(fh); w.writerow(["chunk_hour", "events_after_alteration", "sha256_at_acquisition",
                                                "altered_after_acquisition", "detected_on_reverification"])
                for k in sorted(r["_register"]):
                    w.writerow([k, r["_chunk_sizes"][k], r["_register"][k], k in r["_tampered"], k in r["_detected"]])
            with open(os.path.join(outdir, f"timeline_seed{seed}_full.csv"), "w", newline="") as fh:
                w = csv.writer(fh); w.writerow(["eventTime", "accessKeyId", "eventName", "resource"])
                for e in r["_found"]:
                    w.writerow([(BASE_TIME + timedelta(seconds=e.t)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                e.key, e.name, e.resource])
        out[name] = {k: v for k, v in r.items() if not k.startswith("_")}
        out[name]["keys_identified"] = r["_keys"]
    json.dump({"seed": seed, "results": out}, open(os.path.join(outdir, f"run_result_seed{seed}.json"), "w"), indent=1)


# ----------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=os.path.join(ROOT, "config", "simulation_config.json"))
    ap.add_argument("--runs", type=int, help="override the number of runs in the config")
    ap.add_argument("--out", default=os.path.join(ROOT, "results"))
    ap.add_argument("--export-seed", type=int, help="also write example files for this seed")
    ap.add_argument("--examples", default=os.path.join(ROOT, "examples"))
    args = ap.parse_args()
    C = load_config(args.config)
    runs = args.runs or C["runs"]
    os.makedirs(args.out, exist_ok=True)
    t0 = time.time()
    res = {c: [] for c in C["configurations"]}
    sizes, per_run = [], []
    for s in range(runs):
        seed = C["seed_start"] + s
        ev, backdoor, stolen, t_del = gen_run(seed, C)
        sizes.append((len(ev), sum(e.attack for e in ev)))
        for c, cfg in C["configurations"].items():
            r = run_config(ev, backdoor, stolen, t_del, cfg, C)
            res[c].append(r)
            per_run.append([seed, c, len(ev), sizes[-1][1], r["recall"], r["precision"], r["scope"],
                            r["backdoor"], r["tamper_detect"], r["false_alarm"], r["phases"]])
    out = {"runs": runs,
           "events_per_run_mean": statistics.mean(x[0] for x in sizes),
           "attack_events_per_run_mean": statistics.mean(x[1] for x in sizes),
           "configs": {}}
    for c, rs in res.items():
        def ms(k):
            v = [r[k] for r in rs]
            return [round(100 * statistics.mean(v), 1), round(100 * statistics.pstdev(v), 1)]
        out["configs"][c] = dict(recall=ms("recall"), precision=ms("precision"), scope=ms("scope"),
                                 backdoor=round(100 * statistics.mean(r["backdoor"] for r in rs), 1),
                                 tamper_detect=round(100 * statistics.mean(r["tamper_detect"] for r in rs), 1),
                                 false_alarms=sum(r["false_alarm"] for r in rs),
                                 phases_of_5=round(statistics.mean(r["phases"] for r in rs), 2))
    json.dump(out, open(os.path.join(args.out, "results.json"), "w"), indent=1)
    with open(os.path.join(args.out, "per_run_results.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["seed", "configuration", "events_total", "attack_events", "recall", "precision", "scope",
                    "backdoor_found", "tamper_detection_rate", "false_alarms", "phases_seen_of_5"])
        w.writerows(per_run)
    with open(os.path.join(args.out, "run_log.txt"), "w") as fh:
        fh.write(f"cfdfim_sim.py  runs={runs}  seeds={C['seed_start']}..{C['seed_start'] + runs - 1}\n"
                 f"python={platform.python_version()}  platform={platform.platform()}\n"
                 f"runtime_seconds={time.time() - t0:.1f}\n")
    if args.export_seed is not None:
        export_examples(args.export_seed, C, args.examples)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()

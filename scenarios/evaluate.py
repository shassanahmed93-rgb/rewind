"""Score the detector on many random versions of each scenario. The answers are read only here."""
from __future__ import annotations
import json, sys, tempfile
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from rewind.__main__ import investigate
from .generate import SCENARIOS, make
from .slow import SLOW

ALL = [*SCENARIOS, *SLOW]


def one(job):
    name, seed = job
    with tempfile.TemporaryDirectory() as t:
        make(name, seed, f"{t}/logs", f"{t}/answers")
        r = investigate(f"{t}/logs/{name}")
        truth = json.loads(Path(f"{t}/answers/{name}.json").read_text())
    want = {k: set(v) for k, v in truth["steps"].items()}
    attacker = set().union(*want.values()) if want else set()
    found, false = set(), 0
    for g in r["stories"]:
        for s in g:
            if want.get(s.kind, set()) & {e.ref for e in s.events}:
                found.add(s.kind)
            elif not attacker & {e.ref for e in s.events}:
                false += 1              # none of these log lines came from the attacker
    return dict(name=name, attack=truth["attack"], want=sorted(want), found=sorted(found), false=false, stories=len(r["stories"]), watched=any(want.get(s.kind, set()) & {e.ref for e in s.events} for g in r["watch"] for s in g))


def main(seeds=20, start=100, key="own"):
    jobs = [(n, s) for n in ALL for s in range(start, start + seeds)]
    with ProcessPoolExecutor() as ex:
        rows = list(ex.map(one, jobs))
    out = {}
    for n in ALL:
        rs = [r for r in rows if r["name"] == n]
        missed = Counter(k for r in rs for k in set(r["want"]) - set(r["found"]))
        out[n] = dict(runs=len(rs), attack=rs[0]["attack"], alerted=sum(bool(r["stories"]) for r in rs),
                      steps_total=sum(len(r["want"]) for r in rs), steps_found=sum(len(r["found"]) for r in rs),
                      false_steps=sum(r["false"] for r in rs), missed=dict(missed), watched=sum(r["watched"] for r in rs))
        print(n, out[n])
    p = Path("data/results.json")
    old = json.loads(p.read_text()) if p.exists() else {}
    old[key] = out
    p.write_text(json.dumps(old, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main(20, *([int(sys.argv[1]), sys.argv[2]] if len(sys.argv) > 2 else []))

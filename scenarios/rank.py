"""Replay many attacks and count how many each control stops. Every attack type counts equally."""
from __future__ import annotations
import json, tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from rewind import replay
from rewind.__main__ import investigate
from .generate import make

TYPES = ["storefront", "nightlogin", "machinespeed", "patient", "slowkeys", "slowguess", "slowweb", "trapkey", "trapfile", "unseentheft"]
VERSIONS = 5


def one(job):
    name, seed = job
    with tempfile.TemporaryDirectory() as t:
        make(name, seed, f"{t}/l", f"{t}/a")
        r = investigate(f"{t}/l/{name}")
    # An attack that Rewind did not find counts as stopped by nothing, so misses pull the scores down.
    g = max(r["stories"], key=len, default=[])
    harm = [i for i, s in enumerate(g) if s.kind in replay.HARM]
    out = []
    for m in range(2 ** len(replay.IDS)):
        res = replay.replay(g, {c for b, c in enumerate(replay.IDS) if m >> b & 1}, r["inv"], 15)
        if harm and all(res[i]["status"] in ("blocked", "lost", "contained") for i in harm):
            out.append(m)
    return name, out


def main():
    with ProcessPoolExecutor() as ex:
        rows = list(ex.map(one, [(n, s) for n in TYPES for s in range(700, 700 + VERSIONS)]))
    wins = [set(w) for _, w in rows]
    count = lambda m: sum(m in w for w in wins)
    order, have = [], 0
    while True:                                    # best next control, given the ones already chosen
        left = [b for b in range(len(replay.IDS)) if not have >> b & 1]
        b = max(left, key=lambda b: (count(have | 1 << b), -b), default=None)
        if b is None or count(have | 1 << b) == count(have):
            break
        have |= 1 << b
        order.append(dict(id=replay.IDS[b], total=count(have)))
    alone = [dict(id=c, stopped=count(1 << b), types=sorted({n for n, w in rows if 1 << b in w}, key=TYPES.index))
             for b, c in enumerate(replay.IDS)]
    alone.sort(key=lambda r: -r["stopped"])
    out = dict(attacks=len(rows), types=len(TYPES), alone=alone, order=order)
    p = Path("data/results.json")
    d = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
    d["ranking"] = out
    p.write_text(json.dumps(d, indent=1), encoding="utf-8")
    for r in alone:
        print(r)
    print(order)


if __name__ == "__main__":
    main()

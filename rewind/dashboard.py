"""Build one self-contained HTML page. It works offline and sends nothing anywhere."""
from __future__ import annotations
import json
from pathlib import Path
from . import replay
from .__main__ import SOURCE_NAMES, analyse

NAMES = dict(storefront="Stolen server keys", nightlogin="Guessed password", machinespeed="Fast break-in", slowkeys="Slow and careful", trapkey="Fake key taken")


def cases_of(folder, name):
    _, d = analyse(folder)
    cases = d.pop("cases")
    return [dict(c, **d, name=name + (f" {i + 1}" if i else "")) for i, c in enumerate(cases)], d


def render(folder, out):
    root = Path(folder)
    folders = [root] if any((root / f).exists() for f in ("access.log", "cloudtrail.jsonl", "host.jsonl")) \
        else [root / n for n in NAMES if (root / n).is_dir()] or [p for p in sorted(root.iterdir()) if p.is_dir()]
    cases = []
    for f in folders:
        cases += cases_of(f, NAMES.get(f.name, f.name))[0]
    res = Path("data/results.json")
    data = dict(cases=cases, controls=replay.CONTROLS, minutes=replay.RESPONSE_MINUTES, sources=SOURCE_NAMES,
                results=json.loads(res.read_text(encoding="utf-8")) if res.exists() else {})
    page = (Path(__file__).parent.parent / "web/template.html").read_text(encoding="utf-8")
    blob = json.dumps(data, separators=(",", ":")).replace("<", "\\u003c")
    Path(out).write_text(page.replace("/*DATA*/null", blob), encoding="utf-8", newline="\n")
    return out

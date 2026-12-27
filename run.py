"""Make the fictional logs and build the dashboard. Then open site/index.html."""
from pathlib import Path
from rewind.dashboard import render
from scenarios.generate import SCENARIOS, make

for name in [*SCENARIOS, "slowkeys", "trapkey"]:
    make(name, 3, "data/logs", "data/answers")
Path("site").mkdir(exist_ok=True)
print("Open", Path(render("data/logs", "site/index.html")).resolve())

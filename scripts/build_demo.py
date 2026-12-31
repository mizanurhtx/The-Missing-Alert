"""Bundle engine results and the same dashboard into a portable read-only preview."""
from pathlib import Path
import sys
import json
import re

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from missing_alert import __version__
from missing_alert.engine import run
from missing_alert.reports import markdown
from missing_alert.twin import PROFILES


def build():
    web = ROOT / "missing_alert/static"
    runs = {profile: run(profile) for profile in PROFILES}
    bundle = dict(config={"profiles": PROFILES, "ai": False, "version": __version__},
                  runs=runs, reports={k: markdown(r) for k, r in runs.items()})
    data = json.dumps(bundle, separators=(",", ":")).replace("<", r"\u003c")
    html = (web / "index.html").read_text(encoding="utf8")
    css = (web / "app.css").read_text(encoding="utf8")
    js = (web / "app.js").read_text(encoding="utf8")
    assert not re.search(r"</script", js, re.I)
    html = html.replace('<link rel="stylesheet" href="/static/app.css">', f"<style>{css}</style>")
    html = html.replace("<!-- EMBED -->", f"<script>window.TMA_DEMO={data}</script>")
    html = html.replace('<script src="/static/app.js"></script>', f"<script>{js}</script>")
    target = ROOT / "dist/The-Missing-Alert-Demo.html"
    target.parent.mkdir(exist_ok=True)
    target.write_text(html, encoding="utf8")
    return target


if __name__ == "__main__":
    print(build())

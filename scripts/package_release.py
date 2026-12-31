"""Build a source ZIP, preview and reference evidence from the Git index."""
import hashlib
from pathlib import Path
import subprocess
import sys
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.build_demo import build
from missing_alert import __version__
from missing_alert.engine import run
from missing_alert.reports import markdown


def package():
    demo = build()
    prefix = "The-Missing-Alert"
    target = demo.parent / f"{prefix}-v{__version__}.zip"
    paths = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0")
    tracked = [p for p in paths if p]
    dirty = subprocess.run(["git", "diff", "--quiet"], cwd=ROOT)
    if dirty.returncode:
        raise RuntimeError("Unstaged changes. Review and stage the intended source first.")
    for path in tracked:
        if (ROOT / path).is_symlink() or path.startswith(("data/", "reports/", "dist/", "local/", ".env")):
            raise ValueError("Unexpected release input")
    with ZipFile(target, "w", compression=ZIP_DEFLATED, compresslevel=9) as archive:
        for path in tracked:
            if path.endswith(".cmd"):
                content = (ROOT / path).read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
                archive.writestr(f"{prefix}/{path}", content)
            else:
                archive.write(ROOT / path, f"{prefix}/{path}")
        archive.write(demo, f"{prefix}/{demo.name}")
        for name in ("baseline", "incident", "repaired"):
            archive.writestr(f"{prefix}/reference/{name}.md", markdown(run(name)))
    with ZipFile(target) as archive:
        if archive.testzip() is not None:
            raise ValueError("Bad ZIP entry")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    target.with_suffix(".zip.sha256").write_text(f"{digest}  {target.name}\n", encoding="ascii")
    print(target, digest)


if __name__ == "__main__":
    package()

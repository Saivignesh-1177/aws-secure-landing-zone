"""Render the SCP JSON from Terraform into tests/policy/generated/.

    python tests/policy/render_scps.py           # write files
    python tests/policy/render_scps.py --check   # fail if files are stale

Uses `terraform plan` + `terraform show -json` on tests/policy/render, which
has no providers, so it runs offline. The plan file goes to a temp dir.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
RENDER_DIR = HERE / "render"
OUT_DIR = HERE / "generated"


def _tf(*args: str) -> str:
    exe = shutil.which("terraform")
    if exe is None:
        sys.exit("terraform not found on PATH")
    result = subprocess.run(
        [exe, f"-chdir={RENDER_DIR}", *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def render() -> dict[str, str]:
    _tf("init", "-input=false", "-no-color")
    with tempfile.TemporaryDirectory() as tmp:
        plan = Path(tmp) / "scp.plan"
        _tf("plan", "-input=false", "-no-color", f"-out={plan}")
        shown = json.loads(_tf("show", "-json", str(plan)))
    outputs = shown["planned_values"]["outputs"]
    files: dict[str, str] = {}
    for name, minified in sorted(outputs["documents"]["value"].items()):
        # Pretty-printed for review. The size that counts toward the 5,120
        # limit is the minified one Terraform uploads, kept in sizes.json.
        files[f"{name}.json"] = json.dumps(json.loads(minified), indent=2, sort_keys=False) + "\n"
    files["sizes.json"] = json.dumps(outputs["sizes"]["value"], indent=2, sort_keys=True) + "\n"
    return files


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare instead of writing")
    args = parser.parse_args()

    files = render()
    if args.check:
        stale = [n for n, body in files.items() if not (OUT_DIR / n).exists() or (OUT_DIR / n).read_text(encoding="utf-8") != body]
        if stale:
            print("stale generated SCPs, run render_scps.py:", ", ".join(stale))
            return 1
        print(f"generated SCPs up to date ({len(files)} files)")
        return 0

    OUT_DIR.mkdir(exist_ok=True)
    for name, body in files.items():
        (OUT_DIR / name).write_text(body, encoding="utf-8", newline="\n")
        print(f"wrote {OUT_DIR.relative_to(HERE.parent.parent) / name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

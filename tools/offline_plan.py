"""Produce a plan JSON from tests/scan without touching AWS.

    python tools/offline_plan.py [--out out/tfplan.json]

The provider gets placeholder credentials through the environment (never a
file), and every HTTP(S) request it makes is sent to a proxy on 127.0.0.1:9,
where nothing listens. If the provider ever tried an API call during plan,
the call would fail on this machine instead of reaching AWS.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "scan"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(ROOT / "out" / "tfplan.json"))
    args = parser.parse_args()

    tf = shutil.which("terraform")
    if tf is None:
        sys.exit("terraform not found on PATH")

    # init may download the provider from the public registry, so it runs
    # with the normal environment. Nothing after this point needs network.
    subprocess.run([tf, f"-chdir={FIXTURE}", "init", "-input=false", "-no-color"], check=True, stdout=subprocess.DEVNULL)

    env = dict(os.environ)
    for k in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE"):
        env.pop(k, None)
    env.update(
        {
            "AWS_ACCESS_KEY_ID": "offline-placeholder",
            "AWS_SECRET_ACCESS_KEY": "offline-placeholder",
            "AWS_EC2_METADATA_DISABLED": "true",
            "HTTPS_PROXY": "http://127.0.0.1:9",
            "HTTP_PROXY": "http://127.0.0.1:9",
            "NO_PROXY": "",
        }
    )

    with tempfile.TemporaryDirectory() as tmp:
        plan = Path(tmp) / "tfplan"
        subprocess.run(
            [tf, f"-chdir={FIXTURE}", "plan", "-input=false", "-no-color", "-lock=false", "-refresh=false", f"-out={plan}"],
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        shown = subprocess.run(
            [tf, f"-chdir={FIXTURE}", "show", "-json", str(plan)],
            env=env,
            check=True,
            capture_output=True,
            text=True,
        ).stdout

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(shown, encoding="utf-8")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

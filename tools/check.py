"""Run every offline check in one go. Same steps as CI.

    python tools/check.py            # everything
    python tools/check.py --fast     # skip terraform test (fmt, validate, Python only)

Needs terraform on PATH. `terraform init` may download the AWS provider from
the public registry the first time; nothing else touches the network, and no
step needs AWS credentials.
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Terraform 1.9 cannot validate a module that declares configuration_aliases
# on its own ("Provider configuration not present"). These are validated
# through envs/org, which calls both, and planned by their own tests.
ALIAS_MODULES = {"security-tooling", "spoke-vpc"}


def tf_dirs() -> list[Path]:
    dirs = sorted(p for p in (ROOT / "modules").iterdir() if p.is_dir())
    dirs += sorted(p for p in (ROOT / "envs").iterdir() if p.is_dir())
    dirs += [ROOT / "tests" / "policy" / "render", ROOT / "tests" / "scan"]
    return dirs


def run(cmd: list[str], cwd: Path | None = None) -> tuple[bool, str]:
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fast", action="store_true")
    args = parser.parse_args()

    tf = shutil.which("terraform")
    if tf is None:
        print("terraform not found on PATH")
        return 2

    results: list[tuple[str, bool, str]] = []

    def record(name: str, ok: bool, detail: str = "") -> None:
        results.append((name, ok, detail))
        print(f"{'PASS' if ok else 'FAIL'}  {name}{('  ' + detail) if detail else ''}", flush=True)

    ok, out = run([tf, "fmt", "-check", "-recursive", "-no-color"], ROOT)
    record("terraform fmt -check -recursive", ok, out.replace("\n", ", ") if not ok else "")

    for d in tf_dirs():
        rel = d.relative_to(ROOT).as_posix()
        ok, out = run([tf, "init", "-backend=false", "-input=false", "-no-color"], d)
        if not ok:
            record(f"init     {rel}", False, out.splitlines()[-1] if out else "")
            continue
        if d.name in ALIAS_MODULES and d.parent.name == "modules":
            record(f"validate {rel}", True, "(via envs/org: aliased providers)")
        else:
            ok, out = run([tf, "validate", "-no-color"], d)
            record(f"validate {rel}", ok, "" if ok else out)

        if not args.fast and (d / "tests").is_dir() and any((d / "tests").glob("*.tftest.hcl")):
            start = time.monotonic()
            ok, out = run([tf, "test", "-no-color"], d)
            summary = next((line for line in reversed(out.splitlines()) if line.startswith(("Success!", "Failure!"))), "")
            record(f"test     {rel}", ok, f"{summary} ({time.monotonic() - start:.0f}s)" if ok else out[-2000:])

    ok, out = run([sys.executable, str(ROOT / "tests" / "policy" / "render_scps.py"), "--check"])
    record("generated SCP JSON is current", ok, out.splitlines()[-1] if out else "")

    ok, out = run([sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "tests" / "policy")])
    tail = [line for line in out.splitlines() if line.startswith(("Ran ", "OK", "FAILED"))]
    record("python policy tests", ok, " ".join(tail) if ok else out[-2000:])

    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

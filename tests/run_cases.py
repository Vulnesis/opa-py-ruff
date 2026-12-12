# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Run the fixture cases in tests/cases.toml against the rego rules.

Each case names a rule code and gives Python sources that the rule must flag
(`bad`) and must not flag (`ok`). Every snippet is written to its own file in
a temporary tree, the rules are evaluated once with `opa eval` over an input
shaped like the Vulnesis CLI's, and each expectation is checked.

With --ruff, each expectation is also checked against real ruff, so a case
cannot encode behaviour ruff does not have.

Every retired rule (a stub with `findings := set()`) is checked to be inert.

Usage:
    uv run tests/run_cases.py [--ruff] [--codes F401,B018]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
RULES = HERE.parent / "rules"


def load_cases(codes: set[str]) -> list[dict]:
    cases = tomllib.loads((HERE / "cases.toml").read_text())["case"]
    return [c for c in cases if not codes or c["code"] in codes]


def write_tree(root: Path, cases: list[dict]) -> dict[str, tuple[str, str]]:
    """Write every snippet; return path -> (code, "bad" | "ok")."""
    owner: dict[str, tuple[str, str]] = {}
    for n, case in enumerate(cases):
        for kind in ("bad", "ok"):
            for k, src in enumerate(case.get(kind, [])):
                # By default the file sits in a package (pkg/__init__.py), so
                # INP001 stays quiet; a case can name its own relative path.
                base = f"c{n:03d}_{case['code'].lower()}_{kind}{k}"
                rel = f"{base}/{case.get('path', 'pkg/mod.py')}"
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                if "path" not in case:
                    (root / base / "__init__.py").write_text("")
                    (p.parent / "__init__.py").write_text("")
                p.write_text(src)
                owner[rel] = (case["code"], kind)
    return owner


def rego_findings(root: Path, files: list[str], codes: list[str]) -> dict[str, set[str]]:
    contents = {f: (root / f).read_text() for f in files if f.endswith(".py")}
    inp = {
        "file_set": {f: True for f in files},
        "dirs_by_language": {},
        "file_contents": contents,
        "scan_root": str(root),
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(inp, fh)
        ipath = fh.name
    cmd = ["opa", "eval", "-f", "json", "-i", ipath, "-d", str(RULES / "helpers.rego")]
    for c in codes:
        cmd += ["-d", str(RULES / f"{c}.rego")]
    try:
        proc = subprocess.run([*cmd, "data.vulnetix.rules"], capture_output=True, text=True)
    finally:
        os.unlink(ipath)
    if proc.returncode:
        sys.exit(proc.stdout[-4000:] + proc.stderr[-4000:])
    doc = json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]
    out: dict[str, set[str]] = {}
    for pkg in doc.values():
        code = pkg.get("metadata", {}).get("ruff_code")
        for f in pkg.get("findings", []) or []:
            out.setdefault(f["artifact_uri"], set()).add(code)
    return out


def ruff_findings(root: Path, files: list[str], codes: list[str]) -> dict[str, set[str]]:
    exe = ["ruff"] if shutil.which("ruff") else ["uvx", "ruff"]
    proc = subprocess.run(
        [*exe, "check", "--isolated", "--preview", "--select", ",".join(codes), "--no-cache",
         "--exit-zero", "--output-format", "json", *files],
        cwd=root, capture_output=True, text=True,
    )
    out: dict[str, set[str]] = {}
    for d in json.loads(proc.stdout or "[]"):
        if d.get("code"):
            out.setdefault(os.path.relpath(d["filename"], root), set()).add(d["code"])
    return out


def retired_with_findings() -> list[str]:
    bad = []
    for p in sorted(RULES.glob("*.rego")):
        text = p.read_text()
        if "# RETIRED:" in text and not re.search(r"^findings := set\(\)$", text, re.M):
            bad.append(p.stem)
    return bad


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ruff", action="store_true", help="also check each case against ruff")
    ap.add_argument("--codes", default="")
    args = ap.parse_args()

    cases = load_cases({c for c in args.codes.split(",") if c})
    codes = sorted({c["code"] for c in cases})
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        owner = write_tree(root, cases)
        files = sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())
        rego = rego_findings(root, files, codes)
        ruff = ruff_findings(root, list(owner), codes) if args.ruff else {}
        for rel, (code, kind) in sorted(owner.items()):
            src = (root / rel).read_text()
            hit = code in rego.get(rel, set())
            if hit != (kind == "bad"):
                failures.append(f"rego {code} {kind}: {'flagged' if hit else 'missed'}\n{src}")
            if args.ruff and (code in ruff.get(rel, set())) != (kind == "bad"):
                failures.append(f"ruff disagrees with case {code} {kind}\n{src}")
    for code in retired_with_findings():
        failures.append(f"retired rule {code} still has findings")
    for f in failures:
        print("FAIL", f, sep=": ")
    print(f"{len(cases)} cases, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

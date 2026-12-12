# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Compare the rego rules against real ruff on a Python checkout.

Builds an OPA input shaped like the Vulnesis CLI's (file_set, file_contents,
dirs_by_language, scan_root), evaluates the rules with `opa eval`, runs
`ruff check --isolated --preview --select ALL` on the same files, and prints,
per rule code, the rego count, the ruff count and how many rego findings land
on a line ruff also flags ("agree"). Files ruff cannot parse are left out.

Usage:
    uv run tests/compare.py <checkout> [--codes F841,B018] [--only-noisy]
                            [--show CODE] [--json out.json]

--codes evaluates only those rule files, which is much faster.
--show prints the lines rego flags that ruff does not, and the reverse.

Needs `opa` and `ruff` (or `uvx`) on PATH.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

INDICATORS = {"python": {"pyproject.toml", "requirements.txt", "Pipfile", "setup.py"}}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".tox", ".venv", "vendor", ".vulnesis"}
RULES = Path(__file__).resolve().parent.parent / "rules"

Found = dict[str, set[tuple[str, int]]]


def list_files(root: Path) -> list[str]:
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-co", "--exclude-standard"],
            check=True, capture_output=True, text=True,
        ).stdout
        files = [f for f in out.splitlines() if f]
    except subprocess.CalledProcessError:
        files = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                files.append(os.path.relpath(os.path.join(dirpath, name), root))
    return sorted(f for f in files if (root / f).is_file())


def build_input(root: Path, files: list[str]) -> dict:
    contents = {}
    dirs: dict[str, list[str]] = collections.defaultdict(list)
    for f in files:
        d = os.path.dirname(f) or "."
        for lang, names in INDICATORS.items():
            if os.path.basename(f) in names and d not in dirs[lang]:
                dirs[lang].append(d)
        if f.endswith((".py", ".pyw")):
            contents[f] = (root / f).read_bytes().decode("utf-8", "replace")
    return {
        "file_set": {f: True for f in files},
        "dirs_by_language": dict(dirs),
        "file_contents": contents,
        "scan_root": str(root),
    }


def run_opa(rule_files: list[Path], inp: dict) -> Found:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(inp, fh)
        path = fh.name
    cmd = ["opa", "eval", "-f", "json", "-i", path]
    for f in rule_files:
        cmd += ["-d", str(f)]
    try:
        proc = subprocess.run([*cmd, "data.vulnetix.rules"], capture_output=True, text=True)
        if proc.returncode:
            sys.exit(proc.stdout[-4000:] + proc.stderr[-4000:])
        out = proc.stdout
    finally:
        os.unlink(path)
    doc = json.loads(out)["result"][0]["expressions"][0]["value"]
    found: Found = collections.defaultdict(set)
    for pkg in doc.values():
        if not isinstance(pkg, dict):
            continue
        code = pkg.get("metadata", {}).get("ruff_code")
        for f in pkg.get("findings", []) or []:
            found[code or f["rule_id"]].add((f["artifact_uri"], f["start_line"]))
    return found


def run_ruff(root: Path, files: list[str], codes: list[str] | None) -> tuple[Found, set[str]]:
    py = [f for f in files if f.endswith((".py", ".pyw"))]
    exe = ["ruff"] if shutil.which("ruff") else ["uvx", "ruff"]
    select = ",".join(codes) if codes else "ALL"
    found: Found = collections.defaultdict(set)
    broken: set[str] = set()
    for i in range(0, len(py), 500):
        proc = subprocess.run(
            [*exe, "check", "--isolated", "--preview", "--select", select, "--no-cache",
             "--exit-zero", "--output-format", "json", *py[i:i + 500]],
            cwd=root, capture_output=True, text=True,
        )
        for d in json.loads(proc.stdout or "[]"):
            rel = os.path.relpath(d["filename"], root)
            if d.get("code"):
                found[d["code"]].add((rel, d["location"]["row"]))
            else:  # a syntax error: ruff reports nothing else for the file
                broken.add(rel)
    return found, broken


def show(root: Path, code: str, rego: Found, ruff: Found, limit: int) -> None:
    r, g = rego.get(code, set()), ruff.get(code, set())

    def line(p: str, n: int) -> str:
        try:
            return (root / p).read_text(errors="replace").split("\n")[n - 1].strip()[:120]
        except (OSError, IndexError):
            return ""

    for title, items in (("rego only", r - g), ("ruff only", g - r)):
        print(f"--- {code} {title}: {len(items)}")
        for p, n in sorted(items)[:limit]:
            print(f"  {p}:{n}: {line(p, n)}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("--rules", type=Path, default=RULES)
    ap.add_argument("--codes", default="")
    ap.add_argument("--only-noisy", action="store_true",
                    help="only rules with rego findings that ruff does not confirm")
    ap.add_argument("--show", default="")
    ap.add_argument("--limit", type=int, default=40)
    ap.add_argument("--json", type=Path)
    args = ap.parse_args()

    root = args.root.resolve()
    files = list_files(root)
    have = {p.stem for p in args.rules.glob("*.rego") if p.stem != "helpers"}
    want = [c for c in (args.codes or args.show).split(",") if c]
    rule_files = ([args.rules / f"{c}.rego" for c in want] if want
                  else sorted(args.rules.glob("*.rego")))
    helpers = args.rules / "helpers.rego"
    if want and helpers.exists():
        rule_files.append(helpers)
    rego = run_opa(rule_files, build_input(root, files))
    ruff, broken = run_ruff(root, files, want or None)
    # Files ruff cannot parse get no AST findings from ruff, so leave them out.
    for found in (rego, ruff):
        for c in found:
            found[c] = {x for x in found[c] if x[0] not in broken}

    if args.show:
        for c in want:
            show(root, c, rego, ruff, args.limit)
        return 0

    codes = sorted(c for c in set(rego) | set(ruff) if c in have and (not want or c in want))
    rows = []
    for c in codes:
        r, g = rego.get(c, set()), ruff.get(c, set())
        rows.append({"code": c, "rego": len(r), "ruff": len(g), "agree": len(r & g)})
    if args.only_noisy:
        rows = [x for x in rows if x["rego"] > x["agree"]]
    if args.json:
        args.json.write_text(json.dumps(rows, indent=1))
    print(f"{'code':10} {'rego':>6} {'ruff':>6} {'agree':>6}")
    for x in sorted(rows, key=lambda x: (-(x["rego"] - x["agree"]), x["code"])):
        print(f"{x['code']:10} {x['rego']:6} {x['ruff']:6} {x['agree']:6}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

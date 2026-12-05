#!/usr/bin/env python3
"""Run the rules over real R code bases and summarise what they find.

Usage:
  python3 scripts/scan_real.py <dir> [<dir> ...] [--out results/realworld.json]

Each <dir> is a checkout (its name is used as the label; a file named
REVISION, or the git HEAD, pins the version). Output: per-repo, per-rule
counts plus every finding (path, line, source line) so findings can be
triaged by hand in docs/REALWORLD.md.
"""
from __future__ import annotations

import argparse
import collections
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def revision(d: Path) -> str:
    if (d / "REVISION").exists():
        return (d / "REVISION").read_text().strip()
    r = subprocess.run(["git", "-C", str(d), "rev-parse", "--short", "HEAD"],
                       capture_output=True, text=True)
    return r.stdout.strip() or "unknown"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("dirs", nargs="+", type=Path)
    ap.add_argument("--rules", type=Path, default=ROOT / "rules" / "r")
    ap.add_argument("--out", type=Path, default=ROOT / "results" / "realworld.json")
    a = ap.parse_args()

    report = {"repos": {}}
    for d in a.dirs:
        d = d.resolve()
        n_files = sum(1 for _ in d.rglob("*.R"))
        cmd = ["semgrep", "scan", "--metrics=off", "--json", "--quiet", "--no-git-ignore",
               "--disable-version-check", "--x-ignore-semgrepignore-files",
               # The default 5 s per rule and file drops findings silently on
               # long files (DECISIONS.md D19).
               "--timeout", "60",
               "--config", str(a.rules), str(d)]
        out = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
        if out.returncode not in (0, 1):
            print(out.stderr[-2000:], file=sys.stderr)
            return 2
        raw = json.loads(out.stdout)
        findings = []
        for r in raw["results"]:
            rid = r["check_id"].rsplit(".", 1)[-1]
            path = Path(r["path"])
            line = r["start"]["line"]
            try:
                src = path.read_text(errors="replace").splitlines()[line - 1].strip()
            except (OSError, IndexError):
                src = ""
            findings.append({"rule": rid, "path": str(path.relative_to(d)), "line": line,
                             "code": src[:200]})
        errors = [e for e in raw.get("errors", []) if e.get("level") != "warn"]
        timeouts = [f'{e.get("rule_id", "?").rsplit(".", 1)[-1]} on {e.get("path", "?")}'
                    for e in raw.get("errors", []) if "Timeout" in str(e.get("type"))]
        report["repos"][d.name] = {
            "revision": revision(d), "r_files": n_files,
            "scanned": len(raw.get("paths", {}).get("scanned", [])),
            "parse_errors": len(errors) - len(timeouts),
            "timeouts": timeouts,
            "counts": dict(collections.Counter(f["rule"] for f in findings)),
            "findings": findings,
        }
        print(f"{d.name}: {n_files} .R files, {len(findings)} findings, {len(errors)} errors"
              + (f" ({len(timeouts)} timeouts)" if timeouts else ""))
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(report, indent=1))
    write_counts(report, a.out.with_suffix(".md"))
    return 0


def write_counts(report: dict, path: Path) -> None:
    repos = list(report["repos"])
    rules = sorted({r for v in report["repos"].values() for r in v["counts"]})
    lines = ["| repo | revision | .R files | findings |", "|---|---|---|---|"]
    for name, v in report["repos"].items():
        lines.append(f"| {name} | {v['revision']} | {v['r_files']} | {len(v['findings'])} |")
    lines += ["", "| rule | " + " | ".join(repos) + " | total |",
              "|---|" + "---|" * (len(repos) + 1)]
    for rule in rules:
        c = [report["repos"][r]["counts"].get(rule, 0) for r in repos]
        lines.append(f"| `{rule}` | " + " | ".join(str(x) for x in c) + f" | {sum(c)} |")
    path.write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())

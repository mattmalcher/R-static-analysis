#!/usr/bin/env python3
"""Import labelled good/bad R examples from permissively licensed tools.

  lintr     (MIT)        roxygen @examples of each linter, split into
                         "will produce lints" (bad) and "okay" (good).
  pkgaudit  (Apache-2.0) positive_examples / negative_examples of each rule.

The imported entries use the same schema as the curated ones in db/practices/
(see db/SCHEMA.md) so the build and evaluation scripts treat them alike.

Usage:
  python3 scripts/import_sources.py --lintr <lintr checkout> --pkgaudit <pkgaudit checkout>
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "db" / "imported"

# lintr tag -> our category, in priority order (first match wins).
LINTR_CATEGORY = [
    ("correctness", "correctness"),
    ("common_mistakes", "correctness"),
    ("robustness", "robustness"),
    ("efficiency", "performance"),
    ("pkg_testthat", "testing"),
    ("package_development", "package"),
    ("regex", "readability"),
    ("readability", "readability"),
    ("best_practices", "best-practice"),
    ("consistency", "style"),
    ("style", "style"),
]

# Linters whose subject is layout, whitespace, comments or token spelling.
# Semgrep matches on a normalised AST, so it cannot see these at all.
LINTR_NOT_SEMGREP = {
    "brace_linter", "commas_linter", "commented_code_linter",
    "function_left_parentheses_linter", "indentation_linter",
    "infix_spaces_linter", "line_length_linter", "paren_body_linter",
    "pipe_continuation_linter", "quotes_linter", "spaces_inside_linter",
    "spaces_left_parentheses_linter", "todo_comment_linter",
    "trailing_blank_lines_linter", "trailing_whitespace_linter",
    "whitespace_linter", "numeric_leading_zero_linter", "semicolon_linter",
    "cyclocomp_linter", "object_usage_linter", "missing_package_linter",
    "namespace_linter", "backport_linter", "object_length_linter",
    "pipe_consistency_linter", "implicit_integer_linter",
    "keyword_quote_linter", "assignment_linter", "function_argument_linter",
    "repeat_linter",
}


class LiteralStr(str):
    """A str that YAML dumps in block (|) style."""


def _literal_representer(dumper, data):
    style = "|" if "\n" in data else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)


yaml.add_representer(LiteralStr, _literal_representer, Dumper=yaml.SafeDumper)


def code(s: str) -> LiteralStr:
    s = s.rstrip("\n")
    return LiteralStr(s + "\n" if "\n" in s else s)


def git_rev(path: Path) -> str:
    return subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"],
                          check=True, capture_output=True, text=True).stdout.strip()


def dump(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w") as fh:
        yaml.safe_dump(obj, fh, sort_keys=False, allow_unicode=True, width=100)


def import_lintr(lintr_dir: Path) -> int:
    rev = git_rev(lintr_dir)
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "lintr.json"
        subprocess.run(["Rscript", str(ROOT / "scripts" / "import_lintr.R"),
                        str(lintr_dir), str(out)], check=True)
        records = json.loads(out.read_text())

    # Some linter files also show examples for a sibling linter; file each
    # example under the linter its `linters =` argument actually names.
    import re
    by_linter: dict[str, list[dict]] = {}
    for r in records:
        m = re.match(r"^(\w+_linter)\(", r["linters_arg"])
        if m and m.group(1) != r["linter"]:
            r = dict(r, linter=m.group(1), file=r["file"], title=None, description=None)
        by_linter.setdefault(r["linter"], []).append(r)
    canonical = {r["linter"]: r for r in records}

    dest = OUT / "lintr"
    for old in dest.glob("*.yml"):
        old.unlink()
    n = 0
    for linter, recs in sorted(by_linter.items()):
        first = canonical.get(linter) or recs[0]
        tags = first["tags"]
        category = next((cat for tag, cat in LINTR_CATEGORY if tag in tags), "best-practice")
        default_call = f"{linter}()"

        def snippet(r):
            s = {"code": code(r["code"])}
            if r["linters_arg"] != default_call:
                s["note"] = f"lintr configuration: {r['linters_arg']}"
            return s

        entry = {
            "id": f"lintr.{linter.removesuffix('_linter')}",
            "title": first["title"] or linter,
            "category": category,
            "contexts": ["package", "analysis", "shiny"] if "pkg_testthat" not in tags
            else ["package"],
            "tags": tags,
            "severity": "low" if category in ("style", "readability") else "medium",
            "semgrep_feasibility": "none" if linter in LINTR_NOT_SEMGREP else "unassessed",
            "provenance": "imported",
            "rationale": first["description"] or first["title"] or linter,
            "sources": [{
                "ref": "lintr",
                "locator": f"R/{first['file']} (@examples)",
                "url": f"https://github.com/r-lib/lintr/blob/{rev}/R/{first['file']}",
                "docs": f"https://lintr.r-lib.org/dev/reference/{linter}.html",
            }],
            "bad": [snippet(r) for r in recs if r["section"] == "bad"],
            "good": [snippet(r) for r in recs if r["section"] == "good"],
        }
        if not entry["bad"]:
            continue  # examples not expressible as lint(text = <literal>)
        dump(dest / f"{linter}.yml", entry)
        n += 1
    dump(dest / "_provenance.yml", {
        "source": "https://github.com/r-lib/lintr", "revision": rev, "licence": "MIT",
        "notice": "Examples in this directory are copied verbatim from lintr's roxygen "
                  "@examples. Copyright (c) 2014-2025 lintr authors. MIT licence.",
    })
    return n


def import_pkgaudit(pa_dir: Path) -> int:
    rev = git_rev(pa_dir)
    dest = OUT / "pkgaudit"
    for old in dest.glob("*.yml"):
        old.unlink()
    n = 0
    for f in sorted((pa_dir / "inst" / "rules" / "patterns").glob("*.yaml")):
        rule = yaml.safe_load(f.read_text())
        name = rule["name"]
        bad = rule.get("positive_examples") or []
        good = rule.get("negative_examples") or []
        if not bad:
            continue
        entry = {
            "id": f"pkgaudit.{name}",
            "title": f"Security-relevant call for review: {name}",
            "category": "security-audit",
            "contexts": ["package", "analysis", "shiny"],
            "tags": ["security", "supply-chain"] + [f"attck:{t}" for t in rule.get("attck", [])],
            "severity": "info",
            "semgrep_feasibility": "unassessed",
            "provenance": "imported",
            "rationale": " ".join(rule.get("message", "").split()),
            "sources": [{
                "ref": "pkgaudit",
                "locator": f"inst/rules/patterns/{f.name}",
                "url": f"https://github.com/tylerjssmith/pkgaudit/blob/{rev}/inst/rules/patterns/{f.name}",
            }],
            "bad": [{"code": code(c)} for c in bad],
            "good": [{"code": code(c)} for c in good],
        }
        dump(dest / f"{name}.yml", entry)
        n += 1
    dump(dest / "_provenance.yml", {
        "source": "https://github.com/tylerjssmith/pkgaudit", "revision": rev,
        "licence": "Apache-2.0",
        "notice": "Examples in this directory are copied verbatim from pkgaudit's rule files "
                  "(inst/rules/patterns/*.yaml). Copyright Tyler Smith. Apache License 2.0. "
                  "The `bad` examples are pkgaudit's positive_examples: calls worth a human "
                  "review, not necessarily defects.",
    })
    return n


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lintr", type=Path)
    ap.add_argument("--pkgaudit", type=Path)
    a = ap.parse_args()
    if a.lintr:
        print(f"lintr: {import_lintr(a.lintr)} entries")
    if a.pkgaudit:
        print(f"pkgaudit: {import_pkgaudit(a.pkgaudit)} entries")
    return 0


if __name__ == "__main__":
    sys.exit(main())

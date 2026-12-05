"""Shared loading and validation for the practice database."""
from __future__ import annotations

import json
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "db"

CATEGORIES = {
    "correctness", "robustness", "security", "security-audit", "reproducibility",
    "shiny", "package", "testing", "performance", "readability", "style",
    "best-practice",
}
CONTEXTS = {"analysis", "package", "shiny", "test"}
SEVERITIES = {"high", "medium", "low", "info"}
FEASIBILITY = {"high", "medium", "low", "none", "unassessed"}
PROVENANCE = {"curated", "imported"}
REQUIRED = ["id", "title", "category", "contexts", "severity", "semgrep_feasibility",
            "provenance", "rationale", "sources", "bad"]


@dataclass
class Snippet:
    entry_id: str
    kind: str          # "bad" | "good"
    index: int
    code: str
    path: str = "snippet.R"
    note: str | None = None

    @property
    def key(self) -> str:
        return f"{self.entry_id}/{self.kind}-{self.index}"


@dataclass
class Entry:
    data: dict
    file: Path
    snippets: list[Snippet] = field(default_factory=list)

    @property
    def id(self) -> str:
        return self.data["id"]


def load_sources() -> dict[str, dict]:
    raw = yaml.safe_load((DB / "sources.yml").read_text())
    return {s["ref"]: s for s in raw["sources"]}


def _entries_in(path: Path) -> list[dict]:
    doc = yaml.safe_load(path.read_text())
    if doc is None:
        return []
    return doc if isinstance(doc, list) else [doc]


def load_entries() -> list[Entry]:
    files = sorted((DB / "practices").glob("*.yml"))
    files += sorted(p for p in (DB / "imported").rglob("*.yml") if not p.name.startswith("_"))
    entries: list[Entry] = []
    for f in files:
        curated = f.parent.name == "practices"
        for d in _entries_in(f):
            if curated:
                d.setdefault("provenance", "curated")
            e = Entry(d, f)
            for kind in ("bad", "good"):
                for i, s in enumerate(d.get(kind) or [], start=1):
                    e.snippets.append(Snippet(d.get("id", "?"), kind, i, s.get("code", ""),
                                              s.get("path", "snippet.R"), s.get("note")))
            entries.append(e)
    return entries


def validate(entries: list[Entry], sources: dict[str, dict]) -> list[str]:
    errors: list[str] = []
    seen: dict[str, Path] = {}
    for e in entries:
        d, where = e.data, f"{e.file.relative_to(ROOT)}:{e.data.get('id', '?')}"
        for k in REQUIRED:
            if k not in d or d[k] in (None, "", []):
                errors.append(f"{where}: missing `{k}`")
        if d.get("id") in seen:
            errors.append(f"{where}: duplicate id (also in {seen[d['id']].relative_to(ROOT)})")
        seen[d.get("id")] = e.file
        if d.get("category") not in CATEGORIES:
            errors.append(f"{where}: bad category {d.get('category')!r}")
        for c in d.get("contexts") or []:
            if c not in CONTEXTS:
                errors.append(f"{where}: bad context {c!r}")
        if d.get("severity") not in SEVERITIES:
            errors.append(f"{where}: bad severity {d.get('severity')!r}")
        if d.get("semgrep_feasibility") not in FEASIBILITY:
            errors.append(f"{where}: bad semgrep_feasibility {d.get('semgrep_feasibility')!r}")
        if d.get("provenance") not in PROVENANCE:
            errors.append(f"{where}: bad provenance {d.get('provenance')!r}")
        for s in d.get("sources") or []:
            if s.get("ref") not in sources:
                errors.append(f"{where}: unknown source ref {s.get('ref')!r}")
            if not (s.get("locator") or s.get("url")):
                errors.append(f"{where}: source {s.get('ref')!r} needs a locator or url")
        for s in e.snippets:
            if not s.code.strip():
                errors.append(f"{where}: empty {s.kind} snippet #{s.index}")
            if s.path.startswith("/") or ".." in Path(s.path).parts:
                errors.append(f"{where}: snippet path must be relative: {s.path}")
    return errors


def check_r_parse(entries: list[Entry]) -> list[str]:
    """Parse every snippet with base::parse() in one Rscript call."""
    snippets = [s for e in entries for s in e.snippets]
    script = r'''
args <- commandArgs(TRUE)
x <- jsonlite_free_read <- function(p) {
  lines <- readLines(p, warn = FALSE, encoding = "UTF-8")
  lines
}
# Records are separated by a line containing only \x1e.
lines <- readLines(args[[1]], warn = FALSE, encoding = "UTF-8")
sep <- which(lines == "\x1e")
starts <- c(1L, head(sep, -1L) + 1L)
ends <- sep - 1L
for (i in seq_along(sep)) {
  rec <- if (ends[[i]] >= starts[[i]]) lines[starts[[i]]:ends[[i]]] else character()
  key <- rec[[1L]]
  code <- rec[-1L]
  res <- tryCatch({ parse(text = code, keep.source = FALSE); "" },
                  error = function(e) conditionMessage(e))
  if (nzchar(res)) cat(key, "\t", gsub("\n", " ", res), "\n", sep = "")
}
'''
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp) / "snippets.txt"
        with data.open("w", encoding="utf-8") as fh:
            for s in snippets:
                fh.write(s.key + "\n" + s.code.rstrip("\n") + "\n\x1e\n")
        rfile = Path(tmp) / "parse.R"
        rfile.write_text(script)
        out = subprocess.run(["Rscript", str(rfile), str(data)], capture_output=True, text=True)
        if out.returncode != 0:
            return [f"Rscript failed: {out.stderr.strip()}"]
    return [f"R parse error in {line}" for line in out.stdout.splitlines() if line.strip()]


def write_corpus(entries: list[Entry], dest: Path) -> dict[str, dict]:
    """Write each snippet to dest/<entry>/<kind>-<n>/<path>. Returns file -> snippet info."""
    import shutil
    if dest.exists():
        shutil.rmtree(dest)
    index: dict[str, dict] = {}
    for e in entries:
        for s in e.snippets:
            p = dest / e.id / f"{s.kind}-{s.index}" / s.path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(s.code if s.code.endswith("\n") else s.code + "\n", encoding="utf-8")
            index[str(p.relative_to(dest))] = {"entry": e.id, "kind": s.kind, "index": s.index}
    (dest / "_index.json").write_text(json.dumps(index, indent=1))
    return index

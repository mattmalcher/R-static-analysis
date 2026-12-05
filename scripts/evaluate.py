#!/usr/bin/env python3
"""Score the Semgrep rules against the labelled snippet corpus.

Each rule names the database entries it targets:

  metadata:
    db-entries:  [...]   # primary: the rule should catch every `bad` snippet
                         #          and no `good` snippet of these entries
    db-related:  [...]   # secondary (e.g. a lintr linter with wider scope):
                         #          scored and reported, never gating
    known-misses: {snippet-key: reason}   # documented, accepted failures

For every rule we run Semgrep once over the corpus written by build.py and
count, per snippet: TP (bad, flagged), FN (bad, not flagged), FP (good,
flagged), TN (good, not flagged). We also report "cross-hits": a rule
firing on a *curated good* snippet of an entry it does not target, which is
usually a false positive worth looking at.

Exit status is 1 if a primary snippet is mis-classified and not listed in
known-misses, so this doubles as the rule test suite.
"""
from __future__ import annotations

import argparse
import collections
import json
import subprocess
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rsa_db import ROOT, load_entries  # noqa: E402


def load_rules(rules_dir: Path) -> dict[str, dict]:
    rules = {}
    for f in sorted(rules_dir.rglob("*.yaml")):
        for r in yaml.safe_load(f.read_text()).get("rules", []):
            r["_file"] = str(f.relative_to(ROOT))
            rules[r["id"]] = r
    return rules


def run_semgrep(rules_dir: Path, corpus: Path) -> dict:
    cmd = ["semgrep", "scan", "--metrics=off", "--json", "--no-git-ignore", "--quiet",
           "--disable-version-check", "--config", str(rules_dir), str(corpus)]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode not in (0, 1):
        sys.exit(f"semgrep failed ({out.returncode}):\n{out.stderr[-4000:]}")
    return json.loads(out.stdout)


def short_id(check_id: str) -> str:
    # Semgrep prefixes rule ids with the config path's dotted directories.
    return check_id.rsplit(".", 1)[-1] if check_id.count(".") and "r." not in check_id else check_id


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", type=Path, default=ROOT / ".corpus")
    ap.add_argument("--rules", type=Path, default=ROOT / "rules")
    ap.add_argument("--report", type=Path, default=ROOT / "docs" / "RESULTS.md")
    ap.add_argument("--json", type=Path, default=ROOT / "results" / "evaluation.json")
    a = ap.parse_args()

    entries = {e.id: e for e in load_entries()}
    index = json.loads((a.corpus / "_index.json").read_text())
    rules = load_rules(a.rules)
    raw = run_semgrep(a.rules, a.corpus)

    rule_ids = set(rules)

    def resolve(check_id: str) -> str:
        for rid in rule_ids:
            if check_id == rid or check_id.endswith("." + rid):
                return rid
        return check_id

    def snippet_of(path: str) -> str | None:
        rel = Path(path).resolve().relative_to(a.corpus.resolve())
        parts = rel.parts
        return f"{parts[0]}/{parts[1]}" if len(parts) >= 3 else None

    hits: dict[str, set[str]] = collections.defaultdict(set)     # rule -> snippet keys
    for res in raw["results"]:
        key = snippet_of(res["path"])
        if key:
            hits[resolve(res["check_id"])].add(key)

    parse_fail = set()
    for err in raw.get("errors", []):
        for p in err.get("spans", []) or []:
            if p.get("file"):
                k = snippet_of(p["file"])
                if k:
                    parse_fail.add(k)
        if err.get("path"):
            k = snippet_of(err["path"])
            if k:
                parse_fail.add(k)
    # Partially parsed files are reported under raw["paths"]["skipped"] too.
    all_snippets = {f"{v['entry']}/{v['kind']}-{v['index']}": v for v in index.values()}

    report = {"rules": {}, "parse_failures": sorted(parse_fail),
              "n_snippets": len(all_snippets)}
    failures = []
    for rid, rule in sorted(rules.items()):
        md = rule.get("metadata", {})
        known = md.get("known-misses") or {}
        res = {"file": rule["_file"], "primary": {}, "related": {}, "cross_hits": []}
        for role, eids in (("primary", md.get("db-entries") or []),
                           ("related", md.get("db-related") or [])):
            tot = collections.Counter()
            per_entry = {}
            for eid in eids:
                if eid not in entries:
                    failures.append(f"{rid}: unknown db entry {eid}")
                    continue
                c = collections.Counter()
                wrong = []
                for s in entries[eid].snippets:
                    flagged = s.key in hits[rid]
                    if s.kind == "bad":
                        outcome = "TP" if flagged else "FN"
                    else:
                        outcome = "FP" if flagged else "TN"
                    c[outcome] += 1
                    if outcome in ("FN", "FP"):
                        wrong.append({"snippet": s.key, "outcome": outcome,
                                      "known": s.key in known, "reason": known.get(s.key)})
                        if role == "primary" and s.key not in known:
                            failures.append(f"{rid}: unexpected {outcome} on {s.key}")
                per_entry[eid] = {"counts": dict(c), "wrong": wrong}
                tot += c
            res[role] = {"counts": dict(tot), "entries": per_entry}
        targeted = set(md.get("db-entries") or []) | set(md.get("db-related") or [])
        for key in sorted(hits[rid]):
            eid, kind = key.split("/")[0], key.split("/")[1].split("-")[0]
            if eid in targeted:
                continue
            e = entries.get(eid)
            if e and e.data["provenance"] == "curated":
                res["cross_hits"].append({"snippet": key, "kind": kind})
        report["rules"][rid] = res
        for k in known:
            if k.split("/")[0] not in (md.get("db-entries") or []):
                failures.append(f"{rid}: known-miss {k} is not a snippet of a primary entry")

    a.json.parent.mkdir(parents=True, exist_ok=True)
    a.json.write_text(json.dumps(report, indent=1))
    write_markdown(report, rules, entries, a.report)

    for f in failures:
        print("FAIL", f)
    tot = collections.Counter()
    for r in report["rules"].values():
        tot += collections.Counter(r["primary"]["counts"])
    print(f"{len(rules)} rules; primary snippets: {dict(tot)}; "
          f"semgrep parse failures: {len(parse_fail)}/{len(all_snippets)} snippets; "
          f"{len(failures)} failures")
    return 1 if failures else 0


def pct(n: int, d: int) -> str:
    return f"{100 * n / d:.0f}%" if d else "n/a"


def write_markdown(report, rules, entries, path: Path) -> None:
    L = ["# Rule evaluation", "",
         "Generated by `scripts/evaluate.py`. Each rule is scored against the labelled "
         "snippets of the database entries it targets (see `db-entries` / `db-related` "
         "in the rule metadata).", "",
         "* **Primary**: entries the rule is designed for. Every miss is either fixed or "
         "listed under `known-misses` with a reason.",
         "* **Related**: wider entries (mostly lintr linters) that overlap; reported for "
         "information.",
         "* **Cross-hits**: the rule fired on a curated snippet of an entry it does not "
         "target. On `bad` snippets this is often a true positive for a second issue; "
         "on `good` snippets it is a likely false positive.", "",
         f"Semgrep could not fully parse {len(report['parse_failures'])} of "
         f"{report['n_snippets']} snippets in the corpus.", ""]
    if report["parse_failures"]:
        L += ["<details><summary>Snippets with Semgrep parse errors</summary>", ""]
        L += [f"- `{k}`" for k in report["parse_failures"]]
        L += ["", "</details>", ""]
    L += ["## Summary", "",
          "| rule | primary recall | primary FP | known misses | related recall | related FP | cross-hits (good/bad) |",
          "|---|---|---|---|---|---|---|"]
    for rid, r in report["rules"].items():
        p = collections.Counter(r["primary"]["counts"])
        q = collections.Counter(r["related"]["counts"])
        known = sum(1 for e in r["primary"]["entries"].values() for w in e["wrong"] if w["known"])
        ch_good = sum(1 for c in r["cross_hits"] if c["kind"] == "good")
        ch_bad = len(r["cross_hits"]) - ch_good
        L.append(f"| `{rid}` | {p['TP']}/{p['TP'] + p['FN']} | {p['FP']}/{p['FP'] + p['TN']} | "
                 f"{known} | {pct(q['TP'], q['TP'] + q['FN']) if q else '-'} | "
                 f"{(str(q['FP']) + '/' + str(q['FP'] + q['TN'])) if q else '-'} | {ch_good}/{ch_bad} |")
    L += ["", "## Details", ""]
    for rid, r in report["rules"].items():
        L += [f"### `{rid}`", "", f"`{r['file']}`", ""]
        for role in ("primary", "related"):
            for eid, e in r[role]["entries"].items():
                c = e["counts"]
                L.append(f"- {role} `{eid}`: TP {c.get('TP', 0)}, FN {c.get('FN', 0)}, "
                         f"FP {c.get('FP', 0)}, TN {c.get('TN', 0)}")
                for w in e["wrong"]:
                    why = f" (known: {w['reason']})" if w["known"] else ""
                    L.append(f"  - {w['outcome']} `{w['snippet']}`{why}")
        if r["cross_hits"]:
            L.append("- cross-hits: " + ", ".join(f"`{c['snippet']}`" for c in r["cross_hits"]))
        L.append("")
    path.write_text("\n".join(L) + "\n")


if __name__ == "__main__":
    sys.exit(main())

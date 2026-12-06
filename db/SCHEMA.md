# Practice database schema

The database is a set of YAML files. Each **entry** describes one practice:
what goes wrong, why, where that advice comes from, and labelled R code
showing the bad and the good form.

```
db/
  sources.yml            citation registry (every `ref` used below lives here)
  practices/*.yml        curated entries, a YAML list per category file
  imported/lintr/*.yml   one entry per lintr linter (generated, MIT, verbatim)
  imported/pkgaudit/*.yml one entry per pkgaudit rule (generated, Apache-2.0)
```

Curated files hold a top-level list of entries; imported files hold one
entry each. `scripts/build.py` loads both and validates them against the
rules below.

## Entry fields

| field | required | meaning |
|---|---|---|
| `id` | yes | Unique, dotted: `<area>.<slug>`, e.g. `shiny.superassign-in-server`. Imported entries are prefixed `lintr.` / `pkgaudit.`. |
| `title` | yes | One line, imperative where possible. |
| `category` | yes | One of: `correctness`, `robustness`, `security`, `security-audit`, `reproducibility`, `shiny`, `package`, `testing`, `performance`, `readability`, `style`, `best-practice`. |
| `contexts` | yes | Where the practice applies: any of `analysis` (scripts, notebooks), `package` (code under `R/`), `shiny` (app code), `test`. |
| `tags` | no | Free-form keywords. |
| `severity` | yes | `high` (security hole, silent wrong answer), `medium` (likely bug or real maintenance cost), `low` (smell), `info` (worth a look). |
| `semgrep_feasibility` | yes | Our estimate of how well a syntactic Semgrep rule can catch it: `high`, `medium`, `low`, `none`, or `unassessed`. |
| `covered_by` | no | Existing tools that already enforce this practice, e.g. `lintr::seq_linter`. Rules for covered practices live in `rules/lintr-overlap/`, outside the default set. |
| `feasibility_note` | no | Why, when the answer is not obvious. |
| `provenance` | yes | `curated` (written for this repo) or `imported` (copied from a tool's own examples). |
| `rationale` | yes | Why the bad form is bad, in our words (curated) or the tool's (imported). |
| `sources` | yes | List of citations: `ref` (key in `sources.yml`), `locator` (chapter, section, anchor or file) and/or `url`. At least one. |
| `evidence` | no | Real-world occurrences: GitHub issues/PRs where the bad form caused a bug or was fixed. List of `{url, note}`. |
| `bad` | yes | Non-empty list of snippets showing the practice violated. |
| `good` | no | List of snippets showing the fix or an acceptable look-alike (near misses are especially valuable as false-positive tests). |

## Snippet fields

| field | required | meaning |
|---|---|---|
| `code` | yes | R source. Must parse with `base::parse()`. |
| `note` | no | What this snippet illustrates. |
| `path` | no | A path to place the snippet at when testing, e.g. `R/utils.R` (package code), `app.R`, `tests/testthat/test-io.R`. Rules may scope on path, so this matters. Default `snippet.R`. |

## Linking rules to entries

Rules own the link: each Semgrep rule in `rules/` lists the entries it is
meant to catch in `metadata.db-entries`. `scripts/evaluate.py` runs every
rule over every snippet and scores each rule against the `bad` and `good`
snippets of its linked entries. Entries stay independent of any one tool.

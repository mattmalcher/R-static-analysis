# R static analysis with Semgrep: practice database and rules

The public Semgrep registry has no rules for R. This repo is a spike to see
whether a useful R rule set can be built for analytical code, packages and
Shiny apps, grounded in a database of cited good and bad examples.

**Short answer: yes, with caveats.** Semgrep's OSS engine parses R well
(all 1,085 snippets here and 1,820 real files parsed cleanly) and supports
taint mode. The 56 rules here pass their database tests, and on eight
public code bases their ERROR-level findings were all worth reading. The
limits are per-file analysis, no `.Rmd` support, and no type information
(see [DECISIONS.md](DECISIONS.md) D12).

## What's here

| path | what |
|---|---|
| [`db/`](db/) | **The practice database.** 193 entries, 1,085 labelled R snippets, 29 cited sources. Schema in [`db/SCHEMA.md`](db/SCHEMA.md). |
| `db/practices/*.yml` | 58 curated entries written for this repo: Shiny (reactivity, modules, uploads), security (SQL/command/code injection, XSS, secrets, TLS, deserialisation), reproducibility, package development, correctness. Each one cites books, policies or docs, and many cite real GitHub issues as evidence. |
| `db/imported/lintr/` | 109 entries generated from lintr's own labelled examples (MIT, verbatim). |
| `db/imported/pkgaudit/` | 26 entries from pkgaudit's security rule examples (Apache-2.0, verbatim). |
| `db/sources.yml` | Bibliography: licence, revision and retrieval date for every source. |
| [`docs/CATALOGUE.md`](docs/CATALOGUE.md) | Readable catalogue of all entries (generated). |
| [`rules/r/`](rules/r/) | **56 Semgrep rules** in five files: `shiny`, `security`, `reproducibility`, `package`, `correctness`. |
| [`docs/RESULTS.md`](docs/RESULTS.md) | Per-rule scores against the database (generated). |
| [`docs/REALWORLD.md`](docs/REALWORLD.md) | Trial on dplyr, shiny, httr2, usethis, targets, shiny-examples, advanced-shiny and TidyTuesday, with triage. |
| [`DECISIONS.md`](DECISIONS.md) | Decision log: every design choice, why, and what would change it. |
| `scripts/` | Importers, build/validation, evaluation, link checker, real-world scanner. |

## Using the rules

```sh
pip install semgrep            # tested with 1.188.0

# Everything, on one repo:
semgrep scan --metrics=off --config rules/r/ path/to/repo

# A first rollout: only the high-signal severities
semgrep scan --metrics=off --config rules/r/ --severity ERROR --severity WARNING path/to/repo

# Pick rule files by repository type
semgrep scan --config rules/r/shiny.yaml --config rules/r/security.yaml path/to/shiny-app
semgrep scan --config rules/r/package.yaml --config rules/r/correctness.yaml --config rules/r/security.yaml path/to/package
semgrep scan --config rules/r/reproducibility.yaml --config rules/r/correctness.yaml --config rules/r/security.yaml path/to/analysis
```

Semgrep skips `tests/` by default. To scan test code, scan with
`--x-ignore-semgrepignore-files`, or copy this repo's `.semgrepignore` into
the target repo. Suppress a reviewed finding inline with
`# nosemgrep: r-rule-id` and a reason.

Run **lintr** alongside for style: Semgrep can't see whitespace,
indentation, quotes or comments (DECISIONS.md D7).

### Rules at a glance

| file | rules |
|---|---|
| `shiny.yaml` | superassign `<<-` to shared state; observer used to derive a value; outputs/reactives created inside observers; unvalidated `input$x` used as a lookup key; input reaching `eval`/`parse`/`source`/formula/`aes_string`/`glue` (taint); input inside `HTML()` (taint); `DT::datatable(escape = FALSE)`; upload `$name` in server paths; upload read without `req()`; static data loaded per session; module UI IDs without `ns()`; prefer `observeEvent()` |
| `security.yaml` | SQL built by pasting; shell commands from strings; `eval(parse(text=))`; hard-coded credentials; `readRDS`/`load` from URLs or uploads; `source()` from URLs; TLS verification off; plain-HTTP fetches; secrets from `sample()`/`runif()`; fast hashes for passwords |
| `reproducibility.yaml` | `setwd("...")`; user-specific absolute paths; `rm(list = ls())`; installing packages from code; unchecked `require()`; `attach()`; `save.image()`; writing into raw-data folders; blanket `suppressWarnings`/`try(silent)` |
| `package.yaml` | `library()`/`require()`/`source()` in `R/`; options/par/setwd/env vars changed without restore; `set.seed()` in functions; `on.exit()` without `add = TRUE`; writing outside tempdir; assigning into `.GlobalEnv`; `cat`/`print` for messages; `q()`/`quit()`; `:::`; leftover `browser()`; `installed.packages()` checks; `.onAttach`/`.onLoad` messages; tests writing to relative paths |
| `correctness.yaml` | `1:length(x)`; `sapply()` in functions; `class(x) == "..."`; `&`/`\|` in `if()`; `== 0.3` float comparisons; `as.numeric(factor(...))`; `x == x` (dplyr masking); growing vectors in loops; `T`/`F`; `== NA`; `if (all.equal(...))` |

## Working on the database and rules

Requirements: Python 3 with PyYAML, Semgrep, and R (`Rscript`, base only)
for the parse check.

```sh
make build   # validate db (schema, citations, every snippet parses in R); write corpus + catalogue
make test    # build, then score every rule against the db (fails on regressions)
make links   # check every cited URL/#anchor resolves (network)
make import LINTR_DIR=... PKGAUDIT_DIR=...   # refresh the imported entries
make scan REPOS="path/one path/two"          # real-world trial -> results/realworld.{json,md}
```

**Add a practice:** append an entry to the relevant `db/practices/*.yml`
with at least one source, `bad` snippets, and preferably near-miss `good`
snippets. Run `make build`.

**Add or change a rule:** list the entries it targets in
`metadata.db-entries`, then run `make test`. Each missed `bad` or flagged
`good` snippet fails the run unless you document it under
`metadata.known-misses`. When a rule misfires on real code, add that code
(rewritten minimally) as a `good` snippet so the fix stays fixed.

## Status and next steps

Built as a one-session spike; see [DECISIONS.md](DECISIONS.md) for the
reasoning. Suggested next steps, in order:

1. **Run it on your own repos** with `make scan` and triage the ERROR and
   WARNING findings. Organisation code is the real test, especially for the
   SQL, secrets and upload rules, which had no hits in the public sample.
2. **Scan R Markdown / Quarto.** Extract chunks with `knitr::purl()` to
   temporary `.R` files before scanning. Analysis repos keep much of their
   code there.
3. **Mine git history** for "replace sapply / fix 1:length / use
   inherits" commits across your organisation to get real bad→good pairs
   as database entries.
4. **Port more lintr entries** marked `unassessed` that are semantic
   (e.g. `any_is_na`, `nzchar`, `sample_int`, `list_comparison`) if
   you want a single tool, or leave them to lintr.
5. **Decide CI policy:** ERROR blocking, WARNING on new code, INFO as
   review comments (see docs/REALWORLD.md).

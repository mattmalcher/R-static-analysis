# Decision log

This was built as an autonomous spike: no questions were asked along the way.
Every choice that shaped the design is recorded here with the reason, and
with what would make us revisit it. Ordered roughly as the decisions were made.

## D1. Check that Semgrep can analyse R before anything else

**Decision.** Before collecting anything, install Semgrep (1.188.0, OSS,
`pip install semgrep`) and probe its R support with throwaway rules.

**Findings that shaped later choices.**
- R is supported by the OSS engine (no login needed). Calls, `$` access,
  `<<-`, `|>`, `::`/`:::`, formulas, `function(...) { ... }` blocks,
  `pattern-inside`/`pattern-not-inside`, `metavariable-regex`,
  `metavariable-pattern` and **taint mode** all work. Taint mode follows
  values through local variables and even through a `reactive()` closure.
- Not supported for R: the deep-expression operator `<... e ...>` (pattern
  parse error). We work around it with `metavariable-pattern`, which searches
  inside a bound sub-expression.
- `pattern-inside: observe(...)` also matches the outer `observe()` itself,
  so "X nested inside an observer" has to be written as
  `observe($BODY)` + `metavariable-pattern` on `$BODY`.
- `metavariable-regex` is anchored at the start (Python `re.match`).
  Regexes meant to search must start with `.*`. This silently broke two
  rules until the evaluation caught it.
- Constant propagation is on by default: `state <- "a"; state != "a"`
  matches `$X != $X`. Disabled per rule where it matters.
- Semgrep's default ignore list skips `tests/` directories. The repo ships
  a `.semgrepignore` that replaces it, so test code is scanned.
- Semgrep parsed all 1,085 snippets in the database without error.

**Revisit if** the R parser changes; the evaluation reports parse failures.

## D2. Database first, rules second; rules are tested against the database

**Decision.** The core artefact is a database of practices, each with
labelled `bad` and `good` R snippets and citations. Rules are a consumer of
the database, not the other way round. Each rule names the entries it
targets (`metadata.db-entries`) and `scripts/evaluate.py` scores every rule
against those entries' snippets.

**Why.** This is what you asked for (examples first, rules tested against
them). It also keeps the database tool-neutral: the same entries could test
lintr linters, an ast-grep/flir rule set, or an LLM reviewer later.

## D3. Storage format: YAML in git, with a generated CSV index

**Decision.** Plain YAML files under `db/`, validated by a script, with a
generated `db/index.csv` and `docs/CATALOGUE.md`. Not SQLite or a
spreadsheet.

**Why.** Reviewable diffs, comments, multi-line code blocks without
escaping, and no tooling to install. At a few hundred entries a database
engine adds nothing. pkgaudit made the same choice (rules as YAML,
compiled to SQLite for distribution), which is reasonable if this ever
ships as a package.

- Curated entries are grouped by area, a YAML list per file (`shiny.yml`,
  `security.yml`, ...), because writing ~60 entries as 60 files was slower
  to author and review. Imported entries are one file per source rule
  because they are generated and replaced wholesale.

**Revisit if** the curated set grows past ~200 entries or several people
edit at once (then one file per entry avoids merge conflicts).

## D4. Schema

**Decision.** See `db/SCHEMA.md`. Key fields: `category`, `contexts`
(analysis / package / shiny / test), `severity`, `semgrep_feasibility`,
`sources` (ref + locator), optional `evidence` (real GitHub issues), `bad`
and `good` snippets each with optional `path` and `note`.

Choices inside the schema:
- **`contexts`** exists because you scan a mix of analysis repos and
  packages. "Don't call `library()`" is right for package code and wrong
  for scripts. Rules use Semgrep `paths:` to apply context (e.g. only
  `**/R/**` for package rules).
- **Snippet `path`** places each snippet in the corpus at a realistic
  location (`R/utils.R`, `app.R`, `tests/testthat/test-x.R`) so path-scoped
  rules are tested the way they will run.
- **`good` snippets are mostly near-misses** (code that looks like the bad
  pattern but is fine) because those are what catch false positives.
- **`semgrep_feasibility`** records our estimate up front, so the
  database also documents what *cannot* be caught syntactically (type
  questions such as "is this a factor?").
- **`evidence`** separates "an authority says this is bad" (sources) from
  "this actually caused a bug somewhere" (GitHub issues).

## D5. Sources, and how they may be reused

**Decision.** Two kinds of source, treated differently by licence:

| reuse | sources | what we copy |
|---|---|---|
| **verbatim** | lintr (MIT), pkgaudit (Apache-2.0) | their labelled examples, word for word, with provenance files and licence notices |
| **paraphrase** | Mastering Shiny, R Packages (CC BY-NC-ND), Advanced R (CC BY-NC-SA), tidyverse style guide, rOpenSci dev guide, CRAN policy, R FAQ, Posit docs, OWASP, blog posts, GitHub issues | nothing; all prose and code in curated entries is written fresh and cites chapter/section |

**Why.** The books you mentioned are NoDerivatives / NonCommercial
licensed, so copying their code into an organisation's rule set is
legally murky. Citing a section and writing our own example avoids that
and still gives a reviewer the pointer. Every source is in
`db/sources.yml` with licence, retrieval date and (for git sources) the
commit read.

**Source selection.** In priority order:
1. **lintr's own examples.** 109 linters ship labelled
   "will produce lints" / "okay" examples in their roxygen docs.
   It's the largest ready-made labelled set of R good/bad code there is, and it's MIT.
2. **The books**, for Shiny (Mastering Shiny chapters on security,
   performance, reactivity, modules, uploads), package development (R
   Packages: "respect the R landscape", dependencies, testing) and general
   R (Advanced R: functionals, control flow, exit handlers, conditions).
3. **Policies and FAQs** that are authoritative in their own right: CRAN
   Repository Policy, R FAQ 7.10/7.21/7.31, R 4.2.0 NEWS.
4. **Security** sources for Shiny/R specifics: the Mastering Shiny
   security chapter, Posit's "run queries safely", CVE-2024-27322, OWASP
   Top 10 for the general categories, and pkgaudit's rules.
5. **GitHub issues** as real-world evidence: lintr's `new-linter`
   requests (86 issues) as a source of practices people want enforced, and
   targeted searches for bugs caused by specific anti-patterns
   (e.g. `if (class(x) == ...)` failing under R 4.2, `sapply()` returning
   a matrix, CVE patches for `readRDS`).

**Not used, and why.** *The R Inferno* is cited once but not mined: it's a
PDF with an unclear licence and its advice overlaps lintr. Posit Community
and Stack Overflow were left out to keep sources authoritative. Most
Bioconductor guidance is package-review process rather than code patterns.
Mining git history for "fix: replace sapply" commits is a promising source
of real bad/good pairs that we did not get to (see Next steps).

## D6. Importers parse, never execute, third-party code

**Decision.** `scripts/import_lintr.R` extracts lintr's examples by
*parsing* the `@examples` blocks with `base::parse()` and walking the
calls, not by running them. Downloaded repositories live outside this repo
and are pinned by commit.

**Why.** Safety (downloaded code is untrusted) and reproducibility. One
wrinkle found: some lintr files document a sibling linter's examples
(e.g. `class_equals_linter.R` shows `length_test_linter()`), so examples
are filed under the linter named in their `linters =` argument.

## D7. Imported lintr entries are kept whole, including style linters

**Decision.** All 109 linters with literal examples are imported, and the
26 that are about layout, whitespace, comments or token spelling are
marked `semgrep_feasibility: none`.

**Why.** Semgrep matches a normalised AST: it can't see indentation,
quote style, trailing whitespace or comments. Keeping these entries
documents that this class of check should stay with lintr. The
recommendation is to **run lintr for style and Semgrep for semantics and
security**, rather than reimplement lintr in Semgrep.

## D8. Every snippet must parse as R

**Decision.** `scripts/build.py` parses every snippet with R's own parser
and fails the build on any error. It also checks schema, unique IDs and
that every cited `ref` exists. `scripts/check_links.py` (network,
not gating) confirms every cited URL and `#anchor` resolves. All non-GitHub
URLs resolved at the time of writing. GitHub refuses scripted page loads,
so those were checked through git and the API instead.

## D9. Evaluation semantics

**Decision.** Score at snippet level: a `bad` snippet the rule flags is a
TP, a `good` snippet it flags is an FP. Two tiers:
- `db-entries` (primary): the rule's intended scope. Any miss fails the
  run unless listed in `known-misses` with a reason. This makes
  `evaluate.py` the rule test suite.
- `db-related` (secondary): overlapping but broader entries, usually a
  lintr linter or pkgaudit rule. Reported, never gating. pkgaudit's
  "negative" examples are only negative for its own narrow rules (it
  treats `eval(parse(text = paste0(...)))` as fine), so they mustn't gate
  our broader rules.

We also report **cross-hits**: a rule firing on a curated snippet it
doesn't target, which flags overlaps and likely false positives.

**Why not Semgrep's built-in `--test` annotations?** They need
`# ruleid:` comments on the exact line of each match. That couples the
database to one tool's annotation format and line numbers. Snippet-level
scoring with the database as the oracle is simpler and tool-neutral.

## D10. Rule design conventions

- IDs are `r-<topic>`; one YAML file per area under `rules/r/`.
- **Severity carries the noise budget.** `ERROR` is for security holes
  and silent wrong answers (rare, high precision). `WARNING` is for likely
  bugs or maintenance problems. `INFO` is for review hints that are noisy
  on real code (e.g. `on.exit()` without `add = TRUE`, `observe()` vs
  `observeEvent()`, `suppressWarnings()`). A first rollout can run
  `--severity ERROR --severity WARNING`.
- Rules carry `metadata.confidence`, `cwe`/`owasp` for security rules, and
  references back to the cited source.
- Shiny input-to-sink rules use **taint mode** (source: `input$x`,
  `input[["x"]]`), so `x <- input$y; eval(parse(text = x))` and values
  passed through `reactive()` are still caught.
- Package rules are scoped with `paths: include: ["**/R/**"]`. That's a
  heuristic: Shiny apps also auto-source an `R/` folder (see D12).
- Three curated entries have no rule because Semgrep cannot decide them
  without types or data flow across files: `correct.ifelse-drops-class`,
  `correct.sample-single-value`, `repro.random-without-seed`. They stay in
  the database as documentation and as test data for other tools.

## D11. Real-world validation on public repositories

**Decision.** Run the rules over eight public code bases covering your
three kinds of R: Shiny apps (rstudio/shiny-examples,
daattali/advanced-shiny), packages (dplyr, httr2, usethis, targets,
shiny), and analysis scripts (92 TidyTuesday cleaning scripts). Triage
samples by hand, fix false-positive patterns, and add each fixed false
positive back into the database as a `good` near-miss so it stays fixed.

**What changed as a result** (all now regression-tested):
- `r-shiny-superassign-in-server`: `<<-` to a variable created inside
  `server()` is per-session and is the idiom Shiny's own insertUI example
  uses. It's now excluded, and test files are excluded too.
- `r-self-comparison`: constant propagation made `state != "before"` look
  like `x != x`. It's now disabled for this rule, and `join_by(a == a)` is
  excluded.
- `r-absolute-user-path`: a UNC-path branch matched regex strings full of
  backslashes. Removed.
- `r-hardcoded-credential`: "Basic DataTable" matched the auth-header
  regex, and R6 field declarations (`token = 'character'`) matched too.
  Placeholders and type names are now excluded, and tests are skipped.
- `r-plain-http-fetch`: reserved example domains (RFC 2606) are now
  skipped.
- `r-class-equals`: `identical(class(x), "data.frame")` is a deliberate
  exact-class test and is no longer flagged.
- `r-pkg-write-outside-tempdir`: `cat(x, "\n")` was read as "write to
  file `\n`". Writers are now split by argument position.
- `r-global-state-not-restored`: calls inside `on.exit()`, `finally =`,
  or `renderPlot()` are no longer flagged, and neither is restoring a saved
  value.

See `docs/REALWORLD.md` for counts and the triage.

## D12. Known limitations we accepted

- **Repository type is inferred from paths only.** Semgrep can't check
  whether a `DESCRIPTION` file exists. A Shiny app's auto-sourced `R/`
  folder therefore looks like package code to package rules. Scanning
  pipelines should pick rule files per repository type (see README).
- **Per-file analysis.** A seed set in another script, a helper that
  validates inputs in another file, or a reactive defined in a module are
  invisible to the rules.
- **R Markdown / Quarto are not scanned.** Semgrep doesn't parse `.Rmd`
  or `.qmd`. Analysis repos often keep most code there. Extracting chunks to
  temporary `.R` files before scanning (e.g. `knitr::purl()`) is the
  obvious fix, but it isn't built here.
- **Hand triage was sampled, not exhaustive.** The precision notes in
  `docs/REALWORLD.md` are judgements on samples, by one reviewer.

## D13. Licence of this repository

**Decision.** Not chosen. That's your call for an organisational repo. The
constraints: `db/imported/lintr` must keep its MIT notice and
`db/imported/pkgaudit` its Apache-2.0 notice (both recorded in
`_provenance.yml`). Curated content is original, so any licence works.

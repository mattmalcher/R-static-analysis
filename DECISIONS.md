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
- **R Markdown / Quarto are not scanned by Semgrep.** It doesn't parse
  `.Rmd` or `.qmd`, and analysis repos often keep most code there.
  *Superseded by D21:* `scripts/docscan.py` (first called `rdocs.py`) runs
  the security rules on their R chunks, and on Python chunks (D22).
- **Hand triage was sampled, not exhaustive.** The precision notes in
  `docs/REALWORLD.md` are judgements on samples, by one reviewer.

## D13. Licence of this repository

**Decision.** Not chosen. That's your call for an organisational repo. The
constraints: `db/imported/lintr` must keep its MIT notice and
`db/imported/pkgaudit` its Apache-2.0 notice (both recorded in
`_provenance.yml`). Curated content is original, so any licence works.

---

*Second round: the brief was refined to "security matters most; don't
duplicate existing tools such as lintr; sense-check against gold-standard
repositories; checkpoint before deleting anything".*

## D14. Checkpoint before restructuring

**Decision.** The state before this round is commit `87b7250`, tagged
`checkpoint/spike-v1` locally. Pushing the tag was refused (HTTP 403 from
this environment's git proxy, which only allows the working branch), and
creating it through the GitHub API was blocked as well. The commit is safe
on the remote branch; the tag has to be pushed by a person:
`git tag checkpoint/spike-v1 87b7250 && git push origin checkpoint/spike-v1`.

Nothing was deleted in this round. Rules were moved, not removed (D15).

## D15. Don't duplicate existing tools: survey, then move overlapping rules aside

**Survey.** Existing R static-analysis tools, and what they cover:

| tool | what it covers | security? |
|---|---|---|
| lintr (r-lib) | style and ~100 correctness/best-practice linters; its default `undesirable_function_linter` covers `attach`, `browser`, `library`/`require`, `setwd`, `source`, `sapply`, `options`, `Sys.setenv`, ...; `undesirable_operator_linter` covers `:::` and `<<-` | none beyond "undesirable function" lists |
| jarl (etiennebacher, Rust) | fast re-implementation of ~100 lintr rules | none |
| Semgrep registry | no R rules at all | — |
| pkgaudit | regex-style supply-chain review hints for packages (system, eval/parse, download, deserialisation) | hints only; no data flow, no Shiny/plumber |
| oysteR | CVE lookup for installed package versions (dependencies, not code) | different layer |

So nothing does data-flow security analysis of R, or knows about Shiny
inputs or plumber requests. That is where Semgrep's taint mode adds value.

**Decision.** The 17 rules that re-implement lintr/jarl checks were moved
to `rules/lintr-overlap/`, out of the default set (`rules/r/`). Each one
records its `lintr-equivalent`/`jarl-equivalent` in metadata, and the
database entries they test record `covered_by`. They are kept, not deleted:
they still pass their tests, and a team that doesn't run lintr can add the
folder back with one `--config`.

**What would change it.** If the organisation won't run lintr, scan with
both folders.

## D16. Security first: one shared taint-source model, generated rules

**Decision.** New taint rules, `rules/r/injection.yaml`, track untrusted
request data into sinks by weakness class. They are generated by
`scripts/gen_taint_rules.py` so that the sources and common sanitizers are
defined once.

Sources:

- **Shiny:** `input$x`, `input[[k]]`, the URL (`session$clientData$url_search`,
  `parseQueryString()`, `getQueryString()`, `getUrlHash()`).
- **plumber:** `req$...` (args, argsQuery, argsBody, body, postBody, headers),
  parameters of `pr_get()`/`pr_post()`/... handlers, and parameters of
  annotated endpoints (see below).

Sinks, one rule each: code execution (R parse/eval, formulas, glue
templates, R Markdown, reticulate), HTML/JS (XSS), shell commands, file
paths (traversal), URL fetch (SSRF), dynamic function choice (unsafe
reflection), SQL text, R deserialisation. A separate taint rule follows
secrets from `Sys.getenv("*TOKEN*")`/keyring into print/log calls.

The two Shiny-only taint rules from round one (`r-shiny-input-to-code-execution`,
`r-shiny-input-to-html`) became `r-input-to-code-execution` and
`r-input-to-html` with the shared sources.

**Annotated plumber endpoints.** `#* @get /path` is a comment, invisible to
Semgrep's AST. In a plumber file, however, an endpoint is the only kind of
function literal left bare at the top level (not assigned, not passed as an
argument, not inside `local()`). Its parameters are treated as sources.
This needs no file-name convention and stayed quiet on helpers, callbacks
and closures in 15 repositories.

plumber also accepts annotations above *named* functions
(`normal_mean <- function(n)`), which look exactly like helpers. For
those, `r-plumber-endpoint-arg-to-sink` relies on plumber's entry-point file
names instead (`plumber.R`, `entrypoint.R`, the files `plumb()` and Posit
Connect look for). In those files every argument of an assigned function is
request data. That one rule carries all the sink classes, so a finding is
not reported twice. Helpers in those files that take request data are
treated the same, which is usually what you want.

**Sanitizers, and what taint mode can't see.**

- *Recognised:* `match.arg()`, `switch()`, numeric/logical coercion,
  predicates (`%in%`, `==`, `nzchar()`), plus per-class sanitizers:
  `shQuote()`, `basename()`/`path_sanitize()`/`gsub(pattern, "")`,
  `htmlEscape()`, `glue_sql()`/`dbQuote*()`/`sqlInterpolate()`.
- *Reassignment:* a source pattern matches every use of a parameter's name,
  so `name <- match.arg(name)` is modelled explicitly: uses after such a
  reassignment are not sources.
- *Not seen:* a check in an `if` or `req(x %in% allowed)` that guards the
  call without changing the value. Code validated that way still needs the
  value passed through an allowlist function, which is better style anyway.

**The upload path is not tainted, but the file is.** Shiny generates
`input$file$datapath`, so it is safe as a path (the path, shell and URL
rules ignore it). The file's contents are the user's, so the
code-execution and deserialisation rules still follow it.

**Facts verified before writing rules:**

- `system2()` quotes `command` but pastes `args` unquoted, per R's
  `system2` help and source. The round-one rationale, which said `system2()`
  was safe, was corrected.
- `data.table::fread(input)` runs a shell command when the string contains
  a space and isn't a file name (fread reference).
- yaml made `eval.expr` default to FALSE in 2.3.0 (NEWS).
- plumber's `rds` parser calls `readRDS()` on request bodies (reference).
- Shiny's sanitize-errors article documents `shiny.sanitize.errors` and
  `safeError()`.

## D17. Configuration rules, and what was left out

**Added** (non-taint):

- `r-yaml-eval-expr`: CWE-94.
- `r-world-writable-permissions`: CWE-732. Shared RStudio Server /
  Workbench hosts are common in analytics teams.
- `r-predictable-tmp-path`: CWE-377, INFO.
- `r-insecure-package-repo`: CWE-494.
- `r-hardcoded-password-check`: CWE-798.
- `r-plumber-rds-parser`: CWE-502. It uses `pattern-regex` to see the
  `#* @parser rds` comment, anchored to the start of a line so that roxygen
  docs are not matched.
- `r-shiny-sanitize-errors-disabled`: CWE-209.

**Left out:**

- `runApp(host = "0.0.0.0")`. Containers need it, so it would be mostly
  noise.
- plumber's `#* @serializer html` returning pasted request text (XSS). The
  serializer is in a comment and the return value is implicit, so there is
  no reliable pattern.
- `jsonlite::unserializeJSON()`. Its documentation makes no security claim
  we could cite.
- Denial of service (unbounded plot sizes, `rep()` of user numbers). It is
  real (plumber's article covers it) but needs value ranges, not data flow.

## D18. Gold-standard sense check, and severity changes from it

**Decision.** Fifteen well-maintained repositories were scanned with the
default rule set (`docs/GOLDSTANDARD.md`). The premise: in code maintained
by the authors of the tools, a security finding is a false positive until
shown otherwise. Every security finding was read.

Fixes from it:

- Narrowed or corrected regexes: parser "tokens", the `_PAT` suffix, and
  the umask branch.
- Excluded test suites from the injection, SQL-building and permissions
  rules.
- Exempted SQL that is quoted in place with `dbQuote*()`.
- Excluded closures inside `local()`.
- Stopped matching roxygen comments.
- Lowered two severities:
  - `r-shell-command-from-string` to INFO: all 23 gold-standard hits were
    tool-building code quoting its own values; request data reaching a
    shell is now caught by the ERROR taint rule.
  - `r-yaml-eval-expr` to WARNING: golem evaluates its own config files on
    purpose.

Each false positive became a `good` near-miss in the database.

## D19. SQL injection: rules built from where the value comes from

**Context.** The user asked for more SQL injection depth. The old
`r-sql-string-building` was syntactic: any `paste()` reaching a query
function. That flags literal SQL assembled for readability and misses
values that arrive through a variable.

**Decision.** Classify SQL findings by the value's origin, using taint mode,
and split them across rules so each finding means one thing:

| rule | source | sev |
|---|---|---|
| `r-input-to-sql` | request data (Shiny, URL query, plumber), into DBI-style query functions, `sql()`/`SQL()`, templates, and SqlRender | ERROR |
| `r-sql-string-building` | arguments of named functions and R6 methods in package code (`R/`): the caller decides them | WARNING |
| `r-sql-string-building-data` | data read at run time (CSV, Excel, RDS, JSON, earlier query results) in scripts | WARNING |
| `r-sql-built-with-glue` | any `glue()` literal template with `{...}` reaching SQL | WARNING |
| `r-sql-hand-rolled-escaping` | `gsub("'", "''", x)` and friends reaching SQL | WARNING |
| `r-template-built-by-paste` | a `glue_sql()`/`sqlInterpolate()` template that is itself pasted | ERROR |
| `r-sql-quoting-bypassed` | `SQL(x)` where the value is about to be quoted | WARNING |
| `r-glue-sql-quoted-placeholder` | `'{x}'` in `glue_sql()` (double quoting; correctness) | WARNING |
| `r-input-chooses-table` | request data naming the table (`dbReadTable`, `tbl`, `Id`) | WARNING |

**Facts checked by running R** (glue 1.7.0, DBI 1.2.2, dbplyr 2.4.0,
RSQLite):

- `glue_sql(paste0(...))` evaluates `{...}` found in the data.
- `sqlInterpolate(..., x = SQL(v))` and `dbQuoteIdentifier(con, SQL(v))`
  pass the value through raw.
- A UNION injection through `paste0()` works; the same value as `params`
  returns nothing.
- `tbl(con, "x WHERE 1=1")` is quoted as an identifier, but
  `tbl(con, sql(...))` runs raw SQL.
- `gsub("'", "''", x)` matches `dbQuoteString()` on SQLite but not on
  MySQL/MariaDB (backslashes).

**Engine findings that shaped the rules (Semgrep 1.188.0, R):**

- **Propagate to the call, not the function name.** A propagator with
  `to: $PROP` taints the symbol `paste`, so every later `paste()` in the
  function looked tainted. A parameter pasted into a `stop()` message was
  enough to flag clean SQL. Propagators now target the call expression
  (`pattern: $CALL` plus `metavariable-pattern`).
- **Timeouts drop findings silently.** With a `metavariable-pattern` on
  every expression, one 1,300-line file took 15 s, past Semgrep's default
  5 s per-rule timeout. The rule simply returned nothing. A cheap
  `metavariable-regex` on the call text now runs first (5 s), and
  `scan_real.py` passes `--timeout 60` and reports timeouts.
- **An assignment target is not a source.** `$R <- dbGetQuery(...)` with
  focus on `$R` taints nothing. Matching `$R`'s later uses works but is
  far too broad: names like `r` are reused across functions in a file. The
  earlier-query-result source stays `exact: true` on the call.
- **`<... ...>` inside an `if ()` condition does not parse** for R, so
  guards are matched as `if ($C) $S` plus a `metavariable-pattern` on
  `$C`.

**Precision choices (each fixed a false positive on real code, and each is
now a near-miss `good` snippet):**

- **Assume-safe functions.** Only listed string functions (`paste`,
  `sprintf`, `format`, `c`, `glue`, ...) carry taint
  (`taint_assume_safe_functions`). A helper call such as
  `fail_if_missing(x)` returns something else.
- **Wrappers take SQL.**
  - Parameters named for SQL (`sql`, `query`, `where_sql`,
    `preface_queries`) are not sources.
  - Neither is a parameter passed unchanged as the query, as in `sqldf(x)`.
  - Nor `sql(x)`/`SQL(x)` on a bare variable, which is a type marker.
- **Validation.** An anchored allow-list check that stops
  (`if (!grepl("^[A-Za-z0-9_]+$", x)) stop()`, `stopifnot()`) sanitises
  the value for every rule (HydraR's fix).
- **Reassignment.**
  - After `x <- f(x)`, the taint engine decides whether `x` is clean.
  - The right-hand side still carries the parameter: `x <- x %||% default`
    keeps it (pixelatorR).
- **Private methods.** R6 private methods' arguments are not sources;
  public methods are.
- **Scope.**
  - The argument rule applies to `R/` only.
  - Scripts get the data-origin variant.
  - SqlRender is left to the request rule, because OHDSI packages pass
    schema names through `@parameters` by design (82 hits in
    FeatureExtraction).
- **`glue()` is its own rule.** Semgrep cannot see which variables a
  template string uses. So a literal `glue()` template is reported as a
  practice ("use `glue_sql()`"), not as a traced flow. This keeps
  `r-sql-string-building` meaning "a traced value reaches SQL".

**Evidence.** It comes from issue and PR searches for SQL injection in R
repositories (`docs/SQL.md`). Seven fixes were used as **positive
controls**: scan the files the PR changed, before and after.

- For all seven, the flow rules fire before the fix and are quiet after
  it.
- `r-sql-built-with-glue` keeps firing where the fix kept `glue()`.

**What would change it.**

- Cross-file analysis (Semgrep Pro), which would let in-house wrappers and
  validators be followed instead of listed.
- A labelled corpus large enough to measure recall properly rather than by
  seven controls.

## D20. Lint the rule files with Semgrep's own rule lints

**Context.** Semgrep keeps lints for rule files in the semgrep-rules repo
(`yaml/semgrep/`; the registry pack `p/semgrep-rule-lints` has only 6 of
them). They had not been run on this repo. Against semgrep-rules at
`8eb1ac1`, 47 lints gave 260 findings:

| lint | findings | outcome |
|---|---|---|
| `metadata-technology` | 78 | fixed: `technology: [r]`, plus `shiny`/`plumber` where the rule is about them |
| `slow-pattern-single-metavariable` | 46 | left out (below) |
| `metadata-likelihood`, `-impact`, `-subcategory` | 36 each | left out (below) |
| `metadata-owasp` | 22 | fixed: `owasp` is now a list, as the lint expects |
| `unnecessary-parent-operator` | 5 | fixed: four one-branch `pattern-either`s and one one-child `patterns` unwrapped |
| `metadata-cwe-prohibited-or-discouraged` | 1 | fixed: `r-plumber-endpoint-arg-to-sink` had CWE-20, which MITRE discourages for mapping; it now lists the CWE of each sink class it covers, taken from the generated rules |

**Decision.** `make lint-rules` runs `semgrep --validate` and the lints
(with `--error`) on `rules/`, from a semgrep-rules checkout
(`SEMGREP_RULES_DIR`, default `../semgrep-rules`). Four lints are left out:

- `slow-pattern-single-metavariable`. 45 of the 46 hits are in the
  generated taint rules: a bare `pattern: $P` next to `pattern-inside`
  clauses that bind `$P` (a function parameter, a loop variable, the
  argument of `sql()`), usually with `focus-metavariable`. That is how a
  source or sanitizer picks out every use of a name; there is no more
  specific pattern for "this variable". The other hit is inside a
  `metavariable-pattern`, so it only searches one argument, not the file.
  Run time is watched separately: `scan_real.py` uses `--timeout 60` and
  reports timeouts (D19).
- `metadata-likelihood`, `metadata-impact`, `metadata-subcategory`. These
  are fields the Semgrep registry needs before it publishes a rule. Setting
  them means grading each of the 36 security rules, which is a judgement
  call, not a lint fix. Revisit if the rules are submitted to the registry.

**Evidence.** All changes are to metadata or are equivalent rewrites of
patterns. `make test` gives the same scores as before, and
`results/evaluation.json` is unchanged.

**What would change it.** Submitting the rules to the registry (fill in
the three metadata fields), or a Semgrep release that can anchor
parameter-use sources without a bare metavariable.

## D21. R Markdown and Quarto: line-preserving copies around any Semgrep job

**Context.** Semgrep skips `.Rmd` and `.qmd` without a warning (D12), and in
analysis repositories that is often most of the code (issue #3). What was
checked before building anything:

- **Semgrep's extract mode** (`mode: extract`, `dest-language: r`) was
  made for this and was removed in 1.65.0. On 1.188.0 such a rule is
  accepted with no error, matches exactly the R chunks, and then runs as an
  ordinary search rule: no R rule runs inside the chunks. A scan using it
  would look clean while checking nothing.
- **Other tools.** lintr and jarl (0.5.0+) lint the R chunks of documents,
  but do no security analysis. SonarQube's R support includes `.Rmd`
  chunks, but its documented checks are reliability, maintainability and
  secrets; `.qmd` isn't in its file list. pkgaudit and oysteR don't read
  documents. A 2026 survey of open-source static-analysis tools lists no
  security scanner for R. So code quality in documents is covered;
  security in documents is not.
- **How the rules get used.** Most likely imported into a Semgrep job a
  team already runs in CI, next to other rule sets. A second, separate
  document scan would mean a second job, configuration and report.

**Decision.** `scripts/rdocs.py`, standard library only so it runs in the
`semgrep/semgrep` image, wraps whatever scan already runs:

- `prep` writes `<document>.R` next to each document. Every line outside an
  R chunk is blank, so lines and columns are the document's, and `paths:`
  filters see the document's folder. Line 1 is always blank in the
  document's terms, so it carries a "generated" marker; `prep` won't
  overwrite a file without it and `clean` only deletes files with it.
  `knitr::purl()` was rejected: it drops the prose (moving every line) and
  needs R.
- Semgrep scans untracked files in a git checkout, so the copies need no
  change to the scan, unless `.gitignore` matches them: a folder scan
  then skips them without a warning. Trying the tool on quarto-cli found
  exactly that (a `*/*` pattern that allows back only listed files hid 7
  copies). So `prep` asks git which copies are ignored and lists them in a
  warning that names `--no-git-ignore`. `scan` doesn't need the check:
  Semgrep scans files named on its command line even if git ignores them.
- `remap` (Semgrep JSON, GitLab SAST, SARIF) moves findings back to the
  documents. It drops findings on copies from rules that aren't
  `category: security`, so findings lintr/jarl already give aren't
  repeated. It also removes the duplicates that generic or regex rules
  produce by matching a document and its copy. JSON and SARIF carry each
  rule's category; GitLab SAST reports don't, so for them `remap` reads the
  security rule ids from `rules/`, and other rules' findings on copies are
  dropped (for generic rules the document's own finding remains).
- The path rule (drop the final `.R` from `*.Rmd.R`/`*.qmd.R`) is
  documented as a contract, so a team's own report converter can do the
  remapping instead.
- `scan` is the standalone version: it scans only the copies, so `.R` files
  are left to the usual scan.

Chunks: ```` ```{r ...} ```` (any options, `R` or `r`). Not scanned: bare
```` ```r ```` (displayed, not run), other engines (`python`, `sql`,
`rcpp`, ...), chunks inside a longer fence (a document showing chunk
syntax), inline `` `r ...` ``, child documents, `.Rnw`. `eval = FALSE`
chunks are scanned, since example code gets copied.

**Evidence.** `scripts/test_rdocs.py` (part of `make test`) runs prep,
Semgrep and remap in a throwaway git repository, for all three report
formats. It checks that findings land on the document's line (including an
indented chunk and a `.qmd` with `#|` options); that prose, Python chunks,
displayed code and nested examples are not scanned; that non-security
findings are dropped on copies but kept on `.R` files; that `tests/`
filters still apply; that a generic rule's duplicate is removed; and that
the line-based security-id reader agrees with PyYAML. Separate tests check
that the `.gitignore` warning names exactly the hidden copies, stays quiet
otherwise, and that `--no-git-ignore` brings them back into the scan.

**What would change it.** Semgrep bringing extract mode back (the rule
would replace `prep`/`remap`), or the R chunks needing cross-document
analysis (child documents, `source()`d scripts).

## D22. Python chunks too, and `rdocs.py` becomes `docscan.py`

**Context.** Quarto (Jupyter engine) and R Markdown (`reticulate`)
documents also hold Python chunks, which D21's tool left out (issue #5).
In quarto-cli, 147 documents have `{python}` chunks; in the R Markdown
Cookbook, 1 (two more only show chunk syntax as an example). This repo has
no Python rules, but teams run Python rule sets that never see that code.

**Decision.** The same line-blanking copy, one per language: a document
gets `<document>.R` and/or `<document>.py`, only for languages it has
chunks in. An earlier copy for a language the document no longer has is
removed, so stale copies can't linger. Languages come from a table
(`r` -> `.R`, `python` -> `.py`), so another engine Semgrep supports is one
line. The tool is renamed `scripts/docscan.py`; `rdocs.py` stays as an
alias, and `clean` also removes copies marked by the old name.

- **Which chunks:** ```` ```{python ...} ````, any case. knitr 1.45's only
  Python engine is `python` (no `python3`), and Quarto uses the same name.
  Bare ```` ```python ```` blocks are displayed, not run.
- **Indented chunks.** R ignores indentation, but Python can't run indented
  top-level code. So a Python chunk indented under a list item loses the
  fence's indentation in the copy. Lines stay put; columns shift by the
  indent. That is in the README's copy contract, rather than `remap`
  re-reading documents to fix columns: GitLab reports use lines only.
- **IPython syntax** (`%magic`, `!shell`) is blanked, and so is a whole
  `%%` cell (another language). So is any chunk line that only includes
  other code: Quarto's `{{< include x.py >}}` and knitr's `<<label>>`, in
  every language. The included file is scanned in its own right. These two
  were the only extraction failures found in real repositories (one each in
  quarto-web and quarto-cli).
- **Telling security rules apart.** Python rules come from elsewhere, so
  `remap --rules` is now repeatable. Semgrep JSON records each rule's
  category. GitLab SAST reports don't. Testing Python rules showed that
  SARIF doesn't reliably either: Semgrep adds the category to a rule's SARIF
  tags only when the rule also has a `cwe`. So D21's SARIF handling (no
  `security` tag means not security) wrongly dropped findings on copies from
  security rules without a CWE. It now trusts only a present `security`
  tag, and otherwise looks the rule up in `--rules`, like GitLab.
- **`.ipynb` stays out.** Semgrep OSS skips notebooks entirely (checked on
  1.188.0). The same copy approach would suit them later.

**Evidence.**
- `scripts/test_docscan.py` (45 tests, in `make test`) adds:
  - a mixed R/Python document, and indented, IPython and include lines;
  - chunk headers, stale-copy removal and the old-name alias;
  - a real Semgrep run with local Python rules in all three report
    formats, including the GitLab/SARIF case without `--rules`.
- Real repositories (Python chunks):
  - quarto-cli: 147 copies; great-tables: 95; quarto-web: 47; the
    Cookbook: 1. All 290 parse with Python's `ast` once include lines
    were blanked.
  - A rule matching every Python call gave 3,994 findings in 138 documents
    (great-tables and quarto-web). After `remap` all are on the identical
    line inside a `{python}` chunk.
  - `clean` left every checkout untouched.

**What would change it.** Python rules in this repo (they would join the
default security set), or Semgrep scanning notebooks or documents itself.

## D23. Jupyter notebooks: code lines placed at their `.ipynb` line numbers

**Context.** Semgrep OSS skips `.ipynb` files completely, even for Python
rules (rechecked on 1.188.0), so notebook code gets no security scanning
(issue #7). Generic and regex rules do scan the raw JSON. The 2023
write-ups on Semgrep and notebooks relied on extract mode (removed in
1.65.0) or `nbconvert`.

**Existing tools first.** The requirement is the one from D21: findings
must point at the right line of the original file. Tried on a notebook
with markdown, raw, `%%bash` and multi-line code cells and `%`/`!` lines:

| tool | content | line mapping |
|---|---|---|
| `jupyter nbconvert --to script` (7.17) | wrong: magics left in as code, so it doesn't parse; raw cells output as code | none: cells joined with blank lines |
| `jupytext --to py:percent` (1.19) | right: magics and other cells commented out | none: header and `# %%` markers shift every line |
| `nbqa semgrep` (1.10) | — | wrong: nbQA rewrites `file:line:col` text, which Semgrep doesn't print; reports keep the temporary script's lines |

Mapping jupytext's output back would need our own code anyway, leaving it
doing only what `docscan.py` already does with magics.

**Decision.** Jupyter, nbformat, VS Code and Colab save each line of a
cell's code as its own JSON string, one per line of the `.ipynb` file. So
`prep` writes `<notebook>.ipynb.py` with **each code line at the line
number it has in the `.ipynb` file**, every other line blank. Findings then
point at real lines of the notebook, the copy contract stays "drop the
last extension", and `remap`, `clean` and the `.gitignore` warning carry
over once the copy-name pattern includes `.ipynb`.

- **Finding the code:** walk the raw text for each cell's `"source"` in
  cell order, handling both `"source": [` followed by one string per line
  and a whole `[]`, `"..."` or `[...]` on one line (empty cells are saved
  as `"source": []`; the first prototype missed that and found no code in
  fastbook).
- **Safety check:** the decoded lines must equal what `json.load` gives
  for the cell. If not, or if several code lines share one JSON line, or
  the notebook is not valid nbformat 4 JSON, the notebook is skipped with a
  warning naming it. Never guess at a line.
- **Which cells:** code cells only, through the same IPython handling as
  Python chunks. Added for notebooks, and applied to chunks too: help lines
  (`obj?`, `obj??`, `?obj`) and the continuation lines of a `%`/`!` command
  are blanked. A command continues after a trailing backslash, and through
  open brackets only for magics that take Python (`%timeit`, `%time`,
  `%prun`, `%debug`): in `!echo \(` or `%sql ... WHERE (a` an unmatched
  bracket would otherwise blank, and hide, the rest of the cell.
- **Python kernels only.** The kernel's language comes from
  `kernelspec.language`, else `language_info.name`. Other kernels are
  skipped, and listed unless `--quiet`. R-kernel notebooks (IRkernel) are
  left out by decision: they look rare, and R in documents is covered.
- **Columns don't match.** Each code line sits inside a JSON string, after
  indentation and a quote, and escapes shift it further. Lines are exact,
  and GitLab SAST reports use lines only. So `remap` removes duplicates on
  notebooks (a generic rule matching the `.ipynb` and its copy) by rule,
  path and line, ignoring columns.
- **Not scanned:** markdown and raw cells, outputs (a secrets-scanning
  question; generic rules see them in the raw file), widgets and
  attachments. `.qmd` files paired with notebooks by jupytext are already
  scanned as documents.

**Evidence.**
- `scripts/test_docscan.py` (58 tests, in `make test`) adds: both `source`
  layouts and the one-line forms, empty, markdown and raw cells,
  magics/help/`%%` lines, CRLF, skipped layouts and kernels with their
  warnings, stale copies, and a real Semgrep run in all three report
  formats with findings on the `.ipynb` lines, including a generic rule
  deduplicated across a notebook and its copy.
- Real repositories:
  - PythonDataScienceHandbook: 134 copies, all but 2 parse with Python's
    `ast` (the book's deliberate `loc[(:, 1)]` syntax error, in its two
    copies of that notebook); 2 empty `Untitled.ipynb` skipped (no kernel).
  - fastbook: 44 of 44 copies parse (the prototype's 2 failures, help
    syntax and a two-line `%timeit`, are fixed).
  - A rule matching every Python call gave 11,018 findings. After `remap`
    every one is on the `.ipynb` line whose decoded JSON string is exactly
    the reported code.
  - `clean` left both checkouts untouched.
- **Not checked:** how GitLab's vulnerability report links to a line of an
  `.ipynb` file, which GitLab shows rendered as cells by default. The
  README notes it.

**What would change it.** Semgrep scanning notebooks itself; demand for R
kernels (the language table and kernel check make that a small change);
notebooks commonly saved in other layouts (then a `--normalize` option that
rewrites them in the standard layout, in CI checkouts only).

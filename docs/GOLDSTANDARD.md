# Gold-standard sense check

**Question.** Do the rules stay quiet on R code written by people who know
what they're doing? In packages maintained by the authors of rlang, DBI,
plumber and renv, a security finding is a false positive until shown
otherwise. Every false positive found here was fixed and added to the
database as a near-miss `good` snippet (DECISIONS.md D18).

**Method.**

- **Rules:** the default set, `rules/r/` (61 rules; the lintr-equivalent
  rules in `rules/lintr-overlap/` were not run). Rescanned after the SQL
  work (D19); SQL-heavy repositories are covered in [SQL.md](SQL.md).
- **Code:** test folders included, with Semgrep's default ignores off.
- **Triage:** every finding from a security rule was read in context, and
  so were all ERROR findings.
- **Reproduce with:**
  `python3 scripts/scan_real.py <checkouts> --out results/goldstandard.json`.

| repo | revision | .R files | findings |
|---|---|---|---|
| r-dbi/DBI | 5a8f33d | 189 | 42 |
| rstudio/DT | 6f957f3 | 41 | 27 |
| rstudio/bslib | 20b165f | 128 | 33 |
| r-lib/cli | 5ffc6cb | 173 | 53 |
| tidyverse/dbplyr | bdbed54 | 195 | 41 |
| tidyverse/ggplot2 | 58993d8 | 360 | 54 |
| r-lib/gh | 0f213cc | 34 | 6 |
| ThinkR-open/golem | 9938a41 | 129 | 44 |
| rstudio/plumber | 3939205 | 202 | 45 |
| rstudio/pool | a87d5a9 | 23 | 2 |
| rstudio/renv | 03eaa7c | 368 | 145 |
| Appsilon/rhino | 02031ed | 64 | 11 |
| r-lib/rlang | b4a2a05 | 160 | 29 |
| rstudio/rsconnect | f93bf58 | 151 | 58 |
| r-lib/testthat | 8c88dba | 264 | 45 |

That is 2,481 files and 635 findings: **13 ERROR, 74 WARNING, 548 INFO**.
There were no parse errors. Most INFO findings are the review-hint rules
(`tryCatch(..., error = function(e) NULL)`, `cat()` in packages,
`on.exit()` without `add`), which are not security rules.

## Security findings after the fixes (all read)

| rule | sev | hits | where | verdict |
|---|---|---|---|---|
| `r-input-to-file-path` | WARNING | 1 | plumber `vignettes/files/apis/07-03-file-unsafe.R` | **TP.** plumber's own "UNSAFE endpoint" documentation example. Its sanitised twin (`07-04-file-safe.R`, `gsub("\\W", "", file)`) is not flagged. |
| `r-input-to-code-execution` | ERROR | 2 | rsconnect `inst/examples/diamonds/server.R`: `aes_string(x = input$x)` | **TP.** A demo app, but exactly the pattern Mastering Shiny warns about. |
| `r-tls-verification-disabled` | ERROR | 2 | rsconnect `http-httr2.R`, `http-libcurl.R` | **Justified.** Only when the user sets `rsconnect.check.certificate = FALSE`. Worth a `# nosemgrep` with that reason. |
| `r-sql-string-building` | WARNING | 14 | dbplyr (13) SQL-translation internals: `sql(paste0("(", x, ")"))`, `LIMIT` formatting, blob hex; DBI (1) `sqlCreateTable` | **Justified.** SQL compilers build fragments from pieces escaped upstream. The rule targets code that *uses* SQL; exclude it for packages that generate SQL (SQL.md). Bare `sql(x)` markers are no longer reported (D19), which removed 14 more. |
| `r-template-built-by-paste` | ERROR | 1 | cli `inline.R`: its own `glue()` over the caller's concatenated template pieces | **Justified.** cli's template engine; the pieces are templates by design. |
| `r-yaml-eval-expr` | WARNING | 2 | golem config reader (+1 in its tests) | **Justified.** golem configs support `!expr` by design and are written by the app developer. The rule was lowered from ERROR because of this. |
| `r-shiny-unvalidated-input-lookup` | WARNING | 4 | bslib demo apps: `examples[[input$plot_example]]` | **Justified / low.** Lookups in fixed lists, where an unknown key gives `NULL`. |
| `r-shiny-dt-escape-false` | WARNING | 1 | bslib vignette table of Sass variables | **Justified.** Static, package-generated HTML. |
| `r-plain-http-fetch` | INFO | 1 | ggplot2 `data-raw/tx-housing.R` | **TP (low).** A one-off data download over HTTP. |
| `r-eval-parse-text` | WARNING | 14 | cli/dbplyr glue internals, plumber annotation parsing, renv, rhino, testthat | **Justified.** These packages implement parsers and templating; evaluating text is their job. |
| `r-shell-command-from-string` | INFO | 23 | renv's process helpers, bslib/DBI dev scripts, testthat's watcher | **Justified.** Tool-building code quoting its own values. The rule was lowered to INFO because of this (D18); request data reaching a shell is the ERROR taint rule's job. |

No other security rule fired. The request-data injection rules made 3
findings in 15 repositories, and all 3 are true positives in demo or
documentation code.

**A check for blind spots.** A probe rule listed every plumber endpoint
parameter the taint rules recognise in plumber's 17 bundled example APIs.
It found parameters in 8 files. None of them reaches a sink: for example,
the attachment example's `dataset` is an `lapply()` callback over
constants, and the arguments of the mean/sum example are coerced with
`as.numeric()`. This check also exposed a real gap: plumber accepts
annotations above *named* functions, which the first heuristic skipped. It
led to `r-plumber-endpoint-arg-to-sink` (D16).

## False positives found here, and the fixes

| rule | code that misfired | fix |
|---|---|---|
| `r-hardcoded-password-check` | cli `data$token == "NUM_CONST"` (a parser token); rsconnect `secret == "<SECRET>"`; httr2 `secrets == "redact"` (11 hits) | Names narrowed to password-like ones; placeholders skipped. |
| `r-world-writable-permissions` | renv/rsconnect tests `Sys.chmod(f, "0000")` | The umask branch of the regex was leaking into the chmod branches. Split, and tests excluded. |
| `r-secret-in-log-output` | renv `Sys.getenv("RENV_PATHS_LOCKFILE")` matched `_PAT` | `_PAT` only as a suffix. |
| `r-plumber-rds-parser` | plumber roxygen docs `#' #* @parser rds` | The regex now requires the annotation at the start of a line. |
| `r-input-to-file-path` | renv test: closure inside `local({ ... function(source, target) ... })` taken as a plumber endpoint | `local()` and block-assigned functions excluded; tests excluded. |
| `r-input-to-url-fetch`, `r-input-to-dynamic-call` | httr2: `curl::curl(req$url)`, `exec(req$policies[[name]])` (httr2 also calls its request `req`) | `req$...` restricted to plumber-only fields; `req$body` counted only inside an endpoint. |
| `r-input-to-file-path` | shiny-examples: `inFile <- input$file1; read.csv(inFile$datapath)` | Any `$datapath` is treated as an upload's server-side path. |
| `r-sql-string-building` | DBI: `paste("SELECT * FROM", dbQuoteIdentifier(conn, name))`; SQL in tests | Inline `dbQuote*()` exempted; tests excluded. |
| `r-factor-to-numeric` | ggplot2 `as.integer(factor(x, levels = sort(unique(x))))` | Explicit `levels =` means the codes are wanted. |

## The round-one repositories again

The same default rule set was run over the eight round-one repositories
(`results/realworld.json`: 1,820 files, 12 ERROR / 40 WARNING / 1,056
INFO). The security findings:

- **`r-input-to-code-execution`, 10 hits.** All true positives in demo apps:
  `as.formula(paste("mpg ~", input$x))`, `aes_string(input$x)`, and
  advanced-shiny's deliberate `eval(parse(text = input$expr))`.
- **`r-shiny-sanitize-errors-disabled`, 1 hit.** shiny-examples
  `110-error-sanitization`, the app that demonstrates the option. TP by
  construction.
- **Also present:** the round-one `r-shiny-dt-escape-false` (1),
  `r-tls-verification-disabled` (2, httr2 test fixtures), and
  `r-eval-parse-text` / `r-shell-command-from-string` as before.

The new rules' false positives from httr2 (`req`) and `secrets == "redact"`
are fixed above.

## What this does and doesn't show

- **Precision on good code is high for the security rules.** After the
  fixes, nothing in 15 well-maintained repositories was a false positive
  that a rule could reasonably have avoided. The remaining findings are
  justified uses that deserve a `# nosemgrep` comment with a reason.
- **Recall is shown by the database, not here.** Gold-standard code has few
  vulnerabilities to find. Recall on real flaws rests on the 39 security
  entries in `db/practices/` (ERROR rules: 0 misses), the documentation
  examples above, seven before/after SQL-injection fixes
  ([SQL.md](SQL.md), all caught and all cleared), and, most usefully,
  your own apps and APIs.
- **One reviewer, read in context, not a labelled benchmark.**

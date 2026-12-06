# Real-world trial

> **Round one.** These numbers and verdicts are from the first round, with
> 56 rules. Since then, the lintr-equivalent rules have moved to
> `rules/lintr-overlap/` (DECISIONS.md D15). `r-shiny-input-to-code-execution`
> is now `r-input-to-code-execution`, with Shiny, URL and plumber sources
> (D16). The second round's security rules were also run over these
> repositories; see [GOLDSTANDARD.md](GOLDSTANDARD.md#the-round-one-repositories-again).

The 56 rules were run over eight public code bases chosen to resemble the
three kinds of R in an organisation: Shiny apps, packages and analysis
scripts. That's 1,820 `.R` files. Raw output is in `results/realworld.json`
and the counts table in `results/realworld.md`. Regenerate with
`scripts/scan_real.py` (see README).

| kind | repo | revision | .R files | findings |
|---|---|---|---|---|
| Shiny apps | rstudio/shiny-examples | 8d55896 | 274 | 71 |
| Shiny apps | daattali/advanced-shiny | ff73ccf | 43 | 12 |
| package | rstudio/shiny | 4c21814 | 274 | 343 |
| package | tidyverse/dplyr | 819c99f | 195 | 118 |
| package | r-lib/httr2 | 68d3c3d | 153 | 46 |
| package | r-lib/usethis | 772fad9 | 184 | 58 |
| package | ropensci/targets | 56317c8 | 605 | 653 |
| analysis | rfordatascience/tidytuesday (`*.R` cleaning scripts only) | c608a60 | 92 | 39 |

There were 1,336 findings in total: **14 ERROR, 146 WARNING, 1,176 INFO**.
Semgrep reported no parse errors on any file.

## How findings were judged

Up to five findings per rule per repository were read in context and put
in one of three groups:

- **TP**: the code shows the practice the rule describes, and changing it
  would be an improvement.
- **Justified**: the code literally matches, but the authors had a
  reason. A reviewer would dismiss it, ideally with a `# nosemgrep:`
  comment that records why.
- **FP**: the rule misread what the code does. Every FP pattern found was
  fixed and added to the database as a `good` near-miss (see DECISIONS.md
  D11), so these numbers are *after* fixes.

This was a sampled judgement by one reviewer, not a labelled benchmark.

## ERROR findings (all 14 reviewed)

| rule | where | verdict |
|---|---|---|
| `r-input-to-code-execution` (was `r-shiny-…`) | shiny-examples: `as.formula(paste('mpg ~', input$x))` (4 apps), `aes_string(x = input$x)` (3), formulas from reactives fed by inputs (3); shiny's bundled `04_mpg` example (2) | **TP.** This is exactly the pattern Mastering Shiny's security chapter warns about: the input is only restricted client-side. These are demo apps, but people copy them. |
| `r-input-to-code-execution` (was `r-shiny-…`) | advanced-shiny `run-arbitrary-code/app.R`: `eval(parse(text = input$expr))` | **TP.** A deliberate demo of running arbitrary code, which is what the rule exists to catch. |
| `r-tls-verification-disabled` | httr2 tests of translating curl commands that contain `-k` | **Justified.** Test fixtures for the translator, never sent. |

On this sample, every ERROR-level finding points at real code that deserves a look.

## WARNING and INFO, by rule

| rule | sev | hits | verdict on sample | notes |
|---|---|---|---|---|
| `r-on-exit-without-add` | INFO | 476 | TP (style) | 404 in targets, which uses single-handler `on.exit()` everywhere. Correct advice (Advanced R) but low value per finding. Good candidate for "new code only". |
| `r-blanket-condition-suppression` | INFO | 235 | mostly Justified | `tryCatch(..., error = function(e) NULL)` is often deliberate. Keep as a review hint only. |
| `r-shiny-prefer-observeevent` | INFO | 206 | mixed | 175 are in shiny's own test suite. In apps (24 in shiny-examples) it is a reasonable hint. |
| `r-t-f-symbols` | INFO | 108 | TP (style) | Mostly `c(T, F)` in dplyr tests. Agrees with lintr. |
| `r-test-writes-relative-path` | INFO | 65 | FP for this repo | targets' tests run inside its own `tar_test()` wrapper, which switches to a temp dir. The rule can't see that. Add the wrapper to the rule's exemptions per repo. |
| `r-grow-in-loop` | INFO | 41 | TP structurally | Mostly short loops where performance does not matter. Most useful in analysis scripts (TidyTuesday: 5). |
| `r-absolute-user-path` | WARNING | 32 | TP / Justified | 29 are usethis `tests/manual` scratch scripts using `~/rrr/usethis` (TP: they only work on the author's machine). The httr2 `~/Library/Caches` default is Justified. |
| `r-eval-parse-text` | WARNING | 22 | mostly Justified | targets evaluates user-supplied format code and uses `eval(parse(text = "setwd(dir)"))`. usethis evaluates the `Authors@R` field, which is R code by definition. |
| `r-global-state-not-restored` | WARNING | 20 | mixed | `options()` inside a Shiny server (shiny-examples) is TP: options are process-global and shared across sessions. usethis functions whose purpose is to set an option are Justified. |
| `r-pkg-print-cat-for-messages` | INFO | 16 | mixed | Progress bars written with `cat("\r...")` are Justified. `cat("Regrouping...\n")` (dplyr) is TP. |
| `r-sapply-in-function` | INFO | 13 | TP | Advanced R's advice. Shiny's own internals use it in a few places. |
| `r-seq-one-to-length` | WARNING | 12 | TP | TidyTuesday `1:n()`, dplyr `data-raw/` `1:nrow()`. |
| `r-shell-command-from-string` | WARNING | 11 | TP (low risk) | shiny `tools/` maintenance scripts paste paths into `system()`. They're dev-only, but this is the pattern. |
| `r-require-without-check` | INFO | 10 | TP / Justified | TidyTuesday cleaning scripts (TP). shiny's `require(shiny)` inside `runApp()` is deliberate. |
| `r-triple-colon` | WARNING | 10 | TP / Justified | Apps calling `shiny:::httpResponse` (TP, fragile). shiny calling its own internals (Justified). |
| `r-debug-call-left-in` | WARNING | 9 | Justified | targets builds `browser()` into a debugging feature, plus HPC test scaffolding. |
| `r-pkg-library-in-package` | WARNING | 8 | FP / Justified | 3 are in a Shiny app's `R/` folder (an app, not a package: see limitations). 5 are `require(shiny)` in shiny's own launcher. |
| `r-install-packages-in-code` | WARNING | 7 | TP / Justified | TidyTuesday scripts install data packages (TP). An `install_deps.R` script whose purpose is installing is Justified. |
| `r-shiny-observe-to-derive-value` | INFO | 6 | TP-ish | One example app, plus shiny tests. |
| `r-shiny-reactive-defined-in-observer` | WARNING | 6 | TP / Justified | Clearing an output by reassigning it inside `observeEvent()` (TP). Creating observers on purpose in a forked-task demo (Justified). |
| others | | ≤ 3 each | | `class-equals` 2 (TP), `pkg-set-seed` 3 (Justified: seed-management code), `setwd-literal` 2 (tests), `dt-escape-false` 1 (Justified: app-generated links), `vectorised-logic` 1 (TP), `plain-http` 0 after excluding tests. |

Rules with no real-world hits (`sql-string-building`, `hardcoded-credential`,
`deserialize-untrusted`, `source-remote-code`, the upload rules, ...) are
untested beyond the database. None of these repositories talk to databases
or handle uploads, which says more about the sample than the rules. Your
own repositories are the real test.

## What this suggests for a rollout

1. **Start with ERROR + WARNING** (`semgrep --severity ERROR --severity
   WARNING`). That was 160 findings over 1,820 files here, most of them
   worth reading.
2. **Choose rule files by repository type.** Package rules on packages,
   reproducibility rules on analysis repos, and Shiny and security rules
   everywhere. Path heuristics alone mistake an app's `R/` folder for package code.
3. **Report INFO rules on changed lines only** (`semgrep ci` with a
   baseline, or diff-aware scanning), so legacy volume such as 404
   `on.exit()` hits doesn't bury new issues.
4. **Expect each repo to need a few exemptions** (custom test wrappers,
   internal helpers), done with `# nosemgrep: <rule-id>` plus a reason,
   or a local rule override.

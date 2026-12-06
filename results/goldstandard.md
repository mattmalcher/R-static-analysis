| repo | revision | .R files | findings |
|---|---|---|---|
| DBI | 5a8f33d | 189 | 42 |
| DT | 6f957f3 | 41 | 27 |
| bslib | 20b165f | 128 | 33 |
| cli | 5ffc6cb | 173 | 53 |
| dbplyr | bdbed54 | 195 | 41 |
| ggplot2 | 58993d8 | 360 | 54 |
| gh | 0f213cc | 34 | 6 |
| golem | 9938a41 | 129 | 44 |
| plumber | 3939205 | 202 | 45 |
| pool | a87d5a9 | 23 | 2 |
| renv | 03eaa7c | 368 | 145 |
| rhino | 02031ed | 64 | 11 |
| rlang | b4a2a05 | 160 | 29 |
| rsconnect | f93bf58 | 151 | 58 |
| testthat | 8c88dba | 264 | 45 |

| rule | DBI | DT | bslib | cli | dbplyr | ggplot2 | gh | golem | plumber | pool | renv | rhino | rlang | rsconnect | testthat | total |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `r-blanket-condition-suppression` | 5 | 7 | 7 | 22 | 7 | 25 | 4 | 8 | 4 | 1 | 58 | 0 | 5 | 23 | 13 | 189 |
| `r-eval-parse-text` | 0 | 0 | 0 | 1 | 2 | 0 | 0 | 1 | 5 | 0 | 2 | 2 | 0 | 0 | 1 | 14 |
| `r-float-equality` | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `r-grow-in-loop` | 3 | 0 | 5 | 9 | 7 | 1 | 1 | 4 | 8 | 0 | 29 | 0 | 0 | 7 | 5 | 79 |
| `r-input-to-code-execution` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 2 |
| `r-input-to-file-path` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `r-install-packages-in-code` | 0 | 0 | 3 | 0 | 3 | 1 | 0 | 8 | 4 | 0 | 10 | 1 | 2 | 0 | 1 | 33 |
| `r-installed-packages-check` | 2 | 0 | 1 | 2 | 0 | 0 | 0 | 0 | 1 | 0 | 1 | 0 | 0 | 0 | 0 | 7 |
| `r-on-exit-without-add` | 13 | 1 | 1 | 2 | 7 | 10 | 0 | 16 | 9 | 1 | 2 | 3 | 17 | 1 | 3 | 86 |
| `r-pkg-print-cat-for-messages` | 15 | 0 | 2 | 14 | 2 | 12 | 1 | 3 | 12 | 0 | 9 | 1 | 5 | 21 | 17 | 114 |
| `r-pkg-write-outside-tempdir` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 1 | 3 |
| `r-plain-http-fetch` | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `r-rm-list-ls` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 2 | 0 | 4 |
| `r-save-whole-workspace` | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| `r-shell-command-from-string` | 2 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 17 | 0 | 0 | 0 | 1 | 23 |
| `r-shiny-dt-escape-false` | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `r-shiny-observe-to-derive-value` | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `r-shiny-prefer-observeevent` | 0 | 12 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 18 |
| `r-shiny-reactive-defined-in-observer` | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 2 |
| `r-shiny-superassign-in-server` | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 8 |
| `r-shiny-unvalidated-input-lookup` | 0 | 0 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `r-sql-string-building` | 1 | 0 | 0 | 0 | 13 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 14 |
| `r-template-built-by-paste` | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `r-test-writes-relative-path` | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 15 | 0 | 0 | 0 | 2 | 20 |
| `r-tls-verification-disabled` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 2 |
| `r-yaml-eval-expr` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |

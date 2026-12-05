| repo | revision | .R files | findings |
|---|---|---|---|
| daattali_advanced-shiny | ff73ccf | 43 | 12 |
| r-lib_httr2 | 68d3c3d | 153 | 46 |
| r-lib_usethis | 772fad9 | 184 | 58 |
| rfordatascience_tidytuesday | c608a60 | 92 | 39 |
| ropensci_targets | 56317c8 | 605 | 651 |
| rstudio_shiny-examples | 8d55896 | 274 | 71 |
| rstudio_shiny | 4c21814 | 274 | 341 |
| tidyverse_dplyr | 819c99f | 195 | 118 |

| rule | daattali_advanced-shiny | r-lib_httr2 | r-lib_usethis | rfordatascience_tidytuesday | ropensci_targets | rstudio_shiny-examples | rstudio_shiny | tidyverse_dplyr | total |
|---|---|---|---|---|---|---|---|---|---|
| `r-absolute-user-path` | 0 | 2 | 29 | 0 | 0 | 0 | 1 | 0 | 32 |
| `r-blanket-condition-suppression` | 0 | 21 | 20 | 19 | 135 | 1 | 34 | 5 | 235 |
| `r-class-equals` | 0 | 0 | 0 | 0 | 1 | 0 | 1 | 0 | 2 |
| `r-debug-call-left-in` | 0 | 0 | 0 | 0 | 9 | 0 | 0 | 0 | 9 |
| `r-eval-parse-text` | 1 | 0 | 1 | 0 | 20 | 0 | 0 | 0 | 22 |
| `r-global-state-not-restored` | 0 | 0 | 6 | 0 | 3 | 5 | 6 | 0 | 20 |
| `r-grow-in-loop` | 0 | 7 | 0 | 5 | 5 | 2 | 12 | 10 | 41 |
| `r-install-packages-in-code` | 0 | 0 | 0 | 3 | 0 | 3 | 1 | 0 | 7 |
| `r-on-exit-without-add` | 1 | 12 | 0 | 0 | 404 | 6 | 50 | 3 | 476 |
| `r-pkg-library-in-package` | 0 | 0 | 0 | 0 | 0 | 3 | 5 | 0 | 8 |
| `r-pkg-print-cat-for-messages` | 0 | 2 | 1 | 0 | 6 | 0 | 5 | 2 | 16 |
| `r-pkg-set-seed-in-function` | 0 | 0 | 0 | 0 | 1 | 0 | 2 | 0 | 3 |
| `r-require-without-check` | 0 | 0 | 0 | 5 | 0 | 0 | 5 | 0 | 10 |
| `r-sapply-in-function` | 0 | 0 | 0 | 0 | 0 | 4 | 9 | 0 | 13 |
| `r-seq-one-to-length` | 0 | 0 | 0 | 5 | 0 | 1 | 0 | 6 | 12 |
| `r-setwd-literal-path` | 0 | 0 | 1 | 0 | 1 | 0 | 0 | 0 | 2 |
| `r-shell-command-from-string` | 0 | 0 | 0 | 0 | 0 | 0 | 11 | 0 | 11 |
| `r-shiny-dt-escape-false` | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 1 |
| `r-shiny-input-to-code-execution` | 1 | 0 | 0 | 0 | 0 | 9 | 2 | 0 | 12 |
| `r-shiny-observe-to-derive-value` | 0 | 0 | 0 | 0 | 0 | 1 | 5 | 0 | 6 |
| `r-shiny-prefer-observeevent` | 6 | 0 | 0 | 0 | 1 | 24 | 175 | 0 | 206 |
| `r-shiny-reactive-defined-in-observer` | 1 | 0 | 0 | 0 | 0 | 2 | 3 | 0 | 6 |
| `r-t-f-symbols` | 0 | 0 | 0 | 2 | 0 | 2 | 12 | 92 | 108 |
| `r-test-writes-relative-path` | 0 | 0 | 0 | 0 | 65 | 0 | 0 | 0 | 65 |
| `r-tls-verification-disabled` | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| `r-triple-colon` | 2 | 0 | 0 | 0 | 0 | 6 | 2 | 0 | 10 |
| `r-vectorised-logic-in-condition` | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 1 |

| repo | revision | .R files | findings |
|---|---|---|---|
| daattali_advanced-shiny | ff73ccf | 43 | 10 |
| r-lib_httr2 | 68d3c3d | 153 | 44 |
| r-lib_usethis | 772fad9 | 184 | 22 |
| rfordatascience_tidytuesday | c608a60 | 92 | 27 |
| ropensci_targets | 56317c8 | 605 | 637 |
| rstudio_shiny | 4c21814 | 274 | 300 |
| rstudio_shiny-examples | 8d55896 | 274 | 48 |
| tidyverse_dplyr | 819c99f | 195 | 20 |

| rule | daattali_advanced-shiny | r-lib_httr2 | r-lib_usethis | rfordatascience_tidytuesday | ropensci_targets | rstudio_shiny | rstudio_shiny-examples | tidyverse_dplyr | total |
|---|---|---|---|---|---|---|---|---|---|
| `r-blanket-condition-suppression` | 0 | 21 | 20 | 19 | 135 | 34 | 1 | 5 | 235 |
| `r-eval-parse-text` | 1 | 0 | 1 | 0 | 20 | 0 | 0 | 0 | 22 |
| `r-grow-in-loop` | 0 | 7 | 0 | 5 | 5 | 12 | 2 | 10 | 41 |
| `r-input-to-code-execution` | 1 | 0 | 0 | 0 | 0 | 2 | 7 | 0 | 10 |
| `r-install-packages-in-code` | 0 | 0 | 0 | 3 | 0 | 1 | 3 | 0 | 7 |
| `r-on-exit-without-add` | 1 | 12 | 0 | 0 | 404 | 50 | 6 | 3 | 476 |
| `r-pkg-print-cat-for-messages` | 0 | 2 | 1 | 0 | 6 | 5 | 0 | 2 | 16 |
| `r-pkg-set-seed-in-function` | 0 | 0 | 0 | 0 | 1 | 2 | 0 | 0 | 3 |
| `r-shell-command-from-string` | 0 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 11 |
| `r-shiny-dt-escape-false` | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 1 |
| `r-shiny-observe-to-derive-value` | 0 | 0 | 0 | 0 | 0 | 5 | 1 | 0 | 6 |
| `r-shiny-prefer-observeevent` | 6 | 0 | 0 | 0 | 1 | 175 | 24 | 0 | 206 |
| `r-shiny-reactive-defined-in-observer` | 1 | 0 | 0 | 0 | 0 | 3 | 2 | 0 | 6 |
| `r-shiny-sanitize-errors-disabled` | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 1 |
| `r-test-writes-relative-path` | 0 | 0 | 0 | 0 | 65 | 0 | 0 | 0 | 65 |
| `r-tls-verification-disabled` | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |

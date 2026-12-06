| repo | revision | .R files | findings |
|---|---|---|---|
| DatabaseConnector | 46f8bbc | 51 | 66 |
| FeatureExtraction | 53266f0 | 51 | 91 |
| RMariaDB | 578ab22 | 87 | 97 |
| RPostgres | 6dc3490 | 91 | 80 |
| RSQLite | 56104f2 | 126 | 75 |
| SqlRender | 0a35655 | 32 | 8 |
| bigrquery | 333e44e | 59 | 3 |
| duckdb-r | 39a698d | 237 | 147 |
| odbc | a61eb81 | 56 | 15 |
| riskassessment | 7165440 | 83 | 83 |
| shiny.telemetry | 10d3a89 | 60 | 13 |
| sqldf | 7e1add6 | 6 | 1 |
| taxizedb | 6438f8a | 38 | 6 |

| rule | DatabaseConnector | FeatureExtraction | RMariaDB | RPostgres | RSQLite | SqlRender | bigrquery | duckdb-r | odbc | riskassessment | shiny.telemetry | sqldf | taxizedb | total |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `r-blanket-condition-suppression` | 6 | 6 | 8 | 6 | 13 | 2 | 2 | 37 | 5 | 12 | 0 | 0 | 4 | 101 |
| `r-eval-parse-text` | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `r-grow-in-loop` | 11 | 11 | 2 | 0 | 0 | 3 | 0 | 22 | 0 | 3 | 0 | 0 | 1 | 53 |
| `r-hardcoded-credential` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 6 | 0 | 0 | 7 |
| `r-input-to-code-execution` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 1 |
| `r-input-to-file-path` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 2 |
| `r-input-to-html` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 2 |
| `r-insecure-package-repo` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 2 |
| `r-install-packages-in-code` | 2 | 0 | 0 | 0 | 0 | 1 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 6 |
| `r-installed-packages-check` | 2 | 0 | 0 | 0 | 1 | 0 | 0 | 2 | 0 | 5 | 0 | 0 | 0 | 10 |
| `r-on-exit-without-add` | 30 | 71 | 82 | 72 | 54 | 0 | 0 | 74 | 9 | 14 | 2 | 0 | 0 | 408 |
| `r-pkg-print-cat-for-messages` | 0 | 0 | 3 | 1 | 4 | 2 | 1 | 3 | 0 | 1 | 0 | 0 | 0 | 15 |
| `r-plain-http-fetch` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| `r-rm-list-ls` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 2 |
| `r-secret-in-log-output` | 3 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `r-shell-command-from-string` | 5 | 0 | 0 | 0 | 2 | 0 | 0 | 2 | 1 | 0 | 0 | 1 | 0 | 11 |
| `r-shiny-dt-escape-false` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 9 | 0 | 0 | 0 | 9 |
| `r-shiny-observe-to-derive-value` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 2 |
| `r-shiny-prefer-observeevent` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 18 | 1 | 0 | 0 | 19 |
| `r-shiny-reactive-defined-in-observer` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 7 | 0 | 0 | 0 | 7 |
| `r-shiny-upload-name-in-path` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 2 |
| `r-sql-string-building` | 7 | 0 | 2 | 1 | 1 | 0 | 0 | 4 | 0 | 0 | 1 | 0 | 0 | 16 |
| `r-tls-verification-disabled` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 2 |
| `r-weak-password-hash` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 1 |

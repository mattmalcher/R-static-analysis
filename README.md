# R static analysis with Semgrep: security-first rules and a practice database

The public Semgrep registry has no rules for R, and the existing R linters
(lintr, jarl) do no security analysis. This repo is a spike to fill that
gap for analytical code, packages, Shiny apps and plumber APIs. The rules
are grounded in a database of cited good and bad examples.

**Short answer: yes, it works, and security is where it adds most.**

- Semgrep's OSS engine parses R well: all 1,249 database snippets and 5,278
  real files from 36 repositories parsed cleanly.
- Its taint mode can follow Shiny inputs, URL query strings and plumber
  request data into code execution, shell commands, file paths, URL
  fetches, SQL and deserialisation.
- On 15 gold-standard repositories (rlang, cli, ggplot2, testthat, plumber,
  DBI, dbplyr, bslib, DT, renv, golem, rhino, rsconnect, gh, pool), the
  injection rules reported 3 findings. All were real: plumber's own
  "UNSAFE" documentation example and a Shiny demo app that passes inputs to
  `aes_string()`.
- **SQL injection** gets the deepest coverage
  ([docs/SQL.md](docs/SQL.md)): nine rules, from request data, function
  arguments, data files and earlier query results. Seven real
  SQL-injection fixes from GitHub were scanned before and after: all seven
  were caught, and all seven went quiet after the fix.

The limits are per-file analysis and no type information (see
[DECISIONS.md](DECISIONS.md) D12, D16). Semgrep can't read `.Rmd`/`.qmd`
and skips `.ipynb`; [`scripts/docscan.py`](#r-markdown-quarto-and-jupyter-notebooks)
covers their R and Python chunks and Python notebooks (D21-D23).

## What's here

| path | what |
|---|---|
| [`rules/r/`](rules/r/) | **The default rule set: 61 rules.** 36 of them are security rules. Nothing here duplicates lintr or jarl. |
| `rules/r/injection.yaml` | 15 taint rules, from request data (Shiny `input`, URL query, plumber `req` and endpoint parameters) to code execution, XSS, shell, file paths, SSRF, dynamic calls, SQL, table choice and deserialisation; SQL from function arguments, data files, `glue()` and hand-rolled escaping; secrets reaching logs. **Generated** by `scripts/gen_taint_rules.py`. |
| `rules/r/security.yaml` | 17 pattern rules: SQL templates built by pasting, `SQL()` bypassing quoting, `eval(parse())`, hard-coded credentials and password checks, TLS off, remote `source()`, RDS from URLs, weak hashes and RNG, YAML `eval.expr`, world-writable files, `/tmp` paths, HTTP package repos, plumber RDS parser. |
| `rules/r/shiny.yaml`, `package.yaml`, `reproducibility.yaml`, `correctness.yaml` | 29 rules (4 Shiny security rules, the rest non-security) that lintr does not cover: Shiny reactivity and modules, package hygiene, reproducibility, correctness. |
| [`rules/lintr-overlap/`](rules/lintr-overlap/) | 17 rules that duplicate lintr/jarl checks. Kept and tested, but **not** in the default set (D15). |
| [`db/`](db/) | **The practice database.** 216 entries, 1,249 labelled R snippets, 43 cited sources. Schema in [`db/SCHEMA.md`](db/SCHEMA.md). |
| `db/practices/*.yml` | 81 curated entries (39 of them security). Each cites books, policies, docs or CWE, and many are backed by real GitHub issues or by near-miss code from real repositories. |
| `db/imported/lintr/`, `db/imported/pkgaudit/` | 109 and 26 entries generated from those tools' own labelled examples (MIT / Apache-2.0, verbatim). |
| [`docs/GOLDSTANDARD.md`](docs/GOLDSTANDARD.md) | Sense check on 15 well-maintained repositories: every security finding triaged. |
| [`docs/SQL.md`](docs/SQL.md) | SQL injection: the rules, the evidence, positive controls (`scripts/positive_controls.sh`), and a scan of 13 SQL-heavy repositories. |
| [`docs/REALWORLD.md`](docs/REALWORLD.md) | Trial on Shiny example apps, packages and TidyTuesday analysis scripts. |
| [`docs/RESULTS.md`](docs/RESULTS.md), [`docs/CATALOGUE.md`](docs/CATALOGUE.md) | Per-rule scores against the database, and a readable catalogue (both generated). |
| [`DECISIONS.md`](DECISIONS.md) | Decision log: every design choice, why, and what would change it. |

## Using the rules

```sh
pip install semgrep            # tested with 1.188.0

# Default set (security + things lintr doesn't do), on one repo:
semgrep scan --metrics=off --timeout 60 --config rules/r/ path/to/repo

# Security only:
semgrep scan --metrics=off --config rules/r/injection.yaml --config rules/r/security.yaml path/to/repo

# High-signal severities first:
semgrep scan --metrics=off --config rules/r/ --severity ERROR --severity WARNING path/to/repo

# Also run the lintr-equivalent rules (only if you don't run lintr):
semgrep scan --metrics=off --config rules/r/ --config rules/lintr-overlap/ path/to/repo
```

Pass `--timeout 60` (or more) on large code bases: Semgrep's default of 5
s per rule and file drops that rule's findings for the file, and only says
so in the error list (D19).

Run **lintr** alongside for style and the general best-practice checks
(D15). Semgrep skips `tests/` by default; the security rules exclude tests
themselves anyway. Suppress a reviewed finding inline with
`# nosemgrep: r-rule-id` and a reason.

### R Markdown, Quarto and Jupyter notebooks

**A plain `semgrep scan` skips `.Rmd`, `.qmd` and `.ipynb` files without
saying so.** `scripts/docscan.py` (Python standard library only) gets
Semgrep onto their R chunks (D21), Python chunks (D22) and Python
notebooks' code cells (D23). lintr and jarl already lint R in documents,
and other linters handle code quality, so only findings from
`category: security` rules are kept on them by default. (`scripts/rdocs.py` is the same tool under its old name.)

In CI, wrap the Semgrep job you already run. Nothing else changes:

```yaml
# GitLab CI (GitHub Actions: the same three commands as steps)
script:
  - python3 r-static-analysis/scripts/docscan.py prep .
  - semgrep scan --config r-static-analysis/rules/r/ --config p/python ... --json -o semgrep.json .
  - python3 r-static-analysis/scripts/docscan.py remap semgrep.json
```

- `prep` writes a copy next to each document for each language it has
  chunks in: `report.qmd` -> `report.qmd.R` and/or `report.qmd.py`, and
  `analysis.ipynb` -> `analysis.ipynb.py` for a notebook with a Python
  kernel (notebooks with other kernels are skipped). Semgrep
  scans untracked files, so the copies are picked up as they are, except
  where `.gitignore` matches them (some Quarto projects ignore everything
  but their documents). `prep` lists any such copies in a warning; add
  `--no-git-ignore` to the scan to include them. This repo has R rules
  only: Python chunks are for whatever Python rule sets you run.
- `remap` edits the report in place (Semgrep JSON, `--gitlab-sast` or
  SARIF): it moves findings from the copies to the documents, drops
  non-security findings on copies, and removes duplicates from generic or
  regex rules that matched both a document and its copy (generic rules do
  scan the raw `.ipynb` JSON). Ordinary `.R` and
  `.py` findings are left alone. Semgrep JSON records each rule's category.
  GitLab SAST reports don't, and SARIF only marks a rule as security when
  it has a CWE, so for those two `remap` also reads rule files: this repo's
  `rules/` by default, plus any folder you name with `--rules` (repeat it,
  and include this repo's `rules/` too). **With Python rules and a GitLab
  or SARIF report, name the Python rules' folder**, or their findings in
  documents are dropped.
- Off CI, `docscan.py scan PATHS` (or `make scan-docs REPOS=...`) does it
  all in one go, scanning only the documents (add `--config` for Python
  rules); `docscan.py clean PATHS` deletes copies.

**The copy contract**, for anyone converting reports with their own script
instead of `remap`: a copy is the document's path with `.R` or `.py`
appended, and every line outside that language's chunks is blank, so line
numbers are the document's. Map a path ending in `.Rmd.R`, `.Rmd.py`,
`.qmd.R`, `.qmd.py` or `.ipynb.py` (any case for the document part) back by
dropping the last extension. Columns match too, except in a Python chunk
indented under a list item, whose indentation is removed because Python
can't run indented top-level code, and in notebooks.

**Notebooks:** each code-cell line sits in the copy at the line number it
has in the `.ipynb` file's JSON (Jupyter, VS Code and Colab save one code
line per JSON line), so a finding points at a real line of the notebook
file; its column does not match, because the code is inside a JSON string.
A notebook saved any other way is skipped with a warning naming it, never
guessed at. Markdown and raw cells and outputs aren't scanned. Note that
GitLab shows `.ipynb` files rendered as cells by default, so a line link
in a report may need the file's source view to land on the line.

What counts as a chunk: ```` ```{r} ````, ```` ```{python label, opts} ```` and
the like. Not scanned: bare ```` ```r ````/```` ```python ```` blocks (shown,
not run), other engines, inline `` `r ...` `` code, IPython `%magic`/`!shell`
lines, `%%` cells and help lines (`obj?`, `??obj`), and chunk lines that only include other code
(`{{< include x.py >}}`, knitr's `<<label>>`). `# nosemgrep` works inside chunks.

### Security coverage

| weakness | rules | how |
|---|---|---|
| Code injection (CWE-94) | `r-input-to-code-execution`, `r-eval-parse-text`, `r-yaml-eval-expr` | taint: request data → `parse`/`str2lang`/`parse_expr`, `source`, formulas, `aes_string`, glue templates, `rmarkdown::render`, reticulate |
| OS command injection (CWE-78) | `r-input-to-shell-command`, `r-shell-command-from-string` (INFO) | taint → `system`, `system2` args (unquoted by R), `shell`, `pipe`, `fread(cmd)`, processx with `sh -c`; `shQuote` sanitises |
| SQL injection (CWE-89) | `r-input-to-sql`, `r-sql-string-building`, `r-sql-string-building-data`, `r-sql-built-with-glue`, `r-sql-hand-rolled-escaping`, `r-template-built-by-paste`, `r-sql-quoting-bypassed`, `r-input-chooses-table` | taint from request data, package function arguments, data files and earlier query results → DBI/pool/odbc/RODBC/DatabaseConnector/bigrquery/sparklyr query text, sqldf, `sql()`/`SQL()`, non-literal templates, SqlRender; params, `glue_sql()`, `dbQuote*()` and allow-list guards sanitise. See [docs/SQL.md](docs/SQL.md) |
| XSS (CWE-79) | `r-input-to-html`, `r-shiny-dt-escape-false` | taint → `HTML()`, `JS()`, `tags$script()` |
| Path traversal (CWE-22) | `r-input-to-file-path`, `r-shiny-upload-name-in-path` | taint → readers, writers, `unlink`, `include*()`; `basename`, `match.arg`, `switch` sanitise; Shiny's upload `datapath` is trusted as a path |
| SSRF (CWE-918) | `r-input-to-url-fetch` | taint → `download.file`, `url`, httr/httr2/curl; a literal `https://host/` prefix fixes the host |
| Unsafe reflection (CWE-470) | `r-input-to-dynamic-call`, `r-shiny-unvalidated-input-lookup` | taint → `do.call`, `match.fun`, `get(mode="function")`, `rlang::exec` |
| Deserialisation (CWE-502) | `r-input-to-deserialization`, `r-deserialize-untrusted`, `r-plumber-rds-parser` | uploads, request bodies and URLs → `readRDS`/`load`/`unserialize`/qs; `#* @parser rds` |
| Secrets (CWE-798, 532) | `r-hardcoded-credential`, `r-hardcoded-password-check`, `r-secret-in-log-output` | literals in credential arguments; password comparisons; taint from `Sys.getenv("*TOKEN*")`/keyring to print/log |
| Transport and supply chain (CWE-295, 319, 494, 829) | `r-tls-verification-disabled`, `r-plain-http-fetch`, `r-insecure-package-repo`, `r-source-remote-code` | |
| Crypto (CWE-338, 916) | `r-weak-randomness-for-secret`, `r-weak-password-hash` | |
| Configuration (CWE-209, 377, 732) | `r-shiny-sanitize-errors-disabled`, `r-predictable-tmp-path`, `r-world-writable-permissions` | |

Taint sources include **plumber endpoints written with annotations**
(`#* @get /path`), which Semgrep can't see as comments. Anonymous endpoints
are recognised as function literals left bare at the top level of a file.
Named endpoints are covered by `r-plumber-endpoint-arg-to-sink`, which
treats every function argument in `plumber.R`/`entrypoint.R` as request
data (D16).

## Working on the database and rules

Requirements: Python 3 with PyYAML, Semgrep, and R (`Rscript`, base only)
for the parse check.

```sh
make taint   # regenerate rules/r/injection.yaml from scripts/gen_taint_rules.py
make build   # validate db (schema, citations, every snippet parses in R); write corpus + catalogue
make test    # taint + build, score every rule against the db (fails on regressions), test docscan.py
make links   # check every cited URL/#anchor resolves (network)
make lint-rules SEMGREP_RULES_DIR=...    # Semgrep's own lints on rules/ (needs a semgrep-rules checkout; D20)
make import LINTR_DIR=... PKGAUDIT_DIR=...   # refresh the imported entries
make scan REPOS="path/one path/two"          # real-world trial -> results/realworld.{json,md}
make scan-docs REPOS="path/one"             # security rules over .Rmd/.qmd R chunks (D21)
```

**Add a practice:** append an entry to the relevant `db/practices/*.yml`
with at least one source, `bad` snippets, and preferably near-miss `good`
snippets. Run `make build`.

**Add or change a rule:** list the entries it targets in
`metadata.db-entries`, then run `make test`. Each missed `bad` or flagged
`good` snippet fails the run unless you document it under
`metadata.known-misses`. When a rule misfires on real code, add that code
(rewritten minimally) as a `good` snippet so the fix stays fixed.

**Add a taint source or sink** (e.g. another web framework): edit
`scripts/gen_taint_rules.py`, not the generated YAML.

## Status and next steps

Built as a spike; see [DECISIONS.md](DECISIONS.md) for the reasoning.
Suggested next steps, in order:

1. **Run the security rules on your own Shiny apps and plumber APIs**:
   `make scan REPOS=...`. Public code has few uploads and secrets, so
   those rules are tested mainly by the database. Your code is the real
   test.
2. **Scan R Markdown / Quarto and notebooks** with `scripts/docscan.py`
   around your Semgrep job (above, D21-D23).
3. **Add organisation-specific sources and sanitizers** to
   `gen_taint_rules.py`, e.g. your own input-validation helpers, and
   in-house database wrappers as SQL sinks. This matters most for SQL:
   one positive control (sysndd) was missed only because its query
   wrapper lives in another file (docs/SQL.md).
4. **Cross-file flows.** Semgrep OSS is per-file: a Shiny module whose
   input reaches a helper in another file is not followed. Semgrep's paid
   engine, or inlining helpers, would close that gap.
5. **Decide CI policy:** ERROR blocking, WARNING on new code, INFO as
   review comments.
6. **Push the checkpoint tag** `checkpoint/spike-v1` (D14).

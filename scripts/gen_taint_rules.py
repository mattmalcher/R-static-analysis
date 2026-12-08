#!/usr/bin/env python3
"""Generate rules/r/injection.yaml: taint rules from untrusted request data
(Shiny inputs, URL query strings, plumber requests and endpoint parameters)
to dangerous sinks.

The sources and the common sanitizers are written once here and shared by
every rule, so adding a new source (say, another web framework) is a
one-line change. Run `python3 scripts/gen_taint_rules.py` after editing;
`make test` checks the output against the database. See DECISIONS.md D16.
"""
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "rules" / "r" / "injection.yaml"

# --------------------------------------------------------------------------
# Untrusted data. Everything here can be chosen by whoever sends the request.
BASE_SOURCES = [
    # Shiny: every input value comes from the browser, whatever the widget offered.
    {"pattern": "input$$FIELD"},
    {"pattern": "input[[$KEY]]"},
    # Shiny: the page URL (query string and hash).
    {"pattern": "session$clientData$url_search"},
    {"pattern": "session$clientData$url_hash"},
    {"pattern": "parseQueryString(...)"},
    {"pattern": "shiny::parseQueryString(...)"},
    {"pattern": "getQueryString(...)"},
    {"pattern": "shiny::getQueryString(...)"},
    {"pattern": "getUrlHash(...)"},
    {"pattern": "shiny::getUrlHash(...)"},
    # A glue template that interpolates request data: the value is inside the
    # string literal, where taint tracking can't see it.
    {"patterns": [
        {"pattern-either": [{"pattern": f'{fn}("$TPL", ...)'} for fn in
                            ("glue::glue", "glue", "stringr::str_glue", "str_glue")]},
        {"metavariable-regex": {"metavariable": "$TPL",
                                "regex": r"(?s).*\{[^}]*\b(input\s*(\$|\[\[)|req\$)"}},
    ]},
    # plumber: fields of the request object that only plumber's `req` has.
    # (`req` is also httr2's name for an outgoing request, with $url, $body,
    # $headers and $policies, so the name alone is not enough; plumber's
    # req$body is handled in param_sources(), inside endpoints only.)
    {"patterns": [
        {"pattern": "req$$FIELD"},
        {"metavariable-regex": {"metavariable": "$FIELD", "regex":
            r"^(args|argsQuery|argsBody|argsPath|postBody|bodyRaw|cookies|"
            r"QUERY_STRING|PATH_INFO|HTTP_[A-Z_]+)$"}},
    ]},
]

def param_sources(reassign_fns):
    """plumber endpoint parameters. A source pattern matches every use of the
    parameter's name, so uses after the parameter is reassigned from a
    sanitizer (`name <- match.arg(name)`) are excluded explicitly."""
    not_reassigned = [{"pattern-not-inside": f"$P <- {fn}(...)\n...\n"} for fn in reassign_fns]
    out = []
    for context in endpoint_contexts():
        out.append({"patterns": [
            *context, *not_reassigned,
            # A Shiny server.R is also a bare function(input, output, session);
            # `input` is covered above, and output/session/res are not request data.
            {"metavariable-regex": {"metavariable": "$P",
                                    "regex": r"^(?!(input|output|session|res|req)$)"}},
            {"pattern": "$P"}, {"focus-metavariable": "$P"}]})
        out.append({"patterns": [*context, {"pattern": "req$body"}]})
    return out


def endpoint_contexts():
    """Pattern prefixes that put the match inside a plumber endpoint whose
    parameters bind to $P."""
    return [
        # Registered programmatically: pr_get(pr, "/path", function(x) ...).
        [
            {"pattern-either": [
                {"pattern-inside": "$VERB(..., function(..., $P, ...) $B, ...)"},
                {"pattern-inside": "$VERB(..., handler = function(..., $P, ...) $B, ...)"},
            ]},
            {"metavariable-regex": {
                "metavariable": "$VERB",
                "regex": r"^(plumber::)?pr_(get|post|put|delete|patch|head|handle)$"}},
        ],
        # Annotated (`#* @get /path`): in a plumber file the endpoints are
        # function literals left bare at the top level. Anything assigned or
        # passed as an argument is excluded, which rules out helpers, lapply()
        # callbacks and closures.
        [
            {"pattern-inside": "function(..., $P, ...) $B"},
            {"pattern-not-inside": "$NAME <- function(...) $B2"},
            {"pattern-not-inside": "$NAME = function(...) $B2"},
            {"pattern-not-inside": "$CALL(..., function(...) $B2, ...)"},
            {"pattern-not-inside": "$CALL(..., $ARG = function(...) $B2, ...)"},
            # ... or returned from a block: local({ ...; function(x) ... }).
            {"pattern-not-inside": "local(...)"},
            {"pattern-not-inside": "$NAME <- { ... }"},
        ],
    ]


def reassign_fns(r):
    """Function names among a rule's sanitizers: "match.arg" from "match.arg(...)"."""
    return [p[: -len("(...)")] for p in COMMON_SANITIZERS + r["sanitizers"]
            if p.endswith("(...)") and "$" not in p and "," not in p]


# Expressions whose result no longer carries attacker-chosen text.
# The upload's server-side temp path is generated by Shiny, not the client, so
# it is safe *as a path*. Its contents are not: it stays tainted for the code
# execution and deserialisation rules.
UPLOAD_PATH = ["$UPLOAD$datapath", "$UPLOAD[[\"datapath\"]]"]

COMMON_SANITIZERS = [
    # Allowlists.
    "match.arg(...)",
    "switch(...)",
    # Coercion to a number or logical, and tests that return TRUE/FALSE.
    "as.integer(...)", "as.numeric(...)", "as.double(...)", "as.logical(...)",
    "nchar(...)", "nzchar(...)", "length(...)", "is.null(...)", "is.na(...)",
    "isTRUE(...)", "isFALSE(...)", "identical(...)",
    "$A %in% $B", "$A == $B", "$A != $B",
]


def sink_args(calls, focus="$X"):
    """Sinks given as patterns that bind `focus` to the dangerous argument."""
    return {"patterns": [
        {"pattern-either": [{"pattern": c} for c in calls]},
        {"focus-metavariable": focus},
    ]}


def regex_sink(fn_regex, arg_pattern="$F($X, ...)", focus="$X"):
    return {"patterns": [
        {"pattern": arg_pattern},
        {"metavariable-regex": {"metavariable": "$F", "regex": fn_regex}},
        {"focus-metavariable": focus},
    ]}


# --------------------------------------------------------------------------
# SQL. Shared by r-input-to-sql (request data), r-sql-string-building (values
# from function arguments and data) and r-sql-hand-rolled-escaping.

# Functions whose second argument is SQL text sent to the database.
SQL_QUERY_FNS = (
    r"^((DBI|pool|odbc|RPostgres|RMariaDB|RSQLite|duckdb|RODBC|RJDBC|RPostgreSQL|RMySQL|"
    r"ROracle|DatabaseConnector|dbx|bigrquery|sparklyr)::)?"
    r"(dbGetQuery|dbExecute|dbSendQuery|dbSendStatement|dbGetQueryArrow|dbSendQueryArrow|"
    r"dbSendUpdate|sqlQuery|odbcQuery|querySql|executeSql|lowLevelQuerySql|lowLevelExecuteSql|"
    r"dbxSelect|dbxExecute|bq_project_query|bq_dataset_query|bq_perform_query|sdf_sql)$"
)

# SqlRender substitutes @parameters as raw text ("it is just as easy to
# parameterize table or field names as values"), so its named arguments are
# SQL text too. Arguments that configure the call are not.
SQLRENDER_FNS = (
    r"^(SqlRender::render|((SqlRender|DatabaseConnector)::)?(renderSql|renderTranslateQuerySql|"
    r"renderTranslateExecuteSql|renderTranslateQueryApplyBatched|loadRenderTranslateSql))$"
)
SQLRENDER_CONFIG_ARGS = (
    r"^(?!(sql|connection|dbms|packageName|sqlFilename|targetDialect|warnOnMissingParameters|"
    r"snakeCaseToCamelCase|oracleTempSchema|tempEmulationSchema|integerAsNumeric|"
    r"integer64AsNumeric|reportOverallTime|progressBar|errorReportFile|runAsBatch|profile|"
    r"fun|args)$)"
)

SQL_SINKS = [
    {"patterns": [
        {"pattern-either": [{"pattern": p} for p in [
            "$Q($CON, $X, ...)", "$Q($CON, statement = $X, ...)",
            "$Q($CON, query = $X, ...)", "$Q($CON, sql = $X, ...)",
        ]]},
        {"metavariable-regex": {"metavariable": "$Q", "regex": SQL_QUERY_FNS}},
        {"focus-metavariable": "$X"},
    ]},
    sink_args([
        "sqldf::sqldf($X, ...)", "sqldf($X, ...)",
        "bigrquery::query_exec($X, ...)", "query_exec($X, ...)",
        # Marking a string as already-safe SQL or an unquoted identifier.
        "dbplyr::sql($X)", "dplyr::sql($X)", "sql($X)", "DBI::SQL($X)", "SQL($X)",
        "dbplyr::ident_q($X)", "ident_q($X)",
        # A template that is itself built from data (literal templates are safe).
        "DBI::sqlInterpolate($CON, $X, ...)", "sqlInterpolate($CON, $X, ...)",
        "glue::glue_sql($X, ...)", "glue_sql($X, ...)",
    ]),
    {"patterns": [
        {"pattern": "$R(..., $N = $X, ...)"},
        {"metavariable-regex": {"metavariable": "$R", "regex": SQLRENDER_FNS}},
        {"metavariable-regex": {"metavariable": "$N", "regex": SQLRENDER_CONFIG_ARGS}},
        {"focus-metavariable": "$X"},
    ]},
]

# Quoting done by the driver, for the driver's dialect. Only literal templates
# count: glue_sql()/sqlInterpolate() on a template built from data are sinks.
SQL_SANITIZERS = [
    'glue::glue_sql("...", ...)', 'glue_sql("...", ...)',
    'DBI::sqlInterpolate($CON, "...", ...)', 'sqlInterpolate($CON, "...", ...)',
    "DBI::dbQuoteString(...)", "dbQuoteString(...)",
    "DBI::dbQuoteLiteral(...)", "dbQuoteLiteral(...)",
    "DBI::dbQuoteIdentifier(...)", "dbQuoteIdentifier(...)",
    "dbplyr::escape(...)", "dbplyr::build_sql(...)",
    # DBI's statement builders quote the identifiers and values they are given.
    "DBI::sqlAppendTable(...)", "sqlAppendTable(...)", "DBI::sqlCreateTable(...)",
    "sqlCreateTable(...)", "DBI::sqlAppendTableTemplate(...)", "sqlAppendTableTemplate(...)",
]
# Drivers' and packages' own quoting helpers (quote_identifier(), escape_string(),
# connection_quote_string(), ...). Not base R's sQuote()/dQuote()/shQuote(),
# which quote for people or shells, not SQL.
SQL_QUOTE_HELPERS = {"patterns": [
    {"pattern": "$QFN(...)"},
    {"metavariable-regex": {"metavariable": "$QFN",
                            "regex": r"(?i)^(?!(base::)?(sQuote|dQuote|shQuote)$).*(quote|escape)"}},
]}

# Hand-rolled quote escaping: gsub("'", "''", x) and friends.
QUOTE_ESCAPE = {"patterns": [
    {"pattern-either": [{"pattern": p} for p in [
        'gsub("$QUOTE", $REPL, ...)', 'sub("$QUOTE", $REPL, ...)',
        'base::gsub("$QUOTE", $REPL, ...)',
        'stringr::str_replace_all($S, "$QUOTE", $REPL)', 'str_replace_all($S, "$QUOTE", $REPL)',
        'stringr::str_replace($S, "$QUOTE", $REPL)', 'str_replace($S, "$QUOTE", $REPL)',
        'stringi::stri_replace_all_fixed($S, "$QUOTE", $REPL, ...)',
    ]]},
    {"metavariable-regex": {"metavariable": "$QUOTE", "regex": r"""^(\\?'|\\?"|\[\\?'\]|\[\\?"\])$"""}},
]}


# An allow-list check that stops on failure validates the value for every
# later use: `if (!grepl("^[A-Za-z0-9_]+$", x)) stop(...)`, or stopifnot().
# The regex must be anchored at both ends. (A deep `<... ...>` pattern inside
# an if() condition does not parse for R, hence the metavariable-pattern.)
GUARD_SANITIZER = {"patterns": [
    {"pattern-either": [
        {"pattern-inside": "if ($C) $S\n...\n"},
        {"pattern-inside": "if ($C) $S else $T\n...\n"},
        {"pattern-inside": "stopifnot($C)\n...\n"},
    ]},
    {"metavariable-pattern": {"metavariable": "$C", "patterns": [
        {"pattern-either": [
            {"pattern": 'grepl("$RE", $P, ...)'},
            {"pattern": 'base::grepl("$RE", $P, ...)'},
            {"pattern": 'stringr::str_detect($P, "$RE")'},
            {"pattern": 'str_detect($P, "$RE")'},
        ]},
        {"metavariable-regex": {"metavariable": "$RE", "regex": r"^\^.*\$$"}},
    ]}},
    {"pattern": "$P"},
    {"focus-metavariable": "$P"},
]}


# A glue() literal template with `{...}` (not glue_sql()): never quoted,
# whatever the value. Semgrep cannot see which variables the template uses, so
# this is reported by its own rule, r-sql-built-with-glue, not as a traced flow.
GLUE_LITERAL = {"patterns": [
    {"pattern-either": [{"pattern": f'{fn}("$TPL", ...)'} for fn in
                        ("glue::glue", "glue", "stringr::str_glue", "str_glue")]},
    {"metavariable-regex": {"metavariable": "$TPL", "regex": r"(?s).*\{[^}]+\}"}},
]}

RULES = [
    dict(
        id="r-input-to-code-execution",
        severity="ERROR",
        message=(
            "Request data (a Shiny input, URL query or plumber argument) reaches a function "
            "that parses or runs it as code: R, a formula, a glue template, an R Markdown "
            "document or Python. Anyone who can send a request can then run code on the "
            "server. Map the request onto a fixed set of operations instead (match.arg(), "
            "switch())."),
        sinks=[
            sink_args([
                "parse(text = $X, ...)", "str2lang($X)", "str2expression($X)",
                "rlang::parse_expr($X)", "rlang::parse_exprs($X)", "parse_expr($X)",
                "rlang::parse_quo($X, ...)",
                "source($X, ...)", "sys.source($X, ...)",
                "rmarkdown::render($X, ...)", "knitr::knit($X, ...)",
                "quarto::quarto_render($X, ...)",
                "as.formula($X, ...)", "formula($X, ...)",
                "reticulate::py_run_string($X, ...)", "py_run_string($X, ...)",
                "reticulate::py_eval($X, ...)", "py_eval($X, ...)",
                "reticulate::py_run_file($X, ...)", "py_run_file($X, ...)",
            ]),
            # A glue template built from data (a literal template is code).
            {"patterns": [
                {"pattern-either": [{"pattern": "glue::glue($X, ...)"}, {"pattern": "glue($X, ...)"}]},
                {"metavariable-regex": {"metavariable": "$X", "regex": r"""^[^"']"""}},
                {"focus-metavariable": "$X"},
            ]},
            {"pattern": "aes_string(...)"},
            {"pattern": "ggplot2::aes_string(...)"},
        ],
        sanitizers=["glue::glue_safe(...)", "glue_safe(...)"],
        cwe="CWE-94: Improper Control of Generation of Code ('Code Injection')",
        owasp="A03:2021 - Injection",
        confidence="HIGH",
        db_entries=["shiny.eval-user-code", "shiny.string-code-from-input",
                    "shiny.glue-user-template", "security.request-to-code-execution"],
        refs=["https://mastering-shiny.org/scaling-security.html#compute-resources"],
    ),
    dict(
        id="r-input-to-html",
        severity="ERROR",
        message=(
            "Request data is marked as raw HTML or JavaScript (HTML(), JS(), tags$script()). "
            "Whoever controls the value can run script in other users' browsers (cross-site "
            "scripting). Build markup with tags$*(), which escape text, or escape with "
            "htmltools::htmlEscape()."),
        sinks=[
            {"pattern": p} for p in [
                "HTML(...)", "htmltools::HTML(...)", "shiny::HTML(...)",
                "JS(...)", "htmlwidgets::JS(...)", "DT::JS(...)",
                "tags$script(...)", "htmltools::tags$script(...)", "shiny::tags$script(...)",
            ]
        ],
        sanitizers=["htmltools::htmlEscape(...)", "htmlEscape(...)"],
        cwe="CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
        owasp="A03:2021 - Injection",
        confidence="HIGH",
        db_entries=["shiny.html-from-input"],
        refs=["https://www.rplumber.io/articles/security.html"],
    ),
    dict(
        id="r-input-to-shell-command",
        severity="ERROR",
        message=(
            "Request data reaches a shell command. system(), shell(), pipe(), "
            "data.table::fread(cmd=) and the args of system2() all go through the shell, so "
            "`;`, `|` or `$()` in the value runs extra commands. Use processx::run(program, "
            "args), which uses no shell, and an allowlist for the program; quote with "
            "shQuote() only when a shell is unavoidable."),
        sinks=[
            sink_args([
                "system($X, ...)", "base::system($X, ...)",
                "system2($X, ...)", "system2(command = $X, ...)",
                "system2($C, $X, ...)", "system2($C, args = $X, ...)",
                "system2(..., args = $X, ...)",
                "shell($X, ...)", "shell.exec($X)", "pipe($X, ...)",
                "data.table::fread($X, ...)", "fread($X, ...)",
                "data.table::fread(..., cmd = $X, ...)", "fread(..., cmd = $X, ...)",
                "processx::run($X, ...)", "processx::run(command = $X, ...)",
                "processx::process$new($X, ...)",
                "sys::exec_wait($X, ...)", "sys::exec_internal($X, ...)",
                "sys::exec_background($X, ...)",
            ]),
            # A shell started explicitly: its -c script is the dangerous argument.
            {"patterns": [
                {"pattern-either": [
                    {"pattern": 'processx::run("$SH", $X, ...)'},
                    {"pattern": 'processx::run(command = "$SH", args = $X, ...)'},
                    {"pattern": 'sys::exec_wait("$SH", $X, ...)'},
                    {"pattern": 'sys::exec_internal("$SH", $X, ...)'},
                ]},
                {"metavariable-regex": {"metavariable": "$SH",
                                        "regex": r"^(/bin/)?(sh|bash|zsh|dash)$|^(cmd|cmd\.exe|powershell|pwsh)$"}},
                {"focus-metavariable": "$X"},
            ]},
        ],
        sanitizers=["shQuote(...)", "base::shQuote(...)"] + UPLOAD_PATH,
        cwe="CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
        owasp="A03:2021 - Injection",
        confidence="HIGH",
        db_entries=["security.request-to-shell-command"],
        refs=["https://rdatatable.gitlab.io/data.table/reference/fread.html"],
    ),
    dict(
        id="r-input-to-file-path",
        severity="WARNING",
        message=(
            "Request data is used as a file path. A value such as `../../app.R` or "
            "`/etc/passwd` reads, writes or deletes files outside the folder you meant "
            "(path traversal), whatever choices the UI offered. Pick the file from an "
            "allowlist (match.arg(), switch()), or reduce the value with basename() / "
            "fs::path_sanitize()."),
        sinks=[
            regex_sink(
                r"^((base|utils|readr|readxl|haven|arrow|jsonlite|yaml|openxlsx|vroom|"
                r"data\.table|shiny|htmltools|plumber|fs)::)?("
                r"readLines|readRDS|read\.csv|read\.csv2|read\.table|read\.delim|read\.delim2|"
                r"read_csv|read_csv2|read_tsv|read_delim|read_lines|read_file|read_rds|"
                r"read_excel|read_xlsx|read_xls|read\.xlsx|read_sav|read_dta|read_sas|"
                r"read_parquet|read_feather|read_json|read_yaml|yaml\.load_file|vroom|"
                r"file|gzfile|bzfile|xzfile|file\.remove|unlink|file_delete|dir_delete|"
                r"list\.files|dir\.create|dir_create|file\.create|file_create|"
                r"includeHTML|includeMarkdown|includeText|includeScript|includeCSS|"
                r"include_file|include_html|include_md|include_rmd)$"),
            sink_args([
                "file.copy($X, ...)", "file.copy($FROM, $X, ...)",
                "file.rename($X, ...)", "file.rename($FROM, $X, ...)",
                "fs::file_copy($X, ...)", "fs::file_copy($FROM, $X, ...)",
                "fs::file_move($X, ...)", "fs::file_move($FROM, $X, ...)",
                "writeLines($TXT, $X, ...)", "writeLines($TXT, con = $X, ...)",
                "saveRDS($OBJ, $X, ...)", "saveRDS($OBJ, file = $X, ...)",
                "save(..., file = $X)", "write.csv($OBJ, $X, ...)",
                "write.csv($OBJ, file = $X, ...)", "utils::write.csv($OBJ, file = $X, ...)",
                "readr::write_csv($OBJ, $X, ...)", "readr::write_rds($OBJ, $X, ...)",
                "writexl::write_xlsx($OBJ, $X, ...)", "cat(..., file = $X)",
            ]),
        ],
        sanitizers=["basename(...)", "base::basename(...)", "fs::path_sanitize(...)",
                    "path_sanitize(...)", 'gsub("$P", "", ...)'] + UPLOAD_PATH,
        cwe="CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
        owasp="A01:2021 - Broken Access Control",
        confidence="MEDIUM",
        db_entries=["security.path-traversal"],
        refs=["https://www.rplumber.io/articles/security.html"],
    ),
    dict(
        id="r-input-to-url-fetch",
        severity="WARNING",
        message=(
            "Request data chooses the URL the server fetches. Users can make the server call "
            "internal services, cloud metadata endpoints or file:// URLs that they could "
            "not reach themselves (server-side request forgery). Fix the scheme and host in "
            "code, and pass the user's value as a path segment or query parameter."),
        sinks=[
            {"patterns": [
                {"pattern-either": [{"pattern": p} for p in [
                    "download.file($X, ...)", "utils::download.file($X, ...)",
                    "url($X, ...)", "base::url($X, ...)",
                    "httr::GET($X, ...)", "httr::POST($X, ...)", "httr::PUT($X, ...)",
                    "httr::PATCH($X, ...)", "httr::DELETE($X, ...)", "httr::HEAD($X, ...)",
                    "httr::VERB($V, $X, ...)", "GET($X, ...)", "POST($X, ...)",
                    "httr2::request($X)", "request($X)", "httr2::req_url($R, $X)",
                    "req_url($R, $X)",
                    "curl::curl($X, ...)", "curl::curl_download($X, ...)",
                    "curl::curl_fetch_memory($X, ...)", "curl::curl_fetch_disk($X, ...)",
                    "curl_download($X, ...)", "curl_fetch_memory($X, ...)",
                ]]},
                # The scheme and host are fixed in code (a literal "https://host/"
                # prefix): the value only picks a path or query.
            ] + [
                {"pattern-not-inside": f'$F(..., {build}("=~/^(https?|ftp)://[^/{{}}]+//", ...), ...)'}
                for build in ("paste0", "paste", "sprintf", "file.path", "glue::glue", "glue")
            ] + [
                {"focus-metavariable": "$X"},
            ]},
        ],
        sanitizers=["utils::URLencode(..., reserved = TRUE)", "URLencode(..., reserved = TRUE)",
                    "curl::curl_escape(...)"] + UPLOAD_PATH,
        cwe="CWE-918: Server-Side Request Forgery (SSRF)",
        owasp="A10:2021 - Server-Side Request Forgery",
        confidence="MEDIUM",
        db_entries=["security.request-chooses-url"],
        refs=["https://cwe.mitre.org/data/definitions/918.html"],
    ),
    dict(
        id="r-input-to-dynamic-call",
        severity="ERROR",
        message=(
            "Request data names the function to call. A visitor can call any function on "
            "the server's search path, including system() or file.remove(). Map the value "
            "onto a fixed set of functions with switch() or match.arg()."),
        sinks=[
            sink_args([
                "do.call($X, ...)", "base::do.call($X, ...)",
                "match.fun($X, ...)", "getFunction($X, ...)",
                "get($X, ..., mode = \"function\", ...)", "get0($X, ..., mode = \"function\", ...)",
                "rlang::exec($X, ...)", "exec($X, ...)",
                "getExportedValue($NS, $X)",
            ]),
        ],
        sanitizers=[],
        cwe="CWE-470: Use of Externally-Controlled Input to Select Classes or Code ('Unsafe Reflection')",
        owasp="A03:2021 - Injection",
        confidence="HIGH",
        db_entries=["security.request-chooses-function"],
        refs=["https://cwe.mitre.org/data/definitions/470.html"],
    ),
    dict(
        id="r-input-to-sql",
        severity="ERROR",
        message=(
            "Request data reaches SQL text. A crafted value can read or change any table the "
            "connection can reach. Pass values as parameters (`params = list(...)`), or "
            "build the query with glue::glue_sql() / DBI::sqlInterpolate(), or use dbplyr "
            "verbs."),
        sinks=SQL_SINKS,
        sanitizers=SQL_SANITIZERS,
        cwe="CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
        owasp="A03:2021 - Injection",
        confidence="HIGH",
        db_entries=["security.sql-from-request"],
        refs=["https://solutions.posit.co/connections/db/best-practices/run-queries-safely/"],
    ),
    dict(
        id="r-input-to-deserialization",
        severity="ERROR",
        message=(
            "Request data is deserialised as R objects (readRDS(), load(), unserialize(), "
            "qs). Serialised R can carry code (CVE-2024-27322 before R 4.4.0) and always "
            "restores arbitrary functions and environments. Accept CSV, JSON or Parquet "
            "from users instead."),
        sinks=[
            regex_sink(r"^((base|readr|qs|qs2)::)?(readRDS|read_rds|load|unserialize|"
                       r"qread|qdeserialize|qs_read|qs_deserialize)$"),
        ],
        sanitizers=[],
        cwe="CWE-502: Deserialization of Untrusted Data",
        owasp="A08:2021 - Software and Data Integrity Failures",
        confidence="HIGH",
        db_entries=["security.request-to-deserialization"],
        refs=["https://www.cve.org/CVERecord?id=CVE-2024-27322"],
    ),
    dict(
        id="r-input-chooses-table",
        severity="WARNING",
        message=(
            "Request data chooses which database table is read, written or dropped. The "
            "name is quoted, so this is not SQL injection, but the user can reach any table "
            "the connection can: other users' data, credentials tables, or tables to "
            "overwrite. Pick the table from an allowlist (match.arg(), switch())."),
        sinks=[
            regex_sink(
                r"^((DBI|pool|dplyr|dbplyr)::)?(dbReadTable|dbWriteTable|dbRemoveTable|"
                r"dbAppendTable|dbCreateTable|dbListFields|tbl)$",
                arg_pattern="$F($CON, $X, ...)"),
            sink_args(["DBI::Id(..., table = $X, ...)", "Id(..., table = $X, ...)",
                       "dbplyr::in_schema($S, $X)", "in_schema($S, $X)"]),
        ],
        sanitizers=[],
        cwe="CWE-639: Authorization Bypass Through User-Controlled Key",
        owasp="A01:2021 - Broken Access Control",
        confidence="MEDIUM",
        db_entries=["security.request-chooses-table"],
        refs=["https://mastering-shiny.org/scaling-security.html#data"],
    ),
]

# Secrets reaching logs and the console uses its own sources.
SECRET_RULE = {
    "id": "r-secret-in-log-output",
    "languages": ["r"],
    "paths": {"exclude": ["**/tests/**"]},
    "severity": "WARNING",
    "message": (
        "A secret read from the environment or a keyring is printed or logged. Console "
        "output and logs end up in CI logs, Posit Connect job logs and support tickets. "
        "Log whether the secret is set (nzchar()), never its value."),
    "mode": "taint",
    "pattern-sources": [
        {"patterns": [
            {"pattern-either": [{"pattern": 'Sys.getenv("$NAME", ...)'},
                                {"pattern": 'base::Sys.getenv("$NAME", ...)'}]},
            {"metavariable-regex": {"metavariable": "$NAME", "regex":
                # _PAT only as a suffix: RENV_PATHS_* is not a token.
                r"(?i).*(TOKEN|SECRET|PASSWORD|PASSWD|PWD|API_?KEY|CREDENTIAL|PRIVATE_KEY).*|.*_PAT$"}},
        ]},
        {"pattern": "keyring::key_get(...)"},
        {"pattern": "key_get(...)"},
    ],
    "pattern-sinks": [
        {"patterns": [
            {"pattern": "$LOG(...)"},
            {"metavariable-regex": {"metavariable": "$LOG", "regex":
                r"^((base|logger|futile\.logger|lgr|rlang|cli)::)?"
                r"(print|cat|message|warning|stop|writeLines|str|"
                r"log_(trace|debug|info|success|warn|error|fatal)|"
                r"flog\.(trace|debug|info|warn|error|fatal)|"
                r"inform|warn|abort|cli_(alert|alert_info|alert_success|alert_warning|text|inform))$"}},
        ]},
    ],
    "pattern-sanitizers": [{"pattern": p} for p in [
        "nchar(...)", "nzchar(...)", "is.na(...)", "identical(...)", "isTRUE(...)",
        "$A == $B", "$A != $B", "substr(...)", "substring(...)",
    ]],
    "metadata": {
        "category": "security",
        "cwe": "CWE-532: Insertion of Sensitive Information into Log File",
        "owasp": "A09:2021 - Security Logging and Monitoring Failures",
        "confidence": "MEDIUM",
        "db-entries": ["security.secret-in-logs"],
        "known-misses": {
            "security.secret-in-logs/bad-3":
                "The secret is interpolated by glue inside the string literal, which "
                "taint analysis can't see into.",
        },
        "references": ["https://cwe.mitre.org/data/definitions/532.html"],
    },
}


# Where values come from in code that isn't handling a web request: the
# arguments of a function (a package API, an R6 method: the caller decides),
# and data read at run time (second-order injection: a CSV, an RDS object, a
# JSON payload or an earlier query result can hold a quote). Literal constants
# and values computed in code are not sources, so `region <- "North"` pasted
# into SQL stays quiet. Option and environment values are trusted as
# configuration, and SQL template files (readLines) as code.
DATA_READ_FNS = (
    r"^((utils|readr|readxl|data\.table|vroom|arrow|haven|jsonlite|base|DBI|pool|httr|httr2)::)?"
    r"(read\.csv|read\.csv2|read\.table|read\.delim|read_csv|read_csv2|read_tsv|read_delim|"
    r"read_excel|read_xlsx|read_xls|fread|vroom|read_parquet|read_feather|read_sav|read_dta|"
    r"read_sas|readRDS|read_rds|fromJSON|read_json|content|resp_body_json|resp_body_string)$"
)
# Earlier query results (second-order). These calls take SQL themselves, so the
# source is exact: the result is tainted, the SQL inside the call is not.
DB_READ_FNS = r"^((DBI|pool)::)?(dbGetQuery|dbReadTable|dbFetch)$"
NOT_REQUEST_PARAM = r"^(?!(input|output|session|req|res|con|conn|connection|pool|db|\.\.\.)$)"
# A parameter named for SQL (`sql`, `query`, `statement`, `where_sql`, ...) is
# SQL text by design: the function is a wrapper and its caller writes the SQL.
NOT_SQL_PARAM = (r"^(?!((?i:sql|query|qry|q|statement|stmt|command|template|tpl|where|clause|"
                 r"condition|filter|select\.cols|sql_?[a-z_.]*|[a-z_.]*_sql|[a-z_.]*_?quer(y|ies)|"
                 r"[a-z_.]*_where|[a-z_.]*_clause|[a-z_]*Sql|[a-z_]*Quer(y|ies)|[a-z_]*Where)$))")


# R6 private methods are called only by the class's own code, with values its
# public methods (still sources) have already seen. A sanitizer, because a
# pattern-not-inside on R6Class(...) would cover the public methods too: the
# second pattern-inside ties $P to the private method's own body $B.
R6_PRIVATE_PARAM = {"patterns": [
    {"pattern-either": [
        {"pattern-inside": "R6Class(..., private = list(..., $M = function(..., $P, ...) $B, ...), ...)"},
        {"pattern-inside": "R6::R6Class(..., private = list(..., $M = function(..., $P, ...) $B, ...), ...)"},
    ]},
    {"pattern-inside": "function(..., $P, ...) $B"},
    {"pattern": "$P"},
]}

# sql(x) / SQL(x) on a bare variable is a type marker: whoever called the
# function chose to pass SQL, as with parameters named `sql` (NOT_SQL_PARAM).
# Only for the argument-based rule: request data marked as SQL is still
# reported by r-input-to-sql. Building, e.g. sql(paste0("(", x, ")")), counts.
SQL_MARKER_OF_VARIABLE = {"patterns": [
    {"pattern-inside": "$MARK($X)"},
    {"metavariable-regex": {"metavariable": "$MARK",
                            "regex": r"^((dbplyr|dplyr|DBI)::)?(sql|SQL|ident_q)$"}},
    {"metavariable-regex": {"metavariable": "$X", "regex": r"^[A-Za-z.][A-Za-z0-9._]*(\$[A-Za-z.][A-Za-z0-9._]*)*$"}},
    {"pattern": "$X"},
]}

# A parameter passed unchanged as the query (directly, indexed, or as the
# variable of a for loop over it) makes the function a wrapper that takes SQL
# from its caller, like sqldf(x) or query_sql(connection, sql): the same
# judgement as NOT_SQL_PARAM, for wrappers whose argument has a generic name.
SQL_PASSTHROUGH_PARAM = {"patterns": [
    {"pattern-either": [
        {"pattern-inside": "$NAME <- function(..., $P, ...) $B"},
        {"pattern-inside": "$NAME = function(..., $P, ...) $B"},
        {"pattern-inside": "$CALL(..., $N = function(..., $P, ...) $B, ...)"},
    ]},
    {"pattern-not-inside": "$P <- $E\n...\n"},
    {"pattern-either": [
        {"patterns": [
            {"pattern-either": [
                {"pattern-inside": "$Q($CON, $P, ...)"},
                {"pattern-inside": "$Q($CON, $P[$I], ...)"},
                {"pattern-inside": "$Q($CON, $P[[$I]], ...)"},
            ]},
            {"pattern": "$P"},
        ]},
        {"patterns": [
            {"pattern-inside": "for ($V in $P) $BODY"},
            {"pattern-inside": "$Q($CON, $V, ...)"},
            {"pattern": "$V"},
        ]},
    ]},
    {"metavariable-regex": {"metavariable": "$Q", "regex": SQL_QUERY_FNS}},
]}

def origin_sources(with_params=True):
    # After any reassignment the parameter's new value is whatever the right-hand
    # side computed: a sanitizer's result is clean, and propagation through
    # paste() & co. is followed by the taint engine itself.
    not_reassigned = [{"pattern-not-inside": "$P <- $E\n...\n"},
                      {"pattern-not-inside": "$P = $E\n...\n"}]
    sources = []
    if with_params:
        sources.append({"patterns": [
            {"pattern-either": [
                {"pattern-inside": "$NAME <- function(..., $P, ...) $B"},
                {"pattern-inside": "$NAME = function(..., $P, ...) $B"},
                # R6 methods and other functions stored in lists.
                {"pattern-inside": "$CALL(..., $N = function(..., $P, ...) $B, ...)"},
            ]},
            *not_reassigned,
            {"metavariable-regex": {"metavariable": "$P", "regex": NOT_REQUEST_PARAM}},
            {"metavariable-regex": {"metavariable": "$P", "regex": NOT_SQL_PARAM}},
            {"pattern": "$P"},
            {"focus-metavariable": "$P"},
        ]})
        # The exclusion above also covers the right-hand side of the
        # reassignment itself, which still holds the caller's value:
        # `x <- x %||% default` must carry taint on, `x <- as.integer(x)` not.
        sources.append({"patterns": [
            {"pattern-either": [
                {"pattern-inside": "$NAME <- function(..., $P, ...) $B"},
                {"pattern-inside": "$NAME = function(..., $P, ...) $B"},
                {"pattern-inside": "$CALL(..., $N = function(..., $P, ...) $B, ...)"},
            ]},
            {"pattern-either": [
                {"pattern-inside": "$P <- $E"},
                {"pattern-inside": "$P = $E"},
            ]},
            {"metavariable-regex": {"metavariable": "$P", "regex": NOT_REQUEST_PARAM}},
            {"metavariable-regex": {"metavariable": "$P", "regex": NOT_SQL_PARAM}},
            {"pattern": "$P"},
            {"focus-metavariable": "$P"},
        ]})
    return sources + [
        {"patterns": [
            {"pattern": "$READ(...)"},
            {"metavariable-regex": {"metavariable": "$READ", "regex": DATA_READ_FNS}},
        ]},
        # Exact: the result is tainted, the SQL inside the call is not. In some
        # nested contexts Semgrep still reports the call's own SQL argument
        # (seen in duckdb-r experiment scripts; D19). Matching the assigned
        # variable's later uses instead was far noisier: names like `r` are
        # reused across functions.
        {"exact": True, "patterns": [
            {"pattern": "$DBREAD(...)"},
            {"metavariable-regex": {"metavariable": "$DBREAD", "regex": DB_READ_FNS}},
        ]},
    ]


def sql_rule_reassign():
    fns = []
    for p in SQL_SANITIZERS + ["as.integer(...)", "as.numeric(...)", "match.arg(...)", "switch(...)"]:
        name = p.split("(")[0]
        if "$" not in name and name not in fns:
            fns.append(name)
    return fns


# For r-sql-string-building, an unknown function's result is assumed clean
# (taint_assume_safe_functions): a logical flag passed to a helper that returns
# a schema name should not count. Text and vectors flow only through these.
STRING_PROPAGATORS = (
    r"^((base|stringr|stringi|glue|utils|dplyr)::)?("
    r"paste|paste0|sprintf|gettextf|format|formatC|toString|as\.character|c|unique|unlist|sort|"
    r"rev|head|tail|trimws|tolower|toupper|enc2utf8|enc2native|substr|substring|strsplit|"
    r"gsub|sub|str_c|str_glue|str_replace|str_replace_all|str_trim|str_to_lower|str_to_upper|"
    r"str_squish|stri_paste|glue|glue_data|glue_collapse|pull|identity|unname|setdiff|union|"
    r"intersect|ifelse|if_else|na\.omit|Reduce|vapply|sapply|lapply|purrr::map_chr)$"
)


def sql_building_rule(in_package):
    """Two variants with disjoint paths. In R/ folders (packages, and the helpers
    of golem/rhino-style apps) a function's arguments are an API: the caller may
    be passing user input. Elsewhere (scripts, notebooks, experiments) helpers
    are usually called with literals in the same file, so only data read at run
    time is a source."""
    if in_package:
        rid, paths = "r-sql-string-building", {
            "include": ["**/R/**"],
            "exclude": ["**/tests/**", "**/plumber.R", "**/entrypoint.R"]}
        origin = "a function argument, from data read at run time, or with glue()"
        db = ["security.sql-string-building"]
    else:
        rid, paths = "r-sql-string-building-data", {
            "exclude": ["**/R/**", "**/tests/**", "**/plumber.R", "**/entrypoint.R"]}
        origin = "data read at run time (a file, an earlier query) or with glue()"
        db = ["security.sql-from-data"]
    return {
        "id": rid,
        "languages": ["r"],
        "severity": "WARNING",
        "paths": paths,
        "message": (
            f"SQL text is built from {origin} (which never quotes), without quoting. Whoever controls that value (a caller of this function, the "
            "author of the file) can change the query, and an ordinary apostrophe breaks "
            "it. Pass values as parameters (`params = list(...)`), quote with "
            "glue::glue_sql() / DBI::dbQuoteString() / dbQuoteIdentifier(), or use dbplyr."),
        "mode": "taint",
        "options": {"taint_assume_safe_functions": True},
        "pattern-sources": origin_sources(with_params=in_package),
        # Propagate to the call expression. Propagating to the function name
        # ($PROP) taints the symbol, so every later paste() in the function
        # looked tainted (e.g. via a paste() inside a stop() message; D19).
        "pattern-propagators": [{
            "patterns": [
                {"pattern": "$CALL"},
                # A cheap text filter first: metavariable-pattern on every
                # expression made one 1,300-line file take 15 s, past
                # Semgrep's default 5 s per-rule timeout.
                {"metavariable-regex": {"metavariable": "$CALL",
                                        "regex": STRING_PROPAGATORS.rstrip("$") + r"\s*\("}},
                {"metavariable-pattern": {"metavariable": "$CALL", "patterns": [
                    {"pattern": "$PROP(..., $FROM, ...)"},
                    {"metavariable-regex": {"metavariable": "$PROP", "regex": STRING_PROPAGATORS}},
                ]}},
            ],
            "from": "$FROM",
            "to": "$CALL",
        }, {
            # `x %||% default` (rlang/base R 4.4) keeps the caller's value.
            "patterns": [
                {"pattern": "$CALL"},
                {"metavariable-regex": {"metavariable": "$CALL", "regex": r"(?s).*%\|\|%"}},
                {"metavariable-pattern": {"metavariable": "$CALL", "pattern": "$FROM %||% $DEFAULT"}},
            ],
            "from": "$FROM",
            "to": "$CALL",
        }],
        # Not SqlRender: OHDSI packages pass analyst-supplied schema and table names
        # through @parameters by design, so function arguments reaching them are the
        # norm. Request data reaching SqlRender is still r-input-to-sql's job.
        "pattern-sinks": SQL_SINKS[:-1],
        "pattern-sanitizers": [{"pattern": p} for p in COMMON_SANITIZERS + SQL_SANITIZERS]
                              + [SQL_QUOTE_HELPERS, GUARD_SANITIZER, R6_PRIVATE_PARAM,
                                 SQL_MARKER_OF_VARIABLE, SQL_PASSTHROUGH_PARAM,
                                 QUOTE_ESCAPE],  # reported by r-sql-hand-rolled-escaping
        "metadata": {
            "category": "security",
            "cwe": "CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
            "owasp": "A03:2021 - Injection",
            "confidence": "MEDIUM",
            "db-entries": db,
            "references": ["https://solutions.posit.co/connections/db/best-practices/run-queries-safely/"],
            "generated-by": "scripts/gen_taint_rules.py",
        },
    }


def sql_escaping_rule():
    return {
        "id": "r-sql-hand-rolled-escaping",
        "languages": ["r"],
        "severity": "WARNING",
        "paths": {"exclude": ["**/tests/**"]},
        "message": (
            "Quotes are escaped by hand (e.g. gsub(\"'\", \"''\", x)) and the result is pasted "
            "into SQL. Escaping rules differ between databases (MySQL/MariaDB also treat "
            "backslashes specially), and hand-written versions are easy to get wrong. Use "
            "query parameters, or DBI::dbQuoteString() / glue::glue_sql(), which quote for "
            "the connection's dialect."),
        "mode": "taint",
        "pattern-sources": [{"patterns": QUOTE_ESCAPE["patterns"] + [
            # A driver's own quoting method is where escaping belongs.
            {"pattern-not-inside": 'setMethod("=~/^(dbQuote|sqlQuote)/", ...)'},
        ]}],
        "pattern-sinks": SQL_SINKS,
        "pattern-sanitizers": [{"pattern": p} for p in SQL_SANITIZERS] + [SQL_QUOTE_HELPERS],
        "metadata": {
            "category": "security",
            "cwe": "CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
            "owasp": "A03:2021 - Injection",
            "confidence": "HIGH",
            "db-entries": ["security.sql-hand-rolled-escaping"],
            "references": ["https://dbi.r-dbi.org/reference/dbQuoteString.html"],
            "generated-by": "scripts/gen_taint_rules.py",
        },
    }


def sql_glue_rule():
    return {
        "id": "r-sql-built-with-glue",
        "languages": ["r"],
        "severity": "WARNING",
        "paths": {"exclude": ["**/tests/**"]},
        "message": (
            "SQL is built with glue() (or str_glue()), which pastes values in without "
            "quoting. Any interpolated value that a caller, a data file or a user controls "
            "can change the query, and values like O'Brien break it. Use "
            "glue::glue_sql(..., .con = con), which quotes values and `{`identifiers`}` for "
            "the connection, or query parameters."),
        "mode": "taint",
        "pattern-sources": [GLUE_LITERAL],
        "pattern-sinks": SQL_SINKS[:-1],
        "pattern-sanitizers": [{"pattern": p} for p in SQL_SANITIZERS] + [SQL_QUOTE_HELPERS],
        "metadata": {
            "category": "security",
            "cwe": "CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
            "owasp": "A03:2021 - Injection",
            "confidence": "MEDIUM",
            "db-entries": ["security.sql-built-with-glue"],
            "references": ["https://glue.tidyverse.org/reference/glue_sql.html"],
            "generated-by": "scripts/gen_taint_rules.py",
        },
    }


def build_rule(r):
    sanitizers = [{"pattern": p} for p in COMMON_SANITIZERS + r["sanitizers"]] + [GUARD_SANITIZER]
    meta = {
        "category": "security",
        # BASE_SOURCES are Shiny and plumber request data.
        "technology": ["r", "shiny", "plumber"],
        "cwe": r["cwe"],
        "owasp": r["owasp"],
        "confidence": r["confidence"],
        "db-entries": r["db_entries"],
        "references": r["refs"],
        "generated-by": "scripts/gen_taint_rules.py",
    }
    return {
        "id": r["id"],
        "languages": ["r"],
        "severity": r["severity"],
        # Test suites are not reachable by requests and fake them freely.
        "paths": {"exclude": ["**/tests/**"]},
        "message": r["message"],
        "mode": "taint",
        "pattern-sources": BASE_SOURCES + param_sources(reassign_fns(r)),
        "pattern-sinks": r["sinks"],
        "pattern-sanitizers": sanitizers,
        "metadata": meta,
    }


def plumber_file_rule():
    """One rule for named, annotated plumber endpoints.

    plumber also accepts `#* @get /mean` above `normal_mean <- function(n) ...`.
    The annotation is a comment, so such a function looks like any helper.
    plumber's entry-point files have fixed names (plumber.R, entrypoint.R; the
    names Posit Connect and plumb() look for), so inside those files every
    parameter of an assigned function is treated as request data. Sinks are
    the union of all classes above, in one rule, so a finding is reported once.
    """
    not_reassigned = []
    sanitizers = []
    sinks = []
    cwes = []
    for r in RULES:
        # HTML renders in the browser, not in plumber; table choice is not injection.
        if r["id"] in ("r-input-to-html", "r-input-chooses-table"):
            continue
        sinks += r["sinks"]
        if r["cwe"] not in cwes:
            cwes.append(r["cwe"])
        for p in r["sanitizers"]:
            if p not in sanitizers:
                sanitizers.append(p)
    fns = reassign_fns({"sanitizers": sanitizers})
    not_reassigned = [{"pattern-not-inside": f"$P <- {fn}(...)\n...\n"} for fn in fns]
    source = {"patterns": [
        {"pattern-either": [
            {"pattern-inside": "$NAME <- function(..., $P, ...) $B"},
            {"pattern-inside": "$NAME = function(..., $P, ...) $B"},
        ]},
        *not_reassigned,
        {"metavariable-regex": {"metavariable": "$P",
                                "regex": r"^(?!(input|output|session|res|req)$)"}},
        {"pattern": "$P"},
        {"focus-metavariable": "$P"},
    ]}
    return {
        "id": "r-plumber-endpoint-arg-to-sink",
        "languages": ["r"],
        "severity": "ERROR",
        "paths": {"include": ["**/plumber.R", "**/entrypoint.R"]},
        "message": (
            "In a plumber API file, a function argument (request data, if the function is "
            "an annotated endpoint) reaches a dangerous call: code execution, a shell "
            "command, a file path, a URL fetch, a function lookup, SQL text or "
            "deserialisation. Validate it with match.arg()/switch() or an allowlist "
            "first, or pass it as data (query parameters, processx args)."),
        "mode": "taint",
        "pattern-sources": [source],
        "pattern-sinks": sinks,
        "pattern-sanitizers": [{"pattern": p} for p in COMMON_SANITIZERS + sanitizers] + [GUARD_SANITIZER],
        "metadata": {
            "category": "security",
            # One CWE per sink class rather than CWE-20, which MITRE discourages
            # for vulnerability mapping.
            "cwe": cwes,
            "technology": ["r", "plumber"],
            "owasp": "A03:2021 - Injection",
            "confidence": "MEDIUM",
            "db-entries": ["security.plumber-named-endpoint"],
            "references": ["https://www.rplumber.io/articles/security.html"],
            "generated-by": "scripts/gen_taint_rules.py",
        },
    }


def main():
    rules = ([build_rule(r) for r in RULES]
             + [plumber_file_rule(), sql_building_rule(True), sql_building_rule(False),
                sql_escaping_rule(), sql_glue_rule(), SECRET_RULE])
    for rule in rules:
        # Metadata in the shape Semgrep's rule lints ask for (make lint-rules):
        # technology after category, owasp as a list.
        meta = rule["metadata"]
        tech = meta.pop("technology", ["r"])
        rule["metadata"] = {"category": meta.pop("category"), "technology": tech, **meta}
        if isinstance(meta.get("owasp"), str):  # the lints want a list
            rule["metadata"]["owasp"] = [meta["owasp"]]

    class Dumper(yaml.SafeDumper):
        def ignore_aliases(self, data):  # write shared lists out in full
            return True

    header = (
        "# GENERATED by scripts/gen_taint_rules.py: edit that file, not this one.\n"
        "# Taint rules: untrusted request data (Shiny inputs, URL query, plumber\n"
        "# requests and endpoint parameters) reaching dangerous sinks.\n"
    )
    body = yaml.dump({"rules": rules}, Dumper=Dumper, sort_keys=False, width=100,
                     allow_unicode=True)
    OUT.write_text(header + body)
    print(f"wrote {OUT.relative_to(ROOT)} ({len(rules)} rules)")


if __name__ == "__main__":
    main()

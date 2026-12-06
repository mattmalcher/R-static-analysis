# Extract the labelled examples ("will produce lints" / "okay") from the
# roxygen @examples blocks of every lintr linter.
#
# The examples are only *parsed*, never evaluated: we walk the parse tree of
# each @examples block, find calls to lint(text = "<literal>", linters = ...),
# and label each one by the nearest preceding section comment.
#
# Usage: Rscript scripts/import_lintr.R <path-to-lintr-checkout> <out.json>

`%||%` <- function(x, y) if (is.null(x)) y else x

args <- commandArgs(trailingOnly = TRUE)
lintr_dir <- args[[1]]
out_file <- args[[2]]

tags_csv <- utils::read.csv(file.path(lintr_dir, "inst", "lintr", "linters.csv"),
                            stringsAsFactors = FALSE)
tags <- stats::setNames(strsplit(tags_csv$tags, " ", fixed = TRUE), tags_csv$linter)

json_str <- function(x) {
  x <- gsub("\\", "\\\\", x, fixed = TRUE)
  x <- gsub("\"", "\\\"", x, fixed = TRUE)
  x <- gsub("\n", "\\n", x, fixed = TRUE)
  x <- gsub("\t", "\\t", x, fixed = TRUE)
  x <- gsub("\r", "\\r", x, fixed = TRUE)
  paste0("\"", x, "\"")
}
json_arr <- function(x) paste0("[", paste(vapply(x, json_str, ""), collapse = ","), "]")

extract_block <- function(lines, tag) {
  start <- grep(paste0("^#'\\s*@", tag, "\\b"), lines)
  if (length(start) == 0L) return(character())
  start <- start[[1L]] + 1L
  rest <- lines[start:length(lines)]
  stop_at <- which(!grepl("^#'", rest) | grepl("^#'\\s*@", rest))
  end <- if (length(stop_at)) stop_at[[1L]] - 1L else length(rest)
  sub("^#' ?", "", rest[seq_len(end)])
}

records <- character()
files <- list.files(file.path(lintr_dir, "R"), pattern = "_linter\\.R$", full.names = TRUE)
for (f in files) {
  lines <- readLines(f, warn = FALSE)
  rox <- lines[grepl("^#'", lines)]
  if (length(rox) == 0L) next
  # Find the linter name from the @evalRd rd_tags("<name>") line, else filename.
  name_line <- grep("rd_tags\\(\"", lines, value = TRUE)
  linter <- if (length(name_line)) sub(".*rd_tags\\(\"([^\"]+)\".*", "\\1", name_line[[1L]]) else
    sub("\\.R$", "", basename(f))
  title <- sub("^#' ?", "", rox[[1L]])
  # Description = roxygen lines after title up to first @tag.
  body <- sub("^#' ?", "", rox[-1L])
  first_tag <- grep("^\\s*@", body)
  desc <- if (length(first_tag)) body[seq_len(first_tag[[1L]] - 1L)] else body
  desc <- trimws(paste(desc, collapse = "\n"))

  ex <- extract_block(lines, "examples")
  if (length(ex) == 0L) next
  pd_expr <- tryCatch(parse(text = ex, keep.source = TRUE), error = function(e) NULL)
  if (is.null(pd_expr)) {
    message("could not parse examples for ", linter)
    next
  }
  pd <- utils::getParseData(pd_expr)
  comments <- pd[pd$token == "COMMENT", c("line1", "text")]
  srcrefs <- attr(pd_expr, "srcref")
  for (i in seq_along(pd_expr)) {
    e <- pd_expr[[i]]
    if (!is.call(e)) next
    fn <- deparse(e[[1L]])
    if (!fn %in% c("lint", "lintr::lint")) next
    txt <- e$text
    if (!is.character(txt)) next # computed text: skip, recorded nowhere
    line <- srcrefs[[i]][[1L]]
    prev <- comments[comments$line1 < line, , drop = FALSE]
    section <- "unknown"
    if (nrow(prev)) {
      # Use the last section-style comment.
      sec <- prev[grepl("will produce lint|^#\\s*lints\\s*$|okay|\\bok\\b|no lint", prev$text, ignore.case = TRUE), ]
      if (nrow(sec)) {
        last <- sec$text[[nrow(sec)]]
        section <- if (grepl("will produce lint|^#\\s*lints", last, ignore.case = TRUE)) "bad" else "good"
      }
    }
    linters_arg <- paste(deparse(e$linters, width.cutoff = 500L), collapse = " ")
    rec <- paste0(
      "{\"linter\":", json_str(linter),
      ",\"file\":", json_str(basename(f)),
      ",\"title\":", json_str(title),
      ",\"description\":", json_str(desc),
      ",\"tags\":", json_arr(tags[[linter]] %||% character()),
      ",\"section\":", json_str(section),
      ",\"code\":", json_str(txt),
      ",\"linters_arg\":", json_str(linters_arg),
      "}"
    )
    records <- c(records, rec)
  }
}
writeLines(paste0("[\n", paste(records, collapse = ",\n"), "\n]"), out_file)
message(length(records), " examples from ", length(files), " linter files")

# Paths to upstream checkouts, only needed for `make import`.
LINTR_DIR    ?= ../lintr
PKGAUDIT_DIR ?= ../pkgaudit
# Checkout of https://github.com/semgrep/semgrep-rules, only needed for
# `make lint-rules`: its yaml/semgrep/ folder holds Semgrep's lints for rule files.
SEMGREP_RULES_DIR ?= ../semgrep-rules

.PHONY: all taint build test links import scan scan-docs lint-rules

all: build test

# Regenerate the taint rules (rules/r/injection.yaml) from their generator.
taint:
	python3 scripts/gen_taint_rules.py

# Validate the database (schema, citations, R parse) and write the corpus,
# db/index.csv and docs/CATALOGUE.md.
build:
	python3 scripts/build.py

# Score every rule against the database; fails on unexpected misses/false positives.
test: taint build
	python3 scripts/evaluate.py
	python3 scripts/test_docscan.py

# Check that cited URLs and #anchors resolve (needs network).
links:
	python3 scripts/check_links.py

# Re-import labelled examples from lintr and pkgaudit checkouts.
import:
	python3 scripts/import_sources.py --lintr $(LINTR_DIR) --pkgaudit $(PKGAUDIT_DIR)

# Run the rules over real checkouts: make scan REPOS="path/one path/two"
scan:
	python3 scripts/scan_real.py $(REPOS)

# Security rules over the R chunks of .Rmd/.qmd documents: make scan-docs REPOS="path/one"
# (prints findings; scripts/docscan.py --help for Python chunks and notebooks, and for
# wrapping an existing Semgrep job).
scan-docs:
	python3 scripts/docscan.py scan $(REPOS)

# Lint the rule files with Semgrep's own rule lints (yaml/semgrep/ in
# semgrep-rules) and check they are valid config. Lints left out, see DECISIONS.md D20:
#   slow-pattern-single-metavariable  `pattern: $P` + focus-metavariable is how the
#       taint sources pick out every use of a parameter; there is no anchor to use.
#   metadata-likelihood/impact/subcategory  Semgrep-registry publishing fields.
LINT_SKIP    := slow-pattern-single-metavariable metadata-likelihood metadata-impact metadata-subcategory
LINT_DIR      = $(SEMGREP_RULES_DIR)/yaml/semgrep
LINT_CONFIGS  = $(filter-out %.test.yaml $(patsubst %,$(LINT_DIR)/%.yaml,$(LINT_SKIP)), \
                  $(wildcard $(LINT_DIR)/*.yaml $(LINT_DIR)/consistency/*.yaml))
lint-rules: taint
	@test -d $(LINT_DIR) || { echo "no $(LINT_DIR): git clone https://github.com/semgrep/semgrep-rules $(SEMGREP_RULES_DIR)"; exit 2; }
	semgrep --validate --metrics=off --config rules/
	semgrep scan --metrics=off --error $(addprefix --config ,$(LINT_CONFIGS)) rules/

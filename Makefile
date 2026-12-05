# Paths to upstream checkouts, only needed for `make import`.
LINTR_DIR    ?= ../lintr
PKGAUDIT_DIR ?= ../pkgaudit

.PHONY: all build test links import scan

all: build test

# Validate the database (schema, citations, R parse) and write the corpus,
# db/index.csv and docs/CATALOGUE.md.
build:
	python3 scripts/build.py

# Score every rule against the database; fails on unexpected misses/false positives.
test: build
	python3 scripts/evaluate.py

# Check that cited URLs and #anchors resolve (needs network).
links:
	python3 scripts/check_links.py

# Re-import labelled examples from lintr and pkgaudit checkouts.
import:
	python3 scripts/import_sources.py --lintr $(LINTR_DIR) --pkgaudit $(PKGAUDIT_DIR)

# Run the rules over real checkouts: make scan REPOS="path/one path/two"
scan:
	python3 scripts/scan_real.py $(REPOS)

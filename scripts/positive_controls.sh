#!/bin/bash
# Positive controls for the SQL rules: scan the R files a pull request changed,
# as they were before it and after it. A rule that works fires before the fix
# and goes quiet after it. Needs git and semgrep; clones into $WORK.
#
#   scripts/positive_controls.sh [owner/repo:PR ...]   (default: the list below)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${WORK:-${TMPDIR:-/tmp}/r-sast-controls}
SPECS=("$@")
[ ${#SPECS[@]} -eq 0 ] && SPECS=(sgl-projects/rsgl:3 APAF-bioinformatics/HydraR:41 niphr/csdb:4
  JohnGavin/historical:179 PixelgenTechnologies/pixelatorR:224 PixelgenTechnologies/pixelatorR:233
  Vongo/rmaria:2)
mkdir -p "$WORK"
for spec in "${SPECS[@]}"; do
  repo=${spec%:*}; n=${spec#*:}; d="$WORK/$(echo "$repo" | tr / _)"
  [ -d "$d" ] || git clone -q --filter=blob:none "https://github.com/$repo" "$d"
  git -C "$d" fetch -q origin "pull/$n/head:pr$n" 2>/dev/null || true
  head=$(git -C "$d" rev-parse "pr$n"); main=$(git -C "$d" rev-parse origin/HEAD)
  pre=$(git -C "$d" merge-base "$head" "$main")
  if [ "$pre" = "$head" ]; then   # merged with a merge commit: take its first parent
    m=$(git -C "$d" rev-list --merges --ancestry-path "$head..$main" | tail -1)
    pre=$(git -C "$d" rev-parse "$m^1")
  fi
  out="$WORK/out/$(basename "$d")-$n"; rm -rf "$out"
  for f in $(git -C "$d" diff --name-only "$pre" "$head" -- '*.R'); do
    for side in pre post; do
      rev=$([ $side = pre ] && echo "$pre" || echo "$head")
      if git -C "$d" cat-file -e "$rev:$f" 2>/dev/null; then
        mkdir -p "$out/$side/$(dirname "$f")"; git -C "$d" show "$rev:$f" > "$out/$side/$f"
      fi
    done
  done
  echo "$repo#$n  before ${pre:0:7}  after ${head:0:7}"
  for side in pre post; do
    [ -d "$out/$side" ] || continue
    semgrep scan --metrics=off --quiet --timeout 60 --config "$ROOT/rules/r/" --json "$out/$side" |
      python3 -c "
import collections, json, sys
c = collections.Counter(r['check_id'].rsplit('.', 1)[-1] for r in json.load(sys.stdin)['results']
                        if 'sql' in r['check_id'])
print('  $side:', ', '.join(f'{k} {v}' for k, v in sorted(c.items())) or 'no SQL findings')"
  done
done

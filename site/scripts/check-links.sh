#!/bin/sh
# Check every link on every page of a running docs site with lychee (ADR 0015).
# Only links to the site itself are followed, so a flaky outside host cannot
# fail the check; README.md and docs/ are checked offline by `just links`.
#
#   sh site/scripts/check-links.sh http://localhost:3000
set -eu

base=${1:-http://localhost:3000}

# llms.txt lists every page as /md/<slug>.md; the HTML page is /docs/<slug>.
# The landing page at / is not in llms.txt, so it is checked by name below.
pages=$(curl -fsS "$base/llms.txt" |
  sed -n 's#.*](/md/\([^)]*\)\.md).*#\1#p' |
  sed -e 's#^index$##' -e "s#^#$base/docs/#" -e 's#/$##')

if [ -z "$pages" ]; then
  echo "check-links: no pages found in $base/llms.txt" >&2
  exit 1
fi

# shellcheck disable=SC2086 # one argument per page
exec lychee --no-progress --max-concurrency 8 \
  --include "^$base/" --exclude '.*' \
  --base-url "$base" \
  "$base/" "$base/llms.txt" $pages

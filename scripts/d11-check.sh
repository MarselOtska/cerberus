#!/bin/sh
# D11: a change to the model's system prompt needs a new bench run. Fails when
# the range BASE...HEAD changes a file under internal/reason/prompt/ and does
# not change both bench/RESULTS.md and a results file, bench/results/*.json,
# which `cerberus bench` writes: RESULTS.md alone can be edited by hand. CI
# runs it on every pull request; `just d11` runs it locally.
#
#   sh scripts/d11-check.sh BASE [HEAD]
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
	echo "usage: sh scripts/d11-check.sh BASE [HEAD]" >&2
	exit 2
fi

base=$1
head=${2:-HEAD}

# --no-renames lists a moved file under both names, so moving the prompt out
# of internal/reason/prompt/ still counts as a change there.
changed=$(git diff --no-renames --name-only "$base...$head")

if ! printf '%s\n' "$changed" | grep -q '^internal/reason/prompt/'; then
	exit 0
fi

if printf '%s\n' "$changed" | grep -qx 'bench/RESULTS.md' &&
	printf '%s\n' "$changed" | grep -qx 'bench/results/[^/]*\.json'; then
	exit 0
fi

echo "D11: internal/reason/prompt/ changed but bench/RESULTS.md and bench/results/*.json did not both change; run cerberus bench --json bench/results/deterministic.json --md bench/RESULTS.md and commit the result" >&2
exit 1

#!/bin/sh
# Exits 0 when $1 is a tag release.yml builds: vX.Y.Z, or a release
# candidate vX.Y.Z-rc.N (ADR 0016). Anything else, including a Release-As
# footer that asks for another pre-release form, exits 1 before a build.
set -eu

tag="${1-}"

# One line of plain characters only, so grep below sees the whole value.
case "$tag" in
'' | *[!A-Za-z0-9.-]*) exit 1 ;;
esac

n='(0|[1-9][0-9]*)'
printf '%s\n' "$tag" | grep -Eq "^v$n\.$n\.$n(-rc\.$n)?\$"

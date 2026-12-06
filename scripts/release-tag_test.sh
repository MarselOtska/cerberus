#!/bin/sh
# Table test for scripts/release-tag.sh; `just release-tag-test` and CI run it.
set -u

dir="$(dirname "$0")"
fail=0

check() {
	want="$1"
	tag="$2"
	if sh "$dir/release-tag.sh" "$tag"; then got=ok; else got=reject; fi
	if [ "$got" != "$want" ]; then
		printf 'release-tag.sh %s: got %s, want %s\n' "'$tag'" "$got" "$want" >&2
		fail=1
	fi
}

check ok v0.5.0
check ok v1.0.0
check ok v10.20.30
check ok v1.0.0-rc.1
check ok v1.0.0-rc.12
check reject ''
check reject 0.5.0
check reject v0.5
check reject v0.5.0.1
check reject v01.0.0
check reject v1.0.0-rc.01
check reject v1.0.0-rc
check reject v1.0.0-rc.
check reject v1.0.0-beta.1
check reject v1.0.0-RC.1
check reject v1.0.0+build.1
check reject 'v1.0.0 '
check reject 'v1.0.0;id'
check reject 'v1.0.0$(id)'
check reject "$(printf 'v1.0.0\nv2.0.0')"
check reject -v1.0.0

if [ "$fail" -eq 0 ]; then
	echo "release-tag.sh: all cases pass"
fi
exit "$fail"

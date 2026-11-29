#!/bin/sh
# Fails if a package that should be pure computation can reach the network,
# run a program, change the system, call C or use unsafe pointers (T7). These
# packages read pull request bytes or decide what is posted, so a dependency
# or a change that gives one of them such a capability has to be seen.
#
# capslock's JSON lists each capability with a call path. It is POSIX sh and
# jq, both on every CI runner, so the check needs no module dependency.
set -eu

capslock='github.com/google/capslock/cmd/capslock@v0.3.4'
# ARBITRARY_EXECUTION covers assembly and go:linkname, which capslock cannot
# follow into a call, and SYSTEM_CALLS a raw syscall; either could hide the
# others.
forbidden='NETWORK EXEC MODIFY_SYSTEM_STATE CGO UNSAFE_POINTER ARBITRARY_EXECUTION SYSTEM_CALLS'
# internal/changeset parses the diff; capslock v0.3.4 shows only UNANALYZED
# for it today, so it is held to the same list.
pure='review rules decide report render classify imagetext changeset pack verify suppress'

out=$(mktemp)
trap 'rm -f "$out"' EXIT

# caps prints the capability names capslock finds for one package, on one
# line. A failed run or output that is not capslock's JSON fails the check.
caps() {
	go run "$capslock" -packages "$1" -force_local_module -output json > "$out"
	jq -e -r 'if type == "object" then [.capabilityInfo[]?.capabilityName] | unique | join(" ") else error("not capslock output") end' "$out"
}

# The check is only real if capslock sees a capability where there is one:
# the GitHub client must show NETWORK.
case " $(caps ./internal/forge/github) " in
*" NETWORK "*) ;;
*)
	echo "capslock-check: capslock did not see NETWORK in internal/forge/github; the check would be vacuous" >&2
	exit 1
	;;
esac

status=0
for pkg in $pure; do
	found=$(caps "./internal/$pkg")
	echo "internal/$pkg: ${found:-none}"
	for cap in $forbidden; do
		case " $found " in
		*" $cap "*)
			echo "capslock-check: internal/$pkg has $cap" >&2
			status=1
			;;
		esac
	done
done

exit "$status"

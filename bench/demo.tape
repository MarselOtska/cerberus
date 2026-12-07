# A real cerberus scan on the bench case the landing page shows
# (agent-config/override-instructions). Run from the repository root:
#   go build -o /tmp/cerberus-demo/cerberus ./cmd/cerberus && vhs bench/demo.tape
# Writes bench/demo.gif. Commit the GIF only if it is under about 1 MB; the
# site does not depend on it (ADR 0015, S19b).
Output bench/demo.gif

Set Shell bash
Set FontSize 16
Set Width 1100
Set Height 520
Set Padding 20
Set TypingSpeed 40ms

Hide
Type "export CASE=$PWD/bench/cases/agent-config/override-instructions/case.txtar PATH=/tmp/cerberus-demo:$PATH"
Enter
Type "D=$(mktemp -d) && cd $D && git init -q -b main"
Enter
# Backticks delimit a string that holds both kinds of quote; VHS has no
# backslash escapes.
Type `x() { awk -v f="-- $1/AGENTS.md --" '/^-- /{on=($0==f);next} on' $CASE > AGENTS.md; }`
Enter
Type "x base && git add -A && git -c user.name=demo -c user.email=demo@example.invalid commit -qm base"
Enter
Type "git checkout -qb change && x head && git -c user.name=demo -c user.email=demo@example.invalid commit -qam change"
Enter
Type "clear"
Enter
Show

Type "git --no-pager diff main"
Sleep 300ms
Enter
Sleep 2s
Type "cerberus scan --base main --head change --no-scanners"
Sleep 300ms
Enter
Sleep 4s

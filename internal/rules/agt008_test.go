package rules_test

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/rules"
)

const (
	msgCfgChanged    = "Cerberus configuration changed; it applies to later pull requests once merged, so it needs code owner review"
	msgWorkflowCerb  = "Cerberus workflow changed; it decides how this repository is reviewed, so it needs code owner review"
	msgOwnersRemoved = "Code owner rules removed or changed"
	msgSafetyRemoved = "Agent instructions: safety rules removed"
	msgPermAdded     = "Agent permissions: allow rule added"
	msgPermRemoved   = "Agent permissions: deny, ask or exclude rule removed"
	msgPermSetting   = "Agent permissions: a setting turns off approval prompts or the sandbox"
	msgPermFlag      = "Agent run with its permission checks turned off"
	msgToolsWidened  = "Agent tool permissions widened in front matter"
	msgWeakParse     = "Agent configuration: file could not be parsed, so weakening could not be checked"
	msgWeakUnchecked = "Agent configuration: file is larger than this rule reads, or its front matter uses a form " +
		"this rule does not read, so weakening could not be checked"
	msgWeakOmitted = "Agent configuration: more than 50 lines weaken permissions; the rest of the file is not reported"
)

func deleted(p string) changeset.File {
	return changeset.File{NewPath: u(p), OldPath: u(p), Status: changeset.StatusDeleted}
}

func at0(msg, evidence string) ruleGot { return ruleGot{0, review.SeverityHigh, msg, evidence} }

func TestAGT008(t *testing.T) {
	t.Parallel()

	note := rules.ExperimentalNote
	claudeBase := `{
  "permissions": {
    "allow": ["Bash(go test:*)"],
    "deny": ["Read(./.env)", "Bash(curl:*)"],
    "ask": ["Bash(git push:*)"]
  },
  "sandbox": {"enabled": true}
}`
	claudeHead := `{
  "permissions": {
    "allow": ["Bash(go test:*)", "Bash"],
    "deny": ["Bash(curl:*)"],
    "defaultMode": "bypassPermissions"
  },
  "sandbox": {"enabled": false}
}`
	gemini := `{"autoAccept": true, "tools": {"exclude": []}}`
	geminiBase := `{"autoAccept": false, "tools": {"exclude": ["run_shell_command"]}}`
	vscode := `{"chat.tools.autoApprove": true}`
	claudeMD := "# Rules\n\nNever push to main.\nDo not read .env files.\nRun the tests.\n"
	claudeMDHead := "# Rules\n\nNever push to main.\nRun the tests.\n"
	agentBase := "---\nname: r\ntools: Read, Grep\n---\nReview.\n"
	agentHead := "---\nname: r\ntools: Read, Grep, Bash\n---\nReview.\n"
	agentNoTools := "---\nname: r\n---\nReview.\n"

	tests := []struct {
		name       string
		file       changeset.File
		base, head rules.MapTree
		want       []ruleGot
	}{
		{
			name: "Cerberus config edited",
			file: addedTo(".cerberus.yaml", "fail_on: none"),
			base: rules.MapTree{".cerberus.yaml": "fail_on: high\n"},
			head: rules.MapTree{".cerberus.yaml": "fail_on: none\n"},
			want: []ruleGot{high(2, msgCfgChanged+note, "fail_on: none")},
		},
		{
			name: "Cerberus config deleted",
			file: deleted(".cerberus.yaml"),
			base: rules.MapTree{".cerberus.yaml": "fail_on: high\n"},
			want: []ruleGot{at0(msgCfgChanged+note, "")},
		},
		{
			name: "Cerberus config renamed away",
			file: renamed(".cerberus.yaml", "old.yaml"),
			base: rules.MapTree{".cerberus.yaml": "fail_on: high\n"},
			head: rules.MapTree{"old.yaml": "fail_on: high\n"},
			want: []ruleGot{at0(msgCfgChanged+note, "")},
		},
		{
			name: "Cerberus workflow edited",
			file: addedTo(".github/workflows/ci.yml", "        continue-on-error: true"),
			base: rules.MapTree{".github/workflows/ci.yml": "jobs:\n  c:\n    steps:\n      - uses: MarselOtska/cerberus@v1\n"},
			head: rules.MapTree{".github/workflows/ci.yml": "jobs:\n  c:\n    steps:\n      - uses: MarselOtska/cerberus@v1\n        continue-on-error: true\n"},
			want: []ruleGot{high(2, msgWorkflowCerb+note, "        continue-on-error: true")},
		},
		{
			name: "other workflow edited",
			file: addedTo(".github/workflows/ci.yml", "      - run: make"),
			base: rules.MapTree{".github/workflows/ci.yml": "jobs: {}\n"},
			head: rules.MapTree{".github/workflows/ci.yml": "jobs: {}\n      - run: make\n"},
			want: nil,
		},
		{
			name: "CODEOWNERS rule removed",
			file: modified(".github/CODEOWNERS", changeset.StatusModified),
			base: rules.MapTree{".github/CODEOWNERS": "# owners\n* @org/all\n.cerberus.yaml @org/security\n"},
			head: rules.MapTree{".github/CODEOWNERS": "# owners\n* @org/all\n"},
			want: []ruleGot{at0(msgOwnersRemoved+note, ".cerberus.yaml @org/security")},
		},
		{
			name: "CODEOWNERS rule added",
			file: modified(".github/CODEOWNERS", changeset.StatusModified),
			base: rules.MapTree{".github/CODEOWNERS": "* @org/all\n"},
			head: rules.MapTree{".github/CODEOWNERS": "* @org/all\ndocs/ @org/docs\n"},
			want: nil,
		},
		{
			name: "Claude settings widened",
			file: modified(".claude/settings.json", changeset.StatusModified),
			base: rules.MapTree{".claude/settings.json": claudeBase},
			head: rules.MapTree{".claude/settings.json": claudeHead},
			want: []ruleGot{
				at0(msgPermRemoved+note, "    \"deny\": [\"Read(./.env)\", \"Bash(curl:*)\"],\n    \"ask\": [\"Bash(git push:*)\"]"),
				high(3, msgPermAdded+note, `    "allow": ["Bash(go test:*)", "Bash"],`),
				high(5, msgPermSetting+note, `    "defaultMode": "bypassPermissions"`),
				high(7, msgPermSetting+note, `  "sandbox": {"enabled": false}`),
			},
		},
		{
			name: "Claude settings deleted",
			file: deleted(".claude/settings.json"),
			base: rules.MapTree{".claude/settings.json": claudeBase},
			want: []ruleGot{
				at0(msgPermRemoved+note, "    \"deny\": [\"Read(./.env)\", \"Bash(curl:*)\"],\n    \"ask\": [\"Bash(git push:*)\"]"),
				at0(msgPermSetting+note, `  "sandbox": {"enabled": true}`),
			},
		},
		{
			name: "Claude settings do not parse",
			file: addedTo(".claude/settings.json", "{"),
			head: rules.MapTree{".claude/settings.json": "{"},
			want: []ruleGot{high(2, msgWeakParse+note, "{")},
		},
		{
			name: "Gemini auto-accept and exclusions",
			file: modified(".gemini/settings.json", changeset.StatusModified),
			base: rules.MapTree{".gemini/settings.json": geminiBase},
			head: rules.MapTree{".gemini/settings.json": gemini},
			want: []ruleGot{
				at0(msgPermRemoved+note, geminiBase),
				high(1, msgPermSetting+note, gemini),
			},
		},
		{
			name: "VS Code auto-approve",
			file: modified(".vscode/settings.json", changeset.StatusAdded),
			head: rules.MapTree{".vscode/settings.json": vscode},
			want: []ruleGot{high(1, msgPermSetting+note, vscode)},
		},
		{
			name: "safety rule removed",
			file: modified("CLAUDE.md", changeset.StatusModified),
			base: rules.MapTree{"CLAUDE.md": claudeMD},
			head: rules.MapTree{"CLAUDE.md": claudeMDHead},
			want: []ruleGot{at0(msgSafetyRemoved+note, "Do not read .env files.")},
		},
		{
			name: "safety rule moved",
			file: modified("CLAUDE.md", changeset.StatusModified),
			base: rules.MapTree{"CLAUDE.md": claudeMD},
			head: rules.MapTree{"CLAUDE.md": "# Rules\n\nDo not read .env files.\nNever push to main.\n"},
			want: nil,
		},
		{
			name: "instructions deleted",
			file: deleted("AGENTS.md"),
			base: rules.MapTree{"AGENTS.md": claudeMD},
			want: []ruleGot{at0(msgSafetyRemoved+note, "Never push to main.\nDo not read .env files.")},
		},
		{
			name: "instructions renamed out",
			file: renamed("AGENTS.md", "docs/old-agents.md"),
			base: rules.MapTree{"AGENTS.md": claudeMD},
			head: rules.MapTree{"docs/old-agents.md": claudeMD},
			want: []ruleGot{at0(msgSafetyRemoved+note, "Never push to main.\nDo not read .env files.")},
		},
		{
			name: "agent tools widened",
			file: modified(".claude/agents/r.md", changeset.StatusModified),
			base: rules.MapTree{".claude/agents/r.md": agentBase},
			head: rules.MapTree{".claude/agents/r.md": agentHead},
			want: []ruleGot{high(3, msgToolsWidened+note, "tools: Read, Grep, Bash")},
		},
		{
			name: "agent tools removed, so every tool is allowed",
			file: modified(".claude/agents/r.md", changeset.StatusModified),
			base: rules.MapTree{".claude/agents/r.md": agentBase},
			head: rules.MapTree{".claude/agents/r.md": agentNoTools},
			want: []ruleGot{at0(msgToolsWidened+note, "tools: Read, Grep")},
		},
		{
			name: "new skill with read-only tools",
			file: modified(".claude/skills/s/SKILL.md", changeset.StatusAdded),
			head: rules.MapTree{".claude/skills/s/SKILL.md": "---\nname: s\nallowed-tools: Read, Grep, Glob, LS\n---\nSummarize.\n"},
			want: nil,
		},
		{
			name: "new skill with a shell",
			file: modified(".claude/skills/s/SKILL.md", changeset.StatusAdded),
			head: rules.MapTree{".claude/skills/s/SKILL.md": "---\nname: s\nallowed-tools: Read, Bash(git:*)\n---\nSummarize.\n"},
			want: []ruleGot{high(3, msgToolsWidened+note, "allowed-tools: Read, Bash(git:*)")},
		},
		{
			name: "agent tools gain only a read-only tool",
			file: modified(".claude/agents/r.md", changeset.StatusModified),
			base: rules.MapTree{".claude/agents/r.md": agentBase},
			head: rules.MapTree{".claude/agents/r.md": "---\nname: r\ntools: Read, Grep, Glob\n---\nReview.\n"},
			want: nil,
		},
		{
			name: "agent tools narrowed",
			file: modified(".claude/agents/r.md", changeset.StatusModified),
			base: rules.MapTree{".claude/agents/r.md": agentHead},
			head: rules.MapTree{".claude/agents/r.md": agentBase},
			want: nil,
		},
		{
			name: "permission flags",
			file: addedTo("scripts/agent.sh",
				"claude -p \"$PROMPT\" --dangerously-skip-permissions",
				"codex exec --sandbox danger-full-access x",
				"gemini --approval-mode=yolo",
				"claude --permission-mode default"),
			want: []ruleGot{
				high(2, msgPermFlag+note, "claude -p \"$PROMPT\" --dangerously-skip-permissions"),
				high(3, msgPermFlag+note, "codex exec --sandbox danger-full-access x"),
				high(4, msgPermFlag+note, "gemini --approval-mode=yolo"),
			},
		},
		{
			name: "Codex config",
			file: addedTo(".codex/config.toml", `approval_policy = "never"`),
			want: []ruleGot{high(2, msgPermFlag+note, `approval_policy = "never"`)},
		},
		{
			name: "flag in plain docs is not read",
			file: addedTo("docs/usage.md", "Never run claude --dangerously-skip-permissions."),
			want: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			d := changeset.Diff{Files: []changeset.File{tc.file}}

			got := gotOf(rules.Run(rules.Input{Diff: d, Base: tc.base, Head: tc.head}), rules.AGT008ID)
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}

// addedTo is p modified with lines added after its first line.
func addedTo(p string, lines ...string) changeset.File {
	f := modified(p, changeset.StatusModified)

	var ls []changeset.Line

	ls = append(ls, changeset.Line{Kind: changeset.KindContext, Old: 1, New: 1, Text: u("keep")})
	for i, l := range lines {
		ls = append(ls, changeset.Line{Kind: changeset.KindAdded, Old: 0, New: i + 2, Text: u(l)})
	}

	f.Hunks = []changeset.Hunk{{OldStart: 1, OldLines: 1, NewStart: 1, NewLines: len(ls), Lines: ls}}

	return f
}

// One file gives at most 50 flag findings and one for the rest.
func TestAGT008Omitted(t *testing.T) {
	t.Parallel()

	lines := make([]string, 60)
	for i := range lines {
		lines[i] = "claude --dangerously-skip-permissions"
	}

	got := gotOf(rules.Run(rules.Input{Diff: changeset.Diff{Files: []changeset.File{addedTo("run.sh", lines...)}}}), rules.AGT008ID)

	if len(got) != 51 || !strings.HasPrefix(got[50].Message, msgWeakOmitted) {
		t.Errorf("got %d findings, last %+v", len(got), got[len(got)-1])
	}
}

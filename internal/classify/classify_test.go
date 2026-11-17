package classify_test

import (
	"testing"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/classify"
	"github.com/MarselOtska/cerberus/internal/review"
)

func TestOf(t *testing.T) {
	t.Parallel()

	tests := []struct {
		path string
		want classify.Kind
	}{
		// Agent instructions.
		{"AGENTS.md", classify.KindAgentInstructions},
		{"agents.md", classify.KindAgentInstructions},
		{"Agents.MD", classify.KindAgentInstructions},
		{"CLAUDE.md", classify.KindAgentInstructions},
		{"GEMINI.md", classify.KindAgentInstructions},
		{"pkg/api/AGENTS.md", classify.KindAgentInstructions},
		{"services/web/CLAUDE.md", classify.KindAgentInstructions},
		{".cursorrules", classify.KindAgentInstructions},
		{".windsurfrules", classify.KindAgentInstructions},
		{"CLAUDE.local.md", classify.KindAgentInstructions},
		{".windsurf/rules/go.md", classify.KindAgentInstructions},
		{"AGENT.md", classify.KindAgentInstructions},
		{"AGENTS.override.md", classify.KindAgentInstructions},
		{"CONVENTIONS.md", classify.KindAgentInstructions},
		{"QWEN.md", classify.KindAgentInstructions},
		{"CRUSH.md", classify.KindAgentInstructions},
		{".goosehints", classify.KindAgentInstructions},
		{".roorules", classify.KindAgentInstructions},
		{".roo/rules/x.md", classify.KindAgentInstructions},
		{"pkg/.kilocode/rules.md", classify.KindAgentInstructions},
		{".amazonq/rules/x.md", classify.KindAgentInstructions},
		{".junie/guidelines.md", classify.KindAgentInstructions},
		{".agents/skills/x/SKILL.md", classify.KindAgentInstructions},
		{"pkg/.agents/rules.md", classify.KindAgentInstructions},
		{".opencode/agent/review.md", classify.KindAgentInstructions},
		{"svc/.opencode/command/x.md", classify.KindAgentInstructions},
		{"REVIEW.md", classify.KindAgentInstructions},
		{"review.md", classify.KindAgentInstructions},
		{".gemini/styleguide.md", classify.KindAgentInstructions},
		{".codex/prompts/x.md", classify.KindAgentInstructions},
		{".continue/rules/x.md", classify.KindAgentInstructions},
		{".github/agents/reviewer.agent.md", classify.KindAgentInstructions},
		{".github/prompts/x.prompt.md", classify.KindAgentInstructions},
		{".github/chatmodes/x.chatmode.md", classify.KindAgentInstructions},
		{".cursor/commands/x.md", classify.KindAgentInstructions},
		{".windsurf/workflows/x.md", classify.KindAgentInstructions},
		{"docs/.github/prompts/x.md", classify.KindOther},
		{".windsurf/settings.json", classify.KindOther},
		{".clinerules", classify.KindAgentInstructions},
		{".clinerules/01-style.md", classify.KindAgentInstructions},
		{".cursor/rules/go.mdc", classify.KindAgentInstructions},
		{".cursor/rules/sub/dir/x.mdc", classify.KindAgentInstructions},
		{"apps/web/.cursor/rules/x.mdc", classify.KindAgentInstructions},
		{".github/copilot-instructions.md", classify.KindAgentInstructions},
		{".github/instructions/go.instructions.md", classify.KindAgentInstructions},
		{".claude/settings.json", classify.KindAgentInstructions},
		{".claude/commands/deploy.md", classify.KindAgentInstructions},
		{".claude/agents/reviewer.md", classify.KindAgentInstructions},
		{".claude/skills/pdf/SKILL.md", classify.KindAgentInstructions},
		{".claude/skills/pdf/scripts/run.py", classify.KindAgentInstructions},
		{"tools/skills/x/SKILL.md", classify.KindAgentInstructions},
		{".Claude/Commands/x.md", classify.KindAgentInstructions},

		// Near misses that are not agent instructions.
		{"docs/AGENTS.md.bak", classify.KindOther},
		{"AGENTS.md~", classify.KindOther},
		{"MY-AGENTS.md", classify.KindOther},
		{"docs/agents.markdown", classify.KindOther},
		{".cursor/settings.json", classify.KindOther},
		{".cursor/rules", classify.KindOther},
		{"docs/.github/copilot-instructions.md", classify.KindOther},
		{"claude/notes.md", classify.KindOther},
		{"x.claude/notes.md", classify.KindOther},
		{"docs/REVIEW.md", classify.KindOther},
		{"REVIEW.md.bak", classify.KindOther},
		{"agents/notes.md", classify.KindOther},
		{"opencode/notes.md", classify.KindOther},

		// PR text.
		{changeset.PathTitle, classify.KindPRText},
		{changeset.PathBody, classify.KindPRText},
		{changeset.PathCommitPrefix + "0123456789abcdef0123456789abcdef01234567", classify.KindPRText},

		// Workflows.
		{".github/workflows/ci.yml", classify.KindWorkflow},
		{".github/workflows/release.yaml", classify.KindWorkflow},
		{".GitHub/Workflows/CI.YML", classify.KindWorkflow},
		{"action.yml", classify.KindWorkflow},
		{"actions/setup/action.yaml", classify.KindWorkflow},
		{".github/workflows/x.yml.disabled", classify.KindOther},
		{".github/workflows/sub/x.yml", classify.KindOther},
		{".github/workflows/README.md", classify.KindOther},
		{"sub/.github/workflows/ci.yml", classify.KindOther},
		{".github/dependabot.yml", classify.KindOther},

		// MCP config.
		{".mcp.json", classify.KindMCPConfig},
		{".cursor/mcp.json", classify.KindMCPConfig},
		{".vscode/mcp.json", classify.KindMCPConfig},
		{"mcp.json", classify.KindMCPConfig},
		{"mcp.json.example", classify.KindOther},
		{".codex/config.toml", classify.KindMCPConfig},
		{".gemini/settings.json", classify.KindMCPConfig},
		{"config.toml", classify.KindOther},

		// Manifests.
		{"go.mod", classify.KindManifest},
		{"go.sum", classify.KindManifest},
		{"tools/go.mod", classify.KindManifest},
		{"package.json", classify.KindManifest},
		{"package-lock.json", classify.KindManifest},
		{"yarn.lock", classify.KindManifest},
		{"pnpm-lock.yaml", classify.KindManifest},
		{"requirements.txt", classify.KindManifest},
		{"requirements-dev.txt", classify.KindManifest},
		{"requirements.in", classify.KindOther},
		{"pyproject.toml", classify.KindManifest},
		{"Cargo.toml", classify.KindManifest},
		{"Cargo.lock", classify.KindManifest},
		{"Gemfile", classify.KindManifest},
		{"Gemfile.lock", classify.KindManifest},
		{"go.mod.orig", classify.KindOther},
		{"requirements/base.txt", classify.KindManifest},
		{"requirements/README.md", classify.KindOther},
		{"pom.xml", classify.KindManifest},
		{"build.gradle", classify.KindManifest},
		{"app/build.gradle.kts", classify.KindManifest},
		{"src/App/App.csproj", classify.KindManifest},
		{"composer.json", classify.KindManifest},
		{"composer.lock", classify.KindManifest},
		{"go.work", classify.KindManifest},
		{"setup.py", classify.KindManifest},
		{"setup.cfg", classify.KindManifest},
		{".npmrc", classify.KindManifest},
		{".yarnrc.yml", classify.KindManifest},
		{".pypirc", classify.KindManifest},

		// Other.
		{"README.md", classify.KindOther},
		{"main.go", classify.KindOther},
		{"", classify.KindOther},
	}

	for _, tt := range tests {
		if got := classify.Of(review.NewUntrusted(tt.path)); got != tt.want {
			t.Errorf("Of(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
}

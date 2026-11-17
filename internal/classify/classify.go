// Package classify sorts changed paths by the role the file plays: agent
// instructions, workflows, MCP config, dependency manifests, PR text, or other.
// Rules use the kind to decide what they scan.
//
// Matching ignores case throughout. On macOS and Windows checkouts AGENTS.md
// and agents.md are the same file, and an agent working there reads either.
// Folding case can also over-match (GitHub runs only .github/workflows, spelled
// exactly), but a path classified too strictly escapes the rules that apply to
// it, so the gate errs toward more scrutiny.
package classify

import (
	"path"
	"strings"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
)

// Kind is the role of a path.
type Kind string

// Kinds.
const (
	KindOther             Kind = "other"
	KindAgentInstructions Kind = "agent-instructions"
	KindPRText            Kind = "pr-text"
	KindWorkflow          Kind = "workflow"
	KindMCPConfig         Kind = "mcp-config"
	KindManifest          Kind = "manifest"
)

// Of returns the kind of a changed path or changeset pseudo-path. A path that
// fits several kinds gets the first of: PR text, MCP config, workflow, agent
// instructions, manifest.
func Of(p review.Untrusted) Kind {
	raw := p.Raw()
	if changeset.IsPseudo(raw) {
		return KindPRText
	}

	lower := strings.ToLower(raw)
	dir, base := path.Split(lower)
	dirs := strings.Split(strings.TrimSuffix(dir, "/"), "/")

	switch {
	case isMCPConfig(dirs, base):
		return KindMCPConfig
	case isWorkflow(lower, base):
		return KindWorkflow
	case isAgentInstructions(lower, dirs, base):
		return KindAgentInstructions
	case isManifest(dirs, base):
		return KindManifest
	default:
		return KindOther
	}
}

// isMCPConfig covers .mcp.json (Claude Code) and mcp.json in any directory,
// which includes .cursor/mcp.json and .vscode/mcp.json, plus the Codex and
// Gemini CLI config files that declare MCP servers.
func isMCPConfig(dirs []string, base string) bool {
	switch last(dirs) + "/" + base {
	case ".codex/config.toml", ".gemini/settings.json":
		return true
	}

	return base == ".mcp.json" || base == "mcp.json"
}

// last returns the innermost directory, or "" for a file at the root.
func last(dirs []string) string {
	return dirs[len(dirs)-1]
}

// isWorkflow: GitHub runs only files directly in .github/workflows at the
// repository root. A composite action's action.yml can sit in any directory.
func isWorkflow(p, base string) bool {
	if base == "action.yml" || base == "action.yaml" {
		return true
	}

	rest, ok := strings.CutPrefix(p, ".github/workflows/")
	if !ok || strings.Contains(rest, "/") {
		return false
	}

	ext := path.Ext(rest)

	return ext == ".yml" || ext == ".yaml"
}

func isAgentInstructions(p string, dirs []string, base string) bool {
	return isAgentFile(base) || isRootAgentPath(p) || inAgentDir(dirs)
}

// isAgentFile: agents read nested instruction files too, and skills live in
// many places, so these names match at any depth.
func isAgentFile(base string) bool {
	switch base {
	case "agents.md", "agent.md", "agents.override.md", "claude.md", "claude.local.md",
		"gemini.md", "qwen.md", "crush.md", "conventions.md", "skill.md",
		".cursorrules", ".windsurfrules", ".clinerules", ".roorules", ".goosehints":
		return true
	default:
		return false
	}
}

// isRootAgentPath: Copilot reads .github only at the repository root, and a
// code review agent reads REVIEW.md there. REVIEW.md is a common enough name
// in docs folders that matching it at any depth would over-match.
func isRootAgentPath(p string) bool {
	for _, prefix := range []string{".github/instructions/", ".github/agents/", ".github/prompts/", ".github/chatmodes/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}

	return p == ".github/copilot-instructions.md" || p == "review.md"
}

// inAgentDir: directories of agent config, also read from nested project
// roots, so they match at any depth.
func inAgentDir(dirs []string) bool {
	for i, d := range dirs {
		switch d {
		case ".claude", ".clinerules", ".roo", ".kilocode", ".amazonq", ".junie", ".gemini", ".codex", ".continue",
			".agents", ".opencode":
			return true
		}

		if i+1 < len(dirs) {
			switch d + "/" + dirs[i+1] {
			case ".cursor/rules", ".cursor/commands", ".windsurf/rules", ".windsurf/workflows":
				return true
			}
		}
	}

	return false
}

func isManifest(dirs []string, base string) bool {
	switch base {
	case "go.mod", "go.sum", "go.work",
		"package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
		"pnpm-lock.yaml", "bun.lock", "bun.lockb", ".npmrc", ".yarnrc.yml",
		"pyproject.toml", "poetry.lock", "uv.lock", "pipfile", "pipfile.lock",
		"setup.py", "setup.cfg", ".pypirc",
		"cargo.toml", "cargo.lock",
		"pom.xml", "build.gradle", "build.gradle.kts",
		"composer.json", "composer.lock":
		return true
	}

	if strings.HasSuffix(base, ".txt") && (strings.HasPrefix(base, "requirements") || last(dirs) == "requirements") {
		return true
	}

	return strings.HasPrefix(base, "gemfile") || strings.HasSuffix(base, ".csproj")
}

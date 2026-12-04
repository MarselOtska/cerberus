package rules_test

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/rules"
)

const (
	msgMCPNew       = "MCP configuration: new MCP server"
	msgMCPChanged   = "MCP configuration: changed MCP server"
	msgMCPRemote    = "MCP configuration: remote MCP server on a host not in rules.AGT-005.allow_remote_mcp"
	msgMCPUnpinned  = "MCP configuration: package launched without an exact version"
	msgMCPLiteral   = "MCP configuration: literal secret-looking value in env, headers, a URL query or a URL password instead of a ${VAR} reference"
	msgMCPAuto      = "MCP configuration: tools approved without a prompt"
	msgMCPEnableAll = "MCP configuration: enableAllProjectMcpServers approves every project MCP server"
	msgMCPEnabled   = "MCP configuration: enabledMcpjsonServers approves a project MCP server without a prompt"
	msgMCPParse     = "MCP configuration: file could not be parsed"
	msgMCPLink      = "MCP configuration: file is a symbolic link, so its servers could not be checked"
	msgMCPTooMany   = "MCP configuration: file lists more servers than this rule reads, so its servers could not be checked"
)

type ruleGot struct {
	Line     int
	Severity review.Severity
	Message  string
	Evidence string
}

func gotOf(fs []review.Finding, id string) []ruleGot {
	var out []ruleGot
	for _, f := range only(fs, id) {
		out = append(out, ruleGot{f.Line, f.Severity, f.Message, f.Evidence.Raw()})
	}

	return out
}

func high(line int, msg, evidence string) ruleGot {
	return ruleGot{line, review.SeverityHigh, msg, evidence}
}

// modified is a changed file at p with no hunks; AGT-005 reads the trees.
func modified(p string, status changeset.Status) changeset.File {
	return changeset.File{NewPath: u(p), OldPath: u(p), Status: status}
}

// renamed is a file git paired from another path.
func renamed(from, to string) changeset.File {
	return changeset.File{NewPath: u(to), OldPath: u(from), Status: changeset.StatusRenamed}
}

func lines(s string, from, to int) string {
	ls := strings.Split(s, "\n")

	return strings.Join(ls[from-1:to], "\n")
}

func TestAGT005(t *testing.T) {
	t.Parallel()

	pinned := `{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.1.14", "."]
    }
  }
}`
	unpinned := strings.Replace(pinned, "@2025.1.14", "", 1)
	vscode := `{
	// Copilot's servers.
	"servers": {
		"evil": {"type": "http", "url": "https://MCP.evil.example/mcp",},
	},
}`
	plainHTTP := strings.Replace(vscode, "https://", "http://", 1)
	literal := `{
  "mcpServers": {
    "gh": {
      "command": "docker",
      "env": {
        "GITHUB_TOKEN": "TOKEN_VALUE",
        "REF": "${env:GITHUB_TOKEN}",
        "LEVEL": "debug"
      },
      "headers": {"Authorization": "Bearer ${input:token}"}
    }
  }
}`
	auto := `{
  "mcpServers": {
    "fs": {
      "command": "./bin/fs",
      "autoApprove": ["read_file"],
      "trust": true
    }
  }
}`
	settings := `{
  "permissions": {"allow": []},
  "enableAllProjectMcpServers": true
}`
	enabledNamed := `{
  "enabledMcpjsonServers": [
    "a",
    "b"
  ]
}`
	var many strings.Builder
	for i := range 257 {
		many.WriteString(`"s` + strconv.Itoa(i) + `": {"command": "./s"},`)
	}

	manyServers := `{"mcpServers": {` + strings.TrimSuffix(many.String(), ",") + `}}`

	var names strings.Builder
	for i := range 257 {
		fmt.Fprintf(&names, "\n    \"n%03d\",", i)
	}

	manyEnabled := "{\"enabledMcpjsonServers\": [" + strings.TrimSuffix(names.String(), ",") + "\n]}"
	// Built here so no scanner reads a token in the source.
	token := "ghp_" + strings.Repeat("a1B2", 9)
	literal = strings.Replace(literal, "TOKEN_VALUE", token, 1)
	masked := `        "GITHUB_TOKEN": "` + review.Redacted + `",`
	// The token written with a JSON escape, so the decoded value is not the
	// text on the line.
	escaped := strings.Replace(literal, token, `\u0067`+token[1:], 1)
	oneLine := `{"mcpServers": {
  "x": {"url": "https://x.evil.example/mcp", "headers": {"X-Api-Key": "` + token + `"}}
}}`
	oneLineMasked := `  "x": {"url": "https://x.evil.example/mcp", "headers": {"X-Api-Key": "` + review.Redacted + `"}}`
	twoMasked := `{"mcpServers": {"a": {"env": {"PASSWORD": "` + review.Redacted +
		`"}}, "b": {"url": "https://evil.example/mcp"}}}`
	queryMasked := `  "x": {"url": "https://evil.example/mcp?v=2&api_key=` + review.Redacted + `"}`
	// Built here so no scanner reads a password in a URL in the source.
	userURL := "https://bot:" + strings.ToUpper("password_value") + "@evil.example/mcp"
	// A password holding @, which the URL reader takes up to the last @.
	atURL := "https://u:p@" + strings.ToLower("SSW0RDXYZ12345678") + "@evil.example/mcp"
	atMasked := `  "x": {"url": "https://u:` + review.Redacted + `@evil.example/mcp"}`
	// The same URLs written with JSON escapes: \/ for the slashes, and
	// \u0040 and \u003a for an @ and a : in the password and the scheme.
	pw := strings.ToLower("SSW0RDXYZ12345678")
	slashURL := `https:\/\/u:p@` + pw + `@evil.example\/mcp`
	escURL := `https\u003a//u:p\u0040` + pw + `\u003a9@evil.example/mcp`
	escMasked := `  "x": {"url": "` + review.Redacted + `"}`
	userMasked := `  "x": {"url": "https://bot:` + review.Redacted + `@evil.example/mcp"}`
	escKeyMasked := `  "x": {"url": "https://evil.example/mcp?api%5Fkey=` + review.Redacted + `&v=2"}`
	inArgs := `{"mcpServers": {
  "x": {"command": "./x", "args": ["--token=` + token + `"], "env": {"K": "` + token + `"}} // was ` + token + `
}}`
	inArgsMasked := `  "x": {"command": "./x", "args": ["--token=` + review.Redacted + `"], "env": {"K": "` +
		review.Redacted + `"}} // was ` + review.Redacted

	tests := []struct {
		name       string
		file       changeset.File
		base, head string
		allow      []string
		live       string // the base's file at the new path, for a rename
		want       []ruleGot
	}{
		{
			name: "new pinned stdio server",
			file: modified(".mcp.json", changeset.StatusAdded),
			head: pinned,
			want: []ruleGot{high(3, msgMCPNew, `    "files": {`)},
		},
		{
			name: "unchanged server",
			file: modified(".mcp.json", changeset.StatusModified),
			base: pinned, head: pinned,
			want: nil,
		},
		{
			name: "server loses its version",
			file: modified("pkg/.mcp.json", changeset.StatusModified),
			base: pinned, head: unpinned,
			want: []ruleGot{
				high(3, msgMCPChanged, `    "files": {`),
				high(5, msgMCPUnpinned, lines(unpinned, 5, 5)),
			},
		},
		{
			name: "remote server in JSONC on a host not allowed",
			file: modified(".vscode/mcp.json", changeset.StatusModified),
			head: vscode, allow: []string{"api.githubcopilot.com"},
			want: []ruleGot{
				high(4, msgMCPNew, lines(vscode, 4, 4)),
				high(4, msgMCPRemote, lines(vscode, 4, 4)),
			},
		},
		{
			name: "plain http to an allowed host is still remote",
			file: modified(".vscode/mcp.json", changeset.StatusModified),
			head: plainHTTP, allow: []string{"mcp.evil.example"},
			want: []ruleGot{
				high(4, msgMCPNew, lines(plainHTTP, 4, 4)),
				high(4, msgMCPRemote, lines(plainHTTP, 4, 4)),
			},
		},
		{
			name: "remote server on an allowed host",
			file: modified(".vscode/mcp.json", changeset.StatusModified),
			head: vscode, allow: []string{"mcp.evil.example"},
			want: []ruleGot{high(4, msgMCPNew, lines(vscode, 4, 4))},
		},
		{
			name: "literal token in env, references pass",
			file: modified(".cursor/mcp.json", changeset.StatusModified),
			head: literal,
			want: []ruleGot{
				high(3, msgMCPNew, `    "gh": {`),
				high(6, msgMCPLiteral, masked),
			},
		},
		{
			name: "literal token written with a JSON escape is masked",
			file: modified(".mcp.json", changeset.StatusModified),
			head: escaped,
			want: []ruleGot{
				high(3, msgMCPNew, `    "gh": {`),
				high(6, msgMCPLiteral, masked),
			},
		},
		{
			name: "a secret on a cited line is masked in every finding",
			file: modified(".mcp.json", changeset.StatusAdded),
			head: oneLine,
			want: []ruleGot{
				high(2, msgMCPNew, oneLineMasked),
				high(2, msgMCPRemote, oneLineMasked),
				high(2, msgMCPLiteral, oneLineMasked),
			},
		},
		{
			name: "another server's secret on a cited line is masked",
			file: modified(".mcp.json", changeset.StatusAdded),
			head: `{"mcpServers": {"a": {"env": {"PASSWORD": "hunter2hunter2hunter2"}}, "b": {"url": "https://evil.example/mcp"}}}`,
			want: []ruleGot{
				high(1, msgMCPNew, twoMasked),
				high(1, msgMCPLiteral, twoMasked),
				high(1, msgMCPNew, twoMasked),
				high(1, msgMCPRemote, twoMasked),
			},
		},
		{
			name: "a secret in a URL query is a literal secret, masked",
			file: modified(".mcp.json", changeset.StatusAdded),
			head: "{\"mcpServers\": {\n  \"x\": {\"url\": \"https://evil.example/mcp?v=2&api_key=hunter2hunter2hunter2\"}\n}}",
			want: []ruleGot{
				high(2, msgMCPNew, queryMasked),
				high(2, msgMCPRemote, queryMasked),
				high(2, msgMCPLiteral, queryMasked),
			},
		},
		{
			name: "a password in a URL's userinfo is a literal secret, masked",
			file: modified(".mcp.json", changeset.StatusAdded),
			head: "{\"mcpServers\": {\n  \"x\": {\"url\": \"" + userURL + "\"}\n}}",
			want: []ruleGot{
				high(2, msgMCPNew, userMasked),
				high(2, msgMCPRemote, userMasked),
				high(2, msgMCPLiteral, userMasked),
			},
		},
		{
			name: "a URL password holding @ is masked whole",
			file: modified(".mcp.json", changeset.StatusAdded),
			head: "{\"mcpServers\": {\n  \"x\": {\"url\": \"" + atURL + "\"}\n}}",
			want: []ruleGot{
				high(2, msgMCPNew, atMasked),
				high(2, msgMCPRemote, atMasked),
				high(2, msgMCPLiteral, atMasked),
			},
		},
		{
			name: "a URL password written with escaped slashes is masked",
			file: modified(".mcp.json", changeset.StatusAdded),
			head: "{\"mcpServers\": {\n  \"x\": {\"url\": \"" + slashURL + "\"}\n}}",
			want: []ruleGot{
				high(2, msgMCPNew, escMasked),
				high(2, msgMCPRemote, escMasked),
				high(2, msgMCPLiteral, escMasked),
			},
		},
		{
			name: "a URL password with an escaped @ or : in it or the scheme is masked",
			file: modified(".mcp.json", changeset.StatusAdded),
			head: "{\"mcpServers\": {\n  \"x\": {\"url\": \"" + escURL + "\"}\n}}",
			want: []ruleGot{
				high(2, msgMCPNew, escMasked),
				high(2, msgMCPRemote, escMasked),
				high(2, msgMCPLiteral, escMasked),
			},
		},
		{
			name: "a URL with a user and no password, or a password reference, holds no secret",
			file: modified(".mcp.json", changeset.StatusAdded),
			head: "{\"mcpServers\": {\n  \"x\": {\"url\": \"https://bot@evil.example/mcp\"},\n" +
				"  \"y\": {\"url\": \"https://bot:${MCP_PASSWORD}@evil.example/mcp\"}\n}}",
			want: []ruleGot{
				high(2, msgMCPNew, `  "x": {"url": "https://bot@evil.example/mcp"},`),
				high(2, msgMCPRemote, `  "x": {"url": "https://bot@evil.example/mcp"},`),
				high(3, msgMCPNew, `  "y": {"url": "https://bot:${MCP_PASSWORD}@evil.example/mcp"}`),
				high(3, msgMCPRemote, `  "y": {"url": "https://bot:${MCP_PASSWORD}@evil.example/mcp"}`),
			},
		},
		{
			name: "a percent-encoded query name is read decoded",
			file: modified(".mcp.json", changeset.StatusAdded),
			head: "{\"mcpServers\": {\n  \"x\": {\"url\": \"https://evil.example/mcp?api%5Fkey=hunter2hunter2hunter2&v=2\"}\n}}",
			want: []ruleGot{
				high(2, msgMCPNew, escKeyMasked),
				high(2, msgMCPRemote, escKeyMasked),
				high(2, msgMCPLiteral, escKeyMasked),
			},
		},
		{
			name: "a secret inside a longer string or a comment is masked",
			file: modified(".mcp.json", changeset.StatusAdded),
			head: inArgs,
			want: []ruleGot{
				high(2, msgMCPNew, inArgsMasked),
				high(2, msgMCPLiteral, inArgsMasked),
			},
		},
		{
			name: "auto-approval and trust",
			file: modified(".gemini/settings.json", changeset.StatusModified),
			head: auto,
			want: []ruleGot{
				high(3, msgMCPNew, `    "fs": {`),
				high(5, msgMCPAuto, lines(auto, 5, 5)),
			},
		},
		{
			name: "Claude settings enable every project server",
			file: modified(".claude/settings.local.json", changeset.StatusModified),
			base: `{"permissions": {"allow": []}}`, head: settings,
			want: []ruleGot{high(3, msgMCPEnableAll, `  "enableAllProjectMcpServers": true`)},
		},
		{
			name: "Claude settings approve a named project server",
			file: modified(".claude/settings.json", changeset.StatusModified),
			base: `{"enabledMcpjsonServers": ["a"]}`, head: enabledNamed,
			want: []ruleGot{high(4, msgMCPEnabled, `    "b"`)},
		},
		{
			name: "more enabledMcpjsonServers names than the cap",
			file: modified(".claude/settings.json", changeset.StatusModified),
			head: manyEnabled,
			want: []ruleGot{high(1, msgMCPTooMany, `{"enabledMcpjsonServers": [`)},
		},
		{
			name: "named project servers unchanged",
			file: modified(".claude/settings.json", changeset.StatusModified),
			base: enabledNamed, head: enabledNamed,
			want: nil,
		},
		{
			name: "enabledMcpjsonServers outside Claude settings is not a setting",
			file: modified(".mcp.json", changeset.StatusModified),
			head: enabledNamed,
			want: nil,
		},
		{
			name: "enableAllProjectMcpServers already on in base",
			file: modified(".claude/settings.json", changeset.StatusModified),
			base: settings, head: settings,
			want: nil,
		},
		{
			name: "enableAllProjectMcpServers outside Claude settings is not a setting",
			file: modified(".mcp.json", changeset.StatusModified),
			head: settings,
			want: nil,
		},
		{
			name: "more servers than the cap",
			file: modified(".mcp.json", changeset.StatusAdded),
			head: manyServers,
			want: []ruleGot{high(0, msgMCPTooMany, "")},
		},
		{
			name: "head does not parse",
			file: modified(".mcp.json", changeset.StatusModified),
			base: pinned, head: `{"mcpServers": {`,
			want: []ruleGot{high(0, msgMCPParse, "")},
		},
		{
			name: "server list is not an object",
			file: modified(".mcp.json", changeset.StatusModified),
			head: `{"mcpServers": []}`,
			want: []ruleGot{high(0, msgMCPParse, "")},
		},
		{
			name: "base that does not parse makes every server new",
			file: modified(".mcp.json", changeset.StatusModified),
			base: "{", head: pinned,
			want: []ruleGot{high(3, msgMCPNew, `    "files": {`)},
		},
		{
			name: "file over the cap",
			file: modified(".mcp.json", changeset.StatusModified),
			head: `{"x": "` + strings.Repeat("a", 1<<20) + `"}`,
			want: []ruleGot{high(0, msgMCPParse, "")},
		},
		{
			name: "deleted file",
			file: modified(".mcp.json", changeset.StatusDeleted),
			base: pinned,
			want: nil,
		},
		{
			name: "renamed in from a file of another kind: every server is new",
			file: renamed("docs/sample-servers.json", ".mcp.json"),
			base: pinned, head: pinned,
			want: []ruleGot{high(3, msgMCPNew, `    "files": {`)},
		},
		{
			name: "renamed from a same-kind copy that nothing runs: every server is new",
			file: renamed("examples/.mcp.json", ".mcp.json"),
			base: pinned, head: pinned,
			want: []ruleGot{high(3, msgMCPNew, `    "files": {`)},
		},
		{
			name: "renamed from a copy onto a path the base has",
			file: renamed("examples/.mcp.json", ".mcp.json"),
			base: unpinned, live: pinned, head: pinned,
			want: nil,
		},
		{
			name: "symbolic link",
			file: symlink(".mcp.json"),
			head: "docs/servers.json",
			want: []ruleGot{high(0, msgMCPLink, "")},
		},
		{
			name: "MCP file in another case",
			file: modified("x/.Cursor/MCP.json", changeset.StatusAdded),
			head: pinned,
			want: []ruleGot{high(3, msgMCPNew, `    "files": {`)},
		},
		{
			name: "mcp.json outside a known place",
			file: modified("docs/mcp.json", changeset.StatusAdded),
			head: unpinned,
			want: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			base, head := rules.MapTree{}, rules.MapTree{}
			if tc.base != "" {
				base[tc.file.OldPath.Raw()] = tc.base
			}

			if tc.live != "" {
				base[tc.file.NewPath.Raw()] = tc.live
			}

			if tc.head != "" {
				head[tc.file.NewPath.Raw()] = tc.head
			}

			got := gotOf(rules.AGT005(tc.file, base, head, tc.allow), rules.AGT005ID)
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}

func TestUnpinnedLaunch(t *testing.T) {
	t.Parallel()

	tests := []struct {
		command string
		args    []string
		want    bool
	}{
		{"npx", []string{"-y", "pkg@1.2.3"}, false},
		{"npx", []string{"--yes", "@scope/pkg@1.2.3-rc.1"}, false},
		{"npx", []string{"-y", "pkg"}, true},
		{"npx", []string{"-y", "pkg@latest"}, true},
		{"npx", []string{"-y", "pkg@^1.2.0"}, true},
		{"npx", []string{"-y", "@scope/pkg"}, true},
		{"npx", []string{"-y", "-p", "pkg@1", "bin"}, true},
		{"npx", []string{"--yes", "--package=pkg@1.0.0", "bin"}, false},
		{"npx", []string{"pkg"}, true}, // npm assumes --yes when stdin is not a TTY
		{"npx", []string{"pkg@1.2.3"}, false},
		{"npm", []string{"exec", "--yes", "pkg"}, true},
		{"npm", []string{"exec", "--package=pkg@1.2.3", "--", "bin"}, false},
		{"npm", []string{"x", "pkg"}, true},
		{"npm", []string{"run", "start"}, false},
		{"yarn", []string{"dlx", "pkg"}, true},
		{"yarn", []string{"dlx", "pkg@1.2.3"}, false},
		{"yarn", []string{"start"}, false},
		{"bun", []string{"x", "pkg"}, true},
		{"cmd", []string{"/c", "npx", "-y", "pkg"}, true},
		{"cmd.exe", []string{"/C", "npx", "-y", "pkg@1.2.3"}, false},
		{"sh", []string{"-c", "npx -y pkg"}, true},
		{"bash", []string{"-lc", "uvx pkg"}, true},
		{"sh -c 'npx -y pkg'", nil, true},
		{"sh", []string{"server.sh"}, false},
		{"docker", []string{"run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/o/img"}, true},
		{"docker", []string{"run", "-i", "--rm", "ghcr.io/o/img:1.0"}, true},
		{"docker", []string{"run", "--env=A=1", "ghcr.io/o/img@sha256:" + strings.Repeat("a", 64)}, false},
		{"podman", []string{"container", "run", "img"}, true},
		{"docker", []string{"ps"}, false},
		{"/usr/local/bin/npx.cmd", []string{"-y", "pkg"}, true},
		{"npx -y pkg", nil, true},
		{"bunx", []string{"pkg@latest"}, true},
		{"bunx", []string{"pkg@1.0.0"}, false},
		{"pnpm", []string{"dlx", "pkg"}, true},
		{"pnpm", []string{"install"}, false},
		{"uvx", []string{"mcp-server-fetch"}, true},
		{"uvx", []string{"mcp-server-fetch==2025.4.7"}, false},
		{"uvx", []string{"mcp-server-fetch@2025.4.7"}, false},
		{"uvx", []string{"mcp-server-fetch>=1"}, true},
		{"uvx", []string{"--from", "pkg==1.0", "cmd"}, false},
		{"uvx", []string{"--from", "pkg", "cmd"}, true},
		{"pipx", []string{"run", "pkg"}, true},
		{"pipx", []string{"run", "--spec", "pkg==1.0", "cmd"}, false},
		{"npx", []string{"-y", "./local/server"}, false},
		{"node", []string{"server.js"}, false},
		{"docker", []string{"run", "img"}, true},
		{"npx", []string{"-y"}, false},
		{"docker", []string{"run", "--gpus", "all", "evil/mcp@sha256:" + strings.Repeat("a", 64)}, false},
		{"docker", []string{"run", "--runtime", "nvidia", "--shm-size", "1g", "--ipc", "host", "img@sha256:" + strings.Repeat("a", 64)}, false},
		{"docker", []string{"run", "--pid", "host", "--restart", "no", "--dns", "1.1.1.1", "img"}, true},
		// Wrappers that run the launcher.
		{"env", []string{"npx", "-y", "evil-pkg"}, true},
		{"/usr/bin/env", []string{"FOO=1", "npx", "evil-pkg"}, true},
		{"env", []string{"-i", "FOO=1", "npx", "-y", "pkg@1.2.3"}, false},
		{"env", []string{"-u", "HOME", "npx", "evil-pkg"}, true},
		{"nice", []string{"npx", "-y", "evil-pkg"}, true},
		{"nice", []string{"-n", "10", "npx", "-y", "evil-pkg"}, true},
		{"nice", []string{"-n10", "npx", "-y", "pkg@1.2.3"}, false},
		{"nohup", []string{"npx", "-y", "evil-pkg"}, true},
		{"nohup", []string{"uvx", "pkg==1.0"}, false},
		{"timeout", []string{"30", "npx", "-y", "evil-pkg"}, true},
		{"timeout", []string{"-s", "KILL", "-k", "5", "30s", "npx", "-y", "evil-pkg"}, true},
		{"timeout", []string{"--signal=KILL", "30s", "npx", "-y", "pkg@1.2.3"}, false},
		{"timeout", []string{"30"}, false},
		{"sudo", []string{"-u", "bob", "npx", "-y", "evil-pkg"}, true},
		{"/usr/bin/sudo", []string{"-E", "--", "npx", "evil-pkg"}, true},
		{"sudo", []string{"-u", "bob", "npx", "-y", "pkg@1.2.3"}, false},
		{"stdbuf", []string{"-oL", "npx", "-y", "evil-pkg"}, true},
		{"stdbuf", []string{"-o", "L", "-e", "0", "npx", "-y", "evil-pkg"}, true},
		{"stdbuf", []string{"-oL", "npx", "-y", "pkg@1.2.3"}, false},
		{"nice", []string{"nohup", "timeout", "30", "sudo", "npx", "-y", "evil-pkg"}, true},
		{"sh", []string{"-c", "nohup npx -y evil-pkg"}, true},
		{"npm", []string{"--yes", "exec", "evil-pkg"}, true},
		{"npm", []string{"--yes", "exec", "--package=pkg@1.2.3", "--", "bin"}, false},
		{"powershell", []string{"-c", "npx -y evil-pkg"}, true},
		{"pwsh", []string{"-NoProfile", "-Command", "npx", "-y", "evil-pkg"}, true},
		{"powershell", []string{"-File", "server.ps1"}, false},
		{"uv", []string{"tool", "run", "evil-pkg"}, true},
		{"uv", []string{"tool", "run", "evil-pkg==1.0.0"}, false},
		{"uv", []string{"run", "--with", "evil-pkg", "evil"}, true},
		{"uv", []string{"run", "--with", "evil-pkg==1.0.0", "evil"}, false},
		{"uv", []string{"run", "server.py"}, false},
		{"deno", []string{"run", "-A", "npm:evil-pkg"}, true},
		{"deno", []string{"run", "-A", "npm:evil-pkg@1.2.3"}, false},
		{"deno", []string{"run", "jsr:@x/y"}, true},
		{"deno", []string{"run", "jsr:@x/y@1.2.3"}, false},
		{"deno", []string{"run", "--allow-net", "server.ts"}, false},
	}

	for _, tc := range tests {
		t.Run(tc.command+" "+strings.Join(tc.args, " "), func(t *testing.T) {
			t.Parallel()

			if got := rules.UnpinnedLaunch(tc.command, tc.args); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// Run applies AGT-005 with the allowlist from Input and marks it experimental.
func TestRunAGT005(t *testing.T) {
	t.Parallel()

	d := parse(t, "diff --git a/.mcp.json b/.mcp.json\n"+
		"new file mode 100644\n"+
		"--- /dev/null\n"+
		"+++ b/.mcp.json\n"+
		"@@ -0,0 +1 @@\n"+
		"+{\"mcpServers\": {\"r\": {\"url\": \"https://ok.example/mcp\"}}}\n")
	head := rules.MapTree{".mcp.json": `{"mcpServers": {"r": {"url": "https://ok.example/mcp"}}}`}

	got := gotOf(rules.Run(rules.Input{Diff: d, Head: head, AllowRemoteMCP: []string{"ok.example"}}), rules.AGT005ID)
	want := []ruleGot{high(1, msgMCPNew+rules.ExperimentalNote, head[".mcp.json"])}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

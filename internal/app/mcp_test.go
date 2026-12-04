package app

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/MarselOtska/cerberus/internal/review"
)

const remoteMCP = "remote MCP server on a host not in rules.AGT-005.allow_remote_mcp"

// TestScanAllowRemoteMCP checks that the base config's allowlist reaches
// AGT-005, that the change cannot allow its own host (T1), and that Replay
// agrees. The outcome is AGT-002's, a stable rule, so it is not checked here;
// decide's tests pin that AGT-005 never fails (D12).
func TestScanAllowRemoteMCP(t *testing.T) {
	t.Parallel()

	const allow = "version: 1\nrules:\n  AGT-005:\n    allow_remote_mcp: [mcp.example.org]\n"

	mcp := []byte(`{"mcpServers": {"remote": {"type": "http", "url": "https://mcp.example.org/mcp"}}}` + "\n")

	tests := []struct {
		name   string
		setup  func(t *testing.T, dir string)
		remote bool
	}{
		{name: "no config", setup: func(*testing.T, string) {}, remote: true},
		{
			name: "base config allows the host",
			setup: func(t *testing.T, dir string) {
				t.Helper()
				onMain(t, dir, func() { writeTestFile(t, dir, configPath, []byte(allow)) })
			},
			remote: false,
		},
		{
			name: "allowlist added by the change",
			setup: func(t *testing.T, dir string) {
				t.Helper()
				writeTestFile(t, dir, configPath, []byte(allow))
				commitAll(t, dir, "allow in the change")
			},
			remote: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := agentRepo(t)
			tc.setup(t, dir)
			writeTestFile(t, dir, ".mcp.json", mcp)
			commitAll(t, dir, "add a remote MCP server")

			traceDir := filepath.Join(t.TempDir(), "trace")

			var scanOut, replayOut bytes.Buffer

			outcome, err := Scan(t.Context(), ScanOptions{
				Dir: dir, Base: "main", Head: "change", FailOn: review.SeverityHigh, FailOnSet: true,
				Trace: traceDir, Timeout: 0,
			}, &scanOut)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}

			replayed, err := Replay(t.Context(), traceDir, &replayOut)
			if err != nil {
				t.Fatalf("Replay: %v", err)
			}

			if diff := cmp.Diff(run{Outcome: outcome, Stdout: scanOut.String()}, run{Outcome: replayed, Stdout: replayOut.String()}); diff != "" {
				t.Errorf("replay mismatch (-scan +replay):\n%s", diff)
			}

			if got := strings.Contains(scanOut.String(), remoteMCP); got != tc.remote {
				t.Errorf("stdout reports the remote host = %v, want %v", got, tc.remote)
			}
		})
	}
}

// TestDecodeTraceAllowRemoteMCP checks that the allowlist in meta.json is
// required and held to the config's checks, as the trace comes from another
// job (T4).
func TestDecodeTraceAllowRemoteMCP(t *testing.T) {
	t.Parallel()

	oid := strings.Repeat("a", 40)
	many := make([]string, 0, 101)

	for i := range 101 {
		many = append(many, "h"+strings.Repeat("a", i%50)+string(rune('a'+i%26))+".example")
	}

	tests := []struct {
		name  string
		allow *[]string
		want  error
	}{
		{name: "missing", allow: nil, want: ErrTraceMalformed},
		{name: "empty", allow: &[]string{}, want: nil},
		{name: "valid", allow: &[]string{"mcp.example.org"}, want: nil},
		{name: "uppercase", allow: &[]string{"MCP.example.org"}, want: ErrTraceMalformed},
		{name: "wildcard", allow: &[]string{"*.example.org"}, want: ErrTraceMalformed},
		{name: "twice", allow: &[]string{"a.example", "a.example"}, want: ErrTraceMalformed},
		{name: "too many", allow: &many, want: ErrTraceMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, diff, commits, reads := validTrace()
			meta := mustJSON(traceMeta{
				Format: traceFormat, Cerberus: "test", Base: oid, Head: oid, FailOn: "high", Fork: false,
				Suppressions: traceSuppressions(nil), AllowRemoteMCP: tc.allow,
			})

			got, err := decodeTrace(meta, diff, commits, reads)
			if d := cmp.Diff(tc.want, err, cmpopts.EquateErrors()); d != "" {
				t.Fatalf("decodeTrace() error mismatch (-want +got):\n%s", d)
			}

			if err == nil && !cmp.Equal(*tc.allow, got.in.AllowRemoteMCP) {
				t.Errorf("decodeTrace() allowlist = %v, want %v", got.in.AllowRemoteMCP, *tc.allow)
			}
		})
	}
}

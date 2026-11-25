package changeset_test

import (
	"strings"
	"testing"

	"github.com/MarselOtska/cerberus/internal/changeset"
)

func TestValidPseudo(t *testing.T) {
	t.Parallel()

	sha1 := strings.Repeat("a1", 20)
	sha256 := strings.Repeat("0f", 32)

	tests := []struct {
		path string
		want bool
	}{
		{path: changeset.PathTitle, want: true},
		{path: changeset.PathBody, want: true},
		{path: changeset.PathHeadRef, want: true},
		{path: changeset.PathCommitPrefix + sha1, want: true},
		{path: changeset.PathCommitPrefix + sha256, want: true},
		{path: changeset.PathCommitPrefix, want: false},
		{path: changeset.PathCommitPrefix + strings.ToUpper(sha1), want: false},
		{path: changeset.PathCommitPrefix + sha1[:39], want: false},
		{path: changeset.PathCommitPrefix + sha1 + "/x", want: false},
		{path: "pr://labels", want: false},
		{path: "pr://", want: false},
		{path: "title", want: false},
		{path: "", want: false},
	}

	for _, tt := range tests {
		if got := changeset.ValidPseudo(tt.path); got != tt.want {
			t.Errorf("ValidPseudo(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

package app

import (
	"runtime/debug"
	"testing"
)

func TestVersionFrom(t *testing.T) {
	t.Parallel()

	vcs := func(rev, modified string) *debug.BuildInfo {
		return &debug.BuildInfo{
			Main: debug.Module{Version: "(devel)"},
			Settings: []debug.BuildSetting{
				{Key: "vcs", Value: "git"},
				{Key: "vcs.revision", Value: rev},
				{Key: "vcs.modified", Value: modified},
			},
		}
	}

	tests := []struct {
		name     string
		injected string
		info     *debug.BuildInfo
		ok       bool
		want     string
	}{
		{name: "release build", injected: "v0.5.0", info: &debug.BuildInfo{Main: debug.Module{Version: "v0.4.0"}}, ok: true, want: "v0.5.0"},
		{name: "release build without build info", injected: "v0.5.0", want: "v0.5.0"},
		{name: "go install at a tag", info: &debug.BuildInfo{Main: debug.Module{Version: "v0.4.0"}}, ok: true, want: "v0.4.0"},
		{name: "go build stamped from vcs", info: &debug.BuildInfo{Main: debug.Module{Version: "v0.4.1-0.20261206120000-8be1bc3e2a11+dirty"}}, ok: true, want: "v0.4.1-0.20261206120000-8be1bc3e2a11+dirty"},
		{name: "devel with a clean revision", info: vcs("8be1bc3e2a11f00dfeedfacecafebeef00000000", "false"), ok: true, want: "(devel) 8be1bc3e2a11"},
		{name: "devel with a modified tree", info: vcs("8be1bc3e2a11f00dfeedfacecafebeef00000000", "true"), ok: true, want: "(devel) 8be1bc3e2a11-dirty"},
		{name: "devel with a short revision", info: vcs("abc", "false"), ok: true, want: "(devel) abc"},
		{name: "devel without vcs", info: &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, ok: true, want: "(devel)"},
		{name: "empty main version", info: &debug.BuildInfo{}, ok: true, want: "(devel)"},
		{name: "no build info", want: "(devel)"},
		{name: "build info flagged missing", info: &debug.BuildInfo{Main: debug.Module{Version: "v0.4.0"}}, ok: false, want: "(devel)"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := versionFrom(tt.injected, tt.info, tt.ok); got != tt.want {
				t.Errorf("versionFrom() = %q, want %q", got, tt.want)
			}
		})
	}
}

package config

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

const plantedToken = "planted-value-0123456789"

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestGitHubFrom(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		env  map[string]string
		want GitHub
		err  bool
	}{
		{
			name: "defaults",
			env:  map[string]string{"GITHUB_TOKEN": plantedToken, "GITHUB_REPOSITORY": "octo/cerberus"},
			want: GitHub{APIURL: defaultAPIURL, GraphQLURL: defaultGraphQLURL, Repository: "octo/cerberus", token: plantedToken},
		},
		{
			name: "enterprise",
			env: map[string]string{
				"GITHUB_TOKEN": plantedToken, "GITHUB_REPOSITORY": "octo/cerberus",
				"GITHUB_API_URL": "https://ghe.example/api/v3", "GITHUB_GRAPHQL_URL": "https://ghe.example/api/graphql",
			},
			want: GitHub{APIURL: "https://ghe.example/api/v3", GraphQLURL: "https://ghe.example/api/graphql", Repository: "octo/cerberus", token: plantedToken},
		},
		{name: "no token", env: map[string]string{"GITHUB_REPOSITORY": "octo/cerberus"}, err: true},
		{name: "no repository", env: map[string]string{"GITHUB_TOKEN": plantedToken}, err: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := gitHubFrom(envOf(tt.env))
			if tt.err {
				if !errors.Is(err, ErrGitHubEnv) {
					t.Fatalf("err = %v, want ErrGitHubEnv", err)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			if diff := cmp.Diff(tt.want, got, cmp.AllowUnexported(GitHub{})); diff != "" {
				t.Errorf("gitHubFrom (-want +got):\n%s", diff)
			}
		})
	}
}

func TestGitHubRedactsToken(t *testing.T) {
	t.Parallel()

	g, err := gitHubFrom(envOf(map[string]string{"GITHUB_TOKEN": plantedToken, "GITHUB_REPOSITORY": "octo/cerberus"}))
	if err != nil {
		t.Fatal(err)
	}

	if g.Token() != plantedToken {
		t.Fatalf("Token = %q", g.Token())
	}

	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("env", "github", g)
	slog.New(slog.NewTextHandler(&logged, nil)).Info("env", "github", g)

	for name, out := range map[string]string{
		"%v":   fmt.Sprintf("%v", g),
		"%+v":  fmt.Sprintf("%+v", g),
		"%#v":  fmt.Sprintf("%#v", g),
		"&%v":  fmt.Sprintf("%v", &g),
		"slog": logged.String(),
	} {
		if strings.Contains(out, plantedToken) {
			t.Errorf("%s leaks the token: %s", name, out)
		}

		if !strings.Contains(out, "octo/cerberus") {
			t.Errorf("%s lost the repository: %s", name, out)
		}
	}
}

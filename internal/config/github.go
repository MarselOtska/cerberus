package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
)

// The GitHub API roots for github.com, used when the runner sets none.
const (
	defaultAPIURL     = "https://api.github.com"
	defaultGraphQLURL = "https://api.github.com/graphql"
)

// ErrGitHubEnv means the environment lacks what the GitHub client needs.
var ErrGitHubEnv = errors.New("GitHub environment incomplete")

// GitHub is what the Report job's GitHub client reads from the environment
// the Actions runner sets. The token is unexported and redacted from every
// way of printing the value, so a log line or an error that formats it
// cannot leak the write token.
type GitHub struct {
	APIURL     string
	GraphQLURL string
	// Repository is owner/name, from GITHUB_REPOSITORY: the base repository
	// of the workflow run, never the fork.
	Repository string
	token      string
}

// Token is the value of GITHUB_TOKEN. Pass it to the client and nowhere else.
func (g GitHub) Token() string {
	return g.token
}

// String leaves the token out.
func (g GitHub) String() string {
	return "GitHub{APIURL: " + g.APIURL + ", GraphQLURL: " + g.GraphQLURL + ", Repository: " + g.Repository + ", token: [redacted]}"
}

// GoString is String, so %#v redacts the token too.
func (g GitHub) GoString() string {
	return g.String()
}

// LogValue leaves the token out of slog output.
func (g GitHub) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("api_url", g.APIURL),
		slog.String("graphql_url", g.GraphQLURL),
		slog.String("repository", g.Repository),
		slog.String("token", "[redacted]"),
	)
}

// GitHubEnv reads GITHUB_TOKEN, GITHUB_REPOSITORY, GITHUB_API_URL and
// GITHUB_GRAPHQL_URL. The two URLs default to github.com's; the token and the
// repository are required. The GitHub client checks the URLs and the
// repository's form.
func GitHubEnv() (GitHub, error) {
	return gitHubFrom(os.Getenv)
}

func gitHubFrom(getenv func(string) string) (GitHub, error) {
	g := GitHub{
		APIURL:     getenv("GITHUB_API_URL"),
		GraphQLURL: getenv("GITHUB_GRAPHQL_URL"),
		Repository: getenv("GITHUB_REPOSITORY"),
		token:      getenv("GITHUB_TOKEN"),
	}

	if g.APIURL == "" {
		g.APIURL = defaultAPIURL
	}

	if g.GraphQLURL == "" {
		g.GraphQLURL = defaultGraphQLURL
	}

	switch {
	case g.token == "":
		return GitHub{}, fmt.Errorf("%w: GITHUB_TOKEN is not set", ErrGitHubEnv)
	case g.Repository == "":
		return GitHub{}, fmt.Errorf("%w: GITHUB_REPOSITORY is not set", ErrGitHubEnv)
	}

	return g, nil
}

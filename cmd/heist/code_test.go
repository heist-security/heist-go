package main

import (
	"net/http"
	"strings"
	"testing"
)

const codeRepoID = "4f5a6b7c-8d9e-4f0a-9b1c-2d3e4f5a6b7c"

const codeReviewRepoJSON = `{"id":"` + codeRepoID + `","provider":"azure_devops","owner":"acme","project":"Platform",` +
	`"name":"api","defaultBranch":"main","reviewScope":{"exclude":["*.test.ts","src/legacy/"],"include":[]},` +
	`"newField":"added later"}`

const codeReviewRepoTable = "ID                                    REPOSITORY         PROVIDER      DEFAULT BRANCH  INCLUDE  EXCLUDE\n" +
	codeRepoID + "  acme/Platform/api  azure_devops  main            -        *.test.ts src/legacy/\n"

func TestCodeRepositories(t *testing.T) {
	var query string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /code-repositories": func(w http.ResponseWriter, r *http.Request) {
			query = r.URL.RawQuery
			respondJSON(http.StatusOK, `[{"provider":"github","owner":"acme","project":null,"name":"web",`+
				`"displayName":"acme/web","defaultBranch":"main","newField":"added later"}]`)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "code", "repositories", "--provider", "GitHub")
	want := "REPOSITORY  PROVIDER  DEFAULT BRANCH  DISPLAY NAME\n" +
		"acme/web    github    main            acme/web\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	if query != "provider=github" {
		t.Errorf("query = %s", query)
	}
	code, stdout, _ = runCLI(t, "code", "repositories", "--provider", "github", "--json")
	if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("--json: exit %d, stdout:\n%s", code, stdout)
	}
}

func TestCodeRepositoriesNotConnected(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /code-repositories": respondJSON(http.StatusConflict, `{"error":{"code":"CONFLICT","message":"Code provider not connected"}}`),
	})
	code, stdout, stderr := runCLI(t, "code", "repositories", "--provider", "bitbucket")
	if code != 1 || stdout != "" || stderr != "heist code repositories: HTTP 409: CONFLICT: Code provider not connected\n" {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestCodeBranches(t *testing.T) {
	var queries []string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /code-repositories/branches": func(w http.ResponseWriter, r *http.Request) {
			queries = append(queries, r.URL.RawQuery)
			if r.URL.Query().Get("cursor") == "" {
				respondJSON(http.StatusOK, `{"items":["main","release/1.0"],"nextCursor":"c2"}`)(w, r)
				return
			}
			respondJSON(http.StatusOK, `{"items":["feature/x"],"nextCursor":null}`)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "code", "branches", "--provider", "azure-devops", "--search", "e", "acme/Platform/api")
	if code != 0 || stdout != "main\nrelease/1.0\nfeature/x\n" {
		t.Errorf("exit %d, stderr %q, stdout %q", code, stderr, stdout)
	}
	want := "provider=azure_devops&owner=acme&project=Platform&name=api&search=e\n" +
		"provider=azure_devops&owner=acme&project=Platform&name=api&cursor=c2&search=e"
	if got := strings.Join(queries, "\n"); got != want {
		t.Errorf("queries =\n%s\nwant\n%s", got, want)
	}

	queries = nil
	code, stdout, _ = runCLI(t, "code", "branches", "--provider", "github", "--limit", "1", "--json", "acme/web")
	if code != 0 || stdout != "[\n  \"main\"\n]\n" || len(queries) != 1 || strings.Contains(queries[0], "project") {
		t.Errorf("--limit 1 --json: exit %d, queries %q, stdout %q", code, queries, stdout)
	}
}

func TestCodeConnectLink(t *testing.T) {
	var bodies []string
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /code-providers/connect-link": captureBody(&bodies, http.StatusOK, `{"url":"https://app.heist.security/connect/abc"}`),
	})
	code, stdout, stderr := runCLI(t, "code", "connect-link", "--provider", "github")
	if code != 0 || stdout != "https://app.heist.security/connect/abc\n" {
		t.Errorf("exit %d, stderr %q, stdout %q", code, stderr, stdout)
	}
	if want := `{"provider":"github"}`; len(bodies) != 1 || bodies[0] != want {
		t.Errorf("requests = %q, want %s", bodies, want)
	}
}

func TestCodeReview(t *testing.T) {
	var bodies []string
	var listQuery string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /code-review-repositories": func(w http.ResponseWriter, r *http.Request) {
			listQuery = r.URL.RawQuery
			respondJSON(http.StatusOK, "["+codeReviewRepoJSON+"]")(w, r)
		},
		"POST /code-review-repositories":                   captureBody(&bodies, http.StatusOK, "["+codeReviewRepoJSON+"]"),
		"DELETE /code-review-repositories/{id}":            respondJSON(http.StatusOK, codeReviewRepoJSON),
		"POST /code-review-repositories/{id}/review-scope": captureBody(&bodies, http.StatusOK, codeReviewRepoJSON),
	})
	for _, args := range [][]string{
		{"list", "--provider", "azure_devops"},
		{"add", "--provider", "azure_devops", "acme/Platform/api"},
		{"remove", codeRepoID},
		{"set-scope", codeRepoID, "--exclude", "*.test.ts", "--exclude", "src/legacy/"},
	} {
		code, stdout, stderr := runCLI(t, append([]string{"code", "review"}, args...)...)
		if code != 0 || stdout != codeReviewRepoTable {
			t.Errorf("%v: exit %d, stderr %q, stdout =\n%s\nwant\n%s", args, code, stderr, stdout, codeReviewRepoTable)
		}
		code, stdout, _ = runCLI(t, append([]string{"code", "review"}, append(args, "--json")...)...)
		if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
			t.Errorf("%v --json: exit %d, stdout:\n%s", args, code, stdout)
		}
	}
	if listQuery != "provider=azure_devops" {
		t.Errorf("list query = %s", listQuery)
	}

	bodies = nil
	runCLI(t, "code", "review", "add", "--provider", "github", "--default-branch", "develop", "acme/web", "acme/api")
	runCLI(t, "code", "review", "set-scope", codeRepoID, "--include", "*.{ts,tsx}")
	want := `{"repositories":[{"defaultBranch":"develop","name":"web","owner":"acme","provider":"github"},` +
		`{"defaultBranch":"develop","name":"api","owner":"acme","provider":"github"}]}` + "\n" +
		`{"exclude":[],"include":["*.{ts,tsx}"]}`
	if got := strings.Join(bodies, "\n"); got != want {
		t.Errorf("requests =\n%s\nwant\n%s", got, want)
	}
}

func TestCodeUsageErrors(t *testing.T) {
	t.Setenv("HEIST_CLIENT_ID", "")
	for _, tt := range []struct {
		args []string
		msg  string
	}{
		{[]string{"code"}, "expected a command"},
		{[]string{"code", "review"}, "expected a command"},
		{[]string{"code", "repositories"}, "--provider is required"},
		{[]string{"code", "connect-link", "x"}, "unexpected arguments"},
		{[]string{"code", "branches", "--provider", "github"}, "expected one repository"},
		{[]string{"code", "branches", "--provider", "github", "acme"}, `invalid repository "acme"`},
		{[]string{"code", "branches", "--provider", "github", "--limit", "-1", "acme/web"}, "--limit must not be negative"},
		{[]string{"code", "review", "add", "--provider", "github"}, "expected at least one repository"},
		{[]string{"code", "review", "add", "--provider", "github", "acme//web"}, `invalid repository "acme//web"`},
		{[]string{"code", "review", "add", "acme/web"}, "--provider is required"},
		{[]string{"code", "review", "remove", "nope"}, `invalid ID "nope"`},
		{[]string{"code", "review", "set-scope"}, "expected one repository ID"},
	} {
		code, stdout, stderr := runCLI(t, tt.args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tt.msg) || !strings.Contains(stderr, "Usage:\n  heist code") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tt.args, code, stdout, stderr)
		}
	}
}

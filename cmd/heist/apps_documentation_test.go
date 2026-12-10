package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	docID      = "5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d"
	docResJSON = `{"documentation":{"id":"` + docID + `","applicationId":"` + appID + `","documentationType":"url",` +
		`"url":"https://docs.example.com/openapi.json","context":null,"status":"pending","errorMessage":null,` +
		`"createdAt":"2026-11-01T00:00:00Z","updatedAt":"2026-11-01T00:00:00Z"},"workflowId":"wf-1","newField":"added later"}`
	docTable = "ID                                    TYPE  STATUS   URL                                    ERROR\n" +
		docID + "  url   pending  https://docs.example.com/openapi.json  -\n"
)

func TestAppsDocumentationAdd(t *testing.T) {
	var uploaded []string
	upload := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		uploaded = append(uploaded, r.Method+" "+string(b))
	}))
	t.Cleanup(upload.Close)

	var bodies []string
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /applications/documentation-upload": respondJSON(http.StatusOK,
			`{"fileId":"file-1","uploadUrl":"`+upload.URL+`/put","expiresAt":"x","requiredHeaders":[]}`),
		"POST /applications/{id}/documentation": func(w http.ResponseWriter, r *http.Request) {
			if r.PathValue("id") != appID {
				t.Errorf("application = %s", r.PathValue("id"))
			}
			captureBody(&bodies, http.StatusCreated, docResJSON)(w, r)
		},
	})

	code, stdout, stderr := runCLI(t, "apps", "documentation", "add", appID,
		"--url", "https://docs.example.com/openapi.json", "--context", "Public API", "--parent", app2ID)
	if code != 0 || stdout != docTable {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, docTable)
	}

	file := filepath.Join(t.TempDir(), "api.yaml")
	if err := os.WriteFile(file, []byte("openapi: "), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runCLI(t, "apps", "documentation", "add", "--json", appID, "--file", file)
	if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("--file --json: exit %d, stderr %q, stdout %q", code, stderr, stdout)
	}
	if want := "PUT openapi: "; len(uploaded) != 1 || uploaded[0] != want {
		t.Errorf("uploads = %q, want %q", uploaded, want)
	}

	want := `{"context":"Public API","documentationType":"url","parentApplicationId":"` + app2ID +
		`","url":"https://docs.example.com/openapi.json"}` + "\n" + `{"documentationType":"file","fileId":"file-1"}`
	if got := strings.Join(bodies, "\n"); got != want {
		t.Errorf("requests =\n%s\nwant\n%s", got, want)
	}
}

func TestAppsDocumentationAddShowsConflict(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /applications/{id}/documentation": respondJSON(http.StatusConflict,
			`{"error":{"code":"CONFLICT","message":"Configure credentials first"}}`),
	})
	code, stdout, stderr := runCLI(t, "apps", "documentation", "add", appID, "--url", "https://docs.example.com")
	if code != 1 || stdout != "" || stderr != "heist apps documentation add: HTTP 409: CONFLICT: Configure credentials first\n" {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestAppsDocumentationRetryAndDelete(t *testing.T) {
	var paths []string
	record := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			paths = append(paths, r.Method+" "+r.PathValue("id")+" "+r.PathValue("doc"))
			respondJSON(status, body)(w, r)
		}
	}
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /applications/{id}/documentation/{doc}/retry": record(http.StatusOK, docResJSON),
		"DELETE /applications/{id}/documentation/{doc}":     record(http.StatusOK, appJSON(appID, "https://app.example.com", true)),
	})

	code, stdout, stderr := runCLI(t, "apps", "documentation", "retry", appID, docID)
	if code != 0 || stdout != docTable {
		t.Errorf("retry: exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, docTable)
	}
	code, stdout, stderr = runCLI(t, "apps", "documentation", "delete", appID, docID)
	if code != 0 || !strings.HasPrefix(stdout, "URL:               https://app.example.com\n") {
		t.Errorf("delete: exit %d, stderr %q, stdout =\n%s", code, stderr, stdout)
	}
	code, stdout, _ = runCLI(t, "apps", "documentation", "delete", "--json", appID, docID)
	if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("delete --json: exit %d, stdout %q", code, stdout)
	}
	want := []string{"POST " + appID + " " + docID, "DELETE " + appID + " " + docID, "DELETE " + appID + " " + docID}
	if strings.Join(paths, "\n") != strings.Join(want, "\n") {
		t.Errorf("requests = %q, want %q", paths, want)
	}
}

func TestAppsRepositoryAttachAndDetach(t *testing.T) {
	linked := strings.Replace(appJSON(appID, "https://app.example.com", true), `"gitRepository":null,"gitSubPath":null`,
		`"gitRepository":{"id":"r","provider":"azure_devops","owner":"acme","project":"web","name":"shop",`+
			`"defaultBranch":"main","createdAt":"x","updatedAt":"x","lastAnalyzedAt":null},"gitSubPath":"services/api"`, 1)
	var bodies []string
	detached := false
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /applications/{id}/git-repository": captureBody(&bodies, http.StatusOK, linked),
		"DELETE /applications/{id}/git-repository": func(w http.ResponseWriter, r *http.Request) {
			detached = r.PathValue("id") == appID
			respondJSON(http.StatusOK, appJSON(appID, "https://app.example.com", true))(w, r)
		},
	})

	code, stdout, stderr := runCLI(t, "apps", "repository", "attach", appID, "--provider", "azure_devops",
		"--owner", "acme", "--project", "web", "--name", "shop", "--branch", "main", "--sub-path", "services/api")
	if code != 0 || !strings.Contains(stdout, "Repository:        acme/shop (azure_devops)\nRepository path:   services/api\n") {
		t.Errorf("attach: exit %d, stderr %q, stdout =\n%s", code, stderr, stdout)
	}
	want := `{"defaultBranch":"main","name":"shop","owner":"acme","project":"web","provider":"azure_devops","subPath":"services/api"}`
	if len(bodies) != 1 || bodies[0] != want {
		t.Errorf("request = %q\nwant      %s", bodies, want)
	}

	code, stdout, stderr = runCLI(t, "apps", "repository", "detach", appID)
	if code != 0 || !detached || strings.Contains(stdout, "Repository") || !strings.HasPrefix(stdout, "URL:") {
		t.Errorf("detach: exit %d, stderr %q, stdout =\n%s", code, stderr, stdout)
	}
}

func TestAppsDocumentationAndRepositoryUsageErrors(t *testing.T) {
	t.Setenv("HEIST_CLIENT_ID", "")
	for _, tt := range []struct {
		args []string
		msg  string
	}{
		{[]string{"apps", "documentation"}, ""},
		{[]string{"apps", "documentation", "add"}, "expected one application ID"},
		{[]string{"apps", "documentation", "add", "x", "--url", "u"}, `invalid ID "x"`},
		{[]string{"apps", "documentation", "add", appID}, "--url or --file is required"},
		{[]string{"apps", "documentation", "add", appID, "--url", "u", "--file", "f"}, "can't be used together"},
		{[]string{"apps", "documentation", "add", appID, "--url", "u", "--parent", "x"}, `--parent: invalid ID "x"`},
		{[]string{"apps", "documentation", "retry", appID}, "expected an application ID and a documentation ID"},
		{[]string{"apps", "documentation", "delete", appID, "x"}, `invalid ID "x"`},
		{[]string{"apps", "repository"}, ""},
		{[]string{"apps", "repository", "attach", appID, "--owner", "o", "--name", "n"}, "--provider is required"},
		{[]string{"apps", "repository", "attach", appID, "--provider", "github", "--name", "n"}, "--owner is required"},
		{[]string{"apps", "repository", "attach", appID, "--provider", "github", "--owner", "o"}, "--name is required"},
		{[]string{"apps", "repository", "detach"}, "expected one application ID"},
	} {
		code, stdout, stderr := runCLI(t, tt.args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tt.msg) || !strings.Contains(stderr, "Usage:\n  heist apps") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tt.args, code, stdout, stderr)
		}
	}
}

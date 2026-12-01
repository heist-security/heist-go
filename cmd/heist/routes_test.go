package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

const (
	routeID   = "8d9e0f1a-2b3c-4d4e-9f6a-7b8c9d0e1f2a"
	route2ID  = "9e0f1a2b-3c4d-4e5f-8a7b-8c9d0e1f2a3b"
	routeJSON = `{"id":"` + routeID + `","url":"https://api.example.com/users/{id}","routeType":"rest_endpoint",` +
		`"tags":["users"],"createdAt":"2026-11-01T00:00:00Z","application":{"id":"` + appID + `","inScope":true,` +
		`"url":"https://api.example.com"},"httpMethods":["GET","DELETE"],"graphqlOperationName":null,` +
		`"graphqlOperationType":null,"mcpToolName":null,"exampleNetworkEventId":null,"findingsCount":2,` +
		`"maxFindingSeverity":"CRITICAL","maxFindingSeverityCount":1,"lastCheckedAt":"2026-11-02T00:00:00Z",` +
		`"accessLevel":"protected","reachable":true,"routeAccess":[],"supported":true,"newField":"added later"}`
)

func TestRoutesList(t *testing.T) {
	var query string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /routes": func(w http.ResponseWriter, r *http.Request) {
			query = r.URL.RawQuery
			respondJSON(http.StatusOK, `{"items":[`+routeJSON+`],"total":1,"page":1,"size":25}`)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "routes", "list", "--type", "REST_ENDPOINT,webpage", "--severity", "critical",
		"--severity", "none", "--application", appID, "--archived", "--out-of-scope", "--search", "users")
	want := "ID                                    TYPE           METHODS     URL                                 ACCESS     FINDINGS  MAX SEVERITY\n" +
		routeID + "  rest_endpoint  GET,DELETE  https://api.example.com/users/{id}  protected  2         CRITICAL\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	wantQuery := "page=1&routeTypes=rest_endpoint&routeTypes=webpage&inScope=false&applicationId=" + appID +
		"&search=users&archived=true&severityFilter=CRITICAL&severityFilter=NONE"
	if query != wantQuery {
		t.Errorf("query = %s\nwant    %s", query, wantQuery)
	}

	code, stdout, _ = runCLI(t, "routes", "list", "--json")
	var got []map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); code != 0 || err != nil || len(got) != 1 || got[0]["newField"] != "added later" {
		t.Errorf("--json: exit %d, stdout:\n%s", code, stdout)
	}
}

func TestRoutesGet(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /routes/{id}": respondJSON(http.StatusOK, routeJSON),
	})
	code, stdout, stderr := runCLI(t, "routes", "get", routeID)
	want := "URL:              https://api.example.com/users/{id}\n" +
		"ID:               " + routeID + "\n" +
		"Type:             rest_endpoint\n" +
		"Methods:          GET, DELETE\n" +
		"Application:      " + appID + "\n" +
		"Application URL:  https://api.example.com\n" +
		"In scope:         yes\n" +
		"Access:           protected\n" +
		"Reachable:        yes\n" +
		"Supported:        yes\n" +
		"Tags:             users\n" +
		"Findings:         2\n" +
		"Max severity:     CRITICAL (1)\n" +
		"Created:          2026-11-01T00:00:00Z\n" +
		"Last checked:     2026-11-02T00:00:00Z\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
}

func TestRoutesArchiveAndDelete(t *testing.T) {
	var bodies []string
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /routes/archive":         captureBody(&bodies, http.StatusOK, `{"ok":true,"archivedCount":2}`),
		"POST /routes/delete-archived": captureBody(&bodies, http.StatusOK, `{"ok":true,"deletedCount":1}`),
	})
	code, stdout, stderr := runCLI(t, "routes", "archive", routeID, route2ID)
	if code != 0 || stdout != "Archived 2 route(s).\n" {
		t.Errorf("archive: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI(t, "routes", "delete-archived", routeID, route2ID)
	if code != 0 || stdout != "Deleted 1 route(s).\n" {
		t.Errorf("delete-archived: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, stdout, _ = runCLI(t, "routes", "delete-archived", "--json", routeID)
	if code != 0 || !strings.Contains(stdout, `"deletedCount": 1`) {
		t.Errorf("--json: exit %d, stdout %q", code, stdout)
	}
	ids := `{"routeIds":["` + routeID + `","` + route2ID + `"]}`
	want := ids + "\n" + ids + "\n" + `{"routeIds":["` + routeID + `"]}`
	if got := strings.Join(bodies, "\n"); got != want {
		t.Errorf("requests =\n%s\nwant\n%s", got, want)
	}
}

func TestRoutesArchiveShowsPermissionError(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /routes/archive": respondJSON(http.StatusForbidden, `{"error":{"code":"FORBIDDEN","message":"Admin role required"}}`),
	})
	code, stdout, stderr := runCLI(t, "routes", "archive", routeID)
	if code != 1 || stdout != "" || stderr != "heist routes archive: HTTP 403: FORBIDDEN: Admin role required\n" {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestRoutesUsageErrors(t *testing.T) {
	t.Setenv("HEIST_CLIENT_ID", "")
	for _, tt := range []struct {
		args []string
		msg  string
	}{
		{[]string{"routes"}, ""},
		{[]string{"routes", "nope"}, `heist routes: unknown command "nope"`},
		{[]string{"routes", "list", "x"}, "unexpected arguments"},
		{[]string{"routes", "list", "--application", "x"}, `--application: invalid ID "x"`},
		{[]string{"routes", "get"}, "expected one route ID"},
		{[]string{"routes", "archive"}, "heist routes archive: expected at least one route ID"},
		{[]string{"routes", "delete-archived", "x"}, `invalid ID "x"`},
	} {
		code, stdout, stderr := runCLI(t, tt.args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tt.msg) || !strings.Contains(stderr, "Usage:\n  heist routes") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tt.args, code, stdout, stderr)
		}
	}
}

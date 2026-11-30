package main

import (
	"net/http"
	"strings"
	"testing"
)

const (
	ruleID   = "7c8d9e0f-1a2b-4c3d-8e5f-6a7b8c9d0e1f"
	ruleJSON = `{"id":"` + ruleID + `","pattern":"example.com/admin/**","action":"BLOCK",` +
		`"createdAt":"2026-11-01T00:00:00Z","updatedAt":"2026-11-01T00:00:00Z","newField":"added later"}`
	ruleTable = "ID                                    ACTION  PATTERN               CREATED\n" +
		ruleID + "  BLOCK   example.com/admin/**  2026-11-01T00:00:00Z\n"
)

func TestScopeRules(t *testing.T) {
	var bodies []string
	deleted := ""
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /scope/rules":      respondJSON(http.StatusOK, "["+ruleJSON+"]"),
		"GET /scope/rules/{id}": respondJSON(http.StatusOK, ruleJSON),
		"POST /scope/rules":     captureBody(&bodies, http.StatusCreated, ruleJSON),
		"DELETE /scope/rules/{id}": func(w http.ResponseWriter, r *http.Request) {
			deleted = r.PathValue("id")
			respondJSON(http.StatusOK, `{"ok":true}`)(w, r)
		},
	})
	for _, args := range [][]string{
		{"list"},
		{"get", ruleID},
		{"create", "--block", "example.com/admin/**"},
	} {
		code, stdout, stderr := runCLI(t, append([]string{"scope", "rules"}, args...)...)
		if code != 0 || stdout != ruleTable {
			t.Errorf("%v: exit %d, stderr %q, stdout =\n%s\nwant\n%s", args, code, stderr, stdout, ruleTable)
		}
		code, stdout, _ = runCLI(t, append([]string{"scope", "rules"}, append(args, "--json")...)...)
		if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
			t.Errorf("%v --json: exit %d, stdout:\n%s", args, code, stdout)
		}
	}
	runCLI(t, "scope", "rules", "create", "--allow", "*.example.com/**")
	want := `{"action":"BLOCK","pattern":"example.com/admin/**"}` + "\n" +
		`{"action":"BLOCK","pattern":"example.com/admin/**"}` + "\n" +
		`{"action":"ALLOW","pattern":"*.example.com/**"}`
	if got := strings.Join(bodies, "\n"); got != want {
		t.Errorf("requests =\n%s\nwant\n%s", got, want)
	}

	code, stdout, stderr := runCLI(t, "scope", "rules", "delete", ruleID)
	if code != 0 || stdout != "" || deleted != ruleID {
		t.Errorf("delete: exit %d, stdout %q, stderr %q, deleted %q", code, stdout, stderr, deleted)
	}
}

func TestScopeUsageErrors(t *testing.T) {
	t.Setenv("HEIST_CLIENT_ID", "")
	for _, tt := range []struct {
		args []string
		msg  string
	}{
		{[]string{"scope"}, ""},
		{[]string{"scope", "rules"}, ""},
		{[]string{"scope", "rules", "nope"}, `heist scope rules: unknown command "nope"`},
		{[]string{"scope", "rules", "get"}, "heist scope rules get: expected one rule ID"},
		{[]string{"scope", "rules", "create", "p"}, "expected one of --allow or --block"},
		{[]string{"scope", "rules", "create", "--allow", "--block", "p"}, "expected one of --allow or --block"},
		{[]string{"scope", "rules", "create", "--allow"}, "expected one pattern"},
		{[]string{"scope", "rules", "delete", "x"}, `invalid ID "x"`},
	} {
		code, stdout, stderr := runCLI(t, tt.args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tt.msg) || !strings.Contains(stderr, "Usage:\n  heist scope") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tt.args, code, stdout, stderr)
		}
	}
}

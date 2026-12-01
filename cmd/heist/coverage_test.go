package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestCoverageList(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /testing-coverage": respondJSON(http.StatusOK, `[`+
			`{"id":"c-1","mode":"GRAYBOX","targetName":"https://app.example.com","updatedAt":"2026-11-02T00:00:00Z",`+
			`"budgetLimited":true,"completedCount":40,"remainingCount":12,"unresolvedCount":3,"newField":"added later"},`+
			`{"id":"c-2","mode":"WHITEBOX","targetName":"acme/api","updatedAt":"2026-11-01T00:00:00Z",`+
			`"budgetLimited":false,"completedCount":120,"remainingCount":0,"unresolvedCount":0}]`),
	})
	code, stdout, stderr := runCLI(t, "coverage", "list")
	want := "MODE      TARGET                   COMPLETED  REMAINING  UNRESOLVED  BUDGET LIMITED  UPDATED\n" +
		"GRAYBOX   https://app.example.com  40         12         3           yes             2026-11-02T00:00:00Z\n" +
		"WHITEBOX  acme/api                 120        0          0           no              2026-11-01T00:00:00Z\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}

	code, stdout, _ = runCLI(t, "coverage", "list", "--json")
	if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("--json: exit %d, stdout:\n%s", code, stdout)
	}
}

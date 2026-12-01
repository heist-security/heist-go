package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func processJSON(id, status, target string) string {
	fields := map[string]string{"applicationId": "null", "routeId": "null", "findingId": "null", "repository": "null"}
	switch target {
	case "application":
		fields["applicationId"] = `"` + appID + `"`
	case "route":
		fields["applicationId"] = `"` + appID + `"`
		fields["routeId"] = `"route-1"`
	case "repository":
		fields["repository"] = `{"id":"repo-1","owner":"acme","project":null,"name":"api"}`
	}
	ended := `"2026-11-01T01:00:00Z"`
	if status == "IN_PROGRESS" {
		ended = "null"
	}
	return `{"workflowProcessId":"` + id + `","runId":"run-1","status":"` + status + `","tag":"application",` +
		`"startedBy":null,"startedAt":"2026-11-01T00:00:00Z","endedAt":` + ended + `,` +
		`"routeId":` + fields["routeId"] + `,"applicationId":` + fields["applicationId"] + `,` +
		`"findingId":` + fields["findingId"] + `,"repository":` + fields["repository"] + `,"newField":"added later"}`
}

func TestProcessesList(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /processes": respondJSON(http.StatusOK, `[`+processJSON("wf-1", "IN_PROGRESS", "application")+`,`+
			processJSON("wf-2", "IN_PROGRESS", "route")+`]`),
	})
	code, stdout, stderr := runCLI(t, "processes", "list")
	want := "WORKFLOW  STATUS       TAG          TARGET                                            STARTED               ENDED\n" +
		"wf-1      IN_PROGRESS  application  application " + appID + "  2026-11-01T00:00:00Z  -\n" +
		"wf-2      IN_PROGRESS  application  route route-1                                     2026-11-01T00:00:00Z  -\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}

	code, stdout, _ = runCLI(t, "processes", "list", "--json")
	if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("--json: exit %d, stdout:\n%s", code, stdout)
	}
}

func TestProcessesPast(t *testing.T) {
	var queries []string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /processes/past": func(w http.ResponseWriter, r *http.Request) {
			queries = append(queries, r.URL.RawQuery)
			if r.URL.Query().Get("cursor") == "" {
				respondJSON(http.StatusOK, `{"items":[`+processJSON("wf-1", "FINISHED", "repository")+`],"nextCursor":"c2"}`)(w, r)
				return
			}
			respondJSON(http.StatusOK, `{"items":[`+processJSON("wf-2", "FAILED", "application")+`],"nextCursor":null}`)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "processes", "past")
	want := "WORKFLOW  STATUS    TAG          TARGET                                            STARTED               ENDED\n" +
		"wf-1      FINISHED  application  repository acme/api                               2026-11-01T00:00:00Z  2026-11-01T01:00:00Z\n" +
		"wf-2      FAILED    application  application " + appID + "  2026-11-01T00:00:00Z  2026-11-01T01:00:00Z\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	if strings.Join(queries, " ") != " cursor=c2" {
		t.Errorf("queries = %q", queries)
	}

	queries = nil
	code, stdout, _ = runCLI(t, "processes", "past", "--json", "--limit", "1")
	var got []map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); code != 0 || err != nil || len(got) != 1 || got[0]["newField"] != "added later" {
		t.Errorf("--json --limit 1: exit %d, stdout:\n%s", code, stdout)
	}
	if strings.Join(queries, " ") != "limit=1" {
		t.Errorf("--limit 1 queries = %q", queries)
	}
}

func TestProcessesRunStatus(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /workspace-run": respondJSON(http.StatusOK, `{"active":true,"newField":"added later"}`),
	})
	code, stdout, stderr := runCLI(t, "processes", "run-status")
	if code != 0 || stdout != "Active: yes\n" {
		t.Errorf("exit %d, stderr %q, stdout %q", code, stderr, stdout)
	}
	code, stdout, _ = runCLI(t, "processes", "run-status", "--json")
	if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("--json: exit %d, stdout:\n%s", code, stdout)
	}
}

func TestProcessesUsageErrors(t *testing.T) {
	t.Setenv("HEIST_CLIENT_ID", "")
	for _, tt := range []struct {
		args []string
		msg  string
	}{
		{[]string{"processes"}, ""},
		{[]string{"processes", "nope"}, `heist processes: unknown command "nope"`},
		{[]string{"processes", "list", "x"}, "heist processes list: unexpected arguments"},
		{[]string{"processes", "past", "--limit", "-1"}, "--limit must not be negative"},
		{[]string{"processes", "run-status", "x"}, "heist processes run-status: unexpected arguments"},
	} {
		code, stdout, stderr := runCLI(t, tt.args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tt.msg) || !strings.Contains(stderr, "Usage:\n  heist processes") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", tt.args, code, stdout, stderr)
		}
	}
}

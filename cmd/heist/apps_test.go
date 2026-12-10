package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func appJSON(id, url string, inScope bool) string {
	return `{"id":"` + id + `","url":"` + url + `","inScope":` + strconv.FormatBool(inScope) + `,"mainTarget":true,` +
		`"requiresReview":false,"missingAuth":false,"createdAt":"2026-11-01T00:00:00Z","environment":null,` +
		`"urlsCount":12,"networkEventsCount":40,"findingsCount":3,"maxFindingSeverity":"HIGH","maxFindingSeverityCount":1,` +
		`"lastCheckedAt":null,"parentApplicationIds":[],"subAppsCount":2,"gitRepository":null,"gitSubPath":null,` +
		`"domain":"example.com","newField":"added later"}`
}

func TestAppsList(t *testing.T) {
	apps := []string{
		appJSON(appID, "https://app.example.com", true),
		appJSON(app2ID, "https://api.example.com", true),
	}
	var queries []string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /applications": func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			queries = append(queries, r.URL.RawQuery)
			page, _ := strconv.Atoi(q.Get("page"))
			respondJSON(http.StatusOK, `{"items":[`+apps[page-1]+`],"total":2,"page":`+q.Get("page")+`,"size":1}`)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "apps", "list", "--in-scope", "--root-only", "--search", "example")
	want := "ID                                    URL                      IN SCOPE  FINDINGS  MAX SEVERITY\n" +
		appID + "  https://app.example.com  yes       3         HIGH\n" +
		app2ID + "  https://api.example.com  yes       3         HIGH\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	if want := "page=1&inScope=true&rootOnly=true&search=example"; queries[0] != want {
		t.Errorf("query = %s, want %s", queries[0], want)
	}

	queries = nil
	code, stdout, _ = runCLI(t, "apps", "list", "--json", "--limit", "1")
	var got []map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); code != 0 || err != nil || len(got) != 1 || got[0]["newField"] != "added later" {
		t.Errorf("--json --limit 1: exit %d, stdout:\n%s", code, stdout)
	}
	if len(queries) != 1 || queries[0] != "page=1&size=1" {
		t.Errorf("--limit 1 requests = %q", queries)
	}
}

func TestAppsGet(t *testing.T) {
	detail := strings.TrimSuffix(appJSON(appID, "https://app.example.com", true), "}") +
		`,"informationEntries":[],"documentation":[{"id":"doc-1","applicationId":"` + appID + `",` +
		`"documentationType":"url","url":"https://docs.example.com/openapi.json","context":null,"status":"failed",` +
		`"errorMessage":"Not  found","createdAt":"2026-11-01T00:00:00Z","updatedAt":"2026-11-01T00:00:00Z"}]}`
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /applications/{id}": respondJSON(http.StatusOK, detail),
	})
	code, stdout, stderr := runCLI(t, "apps", "get", appID)
	want := "URL:               https://app.example.com\n" +
		"ID:                " + appID + "\n" +
		"Domain:            example.com\n" +
		"In scope:          yes\n" +
		"Main target:       yes\n" +
		"Requires review:   no\n" +
		"Missing auth:      no\n" +
		"Findings:          3\n" +
		"Max severity:      HIGH (1)\n" +
		"URLs:              12\n" +
		"Sub-applications:  2\n" +
		"Created:           2026-11-01T00:00:00Z\n" +
		"\nDocumentation:\n" +
		"ID     TYPE  STATUS  URL                                    ERROR\n" +
		"doc-1  url   failed  https://docs.example.com/openapi.json  Not found\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}

	code, stdout, _ = runCLI(t, "apps", "get", "--json", appID)
	if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("--json: exit %d, stdout:\n%s", code, stdout)
	}
}

func TestAppsSecuritySummary(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /applications/{id}/security-summary": respondJSON(http.StatusOK, `{"resultsView":"agent-led","buckets":[`+
			`{"category":"AUTH","label":"Authentication","status":"fail","passedCount":4,"failedCount":1,"errorCount":0,`+
			`"inconclusiveCount":0,"pendingCount":2,"blockedCount":0,"skippedCount":1,"totalCount":8}]}`),
	})
	code, stdout, stderr := runCLI(t, "apps", "security-summary", appID)
	want := "Results view: agent-led\n\n" +
		"CATEGORY  STATUS  PASSED  FAILED  ERROR  INCONCLUSIVE  PENDING  BLOCKED  SKIPPED  TOTAL\n" +
		"AUTH      fail    4       1       0      0             2        0        1        8\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
}

func TestAppsCreate(t *testing.T) {
	var uploaded []string
	upload := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		uploaded = append(uploaded, r.Method+" "+r.Header.Get("Content-Type")+" "+string(b))
	}))
	t.Cleanup(upload.Close)

	const docJSON = `{"id":"doc-1","applicationId":"` + appID + `","documentationType":"file","url":null,` +
		`"context":null,"status":"pending","createdAt":"2026-11-01T00:00:00Z","updatedAt":"2026-11-01T00:00:00Z"}`
	var bodies []string
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /applications/documentation-upload": func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			if got := strings.TrimSpace(string(b)); got != `{"contentLength":9,"filename":"api.yaml"}` {
				t.Errorf("upload request = %s", got)
			}
			respondJSON(http.StatusOK, `{"fileId":"file-1","uploadUrl":"`+upload.URL+`/put","expiresAt":"x",`+
				`"requiredHeaders":[{"name":"Content-Type","value":"application/yaml"}]}`)(w, r)
		},
		"POST /applications": func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			bodies = append(bodies, strings.TrimSpace(string(b)))
			doc := "null"
			if strings.Contains(string(b), "documentationType") {
				doc = docJSON
			}
			respondJSON(http.StatusCreated, `{"application":`+appJSON(appID, "https://app.example.com", true)+
				`,"documentation":`+doc+`,"documentationWorkflowId":null}`)(w, r)
		},
	})

	file := filepath.Join(t.TempDir(), "api.yaml")
	if err := os.WriteFile(file, []byte("openapi: "), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI(t, "apps", "create", "--url", "https://app.example.com", "--credential", credID,
		"--documentation-file", file, "--documentation-context", "Public API", "--auto-include=false")
	want := "ID                                    URL                      IN SCOPE  FINDINGS  MAX SEVERITY\n" +
		appID + "  https://app.example.com  yes       3         HIGH\n" +
		"\nDocumentation:\n" +
		"ID     TYPE  STATUS   URL  ERROR\n" +
		"doc-1  file  pending  -    -\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	if want := "PUT application/yaml openapi: "; len(uploaded) != 1 || uploaded[0] != want {
		t.Errorf("uploads = %q, want %q", uploaded, want)
	}

	code, stdout, stderr = runCLI(t, "apps", "create", "--json", "--url", "https://app.example.com",
		"--documentation-url", "https://docs.example.com/openapi.json", "--auto-include")
	if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("--json: exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}

	if code, _, stderr = runCLI(t, "apps", "create", "--url", "https://app.example.com"); code != 0 {
		t.Errorf("minimal: exit %d, stderr %q", code, stderr)
	}

	want = `{"autoIncludeDomainAssets":false,"credentialId":"` + credID + `","documentationContext":"Public API","documentationType":"file","fileId":"file-1","url":"https://app.example.com"}` + "\n" +
		`{"autoIncludeDomainAssets":true,"documentationType":"url","documentationUrl":"https://docs.example.com/openapi.json","url":"https://app.example.com"}` + "\n" +
		`{"url":"https://app.example.com"}`
	if got := strings.Join(bodies, "\n"); got != want {
		t.Errorf("requests =\n%s\nwant\n%s", got, want)
	}
}

func TestAppsIncludeExclude(t *testing.T) {
	var requests []string
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /applications/{id}/scope": func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			id := r.PathValue("id")
			requests = append(requests, id+" "+strings.TrimSpace(string(b)))
			if id == app2ID {
				respondJSON(http.StatusNotFound, `{"error":{"code":"NOT_FOUND","message":"Application not found"}}`)(w, r)
				return
			}
			respondJSON(http.StatusOK, `{"application":`+appJSON(id, "https://app.example.com", true)+`,"workflowId":"wf-1"}`)(w, r)
		},
	})

	code, stdout, stderr := runCLI(t, "apps", "include", appID, app2ID)
	want := "ID                                    URL                      IN SCOPE  PROCESSING\n" +
		appID + "  https://app.example.com  yes       wf-1\n"
	wantErr := "heist apps include: " + app2ID + ": HTTP 404: NOT_FOUND: Application not found\n" +
		"heist apps include: 1 of 2 applications failed\n"
	if code != 1 || stdout != want || stderr != wantErr {
		t.Errorf("exit %d, stdout =\n%s\nwant\n%s\nstderr =\n%s\nwant\n%s", code, stdout, want, stderr, wantErr)
	}

	code, stdout, stderr = runCLI(t, "apps", "exclude", "--json", appID)
	var got []map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); code != 0 || err != nil || len(got) != 1 || got[0]["workflowId"] != "wf-1" {
		t.Errorf("--json: exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}

	code, stdout, _ = runCLI(t, "apps", "exclude", "--json", app2ID)
	if code != 1 || stdout != "[]\n" {
		t.Errorf("--json all failed: exit %d, stdout %q", code, stdout)
	}

	wantReqs := appID + ` {"inScope":true}` + "\n" + app2ID + ` {"inScope":true}` + "\n" +
		appID + ` {"inScope":false}` + "\n" + app2ID + ` {"inScope":false}`
	if got := strings.Join(requests, "\n"); got != wantReqs {
		t.Errorf("requests =\n%s\nwant\n%s", got, wantReqs)
	}
}

func processingJSON(status string) string {
	return `{"process":{"workflowProcessId":"wf-1","runId":"run-1","status":"` + status + `","startedAt":"2026-11-01T00:00:00Z"}}`
}

func TestAppsScopeProcessing(t *testing.T) {
	for _, tt := range []struct {
		body, stdout string
		code         int
	}{
		{`{"process":null}`, "No processing recorded.\n", 0},
		{processingJSON("IN_PROGRESS"), "Status:    IN_PROGRESS\nWorkflow:  wf-1\nRun:       run-1\nStarted:   2026-11-01T00:00:00Z\n", 0},
		{processingJSON("FINISHED"), "", 0},
		{processingJSON("FAILED"), "", exitProcessingFailed},
		{processingJSON("STOPPED"), "", exitProcessingFailed},
		{processingJSON("UNKNOWN"), "", 0},
	} {
		reportsServer(t, map[string]http.HandlerFunc{
			"GET /applications/{id}/scope-processing": respondJSON(http.StatusOK, tt.body),
		})
		code, stdout, stderr := runCLI(t, "apps", "scope-processing", appID)
		if code != tt.code || (tt.stdout != "" && stdout != tt.stdout) {
			t.Errorf("%s: exit %d, want %d, stderr %q, stdout =\n%s", tt.body, code, tt.code, stderr, stdout)
		}
	}
}

func TestAppsScopeProcessingWait(t *testing.T) {
	old := scopePollInterval
	scopePollInterval = time.Millisecond
	t.Cleanup(func() { scopePollInterval = old })

	for _, tt := range []struct {
		final  string
		code   int
		stderr string
	}{
		{processingJSON("FINISHED"), 0, ""},
		{processingJSON("UNKNOWN"), exitProcessingFailed, "heist apps scope-processing: processing UNKNOWN\n"},
		{`{"process":null}`, 0, ""},
	} {
		polls := 0
		reportsServer(t, map[string]http.HandlerFunc{
			"GET /applications/{id}/scope-processing": func(w http.ResponseWriter, r *http.Request) {
				polls++
				if polls < 3 {
					respondJSON(http.StatusOK, processingJSON("IN_PROGRESS"))(w, r)
					return
				}
				respondJSON(http.StatusOK, tt.final)(w, r)
			},
		})
		code, _, stderr := runCLI(t, "apps", "scope-processing", "--wait", appID)
		if code != tt.code || stderr != tt.stderr || polls != 3 {
			t.Errorf("%s: exit %d, stderr %q, %d polls; want %d, %q, 3 polls", tt.final, code, stderr, polls, tt.code, tt.stderr)
		}
	}
}

func TestAppsUsageErrors(t *testing.T) {
	t.Setenv("HEIST_CLIENT_ID", "")
	for _, tt := range []struct {
		args []string
		msg  string
	}{
		{[]string{"apps"}, ""},
		{[]string{"apps", "nope"}, `heist apps: unknown command "nope"`},
		{[]string{"apps", "list", "x"}, "heist apps list: unexpected arguments"},
		{[]string{"apps", "list", "--in-scope", "--out-of-scope"}, "--in-scope and --out-of-scope can't be used together"},
		{[]string{"apps", "list", "--limit", "-1"}, "--limit must not be negative"},
		{[]string{"apps", "list", "--parent", "x"}, `--parent: invalid ID "x"`},
		{[]string{"apps", "get"}, "heist apps get: expected one application ID"},
		{[]string{"apps", "security-summary", "x"}, `invalid ID "x"`},
		{[]string{"apps", "create"}, "--url is required"},
		{[]string{"apps", "create", "--url", "u", "--credential", "x"}, `--credential: invalid ID "x"`},
		{[]string{"apps", "create", "--url", "u", "--documentation-url", "d", "--documentation-file", "f"}, "can't be used together"},
		{[]string{"apps", "create", "--url", "u", "--documentation-context", "c"}, "--documentation-context requires"},
		{[]string{"apps", "include"}, "heist apps include: expected at least one application ID"},
		{[]string{"apps", "exclude", appID, "x"}, `heist apps exclude: invalid ID "x"`},
		{[]string{"apps", "scope-processing"}, "expected one application ID"},
	} {
		code, stdout, stderr := runCLI(t, tt.args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tt.msg) || !strings.Contains(stderr, "Usage:\n  heist apps") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tt.args, code, stdout, stderr)
		}
	}
}

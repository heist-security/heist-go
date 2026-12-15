package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

const (
	depID  = "4b5c6d7e-8f90-4a12-9b3c-4d5e6f7a8b9c"
	dep2ID = "5c6d7e8f-90a1-4b23-8c4d-5e6f7a8b9cad"
)

const depAdvisoryJSON = `{"id":"adv-1","advisoryId":"GHSA-1234","title":"Prototype  pollution","severity":"HIGH",` +
	`"fixedVersion":"4.17.21","outcome":"reported","reasoning":"Reachable.","assessedAt":"2026-11-03T00:00:00Z",` +
	`"scannedAt":"2026-11-02T00:00:00Z","finding":{"id":"f-1","validationStatus":"PUBLISHED","runtimeValidationOutcome":null,` +
	`"severity":"HIGH","title":"Prototype pollution","category":"Dependency","createdAt":"2026-11-03T00:00:00Z"}}`

const depLowAdvisoryJSON = `{"id":"adv-2","advisoryId":"CVE-2026-1","title":"ReDoS","severity":"LOW","fixedVersion":null,` +
	`"outcome":null,"reasoning":null,"assessedAt":null,"scannedAt":"2026-11-02T00:00:00Z","finding":null}`

func dependencyJSON(id, name string, advisories ...string) string {
	adv := "[" + strings.Join(advisories, ",") + "]"
	findings, maxSeverity := "0", "null"
	if len(advisories) > 0 {
		findings, maxSeverity = "1", `"HIGH"`
	}
	return `{"id":"` + id + `","repositoryId":"r-1","repository":"acme/api","name":"` + name + `","version":"4.17.20",` +
		`"ecosystem":"npm","target":"package-lock.json","revision":"abc123","scannedAt":"2026-11-02T00:00:00Z","isCurrent":true,` +
		`"advisories":` + adv + `,"occurrences":[{"id":"o-1","target":"package-lock.json","ecosystem":"npm","revision":"abc123",` +
		`"scannedAt":"2026-11-02T00:00:00Z","advisories":` + adv + `}],"findingsCount":` + findings + `,` +
		`"maxFindingSeverity":` + maxSeverity + `,"maxFindingSeverityCount":` + findings + `,"newField":"added later"}`
}

func TestCodeDependenciesList(t *testing.T) {
	deps := []string{
		dependencyJSON(depID, "lodash", depLowAdvisoryJSON, depAdvisoryJSON),
		dependencyJSON(dep2ID, "left-pad"),
	}
	var queries []string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /dependencies": func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			queries = append(queries, r.URL.RawQuery)
			page, _ := strconv.Atoi(q.Get("page"))
			respondJSON(http.StatusOK, `{"items":[`+deps[page-1]+`],"total":2,"page":`+q.Get("page")+`,"size":1,`+
				`"repositories":["acme/api"],"ecosystems":["npm"]}`)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "code", "dependencies", "list", "--search", "lo", "--repository", "acme/api",
		"--repository", "acme/web", "--ecosystem", "npm", "--severity", "high,critical", "--vulnerable=false")
	want := "ID                                    REPOSITORY  PACKAGE           ECOSYSTEM  ADVISORIES  FINDINGS\n" +
		depID + "  acme/api    lodash@4.17.20    npm        2 (HIGH)    1\n" +
		dep2ID + "  acme/api    left-pad@4.17.20  npm        -           0\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	if want := "page=1&search=lo&repositories=acme%2Fapi&repositories=acme%2Fweb&ecosystems=npm&severities=HIGH&severities=CRITICAL&vulnerable=false"; len(queries) != 2 || queries[0] != want {
		t.Errorf("queries = %q, want first %s", queries, want)
	}

	queries = nil
	code, stdout, _ = runCLI(t, "code", "dependencies", "list", "--json", "--limit", "1", "--vulnerable")
	var got []map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); code != 0 || err != nil || len(got) != 1 || got[0]["newField"] != "added later" {
		t.Errorf("--json --limit 1: exit %d, stdout:\n%s", code, stdout)
	}
	if len(queries) != 1 || queries[0] != "page=1&size=1&vulnerable=true" {
		t.Errorf("--limit 1 queries = %q", queries)
	}
}

func TestCodeDependenciesListEmpty(t *testing.T) {
	hasInventory := false
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /dependencies": respondJSON(http.StatusOK, `{"items":[],"total":0,"page":1,"size":50,"repositories":[],"ecosystems":[]}`),
		"GET /dependency-inventory": func(w http.ResponseWriter, r *http.Request) {
			respondJSON(http.StatusOK, `{"hasInventory":`+strconv.FormatBool(hasInventory)+`}`)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "code", "dependencies", "list")
	if code != 0 || stdout != noInventory+"\n" {
		t.Errorf("no inventory: exit %d, stderr %q, stdout %q", code, stderr, stdout)
	}

	hasInventory = true
	code, stdout, _ = runCLI(t, "code", "dependencies", "list")
	if code != 0 || stdout != "ID  REPOSITORY  PACKAGE  ECOSYSTEM  ADVISORIES  FINDINGS\n" {
		t.Errorf("empty inventory: exit %d, stdout %q", code, stdout)
	}

	hasInventory = false
	for _, args := range [][]string{{"--json"}, {"--vulnerable"}} {
		code, stdout, _ = runCLI(t, append([]string{"code", "dependencies", "list"}, args...)...)
		if code != 0 || strings.Contains(stdout, noInventory) {
			t.Errorf("%q: exit %d, stdout %q", args, code, stdout)
		}
	}
}

func TestCodeDependenciesGet(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /dependencies/{id}": func(w http.ResponseWriter, r *http.Request) {
			if r.PathValue("id") != depID {
				respondJSON(http.StatusNotFound, `{"error":"not_found","message":"Dependency not found"}`)(w, r)
				return
			}
			respondJSON(http.StatusOK, dependencyJSON(depID, "lodash", depAdvisoryJSON, depLowAdvisoryJSON))(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "code", "dependencies", "get", depID)
	want := "Package:     lodash\n" +
		"Version:     4.17.20\n" +
		"ID:          " + depID + "\n" +
		"Ecosystem:   npm\n" +
		"Repository:  acme/api\n" +
		"Target:      package-lock.json\n" +
		"Revision:    abc123\n" +
		"Scanned:     2026-11-02T00:00:00Z\n" +
		"Findings:    1 (1 HIGH)\n" +
		"\nAdvisories:\n" +
		"ADVISORY    SEVERITY  OUTCOME   FIXED IN  FINDING  TITLE\n" +
		"GHSA-1234   HIGH      reported  4.17.21   f-1      Prototype pollution\n" +
		"CVE-2026-1  LOW       -         -         -        ReDoS\n" +
		"\nOccurrences:\n" +
		"TARGET             ECOSYSTEM  REVISION  ADVISORIES\n" +
		"package-lock.json  npm        abc123    2\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}

	code, stdout, _ = runCLI(t, "code", "dependencies", "get", "--json", depID)
	if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("--json: exit %d, stdout:\n%s", code, stdout)
	}

	code, stdout, stderr = runCLI(t, "code", "dependencies", "get", dep2ID)
	if code == 0 || stdout != "" || !strings.Contains(stderr, "404 Not Found") {
		t.Errorf("unknown ID: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestCodeDependenciesUsageErrors(t *testing.T) {
	t.Setenv("HEIST_CLIENT_ID", "")
	for _, tt := range []struct {
		args []string
		msg  string
	}{
		{[]string{"code", "dependencies", "list", "--limit", "-1"}, "--limit must not be negative"},
		{[]string{"code", "dependencies", "get"}, "expected one dependency ID"},
		{[]string{"code", "dependencies", "get", "x"}, `invalid ID "x"`},
	} {
		code, stdout, stderr := runCLI(t, tt.args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tt.msg) || !strings.Contains(stderr, "Usage:\n  heist code dependencies") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", tt.args, code, stdout, stderr)
		}
	}
}

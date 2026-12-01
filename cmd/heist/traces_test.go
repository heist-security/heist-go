package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestTracesList(t *testing.T) {
	var query string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /traces": func(w http.ResponseWriter, r *http.Request) {
			query = r.URL.RawQuery
			respondJSON(http.StatusOK, `[`+
				`{"threadId":"th-1","agentName":"Explorer","firstUpdate":"2026-11-01T00:00:00Z","lastUpdate":"2026-11-01T01:00:00Z",`+
				`"lastSummary":"Opened  the login page","lastScreenshotUrl":null,"applicationUrl":"https://app.example.com",`+
				`"routeUrl":"https://app.example.com/login","status":"DONE","newField":"added later"},`+
				`{"threadId":"th-2","agentName":"Pentester","firstUpdate":"2026-11-01T00:00:00Z","lastUpdate":"2026-11-01T00:30:00Z",`+
				`"lastSummary":null,"lastScreenshotUrl":null,"applicationUrl":null,"routeUrl":null,"status":"PENDING"}]`)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "traces", "list", "--agent", "Explorer,Pentester", "--session", "s-1", "--lookback", "2h")
	want := "THREAD  AGENT      STATUS   UPDATED               TARGET                         LAST SUMMARY\n" +
		"th-1    Explorer   DONE     2026-11-01T01:00:00Z  https://app.example.com/login  Opened the login page\n" +
		"th-2    Pentester  PENDING  2026-11-01T00:30:00Z  -                              -\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	if want := "lookbackMinutes=120&sessionId=s-1&agentNames=Explorer&agentNames=Pentester"; query != want {
		t.Errorf("query = %s, want %s", query, want)
	}

	code, stdout, _ = runCLI(t, "traces", "list", "--json")
	if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("--json: exit %d, stdout:\n%s", code, stdout)
	}
}

func TestTracesAgents(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /traces/agent-names": respondJSON(http.StatusOK, `["Explorer","Pentester"]`),
	})
	code, stdout, stderr := runCLI(t, "traces", "agents")
	if code != 0 || stdout != "Explorer\nPentester\n" {
		t.Errorf("exit %d, stderr %q, stdout %q", code, stderr, stdout)
	}
}

func traceEventJSON(seq string) string {
	return `{"id":"ev-` + seq + `","threadId":"th-1","sessionId":"s-1","agentName":"Explorer","eventType":"tool_call",` +
		`"seq":` + seq + `,"stepNumber":1,"toolCallId":"call-1","toolName":"click","durationMs":1500,` +
		`"summaryText":"Clicked  Sign in","screenshotUrl":null,"url":"https://app.example.com/login",` +
		`"createdAt":"2026-11-01T00:00:0` + seq + `Z","newField":"added later"}`
}

func TestTracesEvents(t *testing.T) {
	var queries []string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /traces/{threadId}/events": func(w http.ResponseWriter, r *http.Request) {
			if r.PathValue("threadId") != "th-1" {
				t.Errorf("thread = %s", r.PathValue("threadId"))
			}
			queries = append(queries, r.URL.RawQuery)
			if r.URL.Query().Get("cursor") == "3" {
				respondJSON(http.StatusOK, `{"items":[`+traceEventJSON("4")+`],"nextCursor":"4"}`)(w, r)
				return
			}
			respondJSON(http.StatusOK, `{"items":[`+traceEventJSON("5")+`],"nextCursor":null}`)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "traces", "events", "--after", "3", "th-1")
	want := "SEQ  ID    CREATED               TYPE       TOOL   DURATION  SUMMARY\n" +
		"4    ev-4  2026-11-01T00:00:04Z  tool_call  click  1.5s      Clicked Sign in\n" +
		"5    ev-5  2026-11-01T00:00:05Z  tool_call  click  1.5s      Clicked Sign in\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	if strings.Join(queries, " ") != "cursor=3 cursor=4" {
		t.Errorf("queries = %q", queries)
	}

	queries = nil
	code, stdout, _ = runCLI(t, "traces", "events", "--json", "--limit", "1", "th-1")
	var got []map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); code != 0 || err != nil || len(got) != 1 || got[0]["newField"] != "added later" {
		t.Errorf("--json --limit 1: exit %d, stdout:\n%s", code, stdout)
	}
	if strings.Join(queries, " ") != "limit=1" {
		t.Errorf("--limit 1 queries = %q", queries)
	}
}

func TestTracesGetEvent(t *testing.T) {
	detail := strings.TrimSuffix(traceEventJSON("4"), "}") +
		`,"argsJson":"{\"selector\":\"#signin\"}","resultJson":"{\"ok\":true}","reasoningText":"The form needs a click.\n"}`
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /traces/{threadId}/events/{eventId}": func(w http.ResponseWriter, r *http.Request) {
			if r.PathValue("threadId") != "th-1" || r.PathValue("eventId") != "ev-4" {
				t.Errorf("path = %s", r.URL.Path)
			}
			respondJSON(http.StatusOK, detail)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "traces", "get-event", "th-1", "ev-4")
	want := "ID:         ev-4\n" +
		"Seq:        4\n" +
		"Type:       tool_call\n" +
		"Agent:      Explorer\n" +
		"Thread:     th-1\n" +
		"Session:    s-1\n" +
		"Step:       1\n" +
		"Tool:       click\n" +
		"Tool call:  call-1\n" +
		"Duration:   1.5s\n" +
		"URL:        https://app.example.com/login\n" +
		"Created:    2026-11-01T00:00:04Z\n" +
		"\nSummary:\nClicked  Sign in\n" +
		"\nReasoning:\nThe form needs a click.\n" +
		"\nArguments:\n{\"selector\":\"#signin\"}\n" +
		"\nResult:\n{\"ok\":true}\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
}

func TestExplorationList(t *testing.T) {
	var queries []string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /exploration-steps": func(w http.ResponseWriter, r *http.Request) {
			queries = append(queries, r.URL.RawQuery)
			step := func(url string) string {
				return `{"threadId":"th-1","agentName":"Explorer","url":"` + url + `","screenshotUrl":null,` +
					`"createdAt":"2026-11-01T00:00:00Z","newField":"added later"}`
			}
			if r.URL.Query().Get("cursor") == "" {
				respondJSON(http.StatusOK, `{"items":[`+step("https://app.example.com/")+`],"nextCursor":"c2"}`)(w, r)
				return
			}
			respondJSON(http.StatusOK, `{"items":[`+step("https://app.example.com/login")+`],"nextCursor":null}`)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "exploration", "list", "--session", "s-1")
	want := "CREATED               AGENT     THREAD  URL\n" +
		"2026-11-01T00:00:00Z  Explorer  th-1    https://app.example.com/\n" +
		"2026-11-01T00:00:00Z  Explorer  th-1    https://app.example.com/login\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	if strings.Join(queries, " ") != "sessionId=s-1 sessionId=s-1&cursor=c2" {
		t.Errorf("queries = %q", queries)
	}

	queries = nil
	code, stdout, _ = runCLI(t, "exploration", "list", "--json", "--limit", "1")
	var got []map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); code != 0 || err != nil || len(got) != 1 || got[0]["newField"] != "added later" {
		t.Errorf("--json --limit 1: exit %d, stdout:\n%s", code, stdout)
	}
	if strings.Join(queries, " ") != "limit=1" {
		t.Errorf("--limit 1 queries = %q", queries)
	}
}

func TestTracesUsageErrors(t *testing.T) {
	t.Setenv("HEIST_CLIENT_ID", "")
	for _, tt := range []struct {
		args  []string
		msg   string
		group string
	}{
		{[]string{"traces"}, "", "traces"},
		{[]string{"traces", "nope"}, `heist traces: unknown command "nope"`, "traces"},
		{[]string{"traces", "list", "--lookback", "30s"}, "--lookback must be at least 1m", "traces"},
		{[]string{"traces", "list", "--lookback", "soon"}, `invalid argument "soon"`, "traces"},
		{[]string{"traces", "events"}, "expected one thread ID", "traces"},
		{[]string{"traces", "events", "--after", "x", "th-1"}, `--after: invalid seq "x"`, "traces"},
		{[]string{"traces", "events", "--after=-1", "th-1"}, `--after: invalid seq "-1"`, "traces"},
		{[]string{"traces", "events", "--limit", "-1", "th-1"}, "--limit must not be negative", "traces"},
		{[]string{"traces", "get-event", "th-1"}, "expected a thread ID and an event ID", "traces"},
		{[]string{"coverage", "list", "x"}, "heist coverage list: unexpected arguments", "coverage"},
		{[]string{"exploration", "list", "--limit", "-1"}, "--limit must not be negative", "exploration"},
	} {
		code, stdout, stderr := runCLI(t, tt.args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tt.msg) || !strings.Contains(stderr, "Usage:\n  heist "+tt.group) {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", tt.args, code, stdout, stderr)
		}
	}
}

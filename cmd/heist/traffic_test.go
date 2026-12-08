package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/heist-security/heist-go/heist"
)

const (
	requestID  = "6b7c8d9e-0f1a-4b2c-9d3e-4f5a6b7c8d9e"
	eventID    = "7c8d9e0f-1a2b-4c3d-8e4f-5a6b7c8d9e0f"
	messageID  = "0f1a2b3c-4d5e-4f6a-9b7c-8d9e0f1a2b3c"
	requestRow = `{"id":"` + requestID + `","source":"sqli_probe","method":"POST","url":"https://api.example.com/login",` +
		`"responseStatusCode":500,"durationMs":1250,"failureReason":null,"applicationId":"` + appID + `",` +
		`"threadId":"t-1","createdAt":"2026-11-01T00:00:00Z","newField":"added later"}`
	messageRow = `{"id":"` + messageID + `","sessionId":null,"url":"wss://app.example.com/socket","pageUrl":null,` +
		`"direction":"incoming","encoding":"utf-8","capturedAt":"2026-11-01T00:00:00Z","applicationId":"` + appID + `",` +
		`"newField":"added later"}`
)

var eventRow = `{"id":"` + eventID + `","url":"https://api.example.com/users","pageUrl":"https://app.example.com/",` +
	`"method":"GET","resourceType":"xhr","responseStatusCode":` + eventStatusJSON() + `,"createdAt":"2026-11-01T00:00:00Z",` +
	`"applicationId":"` + appID + `","newField":"added later"}`

// eventStatusJSON is a network event's status as the SDK in use decodes it: a
// number from API major version 4, a string in SDK v0.11.0, which CLI release
// builds still require. Drop it once cmd/heist requires an SDK built from 4.
func eventStatusJSON() string {
	if _, ok := any(heist.NetworkEventItem{}.ResponseStatusCode).(*string); ok {
		return `"200"`
	}
	return "200"
}

// onePage wraps items in a single page of a paginated list response.
func onePage(items ...string) string {
	return `{"items":[` + strings.Join(items, ",") + `],"total":` + strconv.Itoa(len(items)) + `,"page":1,"size":25}`
}

func TestTrafficRequestLog(t *testing.T) {
	var query string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /request-log": func(w http.ResponseWriter, r *http.Request) {
			query = r.URL.RawQuery
			respondJSON(http.StatusOK, onePage(requestRow))(w, r)
		},
		"GET /request-log/{id}": respondJSON(http.StatusOK, strings.TrimSuffix(requestRow, "}")+
			`,"sessionId":"s-1","routeId":"`+routeID+`","requestBody":"user=' OR 1=1","responseBody":"SQL error\n"}`),
	})

	code, stdout, stderr := runCLI(t, "traffic", "request-log", "list", "--application", appID, "--session", "s-1",
		"--thread", "t-1", "--method", "post,get", "--source", "sqli_probe", "--source", "replay_baseline", "--search", "login")
	want := "ID                                    CREATED               SOURCE      METHOD  STATUS  DURATION  URL\n" +
		requestID + "  2026-11-01T00:00:00Z  sqli_probe  POST    500     1.25s     https://api.example.com/login\n"
	if code != 0 || stdout != want {
		t.Errorf("list: exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	wantQuery := "page=1&applicationId=" + appID + "&sessionId=s-1&threadId=t-1&methods=POST&methods=GET" +
		"&sources=sqli_probe&sources=replay_baseline&search=login"
	if query != wantQuery {
		t.Errorf("query = %s\nwant    %s", query, wantQuery)
	}

	code, stdout, _ = runCLI(t, "traffic", "request-log", "list", "--json")
	var got []map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); code != 0 || err != nil || len(got) != 1 || got[0]["newField"] != "added later" {
		t.Errorf("list --json: exit %d, stdout:\n%s", code, stdout)
	}

	code, stdout, stderr = runCLI(t, "traffic", "request-log", "get", requestID)
	want = "ID:           " + requestID + "\n" +
		"Method:       POST\n" +
		"URL:          https://api.example.com/login\n" +
		"Source:       sqli_probe\n" +
		"Status:       500\n" +
		"Duration:     1.25s\n" +
		"Application:  " + appID + "\n" +
		"Route:        " + routeID + "\n" +
		"Session:      s-1\n" +
		"Thread:       t-1\n" +
		"Created:      2026-11-01T00:00:00Z\n" +
		"\nRequest body:\nuser=' OR 1=1\n" +
		"\nResponse body:\nSQL error\n"
	if code != 0 || stdout != want {
		t.Errorf("get: exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
}

func TestTrafficNetworkEvents(t *testing.T) {
	var query string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /network-events": func(w http.ResponseWriter, r *http.Request) {
			query = r.URL.RawQuery
			respondJSON(http.StatusOK, onePage(eventRow))(w, r)
		},
		"GET /network-events/{id}": respondJSON(http.StatusOK, strings.TrimSuffix(eventRow, "}")+
			`,"headersHash":"h","headers":"{\"accept\":\"*/*\"}","body":null,"responseHeaders":"{\"content-type\":\"application/json\"}",`+
			`"responseBody":"[]","routeId":null}`),
	})

	code, stdout, stderr := runCLI(t, "traffic", "network-events", "list", "--route", routeID, "--resource-type", "xhr,fetch",
		"--method", "get", "--status", "200,404", "--in-scope", "--search", "users")
	want := "ID                                    CREATED               TYPE  METHOD  STATUS  URL\n" +
		eventID + "  2026-11-01T00:00:00Z  xhr   GET     200     https://api.example.com/users\n"
	if code != 0 || stdout != want {
		t.Errorf("list: exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	wantQuery := "page=1&resourceTypes=xhr&resourceTypes=fetch&methods=GET&responseStatusCodes=200&responseStatusCodes=404" +
		"&inScope=true&search=users&routeId=" + routeID
	if query != wantQuery {
		t.Errorf("query = %s\nwant    %s", query, wantQuery)
	}

	code, stdout, stderr = runCLI(t, "traffic", "network-events", "get", eventID)
	want = "ID:           " + eventID + "\n" +
		"Method:       GET\n" +
		"URL:          https://api.example.com/users\n" +
		"Page:         https://app.example.com/\n" +
		"Type:         xhr\n" +
		"Status:       200\n" +
		"Application:  " + appID + "\n" +
		"Created:      2026-11-01T00:00:00Z\n" +
		"\nRequest headers:\n{\"accept\":\"*/*\"}\n" +
		"\nResponse headers:\n{\"content-type\":\"application/json\"}\n" +
		"\nResponse body:\n[]\n"
	if code != 0 || stdout != want {
		t.Errorf("get: exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	code, stdout, _ = runCLI(t, "traffic", "network-events", "get", "--json", eventID)
	if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("get --json: exit %d, stdout %q", code, stdout)
	}
}

func TestTrafficWebsocketMessages(t *testing.T) {
	var query string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /websocket-messages": func(w http.ResponseWriter, r *http.Request) {
			query = r.URL.RawQuery
			respondJSON(http.StatusOK, onePage(messageRow))(w, r)
		},
		"GET /websocket-messages/{id}": respondJSON(http.StatusOK,
			strings.TrimSuffix(messageRow, "}")+`,"payload":"{\"type\":\"ping\"}"}`),
	})

	code, stdout, stderr := runCLI(t, "traffic", "websocket-messages", "list", "--application", appID,
		"--direction", "INCOMING", "--search", "socket", "--limit", "1")
	want := "ID                                    CAPTURED              DIRECTION  ENCODING  URL\n" +
		messageID + "  2026-11-01T00:00:00Z  incoming   utf-8     wss://app.example.com/socket\n"
	if code != 0 || stdout != want {
		t.Errorf("list: exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	if want := "page=1&size=1&direction=incoming&applicationId=" + appID + "&search=socket"; query != want {
		t.Errorf("query = %s\nwant    %s", query, want)
	}

	code, stdout, stderr = runCLI(t, "traffic", "websocket-messages", "get", messageID)
	want = "ID:           " + messageID + "\n" +
		"URL:          wss://app.example.com/socket\n" +
		"Direction:    incoming\n" +
		"Encoding:     utf-8\n" +
		"Application:  " + appID + "\n" +
		"Captured:     2026-11-01T00:00:00Z\n" +
		"\nPayload:\n{\"type\":\"ping\"}\n"
	if code != 0 || stdout != want {
		t.Errorf("get: exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
}

func TestTrafficInjectionPoints(t *testing.T) {
	var query string
	body := `[{"id":"ip-1","routeId":"` + routeID + `","networkEventId":"` + eventID + `","type":"query_param",` +
		`"httpMethod":"GET","operationKey":null,"elementLocator":null,"description":"q parameter",` +
		`"createdAt":"2026-11-01T00:00:00Z","newField":"added later"}]`
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /injection-points": func(w http.ResponseWriter, r *http.Request) {
			query = r.URL.RawQuery
			respondJSON(http.StatusOK, body)(w, r)
		},
	})

	code, stdout, stderr := runCLI(t, "traffic", "injection-points", "list", "--route", routeID, "--network-event", eventID)
	want := "ID    TYPE         METHOD  ROUTE                                 NETWORK EVENT                         DESCRIPTION\n" +
		"ip-1  query_param  GET     " + routeID + "  " + eventID + "  q parameter\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	if want := "routeId=" + routeID + "&networkEventId=" + eventID; query != want {
		t.Errorf("query = %s\nwant    %s", query, want)
	}
	code, stdout, _ = runCLI(t, "traffic", "injection-points", "list", "--json")
	if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("--json: exit %d, stdout %q", code, stdout)
	}
}

func TestTrafficUsageErrors(t *testing.T) {
	t.Setenv("HEIST_CLIENT_ID", "")
	for _, tt := range []struct {
		args []string
		msg  string
	}{
		{[]string{"traffic"}, ""},
		{[]string{"traffic", "nope"}, `heist traffic: unknown command "nope"`},
		{[]string{"traffic", "request-log", "list", "x"}, "unexpected arguments"},
		{[]string{"traffic", "request-log", "list", "--limit", "-1"}, "--limit must not be negative"},
		{[]string{"traffic", "request-log", "list", "--application", "x"}, `--application: invalid ID "x"`},
		{[]string{"traffic", "request-log", "get"}, "expected one request ID"},
		{[]string{"traffic", "network-events", "list", "--in-scope", "--out-of-scope"}, "can't be used together"},
		{[]string{"traffic", "network-events", "list", "--route", "x"}, `--route: invalid ID "x"`},
		{[]string{"traffic", "network-events", "get", "x"}, `invalid ID "x"`},
		{[]string{"traffic", "websocket-messages", "list", "--application", "x"}, `--application: invalid ID "x"`},
		{[]string{"traffic", "websocket-messages", "get"}, "expected one WebSocket message ID"},
		{[]string{"traffic", "injection-points", "list", "--network-event", "x"}, `--network-event: invalid ID "x"`},
	} {
		code, stdout, stderr := runCLI(t, tt.args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tt.msg) || !strings.Contains(stderr, "Usage:\n  heist traffic") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tt.args, code, stdout, stderr)
		}
	}
}

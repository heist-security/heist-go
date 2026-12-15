package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heist-security/heist-go/heist"
)

func TestMain(m *testing.M) {
	// Keep tests out of the user's cache.
	dir, err := os.MkdirTemp("", "heist-cli-test-")
	if err != nil {
		panic(err)
	}
	cacheDir = func() (string, error) { return dir, nil }
	configDir = func() (string, error) { return filepath.Join(dir, "config"), nil }
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// useTempCache gives the test an empty cache.
func useTempCache(t *testing.T) {
	t.Helper()
	dir, prev := t.TempDir(), cacheDir
	cacheDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { cacheDir = prev })
}

func TestTicketsAnswerUsesViewedHash(t *testing.T) {
	var bodies []string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /agent-tickets/{id}": func(w http.ResponseWriter, r *http.Request) {
			body := ticketJSON
			if r.PathValue("id") == ticket2ID {
				body = openTicketJSON
			}
			respondJSON(http.StatusOK, body)(w, r)
		},
		"POST /agent-tickets/{id}/answer": captureBody(&bodies, http.StatusOK,
			strings.TrimSuffix(openTicketJSON, "}")+`,"retestRequests":[]}`),
	})
	for _, id := range []string{ticketID, ticket2ID} {
		if code, _, stderr := runCLI(t, "tickets", "get", id, "--json"); code != 0 {
			t.Fatalf("get %s: exit %d, stderr %q", id, code, stderr)
		}
	}
	for _, args := range [][]string{
		{ticket2ID},                                        // confirmation: the viewed hash
		{ticket2ID, "--answer", "Done"},                    // confirmation with a note
		{ticket2ID, "--request-hash", "x"},                 // the flag wins
		{ticketID, "--answer", "Use alice"},                // text: no hash
		{ticketID, "--incorrect", "--answer", "Wrong app"}, // the viewed hash
	} {
		if code, _, stderr := runCLIInput(t, "", append([]string{"tickets", "answer"}, args...)...); code != 0 {
			t.Fatalf("%v: exit %d, stderr %q", args, code, stderr)
		}
	}
	want := []string{
		`{"answer":null,"requestHash":"hash2"}`,
		`{"answer":"Done","requestHash":"hash2"}`,
		`{"answer":null,"requestHash":"x"}`,
		`{"answer":"Use alice"}`,
		`{"answer":"Wrong app","requestHash":"hash1","responseKind":"incorrect"}`,
	}
	if strings.Join(bodies, "\n") != strings.Join(want, "\n") {
		t.Errorf("bodies =\n%s\nwant\n%s", strings.Join(bodies, "\n"), strings.Join(want, "\n"))
	}
}

// Lists don't show each ticket's request, so they don't record its hash.
func TestListsDontRecordHashes(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /agent-tickets": respondJSON(http.StatusOK, "["+openTicketJSON+"]"),
		"GET /inbox": respondJSON(http.StatusOK, `[{"kind":"tickets","id":"tickets","at":"2026-11-02T00:00:00Z",`+
			`"readKey":"rk","memberIds":["`+ticket2ID+`"],"tickets":[{"id":"`+ticket2ID+`","title":"Confirm SSO",`+
			`"requestHash":"inbox-hash","responseMode":"confirmation"}]}]`),
	})
	for _, args := range [][]string{{"tickets", "list"}, {"inbox", "list"}} {
		if code, _, stderr := runCLI(t, args...); code != 0 {
			t.Fatalf("%v: exit %d, stderr %q", args, code, stderr)
		}
	}
	if _, ok := lookupViewedTicket(ticket2ID); ok {
		t.Error("a list recorded the ticket's request hash")
	}
}

func TestTicketsAnswerWithoutAnswerOrHash(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /agent-tickets/{id}": respondJSON(http.StatusOK, ticketJSON),
	})
	// Not viewed: no request is sent.
	code, _, stderr := runCLIInput(t, "", "tickets", "answer", ticketID)
	if code != 2 || !strings.Contains(stderr, "heist tickets get") {
		t.Errorf("not viewed: exit %d, stderr %q", code, stderr)
	}

	// Viewed text ticket: the error names --answer.
	if code, _, stderr := runCLI(t, "tickets", "get", ticketID); code != 0 {
		t.Fatalf("get: exit %d, stderr %q", code, stderr)
	}
	code, _, stderr = runCLIInput(t, "", "tickets", "answer", ticketID)
	if code != 2 || !strings.Contains(stderr, "needs an answer in --answer") {
		t.Errorf("text ticket: exit %d, stderr %q", code, stderr)
	}
}

func TestRecordViewedTicketsFailure(t *testing.T) {
	file := writeTempFile(t, "not a directory")
	prev := cacheDir
	cacheDir = func() (string, error) { return file, nil }
	t.Cleanup(func() { cacheDir = prev })

	var stderr strings.Builder
	recordViewedTicket(&stderr, heist.AgentTicket{Id: ticketID, RequestHash: "h", ResponseMode: "text"})
	if !strings.HasPrefix(stderr.String(), "warning: couldn't record") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

func TestViewedTicketsExpire(t *testing.T) {
	useTempCache(t)
	start := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	clock := start
	now = func() time.Time { return clock }
	t.Cleanup(func() { now = time.Now })

	recordViewedTicket(os.Stderr, heist.AgentTicket{Id: ticketID, RequestHash: "h1", ResponseMode: "text"})
	clock = start.Add(viewedTicketMaxAge)
	if v, ok := lookupViewedTicket(ticketID); !ok || v.RequestHash != "h1" {
		t.Errorf("at the maximum age: %+v, %v", v, ok)
	}

	clock = start.Add(viewedTicketMaxAge + time.Second)
	if _, ok := lookupViewedTicket(ticketID); ok {
		t.Error("expired ticket was used")
	}
	recordViewedTicket(os.Stderr, heist.AgentTicket{Id: ticket2ID, RequestHash: "h2", ResponseMode: "confirmation"})
	viewed, err := loadViewedTickets()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := viewed[ticketID]; ok || len(viewed) != 1 {
		t.Errorf("after the next write, record = %+v", viewed)
	}
}

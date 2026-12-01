package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

const inboxJSON = `[` +
	`{"kind":"finding","id":"finding:f1","at":"2026-11-03T00:00:00Z","readKey":"rk1","memberIds":["f1"],` +
	`"finding":{"id":"f1","title":"SQL  injection","severity":"HIGH"}},` +
	`{"kind":"minor-findings","id":"minor","at":"2026-11-02T00:00:00Z","readKey":"rk2","memberIds":["a","b"],"findings":[{},{}]},` +
	`{"kind":"applications","id":"apps","at":"2026-11-02T00:00:00Z","readKey":"rk3","memberIds":[],"applications":[{}]},` +
	`{"kind":"domain-verification","id":"domain:d1","at":"2026-11-02T00:00:00Z","readKey":"rk4","memberIds":[],"domain":"example.com","domainId":"d1","applications":[]},` +
	`{"kind":"tickets","id":"tickets","at":"2026-11-02T00:00:00Z","readKey":"rk5","memberIds":[],"tickets":[{"title":"Need a login"}]},` +
	`{"kind":"github-access","id":"github","at":"2026-11-02T00:00:00Z","readKey":"rk6","memberIds":[],"repositories":[{"owner":"acme","name":"web"},{"owner":"acme","name":"api"}]},` +
	`{"kind":"first-pentest","id":"first","at":"2026-11-01T00:00:00Z","readKey":"rk7","memberIds":[],"blockedBy":"no_primary_credential"},` +
	`{"kind":"added-later","id":"new","at":"2026-11-01T00:00:00Z","readKey":"rk8","memberIds":[],"newField":"added later"}]`

func TestInboxList(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /inbox": respondJSON(http.StatusOK, inboxJSON),
	})
	code, stdout, stderr := runCLI(t, "inbox", "list")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	want := "ID          KIND                 AT                    SUMMARY\n" +
		"finding:f1  finding              2026-11-03T00:00:00Z  HIGH SQL injection\n" +
		"minor       minor-findings       2026-11-02T00:00:00Z  2 minor findings\n" +
		"apps        applications         2026-11-02T00:00:00Z  1 applications to review\n" +
		"domain:d1   domain-verification  2026-11-02T00:00:00Z  verify example.com\n" +
		"tickets     tickets              2026-11-02T00:00:00Z  Need a login\n" +
		"github      github-access        2026-11-02T00:00:00Z  reconnect GitHub: acme/web, acme/api\n" +
		"first       first-pentest        2026-11-01T00:00:00Z  first pentest, blocked by no_primary_credential\n" +
		"new         added-later          2026-11-01T00:00:00Z  -\n"
	if stdout != want {
		t.Errorf("stdout =\n%s\nwant\n%s", stdout, want)
	}

	code, stdout, stderr = runCLI(t, "inbox", "list", "--json")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("--json dropped fields added later:\n%s", stdout)
	}
}

func TestInboxCount(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /inbox/count": respondJSON(http.StatusOK, `{"count":7}`),
	})
	code, stdout, stderr := runCLI(t, "inbox", "count")
	if code != 0 || stdout != "7\n" {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestInboxSnooze(t *testing.T) {
	var bodies []string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /inbox": respondJSON(http.StatusOK, inboxJSON),
		"POST /inbox/{id}/snooze": func(w http.ResponseWriter, r *http.Request) {
			if r.PathValue("id") != "domain:d1" {
				t.Errorf("id = %q", r.PathValue("id"))
			}
			captureBody(&bodies, http.StatusOK, `{"ok":true}`)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "inbox", "snooze", "domain:d1", "--until", "2026-12-08T09:00:00Z")
	if code != 0 || stdout != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, _, stderr = runCLI(t, "inbox", "snooze", "domain:d1", "--until", "2026-12-08T09:00:00Z", "--read-key", "given")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	want := []string{
		`{"readKey":"rk4","until":"2026-12-08T09:00:00Z"}`,
		`{"readKey":"given","until":"2026-12-08T09:00:00Z"}`,
	}
	if strings.Join(bodies, "\n") != strings.Join(want, "\n") {
		t.Errorf("bodies =\n%s\nwant\n%s", strings.Join(bodies, "\n"), strings.Join(want, "\n"))
	}
}

func TestInboxSnoozeNotInInbox(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /inbox": respondJSON(http.StatusOK, `[]`),
	})
	code, _, stderr := runCLI(t, "inbox", "snooze", "gone", "--until", "24h")
	if code != 1 || !strings.Contains(stderr, `inbox item "gone" not found`) {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}

func TestInboxSnoozeUsage(t *testing.T) {
	for _, args := range [][]string{
		{"inbox", "snooze", "x"},
		{"inbox", "snooze", "x", "--until", "tomorrow"},
		{"inbox", "snooze", "--until", "24h"},
	} {
		if code, _, stderr := runCLI(t, args...); code != 2 {
			t.Errorf("%v: exit %d, stderr %q", args, code, stderr)
		}
	}
}

func TestParseUntil(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 30, 15, 500, time.FixedZone("CET", 3600))
	for in, want := range map[string]string{
		"24h":                       "2026-12-02T09:30:15Z",
		"2026-12-08T09:00:00+01:00": "2026-12-08T09:00:00+01:00",
	} {
		got, err := parseUntil(in, now)
		if err != nil || got.Format(time.RFC3339) != want {
			t.Errorf("parseUntil(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
}

func TestInboxUnsnooze(t *testing.T) {
	var called bool
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /inbox/{id}/unsnooze": func(w http.ResponseWriter, r *http.Request) {
			called = r.PathValue("id") == "finding:f1"
			respondJSON(http.StatusOK, `{"ok":true}`)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "inbox", "unsnooze", "finding:f1")
	if code != 0 || stdout != "" || !called {
		t.Errorf("exit %d, stdout %q, stderr %q, called %v", code, stdout, stderr, called)
	}
}

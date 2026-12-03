package main

import (
	"net/http"
	"strings"
	"testing"

	"github.com/heist-security/heist-go/heist"
)

const (
	ticketID  = "6b7c8d9e-0f1a-4b2c-9d4e-5f6a7b8c9d0e"
	ticket2ID = "7c8d9e0f-1a2b-4c3d-8e5f-6a7b8c9d0e1f"
)

const ticketJSON = `{"id":"` + ticketID + `","title":"Need  a login","description":"Sign-in needs an account.\n\nWhich one?",` +
	`"requestHash":"hash1","blockerCategory":"missing_credentials","agentName":"Pentester","answer":"Wrong app",` +
	`"answeredAt":"2026-11-02T00:00:00Z","applicationId":"` + appID + `","applicationUrl":"https://app.example.com",` +
	`"routePath":"/login","responseMode":"text","responseKind":"incorrect","status":"answered","relationCount":1,` +
	`"canRetryTesting":true,"createdAt":"2026-11-01T00:00:00Z","updatedAt":"2026-11-02T00:00:00Z",` +
	`"findings":[{"id":"f1","title":"SQL injection"}],"newField":"added later"}`

const openTicketJSON = `{"id":"` + ticket2ID + `","title":"Confirm SSO","description":"d","requestHash":"hash2",` +
	`"blockerCategory":null,"agentName":null,"answer":null,"answeredAt":null,"applicationId":null,"applicationUrl":null,` +
	`"routePath":null,"responseMode":"confirmation","responseKind":"normal","status":"open","relationCount":0,` +
	`"canRetryTesting":false,"createdAt":"2026-11-03T00:00:00Z","updatedAt":"2026-11-03T00:00:00Z","findings":[]}`

func TestTicketsList(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /agent-tickets": func(w http.ResponseWriter, r *http.Request) {
			if got := r.URL.Query().Get("status"); got != "answered" {
				t.Errorf("status = %q", got)
			}
			respondJSON(http.StatusOK, "["+ticketJSON+","+openTicketJSON+"]")(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "tickets", "list", "--status", "answered")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	want := "ID                                    STATUS    MODE          RESPONSE               CREATED               TITLE\n" +
		ticketID + "  answered  text          Reported as incorrect  2026-11-01T00:00:00Z  Need a login\n" +
		ticket2ID + "  open      confirmation  -                      2026-11-03T00:00:00Z  Confirm SSO\n"
	if stdout != want {
		t.Errorf("stdout =\n%s\nwant\n%s", stdout, want)
	}

	code, stdout, stderr = runCLI(t, "tickets", "list", "--status", "answered", "--json")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("--json dropped fields added later:\n%s", stdout)
	}

	if code, _, stderr := runCLI(t, "tickets", "list", "--status", "closed"); code != 2 {
		t.Errorf("--status closed: exit %d, stderr %q", code, stderr)
	}
}

func TestTicketsGet(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /agent-tickets/{id}": respondJSON(http.StatusOK, ticketJSON),
	})
	code, stdout, stderr := runCLI(t, "tickets", "get", ticketID)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	want := "Title:              Need a login\n" +
		"ID:                 " + ticketID + "\n" +
		"Status:             answered\n" +
		"Response mode:      text\n" +
		"Response:           Reported as incorrect\n" +
		"Blocker:            missing_credentials\n" +
		"Agent:              Pentester\n" +
		"Application:        https://app.example.com\n" +
		"Route:              /login\n" +
		"Created:            2026-11-01T00:00:00Z\n" +
		"Updated:            2026-11-02T00:00:00Z\n" +
		"Answered:           2026-11-02T00:00:00Z\n" +
		"Can retry testing:  true\n" +
		"Request hash:       hash1\n" +
		"\nDescription:\nSign-in needs an account.\n\nWhich one?\n" +
		"\nAnswer:\nWrong app\n" +
		"\nFINDING  TITLE\n" +
		"f1       SQL injection\n"
	if stdout != want {
		t.Errorf("stdout =\n%s\nwant\n%s", stdout, want)
	}
}

func TestTicketsAnswer(t *testing.T) {
	var bodies []string
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /agent-tickets/{id}/answer": captureBody(&bodies, http.StatusOK,
			strings.TrimSuffix(openTicketJSON, "}")+`,"retestRequests":[{"findingId":"f1","status":"requested"}]}`),
	})
	for _, tc := range []struct {
		stdin string
		args  []string
	}{
		{"", []string{"--answer", "Use alice"}},
		{"Use alice\nand her MFA app\n", []string{"--answer", "-"}},
		{"ignored without --answer -", []string{"--request-hash", "hash2"}},
	} {
		args := append([]string{"tickets", "answer", ticket2ID}, tc.args...)
		code, stdout, stderr := runCLIInput(t, tc.stdin, args...)
		if code != 0 {
			t.Fatalf("%v: exit %d, stderr %q", tc.args, code, stderr)
		}
		if !strings.HasSuffix(stdout, "\nFINDING  RETEST\nf1       requested\n") {
			t.Errorf("%v: stdout =\n%s", tc.args, stdout)
		}
	}
	want := []string{
		`{"answer":"Use alice"}`,
		`{"answer":"Use alice\nand her MFA app"}`,
		`{"answer":null,"requestHash":"hash2"}`,
	}
	if strings.Join(bodies, "\n") != strings.Join(want, "\n") {
		t.Errorf("bodies =\n%s\nwant\n%s", strings.Join(bodies, "\n"), strings.Join(want, "\n"))
	}
}

func TestTicketsAnswerIncorrect(t *testing.T) {
	var bodies []string
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /agent-tickets/{id}/answer": captureBody(&bodies, http.StatusOK,
			strings.TrimSuffix(ticketJSON, "}")+`,"retestRequests":[]}`),
	})
	code, _, stderr := runCLIInput(t, "  Wrong app\n", "tickets", "answer", ticketID, "--incorrect", "--answer", "-", "--request-hash", "viewed")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if want := `{"answer":"Wrong app","requestHash":"viewed","responseKind":"incorrect"}`; strings.Join(bodies, "\n") != want {
		t.Errorf("bodies = %v, want %s", bodies, want)
	}

	// Not viewed and no --request-hash: no request is sent.
	code, _, stderr = runCLI(t, "tickets", "answer", ticketID, "--incorrect", "--answer", "Wrong app")
	if code != 2 || !strings.Contains(stderr, "heist tickets get") {
		t.Errorf("not viewed: exit %d, stderr %q", code, stderr)
	}
}

func TestTicketsAnswerUsage(t *testing.T) {
	reportsServer(t, nil)
	for _, args := range [][]string{
		{"tickets", "answer", ticketID, "--incorrect"},
		{"tickets", "answer", ticketID, "--incorrect", "--answer", " \n"},
		{"tickets", "answer", "not-a-uuid", "--answer", "x"},
	} {
		if code, _, stderr := runCLIInput(t, "", args...); code != 2 {
			t.Errorf("%.60v: exit %d, stderr %q", args, code, stderr)
		}
	}
}

func TestTicketsRetry(t *testing.T) {
	body := `{"retestRequests":[{"findingId":"f1","status":"requested"},{"findingId":"f2","status":"already_running"}]}`
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /agent-tickets/{id}/retry-testing": func(w http.ResponseWriter, r *http.Request) {
			if r.PathValue("id") == ticket2ID {
				body = `{"retestRequests":[{"findingId":"f1","status":"failed"},{"findingId":"f2","status":"requested"}]}`
			}
			respondJSON(http.StatusOK, body)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "tickets", "retry", ticketID)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	want := "FINDING  RETEST\nf1       requested\nf2       already_running\n"
	if stdout != want {
		t.Errorf("stdout =\n%s\nwant\n%s", stdout, want)
	}

	code, _, stderr = runCLI(t, "tickets", "retry", ticket2ID)
	if code != 3 || !strings.Contains(stderr, "1 of 2 retests couldn't be requested") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}

func TestTicketAnswerBody(t *testing.T) {
	body := ticketAnswerBody("", "", false)
	if body.Answer != nil || body.RequestHash != nil || body.ResponseKind != nil {
		t.Errorf("empty body = %+v", body)
	}
	body = ticketAnswerBody("Wrong app", "hash1", true)
	if *body.Answer != "Wrong app" || *body.RequestHash != "hash1" || *body.ResponseKind != heist.AnswerAgentTicketJSONBodyResponseKindIncorrect {
		t.Errorf("incorrect body = %+v", body)
	}
}

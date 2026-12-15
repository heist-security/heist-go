package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestFeedbackSendsTrimmedMessage(t *testing.T) {
	var bodies []string
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /feedback": captureBody(&bodies, http.StatusOK, `{"ok":true}`),
	})

	code, stdout, stderr := runCLI(t, "feedback", "  Add a severity filter  ")
	if code != 0 || stdout != "Feedback sent. Thank you!\n" {
		t.Fatalf("code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
	}
	code, _, stderr = runCLIInput(t, "From stdin\n", "feedback", "-")
	if code != 0 {
		t.Fatalf("stdin: code = %d, stderr = %q", code, stderr)
	}
	want := []string{`{"message":"Add a severity filter"}`, `{"message":"From stdin"}`}
	if strings.Join(bodies, "\n") != strings.Join(want, "\n") {
		t.Errorf("bodies = %q, want %q", bodies, want)
	}
}

func TestFeedbackRejectsEmptyMessage(t *testing.T) {
	reportsServer(t, nil)
	for _, args := range [][]string{{"feedback"}, {"feedback", "  "}} {
		if code, _, _ := runCLI(t, args...); code != 2 {
			t.Errorf("%q: code = %d, want 2", args, code)
		}
	}
}

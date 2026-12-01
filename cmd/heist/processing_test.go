package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestProcessing(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /processing":         respondJSON(http.StatusOK, `{"paused":false,"newField":"added later"}`),
		"POST /processing/pause":  respondJSON(http.StatusOK, `{"paused":true}`),
		"POST /processing/resume": respondJSON(http.StatusOK, `{"paused":false}`),
	})
	for _, tt := range []struct {
		command, stdout string
	}{
		{"status", "Paused: no\n"},
		{"pause", "Paused: yes\n"},
		{"resume", "Paused: no\n"},
	} {
		code, stdout, stderr := runCLI(t, "processing", tt.command)
		if code != 0 || stdout != tt.stdout {
			t.Errorf("%s: exit %d, stderr %q, stdout %q", tt.command, code, stderr, stdout)
		}
	}
	code, stdout, _ := runCLI(t, "processing", "status", "--json")
	if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("--json: exit %d, stdout:\n%s", code, stdout)
	}
}

func TestProcessingPauseForbidden(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /processing/pause": respondJSON(http.StatusForbidden, `{"error":{"code":"forbidden","message":"Requires Editor"}}`),
	})
	code, stdout, stderr := runCLI(t, "processing", "pause")
	if code != 1 || stdout != "" || stderr != "heist processing pause: HTTP 403: forbidden: Requires Editor\n" {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestProcessingUsageErrors(t *testing.T) {
	t.Setenv("HEIST_CLIENT_ID", "")
	for _, tt := range []struct {
		args []string
		msg  string
	}{
		{[]string{"processing"}, ""},
		{[]string{"processing", "stop"}, `heist processing: unknown command "stop"`},
		{[]string{"processing", "pause", "x"}, "heist processing pause: unexpected arguments"},
	} {
		code, stdout, stderr := runCLI(t, tt.args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tt.msg) || !strings.Contains(stderr, "Usage:\n  heist processing") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", tt.args, code, stdout, stderr)
		}
	}
}

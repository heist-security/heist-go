package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestEnvSet(t *testing.T) {
	for v, want := range map[string]bool{
		"": false, "0": false, "false": false, "FALSE": false,
		"1": true, "true": true, "yes": true, "github-actions": true,
	} {
		t.Setenv("HEIST_TEST_ENV", v)
		if got := envSet("HEIST_TEST_ENV"); got != want {
			t.Errorf("envSet with %q = %t, want %t", v, got, want)
		}
	}
}

// TestPlainHeistPrintsHelp covers plain heist outside a terminal. The
// terminal cases are in terminal_unix_test.go.
func TestPlainHeistPrintsHelp(t *testing.T) {
	for _, args := range [][]string{nil, {"help"}, {"--help"}} {
		var stdout, stderr bytes.Buffer
		code := run(args, nil, &stdout, &stderr)
		if code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), "Run heist with no command in a terminal") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, stdout.String(), stderr.String())
		}
	}
}

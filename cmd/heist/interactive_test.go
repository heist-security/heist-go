package main

import "testing"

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

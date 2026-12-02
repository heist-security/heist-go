package main

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/heist-security/heist-go/heist"
)

// Only commands that change the processing state mark it with a check mark;
// status checks show the state alone.
func TestProcessingStateStyled(t *testing.T) {
	for _, tc := range []struct {
		paused, changed bool
		want            string
	}{
		{paused: true, changed: false, want: "Processing paused\n"},
		{paused: false, changed: false, want: "Processing running\n"},
		{paused: true, changed: true, want: "✓ Processing paused\n"},
		{paused: false, changed: true, want: "✓ Processing running\n"},
	} {
		var b strings.Builder
		if err := writeProcessingState(&b, styles{on: true, palette: newPalette(true)}, tc.paused, tc.changed); err != nil {
			t.Fatal(err)
		}
		if got := ansi.Strip(b.String()); got != tc.want {
			t.Errorf("paused=%v changed=%v: output = %q, want %q", tc.paused, tc.changed, got, tc.want)
		}
	}
}

func TestWorkspaceRunStyled(t *testing.T) {
	res := &heist.GetWorkspaceRunStatusResponse{JSON200: &struct {
		Active bool `json:"active"`
	}{}}
	var b strings.Builder
	if err := writeWorkspaceRun(&b, styles{on: true, palette: newPalette(true)}, res); err != nil {
		t.Fatal(err)
	}
	if got, want := ansi.Strip(b.String()), "No workspace run under way\n"; got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

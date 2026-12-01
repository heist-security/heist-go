package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/heist-security/heist-go/heist"
)

func TestCredentialDetailStyled(t *testing.T) {
	var cred heist.Credential
	if err := json.Unmarshal([]byte(`{"id":"c1","type":"EMAIL","hint":{"email":"qa@tester.heisthq.com"},`+
		`"applications":[{"id":"a1","url":"https://app.example","isPrimary":true,"roleLevel":1}]}`), &cred); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := writeCredentialDetail(&b, styles{on: true, palette: newPalette(true)}, &cred); err != nil {
		t.Fatal(err)
	}
	want := "ID               c1\n" +
		"Type             EMAIL\n" +
		"Email            qa@tester.heisthq.com\n" +
		"Accepted invite  no\n" +
		"\n" +
		"APPLICATION  URL                  PRIMARY  PRIVILEGE  LANE\n" +
		"a1           https://app.example  yes      1          -   \n"
	if got := ansi.Strip(b.String()); got != want {
		t.Errorf("output =\n%s\nwant\n%s", got, want)
	}
}

func TestStartedStyled(t *testing.T) {
	var b strings.Builder
	if err := writeStarted(&b, styles{on: true, palette: newPalette(true)}, "Test started.", "heist credentials test-status c1"); err != nil {
		t.Fatal(err)
	}
	want := "✓ Test started.\n  Check it with: heist credentials test-status c1\n"
	if got := ansi.Strip(b.String()); got != want {
		t.Errorf("output =\n%s\nwant\n%s", got, want)
	}
}

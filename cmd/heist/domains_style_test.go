package main

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/heist-security/heist-go/heist"
)

func TestVerificationStatusStyled(t *testing.T) {
	d := heist.Domain{Id: "d1", Domain: "example.com", InScope: true, AutoInclude: true}
	var b strings.Builder
	if err := writeVerificationStatus(&b, styles{on: true, palette: newPalette(true)}, false, &d); err != nil {
		t.Fatal(err)
	}
	want := "✗ Verified: no\n" +
		"\n" +
		"Unverified domain\n" +
		"ID  DOMAIN       VERIFIED  IN SCOPE  AUTO-INCLUDE\n" +
		"d1  example.com  no        yes       yes\n"
	if got := ansi.Strip(b.String()); got != want {
		t.Errorf("output =\n%s\nwant\n%s", got, want)
	}
}

func TestVerificationStatusStyledVerified(t *testing.T) {
	var b strings.Builder
	if err := writeVerificationStatus(&b, styles{on: true, palette: newPalette(true)}, true, nil); err != nil {
		t.Fatal(err)
	}
	if got, want := ansi.Strip(b.String()), "✓ Verified: yes\n"; got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

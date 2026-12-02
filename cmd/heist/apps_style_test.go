package main

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/heist-security/heist-go/heist"
)

func TestAppsTableStyled(t *testing.T) {
	high := heist.ApplicationMaxFindingSeverity("HIGH")
	apps := []heist.Application{
		{Id: "a", Url: "https://app.example.com", InScope: true, FindingsCount: 3, MaxFindingSeverity: &high},
		{Id: "b", Url: "https://api.example.com"},
	}
	var b strings.Builder
	if err := writeAppsTable(&b, styles{on: true, palette: newPalette(true)}, apps); err != nil {
		t.Fatal(err)
	}
	want := "ID  URL                      IN SCOPE  FINDINGS  MAX SEVERITY\n" +
		"a   https://app.example.com  yes       3         HIGH\n" +
		"b   https://api.example.com  no        0         -\n"
	if got := stripStyled(b.String()); got != want {
		t.Errorf("output =\n%s\nwant\n%s", got, want)
	}
}

// stripStyled removes styling and the padding styled tables add after the
// last column.
func stripStyled(out string) string {
	lines := strings.Split(ansi.Strip(out), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " ")
	}
	return strings.Join(lines, "\n")
}

func TestAppDetailStyled(t *testing.T) {
	errMsg := "unreachable"
	app := &heist.ApplicationDetail{
		Id:     "a",
		Url:    "https://app.example.com",
		Domain: "example.com",
		Documentation: []heist.ApplicationDocumentation{
			{Id: "d", DocumentationType: "url", Status: "FAILED", ErrorMessage: &errMsg},
		},
	}
	var b strings.Builder
	if err := writeAppDetail(&b, styles{on: true, palette: newPalette(true)}, app); err != nil {
		t.Fatal(err)
	}
	want := "URL               https://app.example.com\n" +
		"ID                a\n" +
		"Domain            example.com\n" +
		"In scope          no\n" +
		"Main target       no\n" +
		"Requires review   no\n" +
		"Missing auth      no\n" +
		"Findings          0\n" +
		"URLs              0\n" +
		"Sub-applications  0\n" +
		"\n" +
		"Documentation\n" +
		"ID  TYPE  STATUS  URL  ERROR\n" +
		"d   url   FAILED  -    unreachable\n"
	if got := stripStyled(b.String()); got != want {
		t.Errorf("output =\n%s\nwant\n%s", got, want)
	}
}

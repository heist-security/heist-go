package main

import (
	"strings"
	"testing"

	"github.com/heist-security/heist-go/heist"
)

func TestRoutesTableStyledShortensURL(t *testing.T) {
	high := heist.RouteMaxFindingSeverity("HIGH")
	routes := []heist.Route{{
		Id: "r1", RouteType: "API", HttpMethods: []string{"GET"},
		Url:         "https://api.example.com/v1/organizations/members/invitations",
		AccessLevel: "PUBLIC", FindingsCount: 2, MaxFindingSeverity: &high,
	}}
	var b strings.Builder
	if err := writeRoutesTable(&b, styles{on: true, width: 80, palette: newPalette(true)}, routes); err != nil {
		t.Fatal(err)
	}
	want := "ID  TYPE  METHODS  URL                            ACCESS  FINDINGS  MAX SEVERITY\n" +
		"r1  API   GET      https://api.example.com/v1/o…  PUBLIC  2         HIGH\n"
	if got := stripStyled(b.String()); got != want {
		t.Errorf("output =\n%s\nwant\n%s", got, want)
	}
}

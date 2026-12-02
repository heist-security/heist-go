package main

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/heist-security/heist-go/heist"
)

// Usage periods show the UTC dates of their first and last days: the dates
// don't shift with the local time zone, and the API's exclusive end isn't
// shown as a day of the period.
func TestPentestRouteUsageStyledPeriodIsUTC(t *testing.T) {
	newYork, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	local := time.Local
	time.Local = newYork
	t.Cleanup(func() { time.Local = local })

	u := &heist.PentestRouteUsage{Start: "2026-12-01T00:00:00Z", End: "2027-01-01T00:00:00Z", CheckedRouteCount: 42}
	var b strings.Builder
	if err := writePentestRouteUsage(&b, styles{on: true, palette: newPalette(true)}, u); err != nil {
		t.Fatal(err)
	}
	if got, want := ansi.Strip(b.String()), "Period          2026-12-01 to 2026-12-31\n"; !strings.HasPrefix(got, want) {
		t.Errorf("output =\n%s\nwant it to start with\n%s", got, want)
	}
}

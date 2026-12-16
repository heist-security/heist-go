package main

import (
	"net/http"
	"strings"
	"testing"
)

const (
	usageJSON = `{"periodStart":"2026-11-01T00:00:00Z","periodEnd":"2026-12-01T00:00:00Z",` +
		`"reviewedFileCount":1200,"checkedRouteCount":340,"monthlyFileQuota":5000,"monthlyRouteQuota":null,` +
		`"prReviewCount":12,"monthlyPrReviewQuota":100,"includedFileQuota":1000,"includedRouteQuota":null,` +
		`"includedPrReviewQuota":50,"reviewedFilePriceCents":2,"checkedRoutePriceCents":15,"prReviewPriceCents":100,` +
		`"initialPentestBurst":false,"whiteboxAllowed":true,"grayboxAllowed":false,"prReviewsAllowed":true,` +
		`"overageSpendCents":405,"newField":"added later"}`
	usageDetail = "Period:                 2026-11-01T00:00:00Z to 2026-12-01T00:00:00Z\n" +
		"Overage spend:          4.05 EUR\n" +
		"Graybox allowed:        no\n" +
		"Whitebox allowed:       yes\n" +
		"PR reviews allowed:     yes\n" +
		"Initial pentest burst:  no\n" +
		"\n" +
		"METRIC           USED  LIMIT  INCLUDED  UNIT PRICE (CENTS)\n" +
		"FILE_REVIEWS     1200  5000   1000      2\n" +
		"ENDPOINT_CHECKS  340   -      -         15\n" +
		"PR_REVIEWS       12    100    50        100\n"
)

func TestUsage(t *testing.T) {
	var bodies []string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /usage":         respondJSON(http.StatusOK, usageJSON),
		"POST /usage/limits": captureBody(&bodies, http.StatusOK, usageJSON),
	})
	for _, args := range [][]string{
		{"get"},
		{"set-limit", "file-reviews", "5000"},
	} {
		code, stdout, stderr := runCLI(t, append([]string{"usage"}, args...)...)
		if code != 0 || stdout != usageDetail {
			t.Errorf("%v: exit %d, stderr %q, stdout =\n%s\nwant\n%s", args, code, stderr, stdout, usageDetail)
		}
		code, stdout, _ = runCLI(t, append([]string{"usage"}, append(args, "--json")...)...)
		if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
			t.Errorf("%v --json: exit %d, stdout:\n%s", args, code, stdout)
		}
	}
	runCLI(t, "usage", "set-limit", "PR_REVIEWS", "0")
	want := `{"limit":5000,"metric":"FILE_REVIEWS"}` + "\n" +
		`{"limit":5000,"metric":"FILE_REVIEWS"}` + "\n" +
		`{"limit":0,"metric":"PR_REVIEWS"}`
	if got := strings.Join(bodies, "\n"); got != want {
		t.Errorf("requests =\n%s\nwant\n%s", got, want)
	}
}

func TestUsageSetLimitNegative(t *testing.T) {
	for _, args := range [][]string{
		{"file-reviews", "-1"},
		{"file-reviews", "--", "-1"},
	} {
		code, _, stderr := runCLI(t, append([]string{"usage", "set-limit"}, args...)...)
		if want := `invalid limit "-1": want a whole number, 0 or more`; code != 2 || !strings.Contains(stderr, want) {
			t.Errorf("%v: exit %d, stderr %q, want 2 and %q", args, code, stderr, want)
		}
	}
}

func TestUsagePentestRoutes(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /usage/pentest-routes": respondJSON(http.StatusOK, `{"start":"2026-12-01T00:00:00Z",`+
			`"end":"2027-01-01T00:00:00Z","checkedRouteCount":42,"monthlyRouteQuota":null,"newField":"added later"}`),
	})
	want := "Period:          2026-12-01T00:00:00Z to 2027-01-01T00:00:00Z\n" +
		"Routes checked:  42\n" +
		"Monthly limit:   -\n"
	code, stdout, stderr := runCLI(t, "usage", "pentest-routes")
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	code, stdout, _ = runCLI(t, "usage", "pentest-routes", "--json")
	if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("--json: exit %d, stdout:\n%s", code, stdout)
	}
}

func TestUsageCodeReview(t *testing.T) {
	var query string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /usage/code-review": func(w http.ResponseWriter, r *http.Request) {
			query = r.URL.RawQuery
			respondJSON(http.StatusOK, `{"reviewedFileCount":1200,"monthlyFileQuota":null,"newField":"added later"}`)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "usage", "code-review", "--start", "2026-11-01T00:00:00Z", "--end", "2026-12-01T00:00:00Z")
	want := "Reviewed files:      1200\n" +
		"Monthly file limit:  -\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	if want := "start=2026-11-01T00%3A00%3A00Z&end=2026-12-01T00%3A00%3A00Z"; query != want {
		t.Errorf("query = %s, want %s", query, want)
	}
	code, stdout, _ = runCLI(t, "usage", "code-review", "--start", "a", "--end", "b", "--json")
	if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("--json: exit %d, stdout:\n%s", code, stdout)
	}
}

func TestUsageSetLimitForbidden(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /usage/limits": respondJSON(http.StatusForbidden, `{"error":{"code":"FORBIDDEN","message":"Admin role required"}}`),
	})
	code, stdout, stderr := runCLI(t, "usage", "set-limit", "endpoint_checks", "10")
	if code != 1 || stdout != "" || stderr != "heist usage set-limit: HTTP 403: FORBIDDEN: Admin role required\n" {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestUsageUsageErrors(t *testing.T) {
	t.Setenv("HEIST_CLIENT_ID", "")
	for _, tt := range []struct {
		args []string
		msg  string
	}{
		{[]string{"usage"}, ""},
		{[]string{"usage", "get", "x"}, "unexpected arguments"},
		{[]string{"usage", "pentest-routes", "x"}, "unexpected arguments"},
		{[]string{"usage", "code-review", "--start", "2026-11-01"}, "--start and --end are required"},
		{[]string{"usage", "set-limit", "file_reviews"}, "expected a metric and a limit"},
		{[]string{"usage", "set-limit", "--", "file_reviews", "-1"}, `invalid limit "-1"`},
		{[]string{"usage", "set-limit", "file_reviews", "lots"}, `invalid limit "lots"`},
	} {
		code, stdout, stderr := runCLI(t, tt.args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tt.msg) || !strings.Contains(stderr, "Usage:\n  heist usage") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tt.args, code, stdout, stderr)
		}
	}
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/heist-security/heist-go/heist"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func newUsageCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "usage",
		Short: "Show usage and set usage limits",
		Long:  "Show usage for the current billing period, pentest route usage for the current\nmonth and code reviews in a date range, and set monthly usage limits.\n\n" + envUsage,
	})
	cmd.AddCommand(newUsageGetCmd(), newUsagePentestRoutesCmd(), newUsageCodeReviewCmd(), newUsageSetLimitCmd())
	return cmd
}

func intOrDash(n *int) string {
	if n == nil {
		return "-"
	}
	return strconv.Itoa(*n)
}

// writeUsage writes usage for the billing period, with one table row per
// metric that `usage set-limit` accepts.
func writeUsage(w io.Writer, s styles, u *heist.WorkspaceUsage) error {
	overage := "-"
	if c := u.OverageSpendCents; c != nil {
		overage = fmt.Sprintf("%d.%02d EUR", *c/100, *c%100)
	}
	fields := fieldWriter{s: s}
	fields.add("Period", s.period(u.PeriodStart, u.PeriodEnd))
	fields.add("Overage spend", overage)
	fields.add("Graybox allowed", yesNo(u.GrayboxAllowed))
	fields.add("Whitebox allowed", yesNo(u.WhiteboxAllowed))
	fields.add("PR reviews allowed", yesNo(u.PrReviewsAllowed))
	fields.add("Initial pentest burst", yesNo(u.InitialPentestBurst))
	if err := fields.write(w); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	return writeTable(w, s, []string{"METRIC", "USED", "LIMIT", "INCLUDED", "UNIT PRICE (CENTS)"}, [][]string{
		{"FILE_REVIEWS", strconv.Itoa(u.ReviewedFileCount), intOrDash(u.MonthlyFileQuota), intOrDash(u.IncludedFileQuota), strconv.Itoa(u.ReviewedFilePriceCents)},
		{"ENDPOINT_CHECKS", strconv.Itoa(u.CheckedRouteCount), intOrDash(u.MonthlyRouteQuota), intOrDash(u.IncludedRouteQuota), strconv.Itoa(u.CheckedRoutePriceCents)},
		{"PR_REVIEWS", strconv.Itoa(u.PrReviewCount), intOrDash(u.MonthlyPrReviewQuota), intOrDash(u.IncludedPrReviewQuota), strconv.Itoa(u.PrReviewPriceCents)},
	})
}

// printUsageResult prints the API's JSON response body if asJSON is set, and
// the usage otherwise.
func printUsageResult(cmd *cobra.Command, asJSON bool, body json.RawMessage, u *heist.WorkspaceUsage) error {
	if asJSON {
		return writeJSON(cmd.OutOrStdout(), body)
	}
	return printStyled(cmd, func(w io.Writer, s styles) error {
		return writeUsage(w, s, u)
	})
}

func newUsageGetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get",
		Short: "Show usage for the current billing period",
		Long: `Show usage for the current billing period: file reviews, endpoint checks and PR
reviews with their monthly limits, included allowances and unit prices, the
overage spend, and whether testing is currently allowed. A dash means no
allowance is configured.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := newClient()
			if err != nil {
				return err
			}
			body, u, err := getUsage(cmd.Context(), client)
			if err != nil {
				return err
			}
			return printUsageResult(cmd, asJSON, body, u)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func getUsage(ctx context.Context, client *heist.ClientWithResponses) (json.RawMessage, *heist.WorkspaceUsage, error) {
	res, err := client.GetWorkspaceUsageWithResponse(ctx)
	if err != nil {
		return nil, nil, err
	}
	if res.JSON200 == nil {
		return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res.Body, res.JSON200, nil
}

// writePentestRouteUsage writes pentest route usage for the calendar month.
func writePentestRouteUsage(w io.Writer, s styles, u *heist.PentestRouteUsage) error {
	fields := fieldWriter{s: s}
	fields.add("Period", s.period(u.Start, u.End))
	fields.add("Routes checked", strconv.Itoa(u.CheckedRouteCount))
	fields.add("Monthly limit", intOrDash(u.MonthlyRouteQuota))
	return fields.write(w)
}

func newUsagePentestRoutesCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "pentest-routes",
		Short: "Show pentest route usage for the current month",
		Long: `Show pentest route usage for the current UTC calendar month: the number of
distinct routes per assessment with checks created this month, regardless of
outcome, and the monthly route limit. A dash means no allowance is configured.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := newClient()
			if err != nil {
				return err
			}
			body, u, err := getPentestRouteUsage(cmd.Context(), client)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), body)
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writePentestRouteUsage(w, s, u)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func getPentestRouteUsage(ctx context.Context, client *heist.ClientWithResponses) (json.RawMessage, *heist.PentestRouteUsage, error) {
	res, err := client.GetPentestRouteUsageWithResponse(ctx)
	if err != nil {
		return nil, nil, err
	}
	if res.JSON200 == nil {
		return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res.Body, res.JSON200, nil
}

func newUsageSetLimitCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "set-limit <metric> <limit>",
		Short: "Set a monthly usage limit",
		Long: `Set the monthly usage limit for one metric, and show the updated usage. The
metric is FILE_REVIEWS, ENDPOINT_CHECKS or PR_REVIEWS. A limit above the
included allowance needs billing to be set up, and enables overage billing.
The limit is a whole number, 0 or more. Requires the Admin role.

  heist usage set-limit file-reviews 5000

` + envUsage,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 2 {
				return usageErrorf("expected a metric and a limit")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			limit, err := strconv.Atoi(args[1])
			if err != nil || limit < 0 {
				return invalidLimit(args[1])
			}
			body := heist.UpdateUsageLimitJSONRequestBody{
				Metric: heist.UpdateUsageLimitJSONBodyMetric(apiEnum(args[0])),
				Limit:  limit,
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			resBody, u, err := setUsageLimit(cmd.Context(), client, body)
			if err != nil {
				return err
			}
			return printUsageResult(cmd, asJSON, resBody, u)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	// A negative limit such as -1 parses as unknown shorthand flags; report it
	// as the invalid limit it is.
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		if e, ok := errors.AsType[*pflag.NotExistError](err); ok {
			if s := e.GetSpecifiedShortnames(); s != "" && s[0] >= '0' && s[0] <= '9' {
				return invalidLimit("-" + s)
			}
		}
		return usageError{err}
	})
	return cmd
}

func invalidLimit(s string) error {
	return usageErrorf("invalid limit %q: want a whole number, 0 or more", s)
}

func setUsageLimit(ctx context.Context, client *heist.ClientWithResponses, body heist.UpdateUsageLimitJSONRequestBody) (json.RawMessage, *heist.WorkspaceUsage, error) {
	res, err := client.UpdateUsageLimitWithResponse(ctx, body)
	if err != nil {
		return nil, nil, err
	}
	if res.JSON200 == nil {
		return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res.Body, res.JSON200, nil
}

func newUsageCodeReviewCmd() *cobra.Command {
	var start, end string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "code-review",
		Short: "Show file reviews completed in a date range",
		Long: `Show the file reviews completed from --start (inclusive) to --end (exclusive),
counting a file reviewed again in another scan each time, and the monthly
file limit. Matches the Heist dashboard for the same range. A dash means no
allowance is configured.

  heist usage code-review --start 2026-11-01T00:00:00Z --end 2026-12-01T00:00:00Z

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if start == "" || end == "" {
				return usageErrorf("--start and --end are required")
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := getCodeReviewUsage(cmd.Context(), client, heist.GetCodeReviewUsageParams{Start: start, End: end})
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			u := res.JSON200
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeCodeReviewUsage(w, s, u.ReviewedFileCount, u.MonthlyFileQuota)
			})
		},
	}
	cmd.Flags().StringVar(&start, "start", "", "ISO 8601 `time` the range starts at (required)")
	cmd.Flags().StringVar(&end, "end", "", "ISO 8601 `time` the range ends before (required)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// getCodeReviewUsage returns a 200 response with the file reviews completed
// in a date range.
func getCodeReviewUsage(ctx context.Context, client *heist.ClientWithResponses, params heist.GetCodeReviewUsageParams) (*heist.GetCodeReviewUsageResponse, error) {
	res, err := client.GetCodeReviewUsageWithResponse(ctx, &params)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func writeCodeReviewUsage(w io.Writer, s styles, reviewed int, monthlyLimit *int) error {
	fields := fieldWriter{s: s}
	fields.add("Reviewed files", strconv.Itoa(reviewed))
	fields.add("Monthly file limit", intOrDash(monthlyLimit))
	return fields.write(w)
}

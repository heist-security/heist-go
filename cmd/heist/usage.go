package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"text/tabwriter"

	"github.com/heist-security/heist-go/heist"
	"github.com/spf13/cobra"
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
func writeUsage(w io.Writer, u *heist.WorkspaceUsage) error {
	overage := "-"
	if c := u.OverageSpendCents; c != nil {
		overage = fmt.Sprintf("%d.%02d EUR", *c/100, *c%100)
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "Period:\t%s to %s\n", u.PeriodStart, u.PeriodEnd)
	fmt.Fprintf(tw, "Overage spend:\t%s\n", overage)
	fmt.Fprintf(tw, "Graybox allowed:\t%s\n", yesNo(u.GrayboxAllowed))
	fmt.Fprintf(tw, "Whitebox allowed:\t%s\n", yesNo(u.WhiteboxAllowed))
	fmt.Fprintf(tw, "PR reviews allowed:\t%s\n", yesNo(u.PrReviewsAllowed))
	fmt.Fprintf(tw, "Initial pentest burst:\t%s\n", yesNo(u.InitialPentestBurst))
	if err := tw.Flush(); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	return writeRows(w, []string{"METRIC", "USED", "LIMIT", "INCLUDED", "UNIT PRICE (CENTS)"}, [][]string{
		{"FILE_REVIEWS", strconv.Itoa(u.ReviewedFileCount), intOrDash(u.MonthlyFileQuota), intOrDash(u.IncludedFileQuota), strconv.Itoa(u.ReviewedFilePriceCents)},
		{"ENDPOINT_CHECKS", strconv.Itoa(u.CheckedRouteCount), intOrDash(u.MonthlyRouteQuota), intOrDash(u.IncludedRouteQuota), strconv.Itoa(u.CheckedRoutePriceCents)},
		{"PR_REVIEWS", strconv.Itoa(u.PrReviewCount), intOrDash(u.MonthlyPrReviewQuota), intOrDash(u.IncludedPrReviewQuota), strconv.Itoa(u.PrReviewPriceCents)},
	})
}

// writeUsageResult writes the API's JSON response body if asJSON is set, and
// the usage otherwise.
func writeUsageResult(w io.Writer, asJSON bool, body json.RawMessage, u *heist.WorkspaceUsage) error {
	if asJSON {
		return writeJSON(w, body)
	}
	return writeUsage(w, u)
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
			return writeUsageResult(cmd.OutOrStdout(), asJSON, body, u)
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
func writePentestRouteUsage(w io.Writer, u *heist.PentestRouteUsage) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "Period:\t%s to %s\n", u.Start, u.End)
	fmt.Fprintf(tw, "Routes checked:\t%d\n", u.CheckedRouteCount)
	fmt.Fprintf(tw, "Monthly limit:\t%s\n", intOrDash(u.MonthlyRouteQuota))
	return tw.Flush()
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
			return writePentestRouteUsage(cmd.OutOrStdout(), u)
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
Requires the Admin role.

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
				return usageErrorf("invalid limit %q", args[1])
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
			return writeUsageResult(cmd.OutOrStdout(), asJSON, resBody, u)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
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
			return writeCodeReviewUsage(cmd.OutOrStdout(), u.ReviewedFileCount, u.MonthlyFileQuota)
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

func writeCodeReviewUsage(w io.Writer, reviewed int, monthlyLimit *int) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "Reviewed files:\t%d\n", reviewed)
	fmt.Fprintf(tw, "Monthly file limit:\t%s\n", intOrDash(monthlyLimit))
	return tw.Flush()
}

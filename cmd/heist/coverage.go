package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"

	"github.com/heist-security/heist-go/heist"
	"github.com/spf13/cobra"
)

func newCoverageCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "coverage",
		Short: "Show how much of each target Heist has tested",
		Long:  "Show how much of each target Heist has tested.\n\n" + envUsage,
	})
	cmd.AddCommand(newCoverageListCmd())
	return cmd
}

func newCoverageListCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List testing coverage by repository and root application",
		Long: `List saved testing coverage from each target's latest attempt, newest updated
first: one entry per code review repository (WHITEBOX) and root application
(GRAYBOX). Targets without saved coverage are omitted.

For WHITEBOX, COMPLETED and REMAINING count files reviewed and still to review.
For GRAYBOX, they count required checks resolved and still pending, and
UNRESOLVED counts checks that ended without resolving required work, for
example blocked or inconclusive. Resolved checks include skip decisions, so
they don't mean the target is free of vulnerabilities. BUDGET LIMITED means the
latest attempt stopped because the testing budget ran out.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := listTestingCoverage(cmd.Context(), client)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeTestingCoverage(w, s, *res.JSON200)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// listTestingCoverage returns the workspace's testing coverage. The response
// has a 200 body.
func listTestingCoverage(ctx context.Context, client *heist.ClientWithResponses) (*heist.ListTestingCoverageResponse, error) {
	res, err := client.ListTestingCoverageWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func writeTestingCoverage(w io.Writer, s styles, coverage []heist.TestingCoverage) error {
	rows := make([][]string, len(coverage))
	for i, c := range coverage {
		rows[i] = []string{
			string(c.Mode), oneLine(c.TargetName),
			strconv.Itoa(c.CompletedCount), strconv.Itoa(c.RemainingCount), strconv.Itoa(c.UnresolvedCount),
			yesNo(c.BudgetLimited), s.time(c.UpdatedAt),
		}
	}
	return writeTableFlex(w, s, []string{"MODE", "TARGET", "COMPLETED", "REMAINING", "UNRESOLVED", "BUDGET LIMITED", "UPDATED"}, rows, 1)
}

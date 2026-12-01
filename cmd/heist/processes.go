package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/heist-security/heist-go/heist"
	"github.com/spf13/cobra"
)

// runPollInterval is how often `heist pentest graybox --wait` checks whether
// the workspace run has ended.
var runPollInterval = 5 * time.Second

func newProcessesCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "processes",
		Short: "Show running and past processes, and whether a workspace run is under way",
		Long: `Show running and past processes, such as application and route testing,
retests, code reviews and graybox pentests, and whether a workspace-wide run
is under way.

` + envUsage,
	})
	cmd.AddCommand(
		newProcessesListCmd(),
		newProcessesPastCmd(),
		newProcessesRunStatusCmd(),
	)
	return cmd
}

func newProcessesListCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List running processes",
		Long: `List running application, route, retest, code review and graybox pentest
processes. The list can be empty between batches of a workspace run; use
heist processes run-status to see whether one is under way.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := listProcesses(cmd.Context(), client)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return writeProcesses(cmd.OutOrStdout(), *res.JSON200)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// listProcesses returns the running processes. The response has a 200 body.
func listProcesses(ctx context.Context, client *heist.ClientWithResponses) (*heist.ListProcessesResponse, error) {
	res, err := client.ListProcessesWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func newProcessesPastCmd() *cobra.Command {
	var limit int
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "past",
		Short: "List ended processes, newest first",
		Long: `List ended application, route and code review processes, newest first. History
reaches back as far as the API retains it (30 days by default). Follows
pagination and prints every process unless --limit is given.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if limit < 0 {
				return usageErrorf("--limit must not be negative")
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			raw, err := listPastProcesses(cmd.Context(), client, limit)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), raw)
			}
			processes, err := decodeAll[heist.Process](raw)
			if err != nil {
				return err
			}
			return writeProcesses(cmd.OutOrStdout(), processes)
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 0, "print at most `n` processes (default all)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print a JSON array of processes")
	return cmd
}

// listPastProcesses follows the cursor and returns up to limit ended
// processes, or all when limit is 0, as the API's JSON.
func listPastProcesses(ctx context.Context, client *heist.ClientWithResponses, limit int) ([]json.RawMessage, error) {
	var params heist.ListPastProcessesParams
	params.Limit = pageSize(limit)
	items := []json.RawMessage{}
	for {
		res, err := client.ListPastProcessesWithResponse(ctx, &params)
		if err != nil {
			return nil, err
		}
		if res.JSON200 == nil {
			return nil, fmt.Errorf("unexpected %s response", res.Status())
		}
		var page struct {
			Items []json.RawMessage `json:"items"`
		}
		if err := json.Unmarshal(res.Body, &page); err != nil {
			return nil, err
		}
		for _, item := range page.Items {
			items = append(items, item)
			if len(items) == limit {
				return items, nil
			}
		}
		next := res.JSON200.NextCursor
		if next == nil || *next == "" {
			return items, nil
		}
		params.Cursor = next
	}
}

func writeProcesses(w io.Writer, processes []heist.Process) error {
	rows := make([][]string, len(processes))
	for i, p := range processes {
		rows[i] = []string{p.WorkflowProcessId, string(p.Status), orDash(p.Tag), processTarget(p), orDash(p.StartedAt), orDash(p.EndedAt)}
	}
	return writeRows(w, []string{"WORKFLOW", "STATUS", "TAG", "TARGET", "STARTED", "ENDED"}, rows)
}

// processTarget describes what a process works on: the retested finding,
// the route, the repository under code review, or the application.
func processTarget(p heist.Process) string {
	switch {
	case p.FindingId != nil:
		return "finding " + *p.FindingId
	case p.RouteId != nil:
		return "route " + *p.RouteId
	case p.Repository != nil:
		parts := []string{p.Repository.Owner}
		if p.Repository.Project != nil && *p.Repository.Project != "" {
			parts = append(parts, *p.Repository.Project)
		}
		return "repository " + strings.Join(append(parts, p.Repository.Name), "/")
	case p.ApplicationId != nil:
		return "application " + *p.ApplicationId
	}
	return "-"
}

func newProcessesRunStatusCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "run-status",
		Short: "Show whether a workspace run is under way",
		Long: `Show whether a workspace-wide run is under way: information gathering, a
pentest, a graybox pentest or sign-up.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := getWorkspaceRun(cmd.Context(), client)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return writeWorkspaceRun(cmd.OutOrStdout(), res)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// getWorkspaceRun returns whether a workspace run is under way. The response
// has a 200 body.
func getWorkspaceRun(ctx context.Context, client *heist.ClientWithResponses) (*heist.GetWorkspaceRunStatusResponse, error) {
	res, err := client.GetWorkspaceRunStatusWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

// waitForWorkspaceRun polls the workspace run status every runPollInterval
// until no run is active, and returns the final status. If update is not nil,
// it is called with each status read, including the last.
func waitForWorkspaceRun(ctx context.Context, client *heist.ClientWithResponses, update func(*heist.GetWorkspaceRunStatusResponse)) (*heist.GetWorkspaceRunStatusResponse, error) {
	for {
		res, err := getWorkspaceRun(ctx, client)
		if err != nil {
			return nil, err
		}
		if update != nil {
			update(res)
		}
		if !res.JSON200.Active {
			return res, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(runPollInterval):
		}
	}
}

// writeWorkspaceRun writes whether a workspace run is under way. res must
// have a 200 body.
func writeWorkspaceRun(w io.Writer, res *heist.GetWorkspaceRunStatusResponse) error {
	_, err := fmt.Fprintf(w, "Active: %s\n", yesNo(res.JSON200.Active))
	return err
}

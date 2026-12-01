package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/heist-security/heist-go/heist"
	"github.com/spf13/cobra"
)

func newTracesCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "traces",
		Short: "Show what Heist's agents did",
		Long: `Show agent runs (trace threads) and the events in each: what an agent did, in
order, with its tool calls and reasoning. Sensitive values are masked when
events are recorded.

` + envUsage,
	})
	cmd.AddCommand(
		newTracesListCmd(),
		newTracesAgentsCmd(),
		newTracesEventsCmd(),
		newTracesGetEventCmd(),
	)
	return cmd
}

func newTracesListCmd() *cobra.Command {
	var agents []string
	var session string
	var lookback time.Duration
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List agent runs, most recently updated first",
		Long: `List agent runs, most recently updated first. The API returns at most 50.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var params heist.ListTraceSummariesParams
			if lookback != 0 {
				if lookback < time.Minute {
					return usageErrorf("--lookback must be at least 1m")
				}
				minutes := int(lookback / time.Minute)
				params.LookbackMinutes = &minutes
			}
			if session != "" {
				params.SessionId = &session
			}
			if len(agents) > 0 {
				params.AgentNames = &agents
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := client.ListTraceSummariesWithResponse(cmd.Context(), &params)
			if err != nil {
				return err
			}
			if res.JSON200 == nil {
				return fmt.Errorf("unexpected %s response", res.Status())
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeTraceSummaries(w, s, *res.JSON200)
			})
		},
	}
	f := cmd.Flags()
	f.StringSliceVar(&agents, "agent", nil, "only these agents, comma-separated or repeated;\nheist traces agents lists them")
	f.StringVar(&session, "session", "", "only the run with this session `id`")
	f.DurationVar(&lookback, "lookback", 0, "only runs updated within this `duration`, for example 2h")
	f.BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func writeTraceSummaries(w io.Writer, s styles, traces []heist.TraceSummary) error {
	rows := make([][]string, len(traces))
	for i, t := range traces {
		target := t.RouteUrl
		if target == nil {
			target = t.ApplicationUrl
		}
		rows[i] = []string{t.ThreadId, t.AgentName, string(t.Status), s.time(t.LastUpdate), orDash(target), orDash(t.LastSummary)}
	}
	return writeTable(w, s, []string{"THREAD", "AGENT", "STATUS", "UPDATED", "TARGET", "LAST SUMMARY"}, rows)
}

func newTracesAgentsCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "agents",
		Short: "List the agents that have traces",
		Long:  "List the names of agents that have at least one trace, one per line.\n\n" + envUsage,
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := client.ListTraceAgentNamesWithResponse(cmd.Context())
			if err != nil {
				return err
			}
			if res.JSON200 == nil {
				return fmt.Errorf("unexpected %s response", res.Status())
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			for _, name := range *res.JSON200 {
				if _, err := fmt.Fprintln(cmd.OutOrStdout(), name); err != nil {
					return err
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func newTracesEventsCmd() *cobra.Command {
	var after string
	var limit int
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "events <thread-id>",
		Short: "List what one agent run did, in order",
		Long: `List what one agent run did, in order, following pagination. Prints every
event unless --limit is given. Tool arguments, results and reasoning are left
out; heist traces get-event shows them for one event.

While the agent is still running, pass the last SEQ printed as --after to read
only newer events.

` + envUsage,
		Args: oneArg("thread ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if limit < 0 {
				return usageErrorf("--limit must not be negative")
			}
			if after != "" {
				if _, err := strconv.ParseUint(after, 10, 64); err != nil {
					return usageErrorf("--after: invalid seq %q", after)
				}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			raw, err := listTraceEvents(cmd.Context(), client, args[0], after, limit)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), raw)
			}
			events, err := decodeAll[heist.TraceEventItem](raw)
			if err != nil {
				return err
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeTraceEvents(w, s, events)
			})
		},
	}
	cmd.Flags().StringVar(&after, "after", "", "only events after this `seq`")
	cmd.Flags().IntVar(&limit, "limit", 0, "print at most `n` events (default all)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print a JSON array of events")
	return cmd
}

// listTraceEvents returns up to limit events of a thread after the seq
// after, or from the start when after is empty, as the API's JSON. A limit of
// 0 returns all of them.
func listTraceEvents(ctx context.Context, client *heist.ClientWithResponses, threadID, after string, limit int) ([]json.RawMessage, error) {
	params := heist.ListTraceEventsParams{Limit: pageSize(limit)}
	if after != "" {
		params.Cursor = &after
	}
	return listCursor(limit, func(cursor *string) ([]byte, *string, error) {
		if cursor != nil {
			params.Cursor = cursor
		}
		res, err := client.ListTraceEventsWithResponse(ctx, threadID, &params)
		if err != nil {
			return nil, nil, err
		}
		if res.JSON200 == nil {
			return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
		}
		return res.Body, res.JSON200.NextCursor, nil
	})
}

// durationMs formats a duration in milliseconds, or "-" if there is none.
func durationMs(ms *int) string {
	if ms == nil {
		return "-"
	}
	return (time.Duration(*ms) * time.Millisecond).String()
}

func writeTraceEvents(w io.Writer, s styles, events []heist.TraceEventItem) error {
	rows := make([][]string, len(events))
	for i, e := range events {
		rows[i] = []string{strconv.Itoa(e.Seq), e.Id, s.time(e.CreatedAt), e.EventType, orDash(e.ToolName), durationMs(e.DurationMs), orDash(e.SummaryText)}
	}
	return writeTable(w, s, []string{"SEQ", "ID", "CREATED", "TYPE", "TOOL", "DURATION", "SUMMARY"}, rows)
}

func newTracesGetEventCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get-event <thread-id> <event-id>",
		Short: "Show one trace event with its tool call and reasoning",
		Long: `Show one trace event with its tool arguments, tool result and reasoning.
Sensitive values were masked when the event was recorded.

` + envUsage,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 2 {
				return usageErrorf("expected a thread ID and an event ID")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := client.GetTraceEventWithResponse(cmd.Context(), args[0], args[1])
			if err != nil {
				return err
			}
			if res.JSON200 == nil {
				return fmt.Errorf("unexpected %s response", res.Status())
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeTraceEvent(w, s, res.JSON200)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func writeTraceEvent(w io.Writer, s styles, e *heist.TraceEvent) error {
	fields := fieldWriter{s: s}
	field := func(label string, value *string) {
		if value != nil {
			fields.add(label, oneLine(*value))
		}
	}
	seq := strconv.Itoa(e.Seq)
	field("ID", &e.Id)
	field("Seq", &seq)
	field("Type", &e.EventType)
	field("Agent", &e.AgentName)
	field("Thread", &e.ThreadId)
	field("Session", &e.SessionId)
	if e.StepNumber != nil {
		step := strconv.Itoa(*e.StepNumber)
		field("Step", &step)
	}
	field("Tool", e.ToolName)
	field("Tool call", e.ToolCallId)
	if e.DurationMs != nil {
		d := durationMs(e.DurationMs)
		field("Duration", &d)
	}
	field("URL", e.Url)
	field("Screenshot", e.ScreenshotUrl)
	created := s.time(e.CreatedAt)
	field("Created", &created)
	if err := fields.write(w); err != nil {
		return err
	}

	for _, sec := range []struct {
		title string
		text  *string
	}{
		{"Summary", e.SummaryText},
		{"Reasoning", e.ReasoningText},
		{"Arguments", e.ArgsJson},
		{"Result", e.ResultJson},
	} {
		if sec.text == nil || strings.TrimSpace(*sec.text) == "" {
			continue
		}
		if err := s.section(w, sec.title, *sec.text); err != nil {
			return err
		}
	}
	return nil
}

func newExplorationCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "exploration",
		Short: "Show the pages Heist's agents have visited",
		Long:  "Show the pages Heist's agents have visited: the exploration map.\n\n" + envUsage,
	})
	cmd.AddCommand(newExplorationListCmd())
	return cmd
}

func newExplorationListCmd() *cobra.Command {
	var session string
	var limit int
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the pages agents have visited, oldest first",
		Long: `List the pages agents have visited, oldest first, following pagination. Covers
the newest 5,000 steps. Prints every step unless --limit is given.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if limit < 0 {
				return usageErrorf("--limit must not be negative")
			}
			params := heist.ListExplorationStepsParams{Limit: pageSize(limit)}
			if session != "" {
				params.SessionId = &session
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			raw, err := listExplorationSteps(cmd.Context(), client, params, limit)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), raw)
			}
			steps, err := decodeAll[heist.ExplorationStep](raw)
			if err != nil {
				return err
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeExplorationSteps(w, s, steps)
			})
		},
	}
	cmd.Flags().StringVar(&session, "session", "", "only the run with this session `id` (default the\nwhole workspace)")
	cmd.Flags().IntVar(&limit, "limit", 0, "print at most `n` steps (default all)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print a JSON array of steps")
	return cmd
}

// listExplorationSteps returns up to limit exploration steps matching
// params, or all when limit is 0, as the API's JSON. It ignores
// params.Cursor.
func listExplorationSteps(ctx context.Context, client *heist.ClientWithResponses, params heist.ListExplorationStepsParams, limit int) ([]json.RawMessage, error) {
	return listCursor(limit, func(cursor *string) ([]byte, *string, error) {
		params.Cursor = cursor
		res, err := client.ListExplorationStepsWithResponse(ctx, &params)
		if err != nil {
			return nil, nil, err
		}
		if res.JSON200 == nil {
			return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
		}
		return res.Body, res.JSON200.NextCursor, nil
	})
}

func writeExplorationSteps(w io.Writer, s styles, steps []heist.ExplorationStep) error {
	rows := make([][]string, len(steps))
	for i, step := range steps {
		rows[i] = []string{s.time(step.CreatedAt), step.AgentName, step.ThreadId, step.Url}
	}
	return writeTable(w, s, []string{"CREATED", "AGENT", "THREAD", "URL"}, rows)
}

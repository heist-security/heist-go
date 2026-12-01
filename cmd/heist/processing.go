package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

func newProcessingCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "processing",
		Short: "Pause, resume and show workspace processing",
		Long: `Pause, resume and show workspace processing. While processing is paused,
Heist starts no new testing work. Pausing and resuming require the Editor or
Admin role.

` + envUsage,
	})
	cmd.AddCommand(
		newProcessingStatusCmd(),
		newProcessingPauseCmd(),
		newProcessingResumeCmd(),
	)
	return cmd
}

// processingCmd returns a command that makes one processing request, showing
// status while it runs, and prints the resulting paused state. call returns
// the response body.
func processingCmd(use, short, long, status string, call func(ctx context.Context) (body []byte, paused bool, err error)) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Long:  long + "\n\n" + envUsage,
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var body []byte
			var paused bool
			err := withProgress(cmd, status, func(ctx context.Context, _ progressFunc) error {
				var err error
				body, paused, err = call(ctx)
				return err
			})
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeProcessingState(w, s, paused)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func newProcessingStatusCmd() *cobra.Command {
	return processingCmd("status", "Show whether workspace processing is paused",
		"Show whether workspace processing is paused.",
		"Checking processing",
		func(ctx context.Context) ([]byte, bool, error) {
			client, err := newClient()
			if err != nil {
				return nil, false, err
			}
			res, err := client.GetProcessingStatusWithResponse(ctx)
			if err != nil {
				return nil, false, err
			}
			if res.JSON200 == nil {
				return nil, false, fmt.Errorf("unexpected %s response", res.Status())
			}
			return res.Body, res.JSON200.Paused, nil
		})
}

func newProcessingPauseCmd() *cobra.Command {
	return processingCmd("pause", "Pause workspace processing",
		`Pause workspace processing. This stops the workspace's workers and cancels
running agent pentests and validations; other work waits and continues after
heist processing resume. Returns once processing has stopped, which can take
about a minute. If stopping fails, processing stays paused and pause can be
run again.`,
		"Pausing processing",
		func(ctx context.Context) ([]byte, bool, error) {
			client, err := newClient()
			if err != nil {
				return nil, false, err
			}
			res, err := client.PauseProcessingWithResponse(ctx)
			if err != nil {
				return nil, false, err
			}
			if res.JSON200 == nil {
				return nil, false, fmt.Errorf("unexpected %s response", res.Status())
			}
			return res.Body, res.JSON200.Paused, nil
		})
}

func newProcessingResumeCmd() *cobra.Command {
	return processingCmd("resume", "Resume workspace processing",
		"Resume workspace processing so paused work continues.",
		"Resuming processing",
		func(ctx context.Context) ([]byte, bool, error) {
			client, err := newClient()
			if err != nil {
				return nil, false, err
			}
			res, err := client.ResumeProcessingWithResponse(ctx)
			if err != nil {
				return nil, false, err
			}
			if res.JSON200 == nil {
				return nil, false, fmt.Errorf("unexpected %s response", res.Status())
			}
			return res.Body, res.JSON200.Paused, nil
		})
}

func writeProcessingState(w io.Writer, s styles, paused bool) error {
	var err error
	switch {
	case !s.on:
		_, err = fmt.Fprintf(w, "Paused: %s\n", yesNo(paused))
	case paused:
		_, err = fmt.Fprintln(w, s.ok("Processing paused"))
	default:
		_, err = fmt.Fprintln(w, s.ok("Processing running"))
	}
	return err
}

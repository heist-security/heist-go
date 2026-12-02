package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/heist-security/heist-go/heist"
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
// status while it runs, and prints the resulting paused state. changes
// reports whether the request pauses or resumes processing rather than only
// reading the state. call returns the response body.
func processingCmd(use, short, long, status string, changes bool, call func(ctx context.Context) (body []byte, paused bool, err error)) *cobra.Command {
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
				return writeProcessingState(w, s, paused, changes)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func newProcessingStatusCmd() *cobra.Command {
	return processingCmd("status", "Show whether workspace processing is paused",
		"Show whether workspace processing is paused.",
		"Checking processing", false,
		func(ctx context.Context) ([]byte, bool, error) {
			client, err := newClient()
			if err != nil {
				return nil, false, err
			}
			res, err := getProcessingStatus(ctx, client)
			if err != nil {
				return nil, false, err
			}
			return res.Body, res.JSON200.Paused, nil
		})
}

// getProcessingStatus returns whether workspace processing is paused. The
// response has a 200 body.
func getProcessingStatus(ctx context.Context, client *heist.ClientWithResponses) (*heist.GetProcessingStatusResponse, error) {
	res, err := client.GetProcessingStatusWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func newProcessingPauseCmd() *cobra.Command {
	return processingCmd("pause", "Pause workspace processing",
		`Pause workspace processing. This stops the workspace's workers and cancels
running agent pentests and validations; other work waits and continues after
heist processing resume. Returns once processing has stopped, which can take
about a minute. If stopping fails, processing stays paused and pause can be
run again.`,
		"Pausing processing", true,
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
		"Resuming processing", true,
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

// writeProcessingState writes whether processing is paused. Styled output
// marks the state with a check mark only when the command changed it.
func writeProcessingState(w io.Writer, s styles, paused, changed bool) error {
	if !s.on {
		_, err := fmt.Fprintf(w, "Paused: %s\n", yesNo(paused))
		return err
	}
	text := "Processing running"
	if paused {
		text = "Processing paused"
	}
	if changed {
		text = s.ok(text)
	}
	_, err := fmt.Fprintln(w, text)
	return err
}

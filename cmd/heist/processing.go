package main

import (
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

// processingCmd returns a command that makes one processing request and
// prints the resulting paused state. call returns the response body.
func processingCmd(use, short, long string, call func(cmd *cobra.Command) (body []byte, paused bool, err error)) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Long:  long + "\n\n" + envUsage,
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			body, paused, err := call(cmd)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(body))
			}
			return writeProcessingState(cmd.OutOrStdout(), paused)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func newProcessingStatusCmd() *cobra.Command {
	return processingCmd("status", "Show whether workspace processing is paused",
		"Show whether workspace processing is paused.",
		func(cmd *cobra.Command) ([]byte, bool, error) {
			client, err := newClient()
			if err != nil {
				return nil, false, err
			}
			res, err := client.GetProcessingStatusWithResponse(cmd.Context())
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
		func(cmd *cobra.Command) ([]byte, bool, error) {
			client, err := newClient()
			if err != nil {
				return nil, false, err
			}
			res, err := client.PauseProcessingWithResponse(cmd.Context())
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
		func(cmd *cobra.Command) ([]byte, bool, error) {
			client, err := newClient()
			if err != nil {
				return nil, false, err
			}
			res, err := client.ResumeProcessingWithResponse(cmd.Context())
			if err != nil {
				return nil, false, err
			}
			if res.JSON200 == nil {
				return nil, false, fmt.Errorf("unexpected %s response", res.Status())
			}
			return res.Body, res.JSON200.Paused, nil
		})
}

func writeProcessingState(w io.Writer, paused bool) error {
	_, err := fmt.Fprintf(w, "Paused: %s\n", yesNo(paused))
	return err
}

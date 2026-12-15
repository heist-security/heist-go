package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/heist-security/heist-go/heist"
	"github.com/spf13/cobra"
)

func newFeedbackCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "feedback <message>",
		Short: "Send product feedback or a feature request to the Heist team",
		Long: `Send product feedback or a feature request to the Heist team. The message is
1 to 2,000 characters; pass - to read it from stdin. People at Heist read it;
the agents testing your workspace don't.

Exit status:
  0   Success
  1   Error, for example an API or authentication failure
  2   Invalid usage

` + envUsage,
		Args: oneArg("message"),
		RunE: func(cmd *cobra.Command, args []string) error {
			message := args[0]
			if message == "-" {
				b, err := io.ReadAll(cmd.InOrStdin())
				if err != nil {
					return fmt.Errorf("read stdin: %w", err)
				}
				message = string(b)
			}
			message = strings.TrimSpace(message)
			if message == "" {
				return usageErrorf("the message is empty")
			}
			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := submitFeedback(cmd.Context(), client, message)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printResult(cmd, "Feedback sent. Thank you!")
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func submitFeedback(ctx context.Context, client *heist.ClientWithResponses, message string) (*heist.SubmitFeedbackResponse, error) {
	res, err := client.SubmitFeedbackWithResponse(ctx, heist.SubmitFeedbackJSONRequestBody{Message: message})
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

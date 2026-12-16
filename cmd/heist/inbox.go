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

func newInboxCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "inbox",
		Short: "List, count and snooze inbox items",
		Long: `List, count and snooze the workspace inbox: the findings, applications,
domains, agent tickets and other items that need attention. Snoozes apply to
the whole workspace.

` + envUsage,
	})
	cmd.AddCommand(
		newInboxListCmd(),
		newInboxCountCmd(),
		newInboxSnoozeCmd(),
		newInboxUnsnoozeCmd(),
	)
	return cmd
}

func newInboxListCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List inbox items in priority order",
		Long: `List inbox items in priority order. Snoozed items are left out. Listing doesn't
mark items as read.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := listInbox(cmd.Context(), client)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeInboxTable(w, s, *res.JSON200)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// listInbox returns the workspace inbox. The response has a 200 body.
func listInbox(ctx context.Context, client *heist.ClientWithResponses) (*heist.ListInboxItemsResponse, error) {
	res, err := client.ListInboxItemsWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

// inboxHeader holds the fields every kind of inbox item has.
type inboxHeader struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	At      string `json:"at"`
	ReadKey string `json:"readKey"`
}

func decodeInboxHeader(item heist.InboxItem) (inboxHeader, error) {
	var h inboxHeader
	b, err := item.MarshalJSON()
	if err != nil {
		return h, err
	}
	err = json.Unmarshal(b, &h)
	return h, err
}

// inboxFields holds the fields the CLI shows for each kind of inbox item.
// Decoding them from JSON builds against SDK v0.16, whose inbox variants are
// InboxItem0 to InboxItem7, and against later SDKs, which name them; use the
// named variants once the CLI requires the newer SDK.
type inboxFields struct {
	Finding      heist.InboxFinding       `json:"finding"`
	Findings     []heist.InboxFinding     `json:"findings"`
	Applications []heist.InboxApplication `json:"applications"`
	Domain       string                   `json:"domain"`
	Tickets      []heist.InboxTicket      `json:"tickets"`
	Repositories []struct {
		Owner string `json:"owner"`
		Name  string `json:"name"`
	} `json:"repositories"`
	BlockedBy *string `json:"blockedBy"`
}

func decodeInboxFields(item heist.InboxItem) (inboxFields, error) {
	var f inboxFields
	b, err := item.MarshalJSON()
	if err != nil {
		return f, err
	}
	err = json.Unmarshal(b, &f)
	return f, err
}

func writeInboxTable(w io.Writer, s styles, items []heist.InboxItem) error {
	rows := make([][]string, len(items))
	for i, item := range items {
		h, err := decodeInboxHeader(item)
		if err != nil {
			return err
		}
		summary, err := inboxSummary(s, h.Kind, item)
		if err != nil {
			return err
		}
		rows[i] = []string{s.dim(h.ID), h.Kind, s.time(h.At), summary}
	}
	return writeTable(w, s, []string{"ID", "KIND", "AT", "SUMMARY"}, rows)
}

// inboxSummary describes an inbox item in one line. Kinds added by later API
// releases are summarized as "-". Styled output colors finding severities.
func inboxSummary(s styles, kind string, item heist.InboxItem) (string, error) {
	switch kind {
	case "finding":
		v, err := decodeInboxFields(item)
		return s.severity(string(v.Finding.Severity)) + " " + oneLine(v.Finding.Title), err
	case "minor-findings":
		v, err := decodeInboxFields(item)
		return fmt.Sprintf("%d minor findings", len(v.Findings)), err
	case "applications":
		v, err := decodeInboxFields(item)
		return fmt.Sprintf("%d applications to review", len(v.Applications)), err
	case "domain-verification":
		v, err := decodeInboxFields(item)
		return "verify " + v.Domain, err
	case "tickets":
		v, err := decodeInboxFields(item)
		if len(v.Tickets) == 1 {
			return oneLine(v.Tickets[0].Title), err
		}
		return fmt.Sprintf("%d agent tickets", len(v.Tickets)), err
	case "github-access":
		v, err := decodeInboxFields(item)
		repos := make([]string, len(v.Repositories))
		for i, r := range v.Repositories {
			repos[i] = r.Owner + "/" + r.Name
		}
		return "reconnect GitHub: " + strings.Join(repos, ", "), err
	case "first-pentest":
		v, err := decodeInboxFields(item)
		if v.BlockedBy != nil {
			return "first pentest, blocked by " + string(*v.BlockedBy), err
		}
		return "first pentest", err
	}
	return "-", nil
}

func newInboxCountCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "count",
		Short: "Print the number of inbox items",
		Long: `Print the number of visible inbox items, counting each bundle as one item and
leaving out snoozed items. This is not an unread count.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := countInbox(cmd.Context(), client)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			// A bare number, for scripts, whether or not output is styled.
			_, err = fmt.Fprintln(cmd.OutOrStdout(), res.JSON200.Count)
			return err
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// countInbox returns the number of visible inbox items. The response has a
// 200 body.
func countInbox(ctx context.Context, client *heist.ClientWithResponses) (*heist.InboxCountResponse, error) {
	res, err := client.InboxCountWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func newInboxSnoozeCmd() *cobra.Command {
	var until, readKey string
	cmd := &cobra.Command{
		Use:   "snooze <id>",
		Short: "Snooze an inbox item for the whole workspace",
		Long: `Snooze an inbox item for the whole workspace until a time in the future. New
members of a bundled item can make it reappear sooner.

The API requires the item's read key, which changes when the item does.
Without --read-key, the command reads the inbox for the item's current key.

` + envUsage,
		Args: oneArg("inbox item ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if until == "" {
				return usageErrorf("--until is required")
			}
			t, err := parseUntil(until, time.Now())
			if err != nil {
				return usageErrorf("--until: %w", err)
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			if readKey == "" {
				if readKey, err = inboxReadKey(cmd.Context(), client, args[0]); err != nil {
					return err
				}
			}
			if _, err := snoozeInboxItem(cmd.Context(), client, args[0], heist.SnoozeInboxItemJSONRequestBody{ReadKey: readKey, Until: t}); err != nil {
				return err
			}
			return printTerminalResult(cmd, func(s styles) string {
				return "Snoozed inbox item " + s.dim(args[0]) + " until " + s.time(t.Format(time.RFC3339))
			})
		},
	}
	cmd.Flags().StringVar(&until, "until", "", "snooze until this RFC 3339 `time`, or for a duration such\nas 24h (required)")
	cmd.Flags().StringVar(&readKey, "read-key", "", "the item's read `key`, from heist inbox list --json\n(default the current key)")
	return cmd
}

// parseUntil parses an RFC 3339 time, or a duration after now.
func parseUntil(s string, now time.Time) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is neither an RFC 3339 time nor a duration", s)
	}
	return now.Add(d).UTC().Truncate(time.Second), nil
}

// inboxReadKey returns the current read key of the inbox item id.
func inboxReadKey(ctx context.Context, client *heist.ClientWithResponses, id string) (string, error) {
	res, err := listInbox(ctx, client)
	if err != nil {
		return "", err
	}
	for _, item := range *res.JSON200 {
		h, err := decodeInboxHeader(item)
		if err != nil {
			return "", err
		}
		if h.ID == id {
			return h.ReadKey, nil
		}
	}
	return "", fmt.Errorf("inbox item %q not found; it may be snoozed or resolved", id)
}

// snoozeInboxItem snoozes an inbox item. The response has a 200 body.
func snoozeInboxItem(ctx context.Context, client *heist.ClientWithResponses, id string, body heist.SnoozeInboxItemJSONRequestBody) (*heist.SnoozeInboxItemResponse, error) {
	res, err := client.SnoozeInboxItemWithResponse(ctx, id, body)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func newInboxUnsnoozeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "unsnooze <id>",
		Short: "Remove an inbox item's snooze",
		Long: `Remove an inbox item's workspace-wide snooze. Succeeds when the item isn't
snoozed.

` + envUsage,
		Args: oneArg("inbox item ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := newClient()
			if err != nil {
				return err
			}
			if _, err := unsnoozeInboxItem(cmd.Context(), client, args[0]); err != nil {
				return err
			}
			return printTerminalResult(cmd, func(s styles) string {
				return "Unsnoozed inbox item " + s.dim(args[0])
			})
		},
	}
}

// unsnoozeInboxItem removes an inbox item's snooze. The response has a 200
// body.
func unsnoozeInboxItem(ctx context.Context, client *heist.ClientWithResponses, id string) (*heist.UnsnoozeInboxItemResponse, error) {
	res, err := client.UnsnoozeInboxItemWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

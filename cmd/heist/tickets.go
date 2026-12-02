package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/heist-security/heist-go/heist"
	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/spf13/cobra"
)

// exitRetestRequestFailed is the exit status of `heist tickets answer` and
// `heist tickets retry` when a retest couldn't be requested. 1 and 2 are
// errors and usage errors.
const exitRetestRequestFailed = 3

func newTicketsCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "tickets",
		Short: "List, show and answer agent tickets",
		Long: `List, show and answer agent tickets: the questions and blockers Heist's agents
need a person to resolve. Answering and retrying require the Editor or Admin
role.

` + envUsage,
	})
	cmd.AddCommand(
		newTicketsListCmd(),
		newTicketsGetCmd(),
		newTicketsAnswerCmd(),
		newTicketsRetryCmd(),
	)
	return cmd
}

// responseKindLabel returns how tables show a ticket's response kind.
func responseKindLabel(kind string) string {
	if kind == string(heist.AgentTicketResponseKindIncorrect) {
		return "Reported as incorrect"
	}
	return kind
}

func newTicketsListCmd() *cobra.Command {
	var status string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List agent tickets",
		Long:  "List agent tickets, open and answered.\n\n" + envUsage,
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var params heist.ListAgentTicketsParams
			switch s := heist.ListAgentTicketsParamsStatus(status); s {
			case "":
			case heist.ListAgentTicketsParamsStatusOpen, heist.ListAgentTicketsParamsStatusAnswered:
				params.Status = &s
			default:
				return usageErrorf("--status must be open or answered")
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := listTickets(cmd.Context(), client, params)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeTicketsTable(w, s, *res.JSON200)
			})
		},
	}
	cmd.Flags().StringVar(&status, "status", "", "only tickets with this `status`: open or answered")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// listTickets returns agent tickets. The response has a 200 body.
func listTickets(ctx context.Context, client *heist.ClientWithResponses, params heist.ListAgentTicketsParams) (*heist.ListAgentTicketsResponse, error) {
	res, err := client.ListAgentTicketsWithResponse(ctx, &params)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func writeTicketsTable(w io.Writer, s styles, tickets []heist.AgentTicket) error {
	rows := make([][]string, len(tickets))
	for i, t := range tickets {
		response := "-"
		if t.AnsweredAt != nil {
			response = responseKindLabel(string(t.ResponseKind))
		}
		rows[i] = []string{s.dim(t.Id), string(t.Status), string(t.ResponseMode), response, s.time(t.CreatedAt), oneLine(t.Title)}
	}
	return writeTable(w, s, []string{"ID", "STATUS", "MODE", "RESPONSE", "CREATED", "TITLE"}, rows)
}

func newTicketsGetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Show an agent ticket",
		Long: `Show an agent ticket, its response, linked findings and request hash.

` + envUsage,
		Args: oneArg("ticket ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := getTicket(cmd.Context(), client, id)
			if err != nil {
				return err
			}
			recordViewedTicket(cmd.ErrOrStderr(), *res.JSON200)
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeTicketDetail(w, s, *res.JSON200)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// getTicket returns an agent ticket. The response has a 200 body.
func getTicket(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID) (*heist.GetAgentTicketResponse, error) {
	res, err := client.GetAgentTicketWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func writeTicketDetail(w io.Writer, s styles, t heist.AgentTicket) error {
	fields := fieldWriter{s: s}
	field := func(label string, value *string) {
		if value != nil {
			fields.add(label, oneLine(*value))
		}
	}
	str := func(s string) *string { return &s }
	field("Title", &t.Title)
	field("ID", &t.Id)
	field("Status", str(string(t.Status)))
	field("Response mode", str(string(t.ResponseMode)))
	if t.AnsweredAt != nil {
		field("Response", str(responseKindLabel(string(t.ResponseKind))))
	}
	if t.BlockerCategory != nil {
		field("Blocker", str(string(*t.BlockerCategory)))
	}
	field("Agent", t.AgentName)
	if t.ApplicationUrl != nil {
		field("Application", t.ApplicationUrl)
	} else {
		field("Application", t.ApplicationId)
	}
	field("Route", t.RoutePath)
	field("Created", str(s.time(t.CreatedAt)))
	field("Updated", str(s.time(t.UpdatedAt)))
	if t.AnsweredAt != nil {
		field("Answered", str(s.time(*t.AnsweredAt)))
	}
	field("Can retry testing", str(strconv.FormatBool(t.CanRetryTesting)))
	field("Request hash", &t.RequestHash)
	if err := fields.write(w); err != nil {
		return err
	}

	for _, sec := range []struct {
		title string
		text  *string
	}{{"Description", &t.Description}, {"Answer", t.Answer}} {
		if sec.text == nil || strings.TrimSpace(*sec.text) == "" {
			continue
		}
		if err := s.section(w, sec.title, *sec.text); err != nil {
			return err
		}
	}

	if len(t.Findings) == 0 {
		return nil
	}
	rows := make([][]string, len(t.Findings))
	for i, f := range t.Findings {
		rows[i] = []string{s.dim(f.Id), oneLine(f.Title)}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	return writeTable(w, s, []string{"FINDING", "TITLE"}, rows)
}

func newTicketsAnswerCmd() *cobra.Command {
	var answer, requestHash string
	var incorrect, asJSON bool
	cmd := &cobra.Command{
		Use:   "answer <id>",
		Short: "Answer an agent ticket, or report its request as incorrect",
		Long: `Answer an agent ticket, replacing any earlier response. The answer is read
from --answer, or from stdin with --answer -. Answering an open ticket requests
retests of its findings.

Text tickets need an answer. Confirmation tickets confirm a prerequisite has
been configured, and the answer is optional. A confirmation applies to the
request you viewed: heist tickets get records the ticket's request hash for
30 days, and answer uses the recorded hash unless --request-hash is given. If
the request has changed since, the API rejects the confirmation; view the
ticket again before confirming it. Tickets whose response mode is none can't
be answered.

With --incorrect, report the agent's request as incorrect instead. This works
for tickets with a blocker category, whatever their response mode. The answer
is the reason, 1 to 2,000 characters, which the Heist team reviews and retests
receive as context. Like a confirmation, it applies to the request you viewed:
view the ticket with heist tickets get first, or pass --request-hash. A later
answer without --incorrect replaces the report.

Exit status:
  0   Success
  1   Error, for example an API or authentication failure
  2   Invalid usage
  3   A retest of a linked finding couldn't be requested

` + envUsage,
		Args: oneArg("ticket ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}
			// Read stdin completely before anything is printed.
			if answer == "-" {
				b, err := io.ReadAll(cmd.InOrStdin())
				if err != nil {
					return fmt.Errorf("read stdin: %w", err)
				}
				answer = string(b)
			}
			answer = strings.TrimSpace(answer)
			// Confirmations and incorrect reports use the request hash of the
			// ticket last shown by heist tickets get, unless --request-hash
			// is given.
			viewed, wasViewed := lookupViewedTicket(id.String())
			if requestHash == "" && wasViewed && (incorrect || viewed.ResponseMode == string(heist.AgentTicketResponseModeConfirmation)) {
				requestHash = viewed.RequestHash
			}
			if err := checkTicketAnswer(answer, requestHash, incorrect, viewed, wasViewed); err != nil {
				return err
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := answerTicket(cmd.Context(), client, id, ticketAnswerBody(answer, requestHash, incorrect))
			if err != nil {
				return err
			}
			var answered answeredTicket
			if asJSON {
				err = writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			} else if err = json.Unmarshal(res.Body, &answered); err == nil {
				err = printStyled(cmd, func(w io.Writer, s styles) error {
					return writeAnsweredTicket(w, s, answered.AgentTicket, answered.RetestRequests)
				})
			}
			if err != nil {
				return err
			}
			return retestRequestsError(res.JSON200.RetestRequests)
		},
	}
	cmd.Flags().StringVar(&answer, "answer", "", "the `text` of the answer, or the reason with --incorrect;\n- for stdin")
	cmd.Flags().BoolVar(&incorrect, "incorrect", false, "report the ticket's request as incorrect")
	cmd.Flags().StringVar(&requestHash, "request-hash", "", "the request `hash` from heist tickets get\n(default the hash recorded when the ticket was viewed)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// checkTicketAnswer returns a usage error if an answer can't be sent: an
// incorrect report without a reason or a request hash, or a normal
// answer with neither text nor a request hash. viewed is what the CLI last showed of the ticket,
// if wasViewed.
func checkTicketAnswer(answer, requestHash string, incorrect bool, viewed viewedTicket, wasViewed bool) error {
	if incorrect {
		if answer == "" {
			return usageErrorf("--incorrect requires a reason in --answer")
		}
		if requestHash == "" {
			return usageErrorf("--incorrect applies to the request you viewed; view the ticket with heist tickets get first, or pass --request-hash")
		}
		return nil
	}
	if answer != "" || requestHash != "" {
		return nil
	}
	switch heist.AgentTicketResponseMode(viewed.ResponseMode) {
	case heist.AgentTicketResponseModeText:
		return usageErrorf("this ticket needs an answer in --answer")
	case heist.AgentTicketResponseModeNone:
		return usageErrorf("this ticket can't be answered; if it has a blocker category, report its request with --incorrect")
	}
	if wasViewed {
		return usageErrorf("pass an answer in --answer, or a --request-hash to confirm")
	}
	return usageErrorf("pass an answer in --answer, or view the ticket with heist tickets get first to confirm it (or pass --request-hash)")
}

// ticketAnswerBody is the request that answers a ticket with answer, or
// reports its request as incorrect with answer as the reason. Empty values
// are left out.
func ticketAnswerBody(answer, requestHash string, incorrect bool) heist.AnswerAgentTicketJSONRequestBody {
	var body heist.AnswerAgentTicketJSONRequestBody
	if answer != "" {
		body.Answer = &answer
	}
	if requestHash != "" {
		body.RequestHash = &requestHash
	}
	if incorrect {
		kind := heist.AnswerAgentTicketJSONBodyResponseKindIncorrect
		body.ResponseKind = &kind
	}
	return body
}

// answeredTicket is the response to answering a ticket: the ticket and the
// retests answering it requested.
type answeredTicket struct {
	heist.AgentTicket
	RetestRequests []heist.RetestRequest `json:"retestRequests"`
}

// answerTicket saves a ticket's response. The response has a 200 body.
func answerTicket(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID, body heist.AnswerAgentTicketJSONRequestBody) (*heist.AnswerAgentTicketResponse, error) {
	res, err := client.AnswerAgentTicketWithResponse(ctx, id, body)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

// writeAnsweredTicket writes an answered ticket and the retests answering it
// requested.
func writeAnsweredTicket(w io.Writer, s styles, t heist.AgentTicket, retests []heist.RetestRequest) error {
	if err := writeTicketDetail(w, s, t); err != nil {
		return err
	}
	if len(retests) == 0 {
		return nil
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	return writeRetestRequests(w, s, retests)
}

func newTicketsRetryCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "retry <id>",
		Short: "Retry testing an answered agent ticket's findings",
		Long: `Retry the eligible tests linked to an answered agent ticket, keeping its answer,
and print each finding's retest request. Retests run in the background; check
them with heist findings retest-status <finding-id>.

Exit status:
  0   Success
  1   Error, for example an API or authentication failure
  2   Invalid usage
  3   A retest couldn't be requested

` + envUsage,
		Args: oneArg("ticket ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := retryTicketTesting(cmd.Context(), client, id)
			if err != nil {
				return err
			}
			if asJSON {
				err = writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			} else {
				err = printStyled(cmd, func(w io.Writer, s styles) error {
					return writeRetestRequests(w, s, res.JSON200.RetestRequests)
				})
			}
			if err != nil {
				return err
			}
			return retestRequestsError(res.JSON200.RetestRequests)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// retryTicketTesting retries the tests linked to a ticket. The response has
// a 200 body.
func retryTicketTesting(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID) (*heist.RetryAgentTicketTestingResponse, error) {
	res, err := client.RetryAgentTicketTestingWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

// writeRetestRequests writes each finding's retest request. Styled output
// shows failed requests in red.
func writeRetestRequests(w io.Writer, s styles, retests []heist.RetestRequest) error {
	rows := make([][]string, len(retests))
	for i, r := range retests {
		status := string(r.Status)
		if r.Status == heist.RetestRequestStatusFailed {
			status = s.fg(s.palette.critical, status)
		}
		rows[i] = []string{s.dim(r.FindingId), status}
	}
	return writeTable(w, s, []string{"FINDING", "RETEST"}, rows)
}

// retestRequestsError returns an exitError if any retest couldn't be
// requested.
func retestRequestsError(retests []heist.RetestRequest) error {
	n := 0
	for _, r := range retests {
		if r.Status == heist.RetestRequestStatusFailed {
			n++
		}
	}
	if n == 0 {
		return nil
	}
	return &exitError{exitRetestRequestFailed, fmt.Sprintf("%d of %d retests couldn't be requested", n, len(retests))}
}

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/heist-security/heist-go/heist"
	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/spf13/cobra"
)

func newTrafficCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "traffic",
		Short: "Show the traffic Heist sent and captured",
		Long: `Show the requests Heist sent while testing, the network traffic and WebSocket
messages it captured while exploring, and the injection points it found.

` + envUsage,
	})
	cmd.AddCommand(
		newTrafficRequestLogCmd(),
		newTrafficNetworkEventsCmd(),
		newTrafficWebsocketMessagesCmd(),
		newTrafficInjectionPointsCmd(),
	)
	return cmd
}

// textSection is a titled block of text, such as a body, in a detail view.
type textSection struct {
	title string
	text  *string
}

// writeSections writes each section with non-blank text under its title.
// Styled output styles only the titles; the text, such as a body, is written
// as received so it can be copied.
func writeSections(w io.Writer, s styles, sections []textSection) error {
	for _, sec := range sections {
		if sec.text == nil || strings.TrimSpace(*sec.text) == "" {
			continue
		}
		if err := s.section(w, sec.title, *sec.text); err != nil {
			return err
		}
	}
	return nil
}

func newTrafficRequestLogCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "request-log",
		Short: "List and show requests Heist sent while testing",
		Long: `List and show the requests Heist deliberately sent to targets while testing:
probes, exploits, payload injection and replays. Headers and cookies are not
stored.

` + envUsage,
	})
	cmd.AddCommand(newRequestLogListCmd(), newRequestLogGetCmd())
	return cmd
}

func newRequestLogListCmd() *cobra.Command {
	var application, session, thread, search string
	var methods listFlag
	var sources []string
	var limit int
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List requests Heist sent, newest first",
		Long: `List requests Heist sent while testing, newest first, following pagination.
Bodies are left out; heist traffic request-log get shows them.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if limit < 0 {
				return usageErrorf("--limit must not be negative")
			}
			var params heist.ListRequestLogParams
			if application != "" {
				id, err := parseUUID(application)
				if err != nil {
					return usageErrorf("--application: %w", err)
				}
				params.ApplicationId = &id
			}
			if session != "" {
				params.SessionId = &session
			}
			if thread != "" {
				params.ThreadId = &thread
			}
			if len(methods) > 0 {
				params.Methods = (*[]string)(&methods)
			}
			if len(sources) > 0 {
				params.Sources = &sources
			}
			if search != "" {
				params.Search = &search
			}
			params.Size = pageSize(limit)

			client, err := newClient()
			if err != nil {
				return err
			}
			raw, err := listRequestLog(cmd.Context(), client, params, limit)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), raw)
			}
			items, err := decodeAll[heist.RequestLogItem](raw)
			if err != nil {
				return err
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeRequestLog(w, s, items)
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&application, "application", "", "only requests to the application with this `id`")
	f.StringVar(&session, "session", "", "only requests from the run with this session `id`")
	f.StringVar(&thread, "thread", "", "only requests from the agent run with this thread `id`")
	f.Var(&methods, "method", "only these HTTP methods, comma-separated or repeated")
	f.StringSliceVar(&sources, "source", nil, "only these sources, comma-separated or repeated, for\nexample sqli_probe, injection_payload or replay_baseline")
	f.StringVar(&search, "search", "", "only requests matching the search `text`")
	f.IntVar(&limit, "limit", 0, "print at most `n` requests (default all)")
	f.BoolVar(&asJSON, "json", false, "print a JSON array of requests")
	return cmd
}

// listRequestLog returns up to limit request log items matching params, or
// all when limit is 0, as the API's JSON. It ignores params.Page.
func listRequestLog(ctx context.Context, client *heist.ClientWithResponses, params heist.ListRequestLogParams, limit int) ([]json.RawMessage, error) {
	return listRaw(ctx, limit, func(ctx context.Context, page int) ([]byte, int, error) {
		params.Page = &page
		res, err := client.ListRequestLogWithResponse(ctx, &params)
		if err != nil {
			return nil, 0, err
		}
		if res.JSON200 == nil {
			return nil, 0, fmt.Errorf("unexpected %s response", res.Status())
		}
		return res.Body, res.JSON200.Total, nil
	})
}

func writeRequestLog(w io.Writer, s styles, items []heist.RequestLogItem) error {
	rows := make([][]string, len(items))
	for i, r := range items {
		rows[i] = []string{s.dim(r.Id), s.time(r.CreatedAt), r.Source, r.Method, intOrDash(r.ResponseStatusCode), durationMs(r.DurationMs), r.Url}
	}
	return writeTable(w, s, []string{"ID", "CREATED", "SOURCE", "METHOD", "STATUS", "DURATION", "URL"}, rows)
}

func newRequestLogGetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Show a request Heist sent, with its bodies",
		Long: `Show a request Heist sent while testing, with its request and response bodies,
each stored truncated to 10,000 characters.

` + envUsage,
		Args: oneArg("request ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := getRequestLogEntry(cmd.Context(), client, id)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeRequestLogEntry(w, s, res.JSON200)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// getRequestLogEntry returns a request log entry. The response has a 200 body.
func getRequestLogEntry(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID) (*heist.GetRequestLogEntryResponse, error) {
	res, err := client.GetRequestLogEntryWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func writeRequestLogEntry(w io.Writer, s styles, e *heist.RequestLogEntry) error {
	fields := fieldWriter{s: s}
	field := func(label string, value *string) {
		if value != nil {
			fields.add(label, oneLine(*value))
		}
	}
	status, duration, created := intOrDash(e.ResponseStatusCode), durationMs(e.DurationMs), s.time(e.CreatedAt)
	field("ID", &e.Id)
	field("Method", &e.Method)
	field("URL", &e.Url)
	field("Source", &e.Source)
	field("Status", &status)
	field("Duration", &duration)
	field("Failure", e.FailureReason)
	field("Application", &e.ApplicationId)
	field("Route", e.RouteId)
	field("Network event", e.NetworkEventId)
	field("Injection point", e.InjectionPointId)
	field("Credential", e.CredentialId)
	field("Session", &e.SessionId)
	field("Thread", e.ThreadId)
	field("Tool call", e.ToolCallId)
	field("Created", &created)
	if err := fields.write(w); err != nil {
		return err
	}
	return writeSections(w, s, []textSection{{"Request body", e.RequestBody}, {"Response body", e.ResponseBody}})
}

func newTrafficNetworkEventsCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "network-events",
		Short: "List and show network traffic Heist captured",
		Long: `List and show the network traffic Heist captured while exploring targets.

` + envUsage,
	})
	cmd.AddCommand(newNetworkEventsListCmd(), newNetworkEventsGetCmd())
	return cmd
}

func newNetworkEventsListCmd() *cobra.Command {
	var route, search string
	var resourceTypes []string
	var methods listFlag
	var statuses []int
	var inScope, outOfScope, asJSON bool
	var limit int
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List captured network traffic",
		Long: `List captured network traffic, following pagination. Headers and bodies are
left out; heist traffic network-events get shows them.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if limit < 0 {
				return usageErrorf("--limit must not be negative")
			}
			var params heist.ListNetworkEventsParams
			scope, err := inScopeFlags(inScope, outOfScope)
			if err != nil {
				return err
			}
			params.InScope = (*heist.ListNetworkEventsParamsInScope)(scope)
			if route != "" {
				id, err := parseUUID(route)
				if err != nil {
					return usageErrorf("--route: %w", err)
				}
				params.RouteId = &id
			}
			if len(resourceTypes) > 0 {
				params.ResourceTypes = &resourceTypes
			}
			if len(methods) > 0 {
				params.Methods = (*[]string)(&methods)
			}
			if len(statuses) > 0 {
				params.ResponseStatusCodes = &statuses
			}
			if search != "" {
				params.Search = &search
			}
			params.Size = pageSize(limit)

			client, err := newClient()
			if err != nil {
				return err
			}
			raw, err := listNetworkEvents(cmd.Context(), client, params, limit)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), raw)
			}
			items, err := decodeAll[heist.NetworkEventItem](raw)
			if err != nil {
				return err
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeNetworkEvents(w, s, items)
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&route, "route", "", "only traffic of the route with this `id`")
	f.StringSliceVar(&resourceTypes, "resource-type", nil, "only these resource types, comma-separated or\nrepeated, for example document, xhr or fetch")
	f.Var(&methods, "method", "only these HTTP methods, comma-separated or repeated")
	f.IntSliceVar(&statuses, "status", nil, "only these response status codes, comma-separated or\nrepeated")
	f.BoolVar(&inScope, "in-scope", false, "only traffic of in-scope applications")
	f.BoolVar(&outOfScope, "out-of-scope", false, "only traffic of out-of-scope applications")
	f.StringVar(&search, "search", "", "only traffic matching the search `text`")
	f.IntVar(&limit, "limit", 0, "print at most `n` events (default all)")
	f.BoolVar(&asJSON, "json", false, "print a JSON array of events")
	return cmd
}

// listNetworkEvents returns up to limit network events matching params, or
// all when limit is 0, as the API's JSON. It ignores params.Page.
func listNetworkEvents(ctx context.Context, client *heist.ClientWithResponses, params heist.ListNetworkEventsParams, limit int) ([]json.RawMessage, error) {
	return listRaw(ctx, limit, func(ctx context.Context, page int) ([]byte, int, error) {
		params.Page = &page
		res, err := client.ListNetworkEventsWithResponse(ctx, &params)
		if err != nil {
			return nil, 0, err
		}
		if res.JSON200 == nil {
			return nil, 0, fmt.Errorf("unexpected %s response", res.Status())
		}
		return res.Body, res.JSON200.Total, nil
	})
}

func writeNetworkEvents(w io.Writer, s styles, items []heist.NetworkEventItem) error {
	rows := make([][]string, len(items))
	for i, e := range items {
		rows[i] = []string{s.dim(e.Id), s.time(e.CreatedAt), orDash(e.ResourceType), orDash(e.Method), orDash(statusCode(e.ResponseStatusCode)), e.Url}
	}
	return writeTable(w, s, []string{"ID", "CREATED", "TYPE", "METHOD", "STATUS", "URL"}, rows)
}

func newNetworkEventsGetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Show captured traffic with its headers and bodies",
		Long: `Show a captured network event with its request and response headers and
bodies. Bodies over 100,000 characters end with a truncation marker. Headers
are shown as the API's JSON.

` + envUsage,
		Args: oneArg("network event ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := getNetworkEvent(cmd.Context(), client, id)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeNetworkEvent(w, s, res.JSON200)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// getNetworkEvent returns a network event. The response has a 200 body.
func getNetworkEvent(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID) (*heist.GetNetworkEventResponse, error) {
	res, err := client.GetNetworkEventWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

// statusCode reads a network event's response status. API major version 4
// returns a number; SDK v0.11.0, which release builds use, still has a string.
func statusCode[T int | string](v *T) *string {
	if v == nil {
		return nil
	}
	s := fmt.Sprint(*v)
	return &s
}

func writeNetworkEvent(w io.Writer, s styles, e *heist.NetworkEvent) error {
	fields := fieldWriter{s: s}
	field := func(label string, value *string) {
		if value != nil {
			fields.add(label, oneLine(*value))
		}
	}
	field("ID", &e.Id)
	field("Method", e.Method)
	field("URL", &e.Url)
	field("Page", e.PageUrl)
	field("Type", e.ResourceType)
	field("Status", statusCode(e.ResponseStatusCode))
	field("Failure", e.FailureReason)
	field("Application", &e.ApplicationId)
	field("Route", e.RouteId)
	created := s.time(e.CreatedAt)
	field("Created", &created)
	if err := fields.write(w); err != nil {
		return err
	}
	return writeSections(w, s, []textSection{
		{"Request headers", e.Headers},
		{"Request body", e.Body},
		{"Response headers", e.ResponseHeaders},
		{"Response body", e.ResponseBody},
	})
}

func newTrafficWebsocketMessagesCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "websocket-messages",
		Short: "List and show WebSocket messages Heist captured",
		Long: `List and show the WebSocket messages Heist captured while exploring targets.

` + envUsage,
	})
	cmd.AddCommand(newWebsocketMessagesListCmd(), newWebsocketMessagesGetCmd())
	return cmd
}

func newWebsocketMessagesListCmd() *cobra.Command {
	var application, direction, search string
	var limit int
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List captured WebSocket messages",
		Long: `List captured WebSocket messages, following pagination. Payloads are left out;
heist traffic websocket-messages get shows them.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if limit < 0 {
				return usageErrorf("--limit must not be negative")
			}
			var params heist.ListWebsocketMessagesParams
			if application != "" {
				id, err := parseUUID(application)
				if err != nil {
					return usageErrorf("--application: %w", err)
				}
				params.ApplicationId = &id
			}
			if direction != "" {
				d := heist.ListWebsocketMessagesParamsDirection(strings.ToLower(direction))
				params.Direction = &d
			}
			if search != "" {
				params.Search = &search
			}
			params.Size = pageSize(limit)

			client, err := newClient()
			if err != nil {
				return err
			}
			raw, err := listWebsocketMessages(cmd.Context(), client, params, limit)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), raw)
			}
			items, err := decodeAll[heist.WebSocketMessageItem](raw)
			if err != nil {
				return err
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeWebsocketMessages(w, s, items)
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&application, "application", "", "only messages of the application with this `id`")
	f.StringVar(&direction, "direction", "", "only `incoming` or outgoing messages")
	f.StringVar(&search, "search", "", "only messages whose socket or page URL matches the\nsearch `text`")
	f.IntVar(&limit, "limit", 0, "print at most `n` messages (default all)")
	f.BoolVar(&asJSON, "json", false, "print a JSON array of messages")
	return cmd
}

// listWebsocketMessages returns up to limit WebSocket messages matching
// params, or all when limit is 0, as the API's JSON. It ignores params.Page.
func listWebsocketMessages(ctx context.Context, client *heist.ClientWithResponses, params heist.ListWebsocketMessagesParams, limit int) ([]json.RawMessage, error) {
	return listRaw(ctx, limit, func(ctx context.Context, page int) ([]byte, int, error) {
		params.Page = &page
		res, err := client.ListWebsocketMessagesWithResponse(ctx, &params)
		if err != nil {
			return nil, 0, err
		}
		if res.JSON200 == nil {
			return nil, 0, fmt.Errorf("unexpected %s response", res.Status())
		}
		return res.Body, res.JSON200.Total, nil
	})
}

func writeWebsocketMessages(w io.Writer, s styles, items []heist.WebSocketMessageItem) error {
	rows := make([][]string, len(items))
	for i, m := range items {
		rows[i] = []string{s.dim(m.Id), s.time(m.CapturedAt), string(m.Direction), string(m.Encoding), m.Url}
	}
	return writeTable(w, s, []string{"ID", "CAPTURED", "DIRECTION", "ENCODING", "URL"}, rows)
}

func newWebsocketMessagesGetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Show a captured WebSocket message with its payload",
		Long: `Show a captured WebSocket message with its payload, as captured: text, or
base64 when its encoding is base64. Payloads over 100,000 characters end with a
truncation marker.

` + envUsage,
		Args: oneArg("WebSocket message ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := getWebsocketMessage(cmd.Context(), client, id)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeWebsocketMessage(w, s, res.JSON200)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// getWebsocketMessage returns a WebSocket message. The response has a 200
// body.
func getWebsocketMessage(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID) (*heist.GetWebsocketMessageResponse, error) {
	res, err := client.GetWebsocketMessageWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func writeWebsocketMessage(w io.Writer, s styles, m *heist.WebSocketMessage) error {
	fields := fieldWriter{s: s}
	field := func(label string, value *string) {
		if value != nil {
			fields.add(label, oneLine(*value))
		}
	}
	direction, encoding, captured := string(m.Direction), string(m.Encoding), s.time(m.CapturedAt)
	field("ID", &m.Id)
	field("URL", &m.Url)
	field("Page", m.PageUrl)
	field("Direction", &direction)
	field("Encoding", &encoding)
	field("Application", &m.ApplicationId)
	field("Session", m.SessionId)
	field("Captured", &captured)
	if err := fields.write(w); err != nil {
		return err
	}
	return writeSections(w, s, []textSection{{"Payload", &m.Payload}})
}

func newTrafficInjectionPointsCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "injection-points",
		Short: "List the injection points Heist found",
		Long: `List the injection points Heist found: the inputs it can send payloads
through.

` + envUsage,
	})
	cmd.AddCommand(newInjectionPointsListCmd())
	return cmd
}

func newInjectionPointsListCmd() *cobra.Command {
	var route, networkEvent string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List injection points",
		Long: `List the injection points Heist found, optionally only those of a route or a
network event. --route wins when both are given.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var params heist.ListInjectionPointsParams
			if route != "" {
				id, err := parseUUID(route)
				if err != nil {
					return usageErrorf("--route: %w", err)
				}
				params.RouteId = &id
			}
			if networkEvent != "" {
				id, err := parseUUID(networkEvent)
				if err != nil {
					return usageErrorf("--network-event: %w", err)
				}
				params.NetworkEventId = &id
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := listInjectionPoints(cmd.Context(), client, params)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeInjectionPoints(w, s, *res.JSON200)
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&route, "route", "", "only injection points of the route with this `id`")
	f.StringVar(&networkEvent, "network-event", "", "only injection points of the network event with\nthis `id`")
	f.BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// listInjectionPoints returns injection points matching params. The response
// has a 200 body.
func listInjectionPoints(ctx context.Context, client *heist.ClientWithResponses, params heist.ListInjectionPointsParams) (*heist.ListInjectionPointsResponse, error) {
	res, err := client.ListInjectionPointsWithResponse(ctx, &params)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func writeInjectionPoints(w io.Writer, s styles, points []heist.InjectionPoint) error {
	rows := make([][]string, len(points))
	for i, p := range points {
		rows[i] = []string{s.dim(p.Id), p.Type, orDash(p.HttpMethod), p.RouteId, orDash(p.NetworkEventId), orDash(p.Description)}
	}
	return writeTable(w, s, []string{"ID", "TYPE", "METHOD", "ROUTE", "NETWORK EVENT", "DESCRIPTION"}, rows)
}

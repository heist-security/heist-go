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

func newRoutesCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "routes",
		Short: "List and show discovered routes, and archive or delete them",
		Long: `List and show the routes Heist has discovered, archive routes so Heist stops
testing them, and permanently delete archived routes.

Archiving and deleting routes require the Admin role.

` + envUsage,
	})
	cmd.AddCommand(
		newRoutesListCmd(),
		newRoutesGetCmd(),
		newRoutesArchiveCmd(),
		newRoutesDeleteArchivedCmd(),
	)
	return cmd
}

func writeRoutesTable(w io.Writer, s styles, routes []heist.Route) error {
	rows := make([][]string, len(routes))
	for i, r := range routes {
		methods := strings.Join(r.HttpMethods, ",")
		if methods == "" {
			methods = "-"
		}
		rows[i] = []string{r.Id, string(r.RouteType), methods, r.Url, string(r.AccessLevel), strconv.Itoa(r.FindingsCount), s.severity(enumOrDash(r.MaxFindingSeverity))}
	}
	return writeTable(w, s, []string{"ID", "TYPE", "METHODS", "URL", "ACCESS", "FINDINGS", "MAX SEVERITY"}, rows)
}

func newRoutesListCmd() *cobra.Command {
	var types, severity listFlag
	var inScope, outOfScope, archived, asJSON bool
	var application, search string
	var limit int
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List discovered routes",
		Long: `List discovered routes with their finding counts, following pagination, as a
table or JSON. Archived routes are listed only with --archived.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if limit < 0 {
				return usageErrorf("--limit must not be negative")
			}
			var params heist.ListRoutesParams
			scope, err := inScopeFlags(inScope, outOfScope)
			if err != nil {
				return err
			}
			params.InScope = (*heist.ListRoutesParamsInScope)(scope)
			if len(types) > 0 {
				t := make([]heist.ListRoutesParamsRouteTypes, len(types))
				for i, v := range types {
					t[i] = heist.ListRoutesParamsRouteTypes(strings.ToLower(v))
				}
				params.RouteTypes = &t
			}
			if len(severity) > 0 {
				s := make([]heist.ListRoutesParamsSeverityFilter, len(severity))
				for i, v := range severity {
					s[i] = heist.ListRoutesParamsSeverityFilter(v)
				}
				params.SeverityFilter = &s
			}
			if application != "" {
				id, err := parseUUID(application)
				if err != nil {
					return usageErrorf("--application: %w", err)
				}
				params.ApplicationId = &id
			}
			if search != "" {
				params.Search = &search
			}
			if archived {
				v := heist.ListRoutesParamsArchived("true")
				params.Archived = &v
			}
			params.Size = pageSize(limit)

			client, err := newClient()
			if err != nil {
				return err
			}
			routes, err := listRoutes(cmd.Context(), client, params, limit)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), routes)
			}
			typed, err := decodeAll[heist.Route](routes)
			if err != nil {
				return err
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeRoutesTable(w, s, typed)
			})
		},
	}
	f := cmd.Flags()
	f.Var(&types, "type", "only these route types, comma-separated or repeated:\nwebpage, rest_endpoint, graphql_operation, mcp_tool,\ntrpc_procedure, supabase_endpoint, websocket_endpoint,\nframework_route")
	f.Var(&severity, "severity", "only routes whose highest open finding has one of these\nseverities, comma-separated or repeated: INFORMATIONAL,\nLOW, MEDIUM, HIGH, CRITICAL, or NONE for no findings")
	f.BoolVar(&inScope, "in-scope", false, "only routes of in-scope applications")
	f.BoolVar(&outOfScope, "out-of-scope", false, "only routes of out-of-scope applications")
	f.StringVar(&application, "application", "", "only routes of the application with this `id`")
	f.StringVar(&search, "search", "", "only routes matching the search `text`")
	f.BoolVar(&archived, "archived", false, "list archived routes instead of active ones")
	f.IntVar(&limit, "limit", 0, "print at most `n` routes (default all)")
	f.BoolVar(&asJSON, "json", false, "print a JSON array of routes")
	return cmd
}

// listRoutes returns up to limit routes matching params, or all when limit is
// 0, as the API's JSON. It ignores params.Page.
func listRoutes(ctx context.Context, client *heist.ClientWithResponses, params heist.ListRoutesParams, limit int) ([]json.RawMessage, error) {
	return listRaw(ctx, limit, func(ctx context.Context, page int) ([]byte, int, error) {
		params.Page = &page
		res, err := client.ListRoutesWithResponse(ctx, &params)
		if err != nil {
			return nil, 0, err
		}
		if res.JSON200 == nil {
			return nil, 0, fmt.Errorf("unexpected %s response", res.Status())
		}
		return res.Body, res.JSON200.Total, nil
	})
}

func newRoutesGetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Show a discovered route",
		Long:  "Show a discovered route.\n\n" + envUsage,
		Args:  oneArg("route ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := getRoute(cmd.Context(), client, id)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeRouteDetail(w, s, res.JSON200)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// getRoute returns a route. The response has a 200 body.
func getRoute(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID) (*heist.GetRouteResponse, error) {
	res, err := client.GetRouteWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func writeRouteDetail(w io.Writer, s styles, r *heist.Route) error {
	fields := fieldWriter{s: s}
	field := func(label, value string) {
		fields.add(label, oneLine(value))
	}
	optional := func(label string, value *string) {
		if value != nil {
			field(label, *value)
		}
	}
	field("URL", r.Url)
	field("ID", r.Id)
	field("Type", string(r.RouteType))
	field("Methods", strings.Join(r.HttpMethods, ", "))
	optional("GraphQL type", r.GraphqlOperationType)
	optional("GraphQL operation", r.GraphqlOperationName)
	optional("MCP tool", r.McpToolName)
	if a := r.Application; a != nil {
		field("Application", a.Id)
		optional("Application URL", a.Url)
		field("In scope", yesNo(a.InScope))
	}
	field("Access", string(r.AccessLevel))
	field("Reachable", yesNo(r.Reachable))
	field("Supported", yesNo(r.Supported))
	field("Tags", strings.Join(r.Tags, ", "))
	field("Findings", strconv.Itoa(r.FindingsCount))
	if r.MaxFindingSeverity != nil {
		field("Max severity", fmt.Sprintf("%s (%d)", s.severity(string(*r.MaxFindingSeverity)), r.MaxFindingSeverityCount))
	}
	field("Created", s.time(r.CreatedAt))
	if r.LastCheckedAt != nil {
		field("Last checked", s.time(*r.LastCheckedAt))
	}
	return fields.write(w)
}

// printCountResult prints a single-line result, such as how many routes
// were archived, with a check mark when output is styled.
func printCountResult(cmd *cobra.Command, text string) error {
	return printStyled(cmd, func(w io.Writer, s styles) error {
		if s.on {
			text = s.ok(text)
		}
		_, err := fmt.Fprintln(w, text)
		return err
	})
}

func newRoutesArchiveCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "archive <id>...",
		Short: "Archive routes so Heist stops testing them",
		Long: `Archive routes so Heist stops testing them. Nothing is archived if any route
isn't found. List archived routes with heist routes list --archived. Requires
the Admin role.

` + envUsage,
		Args: atLeastOneArg("route ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			ids, err := parseUUIDs(args)
			if err != nil {
				return err
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := archiveRoutes(cmd.Context(), client, ids)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printCountResult(cmd, fmt.Sprintf("Archived %d route(s).", res.JSON200.ArchivedCount))
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// archiveRoutes archives routes. The response has a 200 body.
func archiveRoutes(ctx context.Context, client *heist.ClientWithResponses, ids []openapi_types.UUID) (*heist.ArchiveRoutesResponse, error) {
	res, err := client.ArchiveRoutesWithResponse(ctx, heist.ArchiveRoutesJSONRequestBody{RouteIds: ids})
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func newRoutesDeleteArchivedCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "delete-archived <id>...",
		Short: "Permanently delete archived routes and their findings",
		Long: `Permanently delete archived routes and their findings. Routes that aren't
archived are skipped. Requires the Admin role.

` + envUsage,
		Args: atLeastOneArg("route ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			ids, err := parseUUIDs(args)
			if err != nil {
				return err
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := deleteArchivedRoutes(cmd.Context(), client, ids)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printCountResult(cmd, fmt.Sprintf("Deleted %d route(s).", res.JSON200.DeletedCount))
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// deleteArchivedRoutes deletes archived routes. The response has a 200 body.
func deleteArchivedRoutes(ctx context.Context, client *heist.ClientWithResponses, ids []openapi_types.UUID) (*heist.DeleteArchivedRoutesResponse, error) {
	res, err := client.DeleteArchivedRoutesWithResponse(ctx, heist.DeleteArchivedRoutesJSONRequestBody{RouteIds: ids})
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

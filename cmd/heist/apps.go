package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/heist-security/heist-go/heist"
	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/spf13/cobra"
)

// exitProcessingFailed is the exit status of `heist apps scope-processing`
// when processing failed or stopped. 1 and 2 are errors and usage errors.
const exitProcessingFailed = 3

// scopePollInterval is how often `heist apps scope-processing --wait` checks
// the processing status.
var scopePollInterval = 5 * time.Second

func newAppsCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "apps",
		Short: "List, add and scope applications",
		Long: `List and show applications, add main targets, include applications in or
exclude them from testing, and manage their documentation and git repository.

` + envUsage,
	})
	cmd.AddCommand(
		newAppsListCmd(),
		newAppsGetCmd(),
		newAppsSecuritySummaryCmd(),
		newAppsCreateCmd(),
		newAppsScopeCmd("include", true),
		newAppsScopeCmd("exclude", false),
		newAppsScopeProcessingCmd(),
		newAppsDocumentationCmd(),
		newAppsRepositoryCmd(),
	)
	return cmd
}

// atLeastOneArg requires one or more positional arguments, described by what.
func atLeastOneArg(what string) cobra.PositionalArgs {
	return func(_ *cobra.Command, args []string) error {
		if len(args) == 0 {
			return usageErrorf("expected at least one %s", what)
		}
		return nil
	}
}

// parseUUIDs parses each argument as an ID.
func parseUUIDs(args []string) ([]openapi_types.UUID, error) {
	ids := make([]openapi_types.UUID, len(args))
	for i, arg := range args {
		id, err := parseUUID(arg)
		if err != nil {
			return nil, usageError{err}
		}
		ids[i] = id
	}
	return ids, nil
}

// inScopeFlags returns the inScope query value for --in-scope and
// --out-of-scope, or nil for neither.
func inScopeFlags(in, out bool) (*string, error) {
	switch {
	case in && out:
		return nil, usageErrorf("--in-scope and --out-of-scope can't be used together")
	case in:
		v := "true"
		return &v, nil
	case out:
		v := "false"
		return &v, nil
	}
	return nil, nil
}

// pageSize returns the page size for printing at most limit items, or nil
// for the API's default when limit is 0.
func pageSize(limit int) *int {
	if limit == 0 {
		return nil
	}
	size := min(limit, 100) // the API's maximum page size
	return &size
}

// listRaw follows pagination and returns up to limit items, or all when limit
// is 0, as the API's JSON so --json output keeps fields added by later API
// releases. fetch returns one page's response body and the reported total.
func listRaw(ctx context.Context, limit int, fetch func(ctx context.Context, page int) (body []byte, total int, err error)) ([]json.RawMessage, error) {
	pages := heist.Paginate(ctx, func(ctx context.Context, page int) ([]json.RawMessage, int, error) {
		body, total, err := fetch(ctx, page)
		if err != nil {
			return nil, 0, err
		}
		var p struct {
			Items []json.RawMessage `json:"items"`
		}
		if err := json.Unmarshal(body, &p); err != nil {
			return nil, 0, err
		}
		return p.Items, total, nil
	})
	items := []json.RawMessage{}
	for item, err := range pages {
		if err != nil {
			return nil, err
		}
		items = append(items, item)
		if len(items) == limit {
			break
		}
	}
	return items, nil
}

// listCursor follows cursor pagination and returns up to limit items, or all
// when limit is 0, as the API's JSON. fetch returns one page's response body
// and the next cursor, which is nil or empty on the last page.
func listCursor(limit int, fetch func(cursor *string) (body []byte, next *string, err error)) ([]json.RawMessage, error) {
	items := []json.RawMessage{}
	var cursor *string
	for {
		body, next, err := fetch(cursor)
		if err != nil {
			return nil, err
		}
		var page struct {
			Items []json.RawMessage `json:"items"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, err
		}
		for _, item := range page.Items {
			items = append(items, item)
			if len(items) == limit {
				return items, nil
			}
		}
		if next == nil || *next == "" {
			return items, nil
		}
		cursor = next
	}
}

// decodeAll decodes each raw JSON item into T.
func decodeAll[T any](raw []json.RawMessage) ([]T, error) {
	typed := make([]T, len(raw))
	for i, r := range raw {
		if err := json.Unmarshal(r, &typed[i]); err != nil {
			return nil, err
		}
	}
	return typed, nil
}

// enumOrDash returns an optional enum value as is, or "-".
func enumOrDash[T ~string](v *T) string {
	if v == nil || *v == "" {
		return "-"
	}
	return string(*v)
}

func writeAppsTable(w io.Writer, s styles, apps []heist.Application) error {
	rows := make([][]string, len(apps))
	for i, a := range apps {
		rows[i] = []string{a.Id, a.Url, yesNo(a.InScope), strconv.Itoa(a.FindingsCount), enumOrDash(a.MaxFindingSeverity)}
	}
	return writeTable(w, s, []string{"ID", "URL", "IN SCOPE", "FINDINGS", "MAX SEVERITY"}, rows)
}

// tableSection writes a detail section whose text is the table render
// writes. Plain output is the heading with a colon on its own line, then the
// table.
func tableSection(w io.Writer, s styles, title string, render func(w io.Writer) error) error {
	var b strings.Builder
	if err := render(&b); err != nil {
		return err
	}
	return s.section(w, title, b.String())
}

func newAppsListCmd() *cobra.Command {
	var inScope, outOfScope, rootOnly, requiresReview, asJSON bool
	var parent, search string
	var limit int
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List applications",
		Long: `List applications with their finding counts, following pagination, as a table
or JSON.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if limit < 0 {
				return usageErrorf("--limit must not be negative")
			}
			var params heist.ListApplicationsParams
			scope, err := inScopeFlags(inScope, outOfScope)
			if err != nil {
				return err
			}
			params.InScope = (*heist.ListApplicationsParamsInScope)(scope)
			if rootOnly {
				v := heist.ListApplicationsParamsRootOnly("true")
				params.RootOnly = &v
			}
			if requiresReview {
				v := heist.ListApplicationsParamsRequiresReview("true")
				params.RequiresReview = &v
			}
			if parent != "" {
				id, err := parseUUID(parent)
				if err != nil {
					return usageErrorf("--parent: %w", err)
				}
				params.ParentApplicationId = &id
			}
			if search != "" {
				params.Search = &search
			}
			params.Size = pageSize(limit)

			client, err := newClient()
			if err != nil {
				return err
			}
			apps, err := listApplications(cmd.Context(), client, params, limit)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), apps)
			}
			typed, err := decodeAll[heist.Application](apps)
			if err != nil {
				return err
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeAppsTable(w, s, typed)
			})
		},
	}
	f := cmd.Flags()
	f.BoolVar(&inScope, "in-scope", false, "only applications included in testing")
	f.BoolVar(&outOfScope, "out-of-scope", false, "only applications excluded from testing")
	f.BoolVar(&rootOnly, "root-only", false, "only applications without a parent")
	f.BoolVar(&requiresReview, "requires-review", false, "only applications awaiting a scope decision")
	f.StringVar(&parent, "parent", "", "only sub-applications of the application with this `id`")
	f.StringVar(&search, "search", "", "only applications matching the search `text`")
	f.IntVar(&limit, "limit", 0, "print at most `n` applications (default all)")
	f.BoolVar(&asJSON, "json", false, "print a JSON array of applications")
	return cmd
}

// listApplications returns up to limit applications matching params, or all
// when limit is 0, as the API's JSON. It ignores params.Page.
func listApplications(ctx context.Context, client *heist.ClientWithResponses, params heist.ListApplicationsParams, limit int) ([]json.RawMessage, error) {
	return listRaw(ctx, limit, func(ctx context.Context, page int) ([]byte, int, error) {
		params.Page = &page
		res, err := client.ListApplicationsWithResponse(ctx, &params)
		if err != nil {
			return nil, 0, err
		}
		if res.JSON200 == nil {
			return nil, 0, fmt.Errorf("unexpected %s response", res.Status())
		}
		return res.Body, res.JSON200.Total, nil
	})
}

func newAppsGetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Show an application and its documentation",
		Long:  "Show an application, its repository and its documentation processing results.\n\n" + envUsage,
		Args:  oneArg("application ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := getApplication(cmd.Context(), client, id)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeAppDetail(w, s, res.JSON200)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// getApplication returns an application. The response has a 200 body.
func getApplication(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID) (*heist.GetApplicationResponse, error) {
	res, err := client.GetApplicationWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func writeAppDetail(w io.Writer, s styles, a *heist.ApplicationDetail) error {
	fields := fieldWriter{s: s}
	field := func(label, value string) {
		fields.add(label, oneLine(value))
	}
	optional := func(label string, value *string) {
		if value != nil {
			field(label, *value)
		}
	}
	field("URL", a.Url)
	field("ID", a.Id)
	field("Domain", a.Domain)
	optional("Environment", a.Environment)
	field("In scope", yesNo(a.InScope))
	field("Main target", yesNo(a.MainTarget))
	field("Requires review", yesNo(a.RequiresReview))
	field("Missing auth", yesNo(a.MissingAuth))
	field("Findings", strconv.Itoa(a.FindingsCount))
	if a.MaxFindingSeverity != nil {
		field("Max severity", fmt.Sprintf("%s (%d)", s.severity(string(*a.MaxFindingSeverity)), a.MaxFindingSeverityCount))
	}
	field("URLs", strconv.Itoa(a.UrlsCount))
	field("Sub-applications", strconv.Itoa(a.SubAppsCount))
	field("Parents", strings.Join(a.ParentApplicationIds, ", "))
	if r := a.GitRepository; r != nil {
		field("Repository", fmt.Sprintf("%s/%s (%s)", r.Owner, r.Name, r.Provider))
	}
	optional("Repository path", a.GitSubPath)
	field("Created", s.time(a.CreatedAt))
	if a.LastCheckedAt != nil {
		field("Last checked", s.time(*a.LastCheckedAt))
	}
	if err := fields.write(w); err != nil {
		return err
	}
	return writeDocumentationSection(w, s, a.Documentation)
}

// writeDocumentationSection writes an application's documentation as a
// table under a heading, or nothing when it has none.
func writeDocumentationSection(w io.Writer, s styles, docs []heist.ApplicationDocumentation) error {
	if len(docs) == 0 {
		return nil
	}
	return tableSection(w, s, "Documentation", func(w io.Writer) error {
		return writeDocumentationTable(w, s, docs)
	})
}

func writeDocumentationTable(w io.Writer, s styles, docs []heist.ApplicationDocumentation) error {
	rows := make([][]string, len(docs))
	for i, d := range docs {
		rows[i] = []string{d.Id, string(d.DocumentationType), string(d.Status), orDash(d.Url), orDash(d.ErrorMessage)}
	}
	return writeTable(w, s, []string{"ID", "TYPE", "STATUS", "URL", "ERROR"}, rows)
}

func newAppsSecuritySummaryCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "security-summary <id>",
		Short: "Show an application's security check results by category",
		Long: `Show an application's security check results by category. Agent-led results
come from pentest checks; legacy results from security checks in the last 30
days.

` + envUsage,
		Args: oneArg("application ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := getSecuritySummary(cmd.Context(), client, id)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeSecuritySummary(w, s, string(res.JSON200.ResultsView), res.JSON200.Buckets)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// getSecuritySummary returns an application's security summary. The response
// has a 200 body.
func getSecuritySummary(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID) (*heist.ApplicationSecuritySummaryResponse, error) {
	res, err := client.ApplicationSecuritySummaryWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func writeSecuritySummary(w io.Writer, s styles, view string, buckets []heist.SecurityCheckCategorySummary) error {
	label := "Results view:"
	if s.on {
		label = s.dim("Results view")
	}
	if _, err := fmt.Fprintf(w, "%s %s\n\n", label, view); err != nil {
		return err
	}
	return writeCheckBucketsTable(w, s, buckets)
}

// writeCheckBuckets writes check counts by category bucket as plain text.
// pentest_checks.go still calls it; new callers use writeCheckBucketsTable.
func writeCheckBuckets(w io.Writer, buckets []heist.SecurityCheckCategorySummary) error {
	return writeCheckBucketsTable(w, styles{}, buckets)
}

// writeCheckBucketsTable writes check counts by category bucket.
func writeCheckBucketsTable(w io.Writer, s styles, buckets []heist.SecurityCheckCategorySummary) error {
	rows := make([][]string, len(buckets))
	for i, b := range buckets {
		rows[i] = []string{string(b.Category), string(b.Status)}
		for _, n := range []int{b.PassedCount, b.FailedCount, b.ErrorCount, b.InconclusiveCount, b.PendingCount, b.BlockedCount, b.SkippedCount, b.TotalCount} {
			rows[i] = append(rows[i], strconv.Itoa(n))
		}
	}
	return writeTable(w, s, []string{"CATEGORY", "STATUS", "PASSED", "FAILED", "ERROR", "INCONCLUSIVE", "PENDING", "BLOCKED", "SKIPPED", "TOTAL"}, rows)
}

func newAppsCreateCmd() *cobra.Command {
	var url, credential, docURL, docFile, docContext string
	var autoInclude, asJSON bool
	cmd := &cobra.Command{
		Use:   "create --url <url>",
		Short: "Add an in-scope main target",
		Long: `Add an in-scope main target, and show it. Optionally link an existing
credential as its primary credential, attach documentation from a URL or a
local JSON or YAML file, and set whether future discoveries on its domain are
included automatically.

Documentation is processed in the background; check its status with
heist apps get.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if url == "" {
				return usageErrorf("--url is required")
			}
			body := heist.CreateApplicationJSONRequestBody{Url: url}
			if credential != "" {
				id, err := parseUUID(credential)
				if err != nil {
					return usageErrorf("--credential: %w", err)
				}
				body.CredentialId = &id
			}
			if cmd.Flags().Changed("auto-include") {
				body.AutoIncludeDomainAssets = &autoInclude
			}
			switch {
			case docURL != "" && docFile != "":
				return usageErrorf("--documentation-url and --documentation-file can't be used together")
			case docURL != "":
				t := heist.CreateApplicationJSONBodyDocumentationType("url")
				body.DocumentationType, body.DocumentationUrl = &t, &docURL
			case docFile == "" && docContext != "":
				return usageErrorf("--documentation-context requires --documentation-url or --documentation-file")
			}
			if docContext != "" {
				body.DocumentationContext = &docContext
			}
			var content []byte
			if docFile != "" {
				var err error
				if content, err = os.ReadFile(docFile); err != nil {
					return err
				}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			if docFile != "" {
				fileID, err := client.UploadApplicationDocumentation(cmd.Context(), filepath.Base(docFile), content)
				if err != nil {
					return err
				}
				t := heist.CreateApplicationJSONBodyDocumentationType("file")
				body.DocumentationType, body.FileId = &t, &fileID
			}
			res, err := createApplication(cmd.Context(), client, body)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeCreatedApp(w, s, res.JSON201.Application, res.JSON201.Documentation)
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&url, "url", "", "the application's `url` (required)")
	f.StringVar(&credential, "credential", "", "link the credential with this `id` as primary")
	f.StringVar(&docURL, "documentation-url", "", "attach documentation from this `url`")
	f.StringVar(&docFile, "documentation-file", "", "upload and attach this JSON or YAML documentation `file`")
	f.StringVar(&docContext, "documentation-context", "", "describe the documentation in `text` (at most 1000\ncharacters)")
	f.BoolVar(&autoInclude, "auto-include", false, "include future discoveries on the application's domain\nautomatically; --auto-include=false turns it off\n(default the API's setting)")
	f.BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// createApplication adds a main target. The response has a 201 body.
func createApplication(ctx context.Context, client *heist.ClientWithResponses, body heist.CreateApplicationJSONRequestBody) (*heist.CreateApplicationResponse, error) {
	res, err := client.CreateApplicationWithResponse(ctx, body)
	if err != nil {
		return nil, err
	}
	if res.JSON201 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

// writeCreatedApp writes a new application and its documentation, if any.
func writeCreatedApp(w io.Writer, s styles, app heist.Application, doc *heist.ApplicationDocumentation) error {
	if err := writeAppsTable(w, s, []heist.Application{app}); err != nil {
		return err
	}
	if doc == nil {
		return nil
	}
	return writeDocumentationSection(w, s, []heist.ApplicationDocumentation{*doc})
}

func newAppsScopeCmd(name string, inScope bool) *cobra.Command {
	var asJSON bool
	short := "Include applications in testing"
	long := `Include applications in testing and clear their review flags. Including an
application starts processing its discoveries; check it with
heist apps scope-processing.`
	if !inScope {
		short = "Exclude applications from testing"
		long = `Exclude applications from testing and clear their review flags. History is
kept. Discovered sub-applications with no other in-scope parent may be excluded
too.`
	}
	cmd := &cobra.Command{
		Use:   name + " <id>...",
		Short: short,
		Long: long + `

Each application is updated on its own; a failure doesn't stop the others.
--json prints a JSON array of the API's responses for the applications that
were updated.

` + envUsage,
		Args: atLeastOneArg("application ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			ids, err := parseUUIDs(args)
			if err != nil {
				return err
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			results := setApplicationsScope(cmd.Context(), client, ids, inScope)
			failed := 0
			bodies := []json.RawMessage{}
			var updated []heist.ApplicationScopeResult
			for _, r := range results {
				if r.Err != nil {
					failed++
					fmt.Fprintf(cmd.ErrOrStderr(), "%s: %s: %s\n", cmd.CommandPath(), r.ID, strings.TrimPrefix(r.Err.Error(), "heist: "))
					continue
				}
				bodies = append(bodies, r.Body)
				updated = append(updated, *r.Result)
			}
			if asJSON {
				err = writeJSON(cmd.OutOrStdout(), bodies)
			} else if len(updated) > 0 {
				err = printStyled(cmd, func(w io.Writer, s styles) error {
					return writeScopeResults(w, s, updated)
				})
			}
			if err != nil {
				return err
			}
			if failed > 0 {
				return fmt.Errorf("%d of %d applications failed", failed, len(results))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print a JSON array of the API's responses")
	return cmd
}

// scopeChange is the outcome of changing one application's scope: the API's
// response body and its decoded result, or an error.
type scopeChange struct {
	ID     openapi_types.UUID
	Body   json.RawMessage
	Result *heist.ApplicationScopeResult
	Err    error
}

// setApplicationsScope includes or excludes each application in turn, and
// returns each one's outcome in the order given.
func setApplicationsScope(ctx context.Context, client *heist.ClientWithResponses, ids []openapi_types.UUID, inScope bool) []scopeChange {
	results := make([]scopeChange, len(ids))
	for i, id := range ids {
		results[i].ID = id
		res, err := client.UpdateApplicationScopeWithResponse(ctx, id, heist.UpdateApplicationScopeJSONRequestBody{InScope: inScope})
		switch {
		case err != nil:
			results[i].Err = err
		case res.JSON200 == nil:
			results[i].Err = fmt.Errorf("unexpected %s response", res.Status())
		default:
			results[i].Body, results[i].Result = res.Body, res.JSON200
		}
	}
	return results
}

func writeScopeResults(w io.Writer, s styles, results []heist.ApplicationScopeResult) error {
	rows := make([][]string, len(results))
	for i, r := range results {
		rows[i] = []string{r.Application.Id, r.Application.Url, yesNo(r.Application.InScope), orDash(r.WorkflowId)}
	}
	return writeTable(w, s, []string{"ID", "URL", "IN SCOPE", "PROCESSING"}, rows)
}

func newAppsScopeProcessingCmd() *cobra.Command {
	var wait, asJSON bool
	cmd := &cobra.Command{
		Use:   "scope-processing <id>",
		Short: "Show the latest processing of an application's discoveries",
		Long: `Show the latest processing of an application's discoveries, which starts when
the application is included in testing. With --wait, wait until it is no
longer IN_PROGRESS.

Exit status:
  0   Success, and processing hasn't failed; with --wait, it FINISHED or none
      is recorded
  1   Error, for example an API or authentication failure
  2   Invalid usage
  3   Processing FAILED or STOPPED; with --wait, it ended with any status
      other than FINISHED

` + envUsage,
		Args: oneArg("application ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			var res *heist.ApplicationScopeProcessingResponse
			if wait {
				err = withProgress(cmd, "Waiting for scope processing · application "+id.String(), func(ctx context.Context, progress progressFunc) error {
					var err error
					res, err = waitForScopeProcessing(ctx, client, id, func(res *heist.ApplicationScopeProcessingResponse) {
						if p := res.JSON200.Process; p != nil {
							progress(joinDot("Scope processing "+string(p.Status), "application "+id.String()), 0, 0)
						}
					})
					return err
				})
			} else {
				res, err = getScopeProcessing(cmd.Context(), client, id)
			}
			if err != nil {
				return err
			}
			p := res.JSON200.Process
			if asJSON {
				err = writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			} else {
				err = printStyled(cmd, func(w io.Writer, s styles) error {
					return writeScopeProcessing(w, s, res)
				})
			}
			if err != nil {
				return err
			}
			if p == nil {
				return nil
			}
			if p.Status == "FAILED" || p.Status == "STOPPED" || (wait && p.Status != "FINISHED") {
				return &exitError{exitProcessingFailed, fmt.Sprintf("processing %s", p.Status)}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&wait, "wait", false, "wait for processing to end")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// getScopeProcessing returns an application's latest scope processing. The
// response has a 200 body.
func getScopeProcessing(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID) (*heist.ApplicationScopeProcessingResponse, error) {
	res, err := client.ApplicationScopeProcessingWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

// waitForScopeProcessing polls an application's scope processing every
// scopePollInterval until none is recorded or it is no longer IN_PROGRESS,
// and returns its final state. If update is not nil, it is called with each
// state read, including the last.
func waitForScopeProcessing(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID, update func(*heist.ApplicationScopeProcessingResponse)) (*heist.ApplicationScopeProcessingResponse, error) {
	for {
		res, err := getScopeProcessing(ctx, client, id)
		if err != nil {
			return nil, err
		}
		if update != nil {
			update(res)
		}
		if p := res.JSON200.Process; p == nil || p.Status != "IN_PROGRESS" {
			return res, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(scopePollInterval):
		}
	}
}

// writeScopeProcessing writes a scope processing state, or that none is
// recorded. res must have a 200 body.
func writeScopeProcessing(w io.Writer, s styles, res *heist.ApplicationScopeProcessingResponse) error {
	p := res.JSON200.Process
	if p == nil {
		_, err := fmt.Fprintln(w, "No processing recorded.")
		return err
	}
	fields := fieldWriter{s: s}
	value := func(v *string) string {
		if v == nil {
			return ""
		}
		return *v
	}
	fields.add("Status", string(p.Status))
	fields.add("Workflow", p.WorkflowProcessId)
	fields.add("Run", value(p.RunId))
	fields.add("Started", s.time(value(p.StartedAt)))
	fields.add("Ended", s.time(value(p.EndedAt)))
	return fields.write(w)
}

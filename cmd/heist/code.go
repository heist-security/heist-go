package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/heist-security/heist-go/heist"
	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/spf13/cobra"
)

const repositoryUsage = `Repositories are named owner/name, or organization/project/name for Azure
DevOps.`

func newCodeCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "code",
		Short: "Connect code providers and manage code review repositories",
		Long: `Connect code providers, list the repositories and branches they can access,
manage the repositories enrolled in code review, and list the dependencies
found in them. Providers are github, github_enterprise, bitbucket and
azure_devops.

` + envUsage,
	})
	cmd.AddCommand(
		newCodeRepositoriesCmd(),
		newCodeBranchesCmd(),
		newCodeConnectLinkCmd(),
		newCodeReviewCmd(),
		newCodeDependenciesCmd(),
	)
	return cmd
}

func newCodeReviewCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "review",
		Short: "List, add and remove code review repositories, and set their review scope",
		Long: `List, add and remove the repositories enrolled in code review, and set which
files their reviews cover. Changes require the Editor or Admin role.

` + envUsage,
	})
	cmd.AddCommand(
		newCodeReviewListCmd(),
		newCodeReviewAddCmd(),
		newCodeReviewRemoveCmd(),
		newCodeReviewSetScopeCmd(),
	)
	return cmd
}

// providerValue returns the API's value for a provider flag, accepting
// dashes for underscores and any case.
func providerValue(s string) string {
	return strings.ToLower(strings.ReplaceAll(s, "-", "_"))
}

// requiredProvider returns the API's value for a required --provider flag.
func requiredProvider(s string) (string, error) {
	if strings.TrimSpace(s) == "" {
		return "", usageErrorf("--provider is required")
	}
	return providerValue(s), nil
}

// codeRepository is a repository named on the command line.
type codeRepository struct {
	owner   string
	project *string
	name    string
}

// parseRepository parses owner/name or organization/project/name.
func parseRepository(s string) (codeRepository, error) {
	parts := strings.Split(s, "/")
	if (len(parts) != 2 && len(parts) != 3) || slices.Contains(parts, "") {
		return codeRepository{}, fmt.Errorf("invalid repository %q, want owner/name or organization/project/name", s)
	}
	if len(parts) == 3 {
		return codeRepository{owner: parts[0], project: &parts[1], name: parts[2]}, nil
	}
	return codeRepository{owner: parts[0], name: parts[1]}, nil
}

// repositoryName formats a repository the way parseRepository reads it.
func repositoryName(owner string, project *string, name string) string {
	if project != nil && *project != "" {
		return owner + "/" + *project + "/" + name
	}
	return owner + "/" + name
}

func newCodeRepositoriesCmd() *cobra.Command {
	var provider string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "repositories",
		Short: "List the repositories a connected code provider can access",
		Long: `List the repositories a connected code provider can access. Fails when the
provider isn't connected; connect it with heist code connect-link, or in the
Heist dashboard for GitHub Enterprise. Requires the Editor or Admin role.

` + repositoryUsage + "\n\n" + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := requiredProvider(provider)
			if err != nil {
				return err
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := listCodeRepositories(cmd.Context(), client, p)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeCodeRepositories(w, s, *res.JSON200)
			})
		},
	}
	cmd.Flags().StringVar(&provider, "provider", "", "code `provider` (required)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// listCodeRepositories returns a 200 response listing the repositories a
// provider can access.
func listCodeRepositories(ctx context.Context, client *heist.ClientWithResponses, provider string) (*heist.ListCodeRepositoriesResponse, error) {
	res, err := client.ListCodeRepositoriesWithResponse(ctx, &heist.ListCodeRepositoriesParams{
		Provider: heist.ListCodeRepositoriesParamsProvider(provider),
	})
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func writeCodeRepositories(w io.Writer, s styles, repos []heist.CodeRepository) error {
	rows := make([][]string, len(repos))
	for i, r := range repos {
		rows[i] = []string{repositoryName(r.Owner, r.Project, r.Name), string(r.Provider), r.DefaultBranch, oneLine(r.DisplayName)}
	}
	return writeTable(w, s, []string{"REPOSITORY", "PROVIDER", "DEFAULT BRANCH", "DISPLAY NAME"}, rows)
}

func newCodeBranchesCmd() *cobra.Command {
	var provider, search string
	var limit int
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "branches <repository>",
		Short: "List a repository's branches",
		Long: `List a repository's branches from a connected code provider, one per line,
following pagination. Prints every branch unless --limit is given. Requires
the Editor or Admin role.

` + repositoryUsage + "\n\n" + envUsage,
		Args: oneArg("repository"),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := requiredProvider(provider)
			if err != nil {
				return err
			}
			repo, err := parseRepository(args[0])
			if err != nil {
				return usageError{err}
			}
			if limit < 0 {
				return usageErrorf("--limit must not be negative")
			}
			params := heist.ListCodeRepositoryBranchesParams{
				Provider: heist.ListCodeRepositoryBranchesParamsProvider(p),
				Owner:    repo.owner,
				Project:  repo.project,
				Name:     repo.name,
			}
			if search != "" {
				params.Search = &search
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			raw, err := listCodeBranches(cmd.Context(), client, params, limit)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), raw)
			}
			branches, err := decodeAll[string](raw)
			if err != nil {
				return err
			}
			for _, b := range branches {
				if _, err := fmt.Fprintln(cmd.OutOrStdout(), b); err != nil {
					return err
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&provider, "provider", "", "code `provider` (required)")
	cmd.Flags().StringVar(&search, "search", "", "only branches matching `text`")
	cmd.Flags().IntVar(&limit, "limit", 0, "print at most `n` branches (default all)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print a JSON array of branch names")
	return cmd
}

// listCodeBranches returns up to limit branches matching params, or all when
// limit is 0, as the API's JSON. It ignores params.Cursor.
func listCodeBranches(ctx context.Context, client *heist.ClientWithResponses, params heist.ListCodeRepositoryBranchesParams, limit int) ([]json.RawMessage, error) {
	return listCursor(limit, func(cursor *string) ([]byte, *string, error) {
		params.Cursor = cursor
		res, err := client.ListCodeRepositoryBranchesWithResponse(ctx, &params)
		if err != nil {
			return nil, nil, err
		}
		if res.JSON200 == nil {
			return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
		}
		return res.Body, res.JSON200.NextCursor, nil
	})
}

func newCodeConnectLinkCmd() *cobra.Command {
	var provider string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "connect-link",
		Short: "Print a link that connects a code provider",
		Long: `Print a link that connects a code provider to the workspace: github installs
the Heist GitHub App; bitbucket and azure_devops sign in with OAuth. Open the
link within 10 minutes, signed in to Heist as an Editor or Admin with this
workspace active. Connect GitHub Enterprise in the Heist dashboard.

  open "$(heist code connect-link --provider github)"

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := requiredProvider(provider)
			if err != nil {
				return err
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := createCodeConnectLink(cmd.Context(), client, p)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), res.JSON200.Url)
			return err
		},
	}
	cmd.Flags().StringVar(&provider, "provider", "", "code `provider`: github, bitbucket or azure_devops (required)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// createCodeConnectLink returns a 200 response with a provider's connect
// link.
func createCodeConnectLink(ctx context.Context, client *heist.ClientWithResponses, provider string) (*heist.CreateCodeProviderConnectLinkResponse, error) {
	res, err := client.CreateCodeProviderConnectLinkWithResponse(ctx, heist.CreateCodeProviderConnectLinkJSONRequestBody{
		Provider: heist.CreateCodeProviderConnectLinkJSONBodyProvider(provider),
	})
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func writeCodeReviewRepositories(w io.Writer, s styles, repos []heist.CodeReviewRepository) error {
	patterns := func(p []string) string {
		if len(p) == 0 {
			return "-"
		}
		return strings.Join(p, " ")
	}
	rows := make([][]string, len(repos))
	for i, r := range repos {
		rows[i] = []string{
			r.Id, repositoryName(r.Owner, r.Project, r.Name), string(r.Provider), r.DefaultBranch,
			patterns(r.ReviewScope.Include), patterns(r.ReviewScope.Exclude),
		}
	}
	return writeTable(w, s, []string{"ID", "REPOSITORY", "PROVIDER", "DEFAULT BRANCH", "INCLUDE", "EXCLUDE"}, rows)
}

func newCodeReviewListCmd() *cobra.Command {
	var provider string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the repositories enrolled in code review",
		Long: `List the repositories enrolled in code review. A dash under INCLUDE means
reviews cover every file that isn't excluded.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var params heist.ListCodeReviewRepositoriesParams
			if provider != "" {
				p := heist.ListCodeReviewRepositoriesParamsProvider(providerValue(provider))
				params.Provider = &p
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := listCodeReviewRepositories(cmd.Context(), client, params)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeCodeReviewRepositories(w, s, *res.JSON200)
			})
		},
	}
	cmd.Flags().StringVar(&provider, "provider", "", "only repositories from this code `provider`")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// listCodeReviewRepositories returns a 200 response listing the repositories
// enrolled in code review.
func listCodeReviewRepositories(ctx context.Context, client *heist.ClientWithResponses, params heist.ListCodeReviewRepositoriesParams) (*heist.ListCodeReviewRepositoriesResponse, error) {
	res, err := client.ListCodeReviewRepositoriesWithResponse(ctx, &params)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func newCodeReviewAddCmd() *cobra.Command {
	var provider, defaultBranch string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "add <repository>...",
		Short: "Enroll repositories in code review",
		Long: `Enroll repositories in code review and list them. Each repository must be
listed by heist code repositories; if any isn't, none are added. Adding an
enrolled repository updates it.

` + repositoryUsage + "\n\n" + envUsage,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) == 0 {
				return usageErrorf("expected at least one repository")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := requiredProvider(provider)
			if err != nil {
				return err
			}
			var body heist.AddCodeReviewRepositoriesJSONRequestBody
			// The generated element type is anonymous, so size the slice
			// without naming it.
			body.Repositories = slices.Grow(body.Repositories, len(args))[:len(args)]
			for i, arg := range args {
				repo, err := parseRepository(arg)
				if err != nil {
					return usageError{err}
				}
				r := &body.Repositories[i]
				r.Provider = heist.AddCodeReviewRepositoriesJSONBodyRepositoriesProvider(p)
				r.Owner, r.Project, r.Name = repo.owner, repo.project, repo.name
				if defaultBranch != "" {
					r.DefaultBranch = &defaultBranch
				}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := addCodeReviewRepositories(cmd.Context(), client, body)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeCodeReviewRepositories(w, s, *res.JSON200)
			})
		},
	}
	cmd.Flags().StringVar(&provider, "provider", "", "code `provider` of every repository (required)")
	cmd.Flags().StringVar(&defaultBranch, "default-branch", "", "review this `branch` of every repository\n(default the provider's default branch)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// addCodeReviewRepositories returns a 200 response listing the repositories
// it enrolled in code review.
func addCodeReviewRepositories(ctx context.Context, client *heist.ClientWithResponses, body heist.AddCodeReviewRepositoriesJSONRequestBody) (*heist.AddCodeReviewRepositoriesResponse, error) {
	res, err := client.AddCodeReviewRepositoriesWithResponse(ctx, body)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func newCodeReviewRemoveCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "remove <id>",
		Short: "Remove a repository from code review",
		Long: `Remove a repository from code review and show it. Applications linked to it
are unlinked.

` + envUsage,
		Args: oneArg("repository ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := removeCodeReviewRepository(cmd.Context(), client, id)
			if err != nil {
				return err
			}
			return printCodeReviewRepositoryResult(cmd, asJSON, res.Body, res.JSON200)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// removeCodeReviewRepository returns a 200 response with the repository it
// removed from code review.
func removeCodeReviewRepository(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID) (*heist.RemoveCodeReviewRepositoryResponse, error) {
	res, err := client.RemoveCodeReviewRepositoryWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

// printCodeReviewRepositoryResult prints the API's JSON response body if
// asJSON is set, and the repository otherwise.
func printCodeReviewRepositoryResult(cmd *cobra.Command, asJSON bool, body []byte, r *heist.CodeReviewRepository) error {
	if asJSON {
		return writeJSON(cmd.OutOrStdout(), json.RawMessage(body))
	}
	return printStyled(cmd, func(w io.Writer, s styles) error {
		return writeCodeReviewRepositories(w, s, []heist.CodeReviewRepository{*r})
	})
}

func newCodeReviewSetScopeCmd() *cobra.Command {
	var include, exclude []string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "set-scope <id>",
		Short: "Replace the files a repository's reviews cover",
		Long: `Replace the files a code review repository's reviews cover and skip, and show
the repository. Both lists are replaced, so a list that isn't given is
cleared; with neither, reviews cover every file. Applies to scans and PR
reviews started afterwards; findings already reported for excluded files stay.

Patterns are globs relative to the repository root. A pattern without a slash
matches at any depth (*.test.ts); a folder pattern covers its files
(src/legacy/). Repeat a flag for more patterns.

  heist code review set-scope <id> --include '*.ts' --exclude '*.test.ts' --exclude src/legacy/

` + envUsage,
		Args: oneArg("repository ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}
			body := heist.UpdateCodeReviewRepositoryScopeJSONRequestBody{Include: include, Exclude: exclude}
			if body.Include == nil {
				body.Include = []string{}
			}
			if body.Exclude == nil {
				body.Exclude = []string{}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := setCodeReviewScope(cmd.Context(), client, id, body)
			if err != nil {
				return err
			}
			return printCodeReviewRepositoryResult(cmd, asJSON, res.Body, res.JSON200)
		},
	}
	// StringArray rather than StringSlice: globs such as {a,b} contain commas.
	cmd.Flags().StringArrayVar(&include, "include", nil, "review only files matching this `glob`")
	cmd.Flags().StringArrayVar(&exclude, "exclude", nil, "skip files matching this `glob`")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// setCodeReviewScope returns a 200 response with the repository whose review
// scope it replaced.
func setCodeReviewScope(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID, body heist.UpdateCodeReviewRepositoryScopeJSONRequestBody) (*heist.UpdateCodeReviewRepositoryScopeResponse, error) {
	res, err := client.UpdateCodeReviewRepositoryScopeWithResponse(ctx, id, body)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

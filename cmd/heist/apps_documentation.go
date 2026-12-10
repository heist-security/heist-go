package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/heist-security/heist-go/heist"
	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/spf13/cobra"
)

func newAppsDocumentationCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "documentation",
		Short: "Attach, reprocess and delete an application's API documentation",
		Long: `Attach API documentation to an existing application, process it again, or
delete it. heist apps get lists an application's documentation with its
processing status and errors.

` + envUsage,
	})
	cmd.AddCommand(
		newAppsDocumentationAddCmd(),
		newAppsDocumentationRetryCmd(),
		newAppsDocumentationDeleteCmd(),
	)
	return cmd
}

// appAndDocArgs requires an application ID and a documentation ID.
func appAndDocArgs(_ *cobra.Command, args []string) error {
	if len(args) != 2 {
		return usageErrorf("expected an application ID and a documentation ID")
	}
	return nil
}

func newAppsDocumentationAddCmd() *cobra.Command {
	var url, file, docContext, parent string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "add <app-id> (--url <url> | --file <file>)",
		Short: "Attach documentation from a URL or a local file",
		Long: `Attach API documentation from a URL or a local JSON or YAML file to an
application, start processing it, and show it.

The application needs credentials, directly or through a parent. When it has
several parents, --parent chooses whose credentials to use. Documentation is
processed in the background; check its status with heist apps get.

` + envUsage,
		Args: oneArg("application ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}
			var body heist.AddApplicationDocumentationJSONRequestBody
			switch {
			case url != "" && file != "":
				return usageErrorf("--url and --file can't be used together")
			case url != "":
				setDocumentationType(&body.DocumentationType, heist.AddApplicationDocumentationJSONBodyDocumentationTypeUrl)
				body.Url = &url
			case file != "":
				setDocumentationType(&body.DocumentationType, heist.AddApplicationDocumentationJSONBodyDocumentationTypeFile)
			default:
				return usageErrorf("--url or --file is required")
			}
			if docContext != "" {
				body.Context = &docContext
			}
			if parent != "" {
				parentID, err := parseUUID(parent)
				if err != nil {
					return usageErrorf("--parent: %w", err)
				}
				body.ParentApplicationId = &parentID
			}
			var content []byte
			if file != "" {
				if content, err = os.ReadFile(file); err != nil {
					return err
				}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			if file != "" {
				fileID, err := client.UploadApplicationDocumentation(cmd.Context(), filepath.Base(file), content)
				if err != nil {
					return err
				}
				body.FileId = &fileID
			}
			res, err := addApplicationDocumentation(cmd.Context(), client, id, body)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeDocumentationTable(w, s, []heist.ApplicationDocumentation{res.JSON201.Documentation})
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&url, "url", "", "attach documentation from this `url`")
	f.StringVar(&file, "file", "", "upload and attach this JSON or YAML documentation `file`")
	f.StringVar(&docContext, "context", "", "describe the documentation in `text` (at most 1000\ncharacters)")
	f.StringVar(&parent, "parent", "", "use the credentials of the parent application with\nthis `id`")
	f.BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// addApplicationDocumentation attaches documentation to an application. The
// response has a 201 body.
func addApplicationDocumentation(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID, body heist.AddApplicationDocumentationJSONRequestBody) (*heist.AddApplicationDocumentationResponse, error) {
	res, err := client.AddApplicationDocumentationWithResponse(ctx, id, body)
	if err != nil {
		return nil, err
	}
	if res.JSON201 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func newAppsDocumentationRetryCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "retry <app-id> <documentation-id>",
		Short: "Process documentation again",
		Long: `Process saved documentation again without another upload, for example after
configuring the application's credentials, and show it. Fails while the
documentation is pending or processing.

` + envUsage,
		Args: appAndDocArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ids, err := parseUUIDs(args)
			if err != nil {
				return err
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := retryApplicationDocumentation(cmd.Context(), client, ids[0], ids[1])
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeDocumentationTable(w, s, []heist.ApplicationDocumentation{res.JSON200.Documentation})
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// retryApplicationDocumentation processes documentation again. The response
// has a 200 body.
func retryApplicationDocumentation(ctx context.Context, client *heist.ClientWithResponses, id, docID openapi_types.UUID) (*heist.RetryApplicationDocumentationResponse, error) {
	res, err := client.RetryApplicationDocumentationWithResponse(ctx, id, docID)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func newAppsDocumentationDeleteCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "delete <app-id> <documentation-id>",
		Short: "Delete documentation from an application",
		Long: `Delete documentation from an application, and show the application. Routes
already discovered from it are kept.

` + envUsage,
		Args: appAndDocArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ids, err := parseUUIDs(args)
			if err != nil {
				return err
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := deleteApplicationDocumentation(cmd.Context(), client, ids[0], ids[1])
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

// deleteApplicationDocumentation deletes documentation from an application.
// The response has a 200 body.
func deleteApplicationDocumentation(ctx context.Context, client *heist.ClientWithResponses, id, docID openapi_types.UUID) (*heist.DeleteApplicationDocumentationResponse, error) {
	res, err := client.DeleteApplicationDocumentationWithResponse(ctx, id, docID)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func newAppsRepositoryCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "repository",
		Short: "Link a git repository to an application, or unlink it",
		Long: `Link a git repository to an application so Heist knows which code belongs to
it, or unlink it. heist apps get shows an application's repository.

` + envUsage,
	})
	cmd.AddCommand(newAppsRepositoryAttachCmd(), newAppsRepositoryDetachCmd())
	return cmd
}

func newAppsRepositoryAttachCmd() *cobra.Command {
	var provider, owner, project, name, branch, subPath string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "attach <app-id> --provider <provider> --owner <owner> --name <name>",
		Short: "Link a git repository to an application",
		Long: `Link a git repository to an application, replacing any repository already
linked, and show the application.

The repository is enrolled in code review first, so it must be one the
workspace's connected provider can access, and --project is required for
Azure DevOps. Linking a repository switches the workspace to whitebox testing
unless it already runs combined testing.

` + envUsage,
		Args: oneArg("application ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}
			for _, f := range []struct{ name, value string }{{"provider", provider}, {"owner", owner}, {"name", name}} {
				if f.value == "" {
					return usageErrorf("--%s is required", f.name)
				}
			}
			body := heist.AttachApplicationGitRepositoryJSONRequestBody{
				Provider: heist.AttachApplicationGitRepositoryJSONBodyProvider(provider),
				Owner:    owner,
				Name:     name,
			}
			if project != "" {
				body.Project = &project
			}
			if branch != "" {
				body.DefaultBranch = &branch
			}
			if subPath != "" {
				body.SubPath = &subPath
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := attachApplicationGitRepository(cmd.Context(), client, id, body)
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
	f := cmd.Flags()
	f.StringVar(&provider, "provider", "", "the repository's `provider`: github, github_enterprise,\nbitbucket or azure_devops (required)")
	f.StringVar(&owner, "owner", "", "the repository's `owner` or organization (required)")
	f.StringVar(&name, "name", "", "the repository's `name` (required)")
	f.StringVar(&project, "project", "", "the Azure DevOps `project`")
	f.StringVar(&branch, "branch", "", "the `branch` to analyze (default the provider's default\nbranch)")
	f.StringVar(&subPath, "sub-path", "", "scope the application to this monorepo `folder`")
	f.BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// attachApplicationGitRepository links a repository to an application. The
// response has a 200 body.
func attachApplicationGitRepository(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID, body heist.AttachApplicationGitRepositoryJSONRequestBody) (*heist.AttachApplicationGitRepositoryResponse, error) {
	res, err := client.AttachApplicationGitRepositoryWithResponse(ctx, id, body)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func newAppsRepositoryDetachCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "detach <app-id>",
		Short: "Unlink an application's git repository",
		Long: `Unlink an application's git repository, and show the application. The
repository stays enrolled in code review. An application without a repository
is left unchanged.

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
			res, err := detachApplicationGitRepository(cmd.Context(), client, id)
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

// detachApplicationGitRepository unlinks an application's repository. The
// response has a 200 body.
func detachApplicationGitRepository(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID) (*heist.DetachApplicationGitRepositoryResponse, error) {
	res, err := client.DetachApplicationGitRepositoryWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

// setDocumentationType sets the request's documentation type. SDK v0.12.0,
// which release builds use, has a required value; later versions have an
// optional pointer. Assign it directly once the CLI requires the newer SDK.
func setDocumentationType[F any](field *F, t heist.AddApplicationDocumentationJSONBodyDocumentationType) {
	switch f := any(field).(type) {
	case *heist.AddApplicationDocumentationJSONBodyDocumentationType:
		*f = t
	case **heist.AddApplicationDocumentationJSONBodyDocumentationType:
		*f = &t
	}
}

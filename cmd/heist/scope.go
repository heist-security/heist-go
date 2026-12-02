package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/heist-security/heist-go/heist"
	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/spf13/cobra"
)

func newScopeCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "scope",
		Short: "Manage URL scope rules",
		Long:  "Manage the URL rules that allow or block testing.\n\n" + envUsage,
	})
	rules := groupCmd(&cobra.Command{
		Use:   "rules",
		Short: "List, create and delete URL scope rules",
		Long: `List, create and delete URL scope rules. A BLOCK rule stops Heist testing
matching URLs and takes precedence over ALLOW rules; an ALLOW rule expands
testing to matching URLs.

` + envUsage,
	})
	rules.AddCommand(
		newScopeRulesListCmd(),
		newScopeRulesGetCmd(),
		newScopeRulesCreateCmd(),
		newScopeRulesDeleteCmd(),
	)
	cmd.AddCommand(rules)
	return cmd
}

func writeScopeRules(w io.Writer, s styles, rules []heist.ScopeRule) error {
	rows := make([][]string, len(rules))
	for i, r := range rules {
		rows[i] = []string{r.Id, string(r.Action), r.Pattern, s.time(r.CreatedAt)}
	}
	return writeTableFlex(w, s, []string{"ID", "ACTION", "PATTERN", "CREATED"}, rows, 2)
}

func newScopeRulesListCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List URL scope rules",
		Long:  "List URL scope rules.\n\n" + envUsage,
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := listScopeRules(cmd.Context(), client)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeScopeRules(w, s, *res.JSON200)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// listScopeRules returns the workspace's URL scope rules. The response has a
// 200 body.
func listScopeRules(ctx context.Context, client *heist.ClientWithResponses) (*heist.ListScopeRulesResponse, error) {
	res, err := client.ListScopeRulesWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func newScopeRulesGetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Show a URL scope rule",
		Long:  "Show a URL scope rule.\n\n" + envUsage,
		Args:  oneArg("rule ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			body, rule, err := getScopeRule(cmd.Context(), client, id)
			if err != nil {
				return err
			}
			return printScopeRule(cmd, asJSON, body, rule)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func getScopeRule(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID) (json.RawMessage, *heist.ScopeRule, error) {
	res, err := client.GetScopeRuleWithResponse(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if res.JSON200 == nil {
		return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res.Body, res.JSON200, nil
}

// printScopeRule prints the API's JSON response body if asJSON is set, and
// the rule as a table otherwise.
func printScopeRule(cmd *cobra.Command, asJSON bool, body json.RawMessage, rule *heist.ScopeRule) error {
	if asJSON {
		return writeJSON(cmd.OutOrStdout(), body)
	}
	return printStyled(cmd, func(w io.Writer, s styles) error {
		return writeScopeRules(w, s, []heist.ScopeRule{*rule})
	})
}

func newScopeRulesCreateCmd() *cobra.Command {
	var allow, block, asJSON bool
	cmd := &cobra.Command{
		Use:   "create <pattern> --allow|--block",
		Short: "Create a URL scope rule",
		Long: `Create a URL scope rule, and show it. The pattern is a glob matched against a
URL's host, including any port, and path, for example example.com/private/**
or *.example.com/**. Omit the scheme, query string and fragment.

` + envUsage,
		Args: oneArg("pattern"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if allow == block {
				return usageErrorf("expected one of --allow or --block")
			}
			body := heist.CreateScopeRuleJSONRequestBody{Pattern: args[0], Action: "ALLOW"}
			if block {
				body.Action = "BLOCK"
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			resBody, rule, err := createScopeRule(cmd.Context(), client, body)
			if err != nil {
				return err
			}
			return printScopeRule(cmd, asJSON, resBody, rule)
		},
	}
	cmd.Flags().BoolVar(&allow, "allow", false, "allow testing matching URLs")
	cmd.Flags().BoolVar(&block, "block", false, "block testing matching URLs")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func createScopeRule(ctx context.Context, client *heist.ClientWithResponses, body heist.CreateScopeRuleJSONRequestBody) (json.RawMessage, *heist.ScopeRule, error) {
	res, err := client.CreateScopeRuleWithResponse(ctx, body)
	if err != nil {
		return nil, nil, err
	}
	if res.JSON201 == nil {
		return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res.Body, res.JSON201, nil
}

func newScopeRulesDeleteCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "delete <id>",
		Short: "Delete a URL scope rule",
		Long:  "Delete a URL scope rule.\n\n" + envUsage,
		Args:  oneArg("rule ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			return deleteScopeRule(cmd.Context(), client, id)
		},
	}
}

func deleteScopeRule(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID) error {
	res, err := client.DeleteScopeRuleWithResponse(ctx, id)
	if err != nil {
		return err
	}
	if res.JSON200 == nil {
		return fmt.Errorf("unexpected %s response", res.Status())
	}
	return nil
}

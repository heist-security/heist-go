package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/heist-security/heist-go/heist"
	"github.com/spf13/cobra"
)

func newWorkspaceCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "workspace",
		Short: "Manage workspace settings, context and context blocks",
		Long: `Manage the workspace's worker settings, and the context and context blocks
Heist's agents use when testing it.

` + envUsage,
	})
	config := groupCmd(&cobra.Command{
		Use:   "config",
		Short: "Show and change workspace worker settings",
		Long: `Show and change the workspace's worker settings: the outbound request rate
limit, whether reserved test email domains are allowed, and whether the
X-Heist-Agent header is sent.

` + envUsage,
	})
	config.AddCommand(newWorkspaceConfigGetCmd(), newWorkspaceConfigSetCmd())
	wsContext := groupCmd(&cobra.Command{
		Use:   "context",
		Short: "Show and set the workspace context",
		Long: `Show and set the workspace context: free-text instructions Heist's agents use
for every test of this workspace.

` + envUsage,
	})
	wsContext.AddCommand(newWorkspaceContextGetCmd(), newWorkspaceContextSetCmd())
	blocks := groupCmd(&cobra.Command{
		Use:   "context-blocks",
		Short: "List, show and set context blocks",
		Long: `List, show and set context blocks: additional agent instructions, one block
per type, such as AUTHENTICATION or CROSS_WORKSPACE_TESTING.

` + envUsage,
	})
	blocks.AddCommand(newContextBlocksListCmd(), newContextBlocksGetCmd(), newContextBlocksSetCmd())
	cmd.AddCommand(config, wsContext, blocks)
	return cmd
}

// isNull reports whether a JSON response body is null. The SDK decodes a
// null body as a zero value.
func isNull(body []byte) bool {
	return bytes.Equal(bytes.TrimSpace(body), []byte("null"))
}

// writeWorkspaceConfig writes the workspace's worker settings. A nil config
// means the settings have never been saved, so the defaults apply.
func writeWorkspaceConfig(w io.Writer, s styles, c *heist.WorkspaceConfig) error {
	rateLimit, allowReserved, sendHeader := "default", true, true
	if c != nil {
		if c.RateLimitRps != nil {
			rateLimit = strconv.Itoa(*c.RateLimitRps) + " requests/second"
		}
		allowReserved, sendHeader = c.AllowReservedEmailDomains, c.SendHeistAgentHeader
	}
	fields := fieldWriter{s: s}
	fields.add("Rate limit", rateLimit)
	fields.add("Allow reserved email domains", yesNo(allowReserved))
	fields.add("Send agent header", yesNo(sendHeader))
	if c != nil {
		fields.add("Updated", s.time(c.UpdatedAt))
	}
	return fields.write(w)
}

func newWorkspaceConfigGetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get",
		Short: "Show workspace worker settings",
		Long: `Show the workspace's worker settings. Until the settings are saved, the
defaults apply and --json prints null.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := newClient()
			if err != nil {
				return err
			}
			body, config, err := getWorkspaceConfig(cmd.Context(), client)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), body)
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeWorkspaceConfig(w, s, config)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// getWorkspaceConfig returns the workspace's worker settings, or a nil
// config if they have never been saved.
func getWorkspaceConfig(ctx context.Context, client *heist.ClientWithResponses) (json.RawMessage, *heist.WorkspaceConfig, error) {
	res, err := client.GetWorkspaceConfigWithResponse(ctx)
	if err != nil {
		return nil, nil, err
	}
	if res.JSON200 == nil {
		return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	if isNull(res.Body) {
		return res.Body, nil, nil
	}
	return res.Body, res.JSON200, nil
}

func newWorkspaceConfigSetCmd() *cobra.Command {
	var rateLimit string
	var allowReserved, sendHeader, asJSON bool
	cmd := &cobra.Command{
		Use:   "set [--rate-limit <rps>|default] [--allow-reserved-email-domains=true|false] [--send-agent-header=true|false]",
		Short: "Change workspace worker settings",
		Long: `Change the workspace's worker settings, and show them. Settings that aren't
given stay unchanged. Changes take effect the next time the workspace's worker
pool is recreated. Requires the Admin role.

--rate-limit caps outbound requests per second; default removes the cap
override. --allow-reserved-email-domains=false blocks reserved test email
domains, such as example.com and *.test, and real external addresses, leaving
only email addresses that match a credential. --send-agent-header=false omits
the X-Heist-Agent header from requests to targets.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Build the body by hand: the generated request type sends null,
			// which restores the default, for every setting that isn't given.
			body := map[string]any{}
			if cmd.Flags().Changed("rate-limit") {
				if rateLimit == "default" {
					body["rateLimitRps"] = nil
				} else {
					n, err := strconv.Atoi(rateLimit)
					if err != nil || n <= 0 {
						return usageErrorf("--rate-limit: expected a positive number or default, got %q", rateLimit)
					}
					body["rateLimitRps"] = n
				}
			}
			if cmd.Flags().Changed("allow-reserved-email-domains") {
				body["allowReservedEmailDomains"] = allowReserved
			}
			if cmd.Flags().Changed("send-agent-header") {
				body["sendHeistAgentHeader"] = sendHeader
			}
			if len(body) == 0 {
				return usageErrorf("expected --rate-limit, --allow-reserved-email-domains or --send-agent-header")
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			resBody, config, err := updateWorkspaceConfig(cmd.Context(), client, body)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), resBody)
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeWorkspaceConfig(w, s, config)
			})
		},
	}
	cmd.Flags().StringVar(&rateLimit, "rate-limit", "", "outbound `requests` per second, or default")
	cmd.Flags().BoolVar(&allowReserved, "allow-reserved-email-domains", false, "allow reserved test email domains")
	cmd.Flags().BoolVar(&sendHeader, "send-agent-header", false, "send the X-Heist-Agent header")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// updateWorkspaceConfig changes the settings in body and returns the result.
// A setting missing from body stays unchanged; a null one is reset.
func updateWorkspaceConfig(ctx context.Context, client *heist.ClientWithResponses, body map[string]any) (json.RawMessage, *heist.WorkspaceConfig, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, nil, err
	}
	res, err := client.UpdateWorkspaceConfigWithBodyWithResponse(ctx, "application/json", bytes.NewReader(b))
	if err != nil {
		return nil, nil, err
	}
	if res.JSON200 == nil {
		return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res.Body, res.JSON200, nil
}

// writeText writes s followed by a newline, or nothing if s is empty.
func writeText(w io.Writer, s string) error {
	if s == "" {
		return nil
	}
	_, err := fmt.Fprintln(w, strings.TrimSuffix(s, "\n"))
	return err
}

// textFlags are the --text and --file flags of commands that set long text.
type textFlags struct{ text, file string }

func (f *textFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.text, "text", "", "the new `text`; an empty string clears it")
	cmd.Flags().StringVar(&f.file, "file", "", "read the new text from `file`; use - for stdin")
}

// read returns the text given with exactly one of --text or --file.
func (f *textFlags) read(cmd *cobra.Command) (string, error) {
	hasText := cmd.Flags().Changed("text")
	if hasText == (f.file != "") {
		return "", usageErrorf("expected one of --text or --file")
	}
	if hasText {
		return f.text, nil
	}
	b, err := readFileOrStdin(cmd.InOrStdin(), f.file)
	if err != nil {
		return "", fmt.Errorf("--file: %w", err)
	}
	return string(b), nil
}

func writeWorkspaceContext(w io.Writer, asJSON bool, body json.RawMessage, c *heist.WorkspaceContext) error {
	if asJSON {
		return writeJSON(w, body)
	}
	if c == nil || c.ContextText == nil {
		return nil
	}
	return writeText(w, *c.ContextText)
}

func newWorkspaceContextGetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get",
		Short: "Print the workspace context",
		Long: `Print the workspace context. Nothing is printed if it is empty, and --json
prints null until it has been saved.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := newClient()
			if err != nil {
				return err
			}
			body, c, err := getWorkspaceContext(cmd.Context(), client)
			if err != nil {
				return err
			}
			return writeWorkspaceContext(cmd.OutOrStdout(), asJSON, body, c)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// getWorkspaceContext returns the workspace context, or a nil context if it
// has never been saved.
func getWorkspaceContext(ctx context.Context, client *heist.ClientWithResponses) (json.RawMessage, *heist.WorkspaceContext, error) {
	res, err := client.GetWorkspaceContextWithResponse(ctx)
	if err != nil {
		return nil, nil, err
	}
	if res.JSON200 == nil {
		return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	if isNull(res.Body) {
		return res.Body, nil, nil
	}
	return res.Body, res.JSON200, nil
}

func newWorkspaceContextSetCmd() *cobra.Command {
	var text textFlags
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "set --text <text> | --file <file>",
		Short: "Replace the workspace context",
		Long: `Replace the workspace context, and print it. Surrounding whitespace is
trimmed, and empty text clears the context. Requires the Editor role.

  heist workspace context get > context.md
  heist workspace context set --file context.md

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := text.read(cmd)
			if err != nil {
				return err
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			body, c, err := setWorkspaceContext(cmd.Context(), client, s)
			if err != nil {
				return err
			}
			return writeWorkspaceContext(cmd.OutOrStdout(), asJSON, body, c)
		},
	}
	text.register(cmd)
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func setWorkspaceContext(ctx context.Context, client *heist.ClientWithResponses, text string) (json.RawMessage, *heist.WorkspaceContext, error) {
	res, err := client.UpsertWorkspaceContextWithResponse(ctx, heist.UpsertWorkspaceContextJSONRequestBody{ContextText: text})
	if err != nil {
		return nil, nil, err
	}
	if res.JSON200 == nil {
		return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res.Body, res.JSON200, nil
}

// apiEnum returns an enum argument in the API's form, so that, for example,
// cross-workspace-testing is accepted for CROSS_WORKSPACE_TESTING.
func apiEnum(s string) string {
	return strings.ToUpper(strings.ReplaceAll(s, "-", "_"))
}

// contextBlockPreview is how many characters of a block's instructions
// `context-blocks list` shows.
const contextBlockPreview = 60

func writeContextBlocks(w io.Writer, s styles, blocks []heist.ContextBlock) error {
	rows := make([][]string, len(blocks))
	for i, b := range blocks {
		text := []rune(oneLine(b.Instructions))
		preview := string(text)
		if len(text) > contextBlockPreview {
			preview = string(text[:contextBlockPreview-1]) + "…"
		}
		if preview == "" {
			preview = "-"
		}
		rows[i] = []string{string(b.Type), preview}
	}
	return writeTable(w, s, []string{"TYPE", "INSTRUCTIONS"}, rows)
}

func newContextBlocksListCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List context blocks",
		Long: `List context blocks with the start of their instructions. Print a block's
full instructions with get.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := listContextBlocks(cmd.Context(), client)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeContextBlocks(w, s, *res.JSON200)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// listContextBlocks returns the workspace's context blocks. The response has
// a 200 body.
func listContextBlocks(ctx context.Context, client *heist.ClientWithResponses) (*heist.ListContextBlocksResponse, error) {
	res, err := client.ListContextBlocksWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func newContextBlocksGetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get <type>",
		Short: "Print a context block's instructions",
		Long: `Print a context block's instructions. Nothing is printed if they are empty.

` + envUsage,
		Args: oneArg("block type"),
		RunE: func(cmd *cobra.Command, args []string) error {
			typ := apiEnum(args[0])

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := listContextBlocks(cmd.Context(), client)
			if err != nil {
				return err
			}
			// The API has no operation for a single block, so pick it from
			// the raw list to keep fields the SDK doesn't know.
			var raw []json.RawMessage
			if err := json.Unmarshal(res.Body, &raw); err != nil {
				return err
			}
			for i, b := range *res.JSON200 {
				if string(b.Type) != typ {
					continue
				}
				if asJSON {
					return writeJSON(cmd.OutOrStdout(), raw[i])
				}
				return writeText(cmd.OutOrStdout(), b.Instructions)
			}
			return fmt.Errorf("no context block of type %s", typ)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the block's JSON from the API's response")
	return cmd
}

func newContextBlocksSetCmd() *cobra.Command {
	var text textFlags
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "set <type> --text <text> | --file <file>",
		Short: "Replace a context block's instructions",
		Long: `Replace a context block's instructions, and print them. Surrounding whitespace
is trimmed, and empty text clears the block. Instructions may be up to 50,000
characters. Requires the Editor role.

  heist workspace context-blocks set authentication --file auth.md

` + envUsage,
		Args: oneArg("block type"),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := text.read(cmd)
			if err != nil {
				return err
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			body, block, err := setContextBlock(cmd.Context(), client, apiEnum(args[0]), s)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), body)
			}
			return writeText(cmd.OutOrStdout(), block.Instructions)
		},
	}
	text.register(cmd)
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func setContextBlock(ctx context.Context, client *heist.ClientWithResponses, typ, instructions string) (json.RawMessage, *heist.ContextBlock, error) {
	res, err := client.SetContextBlockWithResponse(ctx, heist.SetContextBlockParamsType(typ), heist.SetContextBlockJSONRequestBody{Instructions: instructions})
	if err != nil {
		return nil, nil, err
	}
	if res.JSON200 == nil {
		return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res.Body, res.JSON200, nil
}

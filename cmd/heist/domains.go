package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/heist-security/heist-go/heist"
	"github.com/spf13/cobra"
)

// exitNotVerified is the exit status of `heist domains status` and
// `heist domains verify` when a domain isn't verified. 1 and 2 are errors and
// usage errors.
const exitNotVerified = 3

func newDomainsCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "domains",
		Short: "List domains, manage auto-include and verify domains with DNS",
		Long: `List domains, manage automatic inclusion, and verify domain ownership with a
DNS TXT record.

To verify a domain, print its TXT record with heist domains challenge --create,
publish the record with your DNS provider, then run heist domains verify.

Changing auto-include, reading or issuing a challenge, and verifying require
the Admin role.

` + envUsage,
	})
	cmd.AddCommand(
		newDomainsListCmd(),
		newDomainsGetCmd(),
		newDomainsStatusCmd(),
		newDomainsAutoIncludeCmd(),
		newDomainsChallengeCmd(),
		newDomainsVerifyCmd(),
	)
	return cmd
}

func writeDomainsTable(w io.Writer, s styles, domains []heist.Domain) error {
	rows := make([][]string, len(domains))
	for i, d := range domains {
		rows[i] = []string{d.Id, d.Domain, yesNo(d.Verified), yesNo(d.InScope), yesNo(d.AutoInclude)}
	}
	return writeTableFlex(w, s, []string{"ID", "DOMAIN", "VERIFIED", "IN SCOPE", "AUTO-INCLUDE"}, rows, 1)
}

func writeDomainDetail(w io.Writer, s styles, d heist.Domain) error {
	fields := fieldWriter{s: s}
	fields.add("Domain", d.Domain)
	fields.add("ID", d.Id)
	fields.add("Verified", yesNo(d.Verified))
	fields.add("In scope", yesNo(d.InScope))
	fields.add("Auto-include", yesNo(d.AutoInclude))
	fields.add("Created", s.time(d.CreatedAt))
	fields.add("Updated", s.time(d.UpdatedAt))
	return fields.write(w)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func newDomainsListCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List domains with their verification and auto-include settings",
		Long: `List workspace domains with their DNS verification and auto-include settings.
A domain is in scope when it has an in-scope application.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := client.ListDomainsWithResponse(cmd.Context())
			if err != nil {
				return err
			}
			if res.JSON200 == nil {
				return fmt.Errorf("unexpected %s response", res.Status())
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeDomainsTable(w, s, *res.JSON200)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func newDomainsGetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Show a domain's verification and auto-include settings",
		Long:  "Show a domain's DNS verification and auto-include settings.\n\n" + envUsage,
		Args:  oneArg("domain ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := client.GetDomainWithResponse(cmd.Context(), id)
			if err != nil {
				return err
			}
			if res.JSON200 == nil {
				return fmt.Errorf("unexpected %s response", res.Status())
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeDomainDetail(w, s, *res.JSON200)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func newDomainsStatusCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Check whether all in-scope domains are verified",
		Long: `Check whether all in-scope domains are verified. Out-of-scope domains don't
need verification. When a domain isn't verified, the API reports one of them.

Exit status:
  0   Success, and all in-scope domains are verified
  1   Error, for example an API or authentication failure
  2   Invalid usage
  3   An in-scope domain isn't verified

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := getDomainVerification(cmd.Context(), client)
			if err != nil {
				return err
			}
			v := res.JSON200
			if asJSON {
				err = writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			} else {
				err = printStyled(cmd, func(w io.Writer, s styles) error {
					return writeVerificationStatus(w, s, v.Verified, v.UnverifiedDomain)
				})
			}
			if err != nil {
				return err
			}
			if !v.Verified {
				return &exitError{exitNotVerified, "not all in-scope domains are verified"}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// getDomainVerification returns whether every in-scope domain is verified,
// and one that isn't. The response has a 200 body.
func getDomainVerification(ctx context.Context, client *heist.ClientWithResponses) (*heist.DomainVerificationStatusResponse, error) {
	res, err := client.DomainVerificationStatusWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

// writeVerificationStatus writes the workspace verification status and the
// unverified domain the API reported, if any.
func writeVerificationStatus(w io.Writer, s styles, verified bool, unverified *heist.Domain) error {
	line := "Verified: " + yesNo(verified)
	if s.on {
		if verified {
			line = s.ok(line)
		} else {
			line = s.fail(line)
		}
	}
	if _, err := fmt.Fprintln(w, line); err != nil {
		return err
	}
	if unverified == nil {
		return nil
	}
	return tableSection(w, s, "Unverified domain", func(w io.Writer) error {
		return writeDomainsTable(w, s, []heist.Domain{*unverified})
	})
}

func newDomainsAutoIncludeCmd() *cobra.Command {
	var on, off, asJSON bool
	cmd := &cobra.Command{
		Use:   "auto-include <id> --on|--off",
		Short: "Turn automatic inclusion of new discoveries on or off",
		Long: `Turn automatic inclusion of future discoveries on a domain on or off. Existing
application scope decisions are kept. Requires the Admin role.

` + envUsage,
		Args: oneArg("domain ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}
			if on == off {
				return usageErrorf("expected one of --on or --off")
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := client.UpdateDomainAutoIncludeWithResponse(cmd.Context(), id, heist.UpdateDomainAutoIncludeJSONRequestBody{AutoInclude: on})
			if err != nil {
				return err
			}
			if res.JSON200 == nil {
				return fmt.Errorf("unexpected %s response", res.Status())
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeDomainsTable(w, s, []heist.Domain{*res.JSON200})
			})
		},
	}
	cmd.Flags().BoolVar(&on, "on", false, "include new discoveries on the domain automatically")
	cmd.Flags().BoolVar(&off, "off", false, "stop including new discoveries automatically")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func newDomainsChallengeCmd() *cobra.Command {
	var create, valueOnly, asJSON bool
	cmd := &cobra.Command{
		Use:   "challenge <id>",
		Short: "Print the DNS TXT record that verifies a domain",
		Long: `Print the DNS TXT record name, type and value that verify a domain.

By default this reads the domain's existing challenge, and fails if none has
been issued. --create issues a challenge, or returns the existing one, which
stays the same once issued. Requires the Admin role.

--value prints only the record value, for passing to a DNS tool.

` + envUsage,
		Args: oneArg("domain ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}
			if valueOnly && asJSON {
				return usageErrorf("--value and --json can't be used together")
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			var challenge *heist.DomainVerificationChallenge
			var body []byte
			if create {
				res, err := client.RequestDomainVerificationWithResponse(cmd.Context(), id)
				if err != nil {
					return err
				}
				challenge, body = res.JSON200, res.Body
				if challenge == nil {
					return fmt.Errorf("unexpected %s response", res.Status())
				}
			} else {
				res, err := client.GetDomainVerificationChallengeWithResponse(cmd.Context(), id)
				if err != nil {
					return err
				}
				challenge, body = res.JSON200, res.Body
				if challenge == nil {
					return fmt.Errorf("unexpected %s response", res.Status())
				}
				// The API returns null when no challenge has been issued,
				// which the SDK decodes as an empty challenge.
				if bytes.Equal(bytes.TrimSpace(body), []byte("null")) {
					return errors.New("no challenge has been issued; issue one with --create")
				}
			}

			switch {
			case asJSON:
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(body))
			case valueOnly:
				_, err = fmt.Fprintln(cmd.OutOrStdout(), challenge.RecordValue)
				return err
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeChallenge(w, s, *challenge)
			})
		},
	}
	cmd.Flags().BoolVar(&create, "create", false, "issue a challenge if the domain has none")
	cmd.Flags().BoolVar(&valueOnly, "value", false, "print only the TXT record value")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func newDomainsVerifyCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "verify <id>",
		Short: "Check a domain's DNS TXT record and print the result",
		Long: `Check a domain's DNS TXT record, and print the verification result the API
saved. A missing, incorrect or not yet propagated record leaves the domain
unverified; a verified domain stays verified. Requires the Admin role.

Exit status:
  0   Success, and the domain is verified
  1   Error, for example an API or authentication failure
  2   Invalid usage
  3   The domain isn't verified

` + envUsage,
		Args: oneArg("domain ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := client.VerifyDomainWithResponse(cmd.Context(), id)
			if err != nil {
				return err
			}
			c := res.JSON200
			if c == nil {
				return fmt.Errorf("unexpected %s response", res.Status())
			}
			if asJSON {
				err = writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			} else {
				err = printStyled(cmd, func(w io.Writer, s styles) error {
					return writeChallenge(w, s, *c)
				})
			}
			if err != nil {
				return err
			}
			if !c.Verified {
				return &exitError{exitNotVerified, fmt.Sprintf("%s is not verified", c.Domain)}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// writeChallenge writes a domain's TXT record and verification state.
func writeChallenge(w io.Writer, s styles, c heist.DomainVerificationChallenge) error {
	fields := fieldWriter{s: s}
	fields.add("Domain", c.Domain)
	fields.add("Domain ID", c.DomainId)
	fields.add("Verified", yesNo(c.Verified))
	fields.add("Record name", c.RecordName)
	fields.add("Record type", string(c.RecordType))
	fields.add("Record value", c.RecordValue)
	if p := c.Provider; p != nil {
		fields.add("DNS provider", p.Name)
		if p.DashboardUrl != nil {
			fields.add("DNS dashboard", *p.DashboardUrl)
		}
	}
	return fields.write(w)
}

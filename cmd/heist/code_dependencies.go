package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/heist-security/heist-go/heist"
	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/spf13/cobra"
)

func newCodeDependenciesCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "dependencies",
		Short: "List and show dependencies and their advisories",
		Long: `List and show the packages found in scanned code review repositories, with
their advisories and the manifests they occur in.

` + envUsage,
	})
	cmd.AddCommand(newCodeDependenciesListCmd(), newCodeDependenciesGetCmd())
	return cmd
}

// noInventory is what list prints when no repository has been scanned yet.
const noInventory = "No dependency inventory yet: no code review repository has been scanned."

func newCodeDependenciesListCmd() *cobra.Command {
	var search string
	var repositories, ecosystems []string
	var severities listFlag
	var vulnerable bool
	var limit int
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List dependencies, those with findings and advisories first",
		Long: `List dependencies, one per repository, package and version: those with
findings first, then by highest advisory severity, then clean packages.
Follows pagination and prints every dependency unless --limit is given.
--vulnerable lists packages with advisories and --vulnerable=false those
without.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if limit < 0 {
				return usageErrorf("--limit must not be negative")
			}
			var params heist.ListDependenciesParams
			if search != "" {
				params.Search = &search
			}
			if len(repositories) > 0 {
				params.Repositories = &repositories
			}
			if len(ecosystems) > 0 {
				params.Ecosystems = &ecosystems
			}
			if len(severities) > 0 {
				s := make([]heist.ListDependenciesParamsSeverities, len(severities))
				for i, v := range severities {
					s[i] = heist.ListDependenciesParamsSeverities(v)
				}
				params.Severities = &s
			}
			filtered := params != heist.ListDependenciesParams{}
			if cmd.Flags().Changed("vulnerable") {
				var v heist.ListDependenciesParamsVulnerable
				if err := v.FromListDependenciesParamsVulnerable1(heist.ListDependenciesParamsVulnerable1(strconv.FormatBool(vulnerable))); err != nil {
					return err
				}
				params.Vulnerable = &v
				filtered = true
			}
			params.Size = pageSize(limit)

			client, err := newClient()
			if err != nil {
				return err
			}
			raw, err := listDependencies(cmd.Context(), client, params, limit)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), raw)
			}
			if len(raw) == 0 && !filtered {
				has, err := hasDependencyInventory(cmd.Context(), client)
				if err != nil {
					return err
				}
				if !has {
					return printResult(cmd, noInventory)
				}
			}
			deps, err := decodeAll[heist.Dependency](raw)
			if err != nil {
				return err
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeDependencies(w, s, deps)
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&search, "search", "", "only dependencies whose package, version, repository,\nmanifest or advisory matches `text`")
	f.StringArrayVar(&repositories, "repository", nil, "only dependencies of this `owner/name` repository (repeatable)")
	f.StringArrayVar(&ecosystems, "ecosystem", nil, "only dependencies of this `ecosystem` (repeatable)")
	f.Var(&severities, "severity", "only these highest advisory severities, comma-separated or\nrepeated: CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN")
	f.BoolVar(&vulnerable, "vulnerable", false, "only dependencies with advisories, or without with =false")
	f.IntVar(&limit, "limit", 0, "print at most `n` dependencies (default all)")
	f.BoolVar(&asJSON, "json", false, "print a JSON array of dependencies")
	return cmd
}

// listDependencies returns up to limit dependencies matching params, or all
// when limit is 0, as the API's JSON. It ignores params.Page.
func listDependencies(ctx context.Context, client *heist.ClientWithResponses, params heist.ListDependenciesParams, limit int) ([]json.RawMessage, error) {
	return listRaw(ctx, limit, func(ctx context.Context, page int) ([]byte, int, error) {
		params.Page = &page
		res, err := client.ListDependenciesWithResponse(ctx, &params)
		if err != nil {
			return nil, 0, err
		}
		if res.JSON200 == nil {
			return nil, 0, fmt.Errorf("unexpected %s response", res.Status())
		}
		return res.Body, res.JSON200.Total, nil
	})
}

func hasDependencyInventory(ctx context.Context, client *heist.ClientWithResponses) (bool, error) {
	res, err := client.HasDependencyInventoryWithResponse(ctx)
	if err != nil {
		return false, err
	}
	if res.JSON200 == nil {
		return false, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res.JSON200.HasInventory, nil
}

// advisorySummary is the number of advisories with the highest severity
// among them, such as "3 (HIGH)", or "-" when there are none.
func advisorySummary(s styles, advisories []heist.DependencyAdvisory) string {
	if len(advisories) == 0 {
		return "-"
	}
	highest := advisories[0].Severity
	for _, a := range advisories[1:] {
		if severityRank(a.Severity) > severityRank(highest) {
			highest = a.Severity
		}
	}
	return fmt.Sprintf("%d (%s)", len(advisories), s.severity(highest))
}

// severityRank orders severities from the API, with unknown ones lowest.
func severityRank(v string) int {
	return slices.Index(severities, heist.ListFindingsParamsSeverity(strings.ToUpper(v)))
}

func writeDependencies(w io.Writer, s styles, deps []heist.Dependency) error {
	rows := make([][]string, len(deps))
	for i, d := range deps {
		rows[i] = []string{d.Id, d.Repository, d.Name + "@" + d.Version, d.Ecosystem, advisorySummary(s, d.Advisories), strconv.Itoa(d.FindingsCount)}
	}
	return writeTable(w, s, []string{"ID", "REPOSITORY", "PACKAGE", "ECOSYSTEM", "ADVISORIES", "FINDINGS"}, rows)
}

func newCodeDependenciesGetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Show a dependency with its advisories and occurrences",
		Long:  "Show a dependency with its advisories and every manifest it occurs in.\n\n" + envUsage,
		Args:  oneArg("dependency ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := getDependency(cmd.Context(), client, id)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeDependencyDetail(w, s, res.JSON200)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// getDependency returns a dependency. The response has a 200 body.
func getDependency(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID) (*heist.GetDependencyResponse, error) {
	res, err := client.GetDependencyWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func writeDependencyDetail(w io.Writer, s styles, d *heist.Dependency) error {
	fields := fieldWriter{s: s}
	field := fields.add
	field("Package", d.Name)
	field("Version", d.Version)
	field("ID", d.Id)
	field("Ecosystem", d.Ecosystem)
	field("Repository", d.Repository)
	field("Target", d.Target)
	field("Revision", d.Revision)
	field("Scanned", s.time(d.ScannedAt))
	findings := strconv.Itoa(d.FindingsCount)
	if d.MaxFindingSeverity != nil {
		findings += fmt.Sprintf(" (%d %s)", d.MaxFindingSeverityCount, s.severity(string(*d.MaxFindingSeverity)))
	}
	field("Findings", findings)
	if err := fields.write(w); err != nil {
		return err
	}

	if len(d.Advisories) > 0 {
		err := tableSection(w, s, "Advisories", func(w io.Writer) error {
			rows := make([][]string, len(d.Advisories))
			for i, a := range d.Advisories {
				outcome, finding := "-", "-"
				if a.Outcome != nil {
					outcome = string(*a.Outcome)
				}
				if a.Finding != nil {
					finding = a.Finding.Id
				}
				rows[i] = []string{a.AdvisoryId, s.severity(a.Severity), outcome, orDash(a.FixedVersion), finding, oneLine(a.Title)}
			}
			return writeTable(w, s, []string{"ADVISORY", "SEVERITY", "OUTCOME", "FIXED IN", "FINDING", "TITLE"}, rows)
		})
		if err != nil {
			return err
		}
	}

	if len(d.Occurrences) == 0 {
		return nil
	}
	return tableSection(w, s, "Occurrences", func(w io.Writer) error {
		rows := make([][]string, len(d.Occurrences))
		for i, o := range d.Occurrences {
			rows[i] = []string{o.Target, o.Ecosystem, o.Revision, strconv.Itoa(len(o.Advisories))}
		}
		return writeTable(w, s, []string{"TARGET", "ECOSYSTEM", "REVISION", "ADVISORIES"}, rows)
	})
}

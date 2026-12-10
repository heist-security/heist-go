package main

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/heist-security/heist-go/cmd/heist/internal/tui"
	"github.com/heist-security/heist-go/heist"
)

// overviewScreen answers "what needs my attention?": open findings by
// severity, the inbox, runs, domain verification and the latest report. Each
// part loads on its own, so one failing request leaves the others shown.
type overviewScreen struct {
	frame
	ctx    context.Context
	client *heist.ClientWithResponses

	findings map[heist.ListFindingsParamsSeverity]int // open findings by severity
	inbox    *int
	runs     *overviewRunsMsg
	domains  *overviewDomainsMsg
	report   *overviewReportMsg

	cursor rowCursor // the selected row among those that open a screen
}

type (
	overviewFindingsMsg struct {
		counts map[heist.ListFindingsParamsSeverity]int
	}
	overviewInboxMsg struct{ count int }
	overviewRunsMsg  struct {
		active, paused bool
		processes      []heist.Process
	}
	overviewDomainsMsg struct {
		verified   bool
		unverified *heist.Domain
	}
	overviewReportMsg struct{ latest *reportRow } // nil without reports
)

// overviewRow is a line of the overview. Rows with open can be selected and
// open a screen.
type overviewRow struct {
	cells []cell
	open  func() tea.Cmd
}

func newOverviewScreen(ctx context.Context, client *heist.ClientWithResponses) overviewScreen {
	return overviewScreen{frame: newFrame(), ctx: ctx, client: client}
}

func (m overviewScreen) Init() tea.Cmd {
	ctx, client := m.ctx, m.client
	return tea.Batch(
		tui.Request(func() (tea.Msg, error) {
			counts, err := countBySeverity(ctx, client, heist.ListFindingsParams{Status: &openStatuses}, nil)
			return overviewFindingsMsg{counts}, err
		}),
		tui.Request(func() (tea.Msg, error) {
			res, err := countInbox(ctx, client)
			if err != nil {
				return nil, err
			}
			return overviewInboxMsg{res.JSON200.Count}, nil
		}),
		tui.Request(func() (tea.Msg, error) {
			run, err := getWorkspaceRun(ctx, client)
			if err != nil {
				return nil, err
			}
			processes, err := listProcesses(ctx, client)
			if err != nil {
				return nil, err
			}
			processing, err := getProcessingStatus(ctx, client)
			if err != nil {
				return nil, err
			}
			return overviewRunsMsg{run.JSON200.Active, processing.JSON200.Paused, *processes.JSON200}, nil
		}),
		tui.Request(func() (tea.Msg, error) {
			res, err := getDomainVerification(ctx, client)
			if err != nil {
				return nil, err
			}
			return overviewDomainsMsg{res.JSON200.Verified, res.JSON200.UnverifiedDomain}, nil
		}),
		tui.Request(func() (tea.Msg, error) {
			rows, err := listReportRows(ctx, client)
			if err != nil {
				return nil, err
			}
			msg := overviewReportMsg{}
			for i := range rows {
				if msg.latest == nil || rows[i].Created > msg.latest.Created {
					msg.latest = &rows[i]
				}
			}
			return msg, nil
		}),
	)
}

func (m overviewScreen) Update(msg tea.Msg) (tui.Screen, tea.Cmd) {
	m.frame.update(msg)
	switch msg := msg.(type) {
	case overviewFindingsMsg:
		m.findings = msg.counts
	case overviewInboxMsg:
		m.inbox = &msg.count
	case overviewRunsMsg:
		m.runs = &msg
	case overviewDomainsMsg:
		m.domains = &msg
	case overviewReportMsg:
		m.report = &msg
	case tea.KeyPressMsg:
		targets := m.targets()
		switch {
		case m.cursor.key(msg, len(targets), len(targets)):
		case key.Matches(msg, openKey) && m.cursor.pos < len(targets):
			return m, targets[m.cursor.pos]()
		case key.Matches(msg, reloadKey):
			return m, m.Init()
		}
	}
	return m, nil
}

// targets are the open functions of the rows that open a screen, in order.
func (m overviewScreen) targets() []func() tea.Cmd {
	var targets []func() tea.Cmd
	for _, r := range m.rows() {
		if r != nil && r.open != nil {
			targets = append(targets, r.open)
		}
	}
	return targets
}

// rows are the overview's lines; nil rows are blank lines.
func (m overviewScreen) rows() []*overviewRow {
	s := m.styles()
	dim := m.palette.dim
	label := func(text string) cell { return cell{text: text, width: 16, fg: dim} }
	unknown := cell{text: "–", fg: dim} // loading, or the request failed

	var rows []*overviewRow
	for i, sev := range slices.Backward(severities) {
		name := ""
		if i == len(severities)-1 {
			name = "Open findings"
		}
		count := unknown
		if m.findings != nil {
			count = cell{text: fmt.Sprint(m.findings[sev])}
		}
		rows = append(rows, &overviewRow{
			cells: []cell{label(name), {text: string(sev), width: 15, fg: m.palette.severityColor(string(sev)), bold: true}, count},
			open: func() tea.Cmd {
				title := string(sev[:1]) + strings.ToLower(string(sev[1:])) + " findings"
				params := heist.ListFindingsParams{
					Severity: &[]heist.ListFindingsParamsSeverity{sev},
					Status:   &openStatuses,
				}
				return tui.Push(newFilteredFindingsScreen(m.ctx, m.client, title, params))
			},
		})
	}

	inbox := unknown
	if m.inbox != nil {
		inbox = cell{text: fmt.Sprintf("%d item(s)", *m.inbox)}
	}
	rows = append(rows, nil, &overviewRow{
		cells: []cell{label("Inbox"), inbox},
		open:  func() tea.Cmd { return tui.Push(newInboxScreen(m.ctx, m.client)) },
	})

	rows = append(rows, nil)
	if m.runs == nil {
		rows = append(rows, &overviewRow{cells: []cell{label("Runs"), unknown}})
	} else {
		run := "No workspace run under way"
		if m.runs.active {
			run = "Workspace run under way"
		}
		running := fmt.Sprintf("%d process(es) running", len(m.runs.processes))
		rows = append(rows, &overviewRow{cells: []cell{label("Runs"), {text: joinDot(run, running)}}})
		const shown = 3
		for i, p := range m.runs.processes {
			text := joinDot(orDash(p.Tag), processTarget(p))
			if i == shown {
				text = fmt.Sprintf("and %d more", len(m.runs.processes)-shown)
			}
			rows = append(rows, &overviewRow{cells: []cell{label(""), {text: text, fg: dim}}})
			if i == shown {
				break
			}
		}
		processing := cell{text: "Running"}
		if m.runs.paused {
			processing = cell{text: "Paused", fg: m.palette.critical, bold: true}
		}
		rows = append(rows, &overviewRow{cells: []cell{label("Processing"), processing}})
	}

	domains := unknown
	switch {
	case m.domains == nil:
	case m.domains.verified:
		domains = cell{text: s.ok("All in-scope domains verified")}
	case m.domains.unverified != nil:
		domains = cell{text: s.fail(m.domains.unverified.Domain + " isn't verified")}
	default:
		domains = cell{text: s.fail("Not all in-scope domains are verified")}
	}
	rows = append(rows, nil, &overviewRow{cells: []cell{label("Domains"), domains}})

	report := &overviewRow{cells: []cell{label("Latest report"), unknown}}
	switch {
	case m.report == nil:
	case m.report.latest == nil:
		report.cells[1] = cell{text: "No reports yet", fg: dim}
	default:
		r := *m.report.latest
		report.cells[1] = cell{text: r.Title}
		report.cells = append(report.cells, cell{text: joinDot(r.Type, s.date(r.Created)), width: 32, fg: dim})
		report.open = func() tea.Cmd { return tui.Push(newReportScreen(m.ctx, m.client, r)) }
	}
	return append(rows, nil, report)
}

func (m overviewScreen) View() string {
	var lines []string
	target := 0
	for _, r := range m.rows() {
		if r == nil {
			lines = append(lines, "")
			continue
		}
		selected := false
		if r.open != nil {
			selected = target == m.cursor.pos
			target++
		}
		lines = append(lines, m.row(selected, r.cells...))
	}
	return strings.Join(lines, "\n")
}

func (m overviewScreen) Title() string { return "Overview" }

func (m overviewScreen) Keys() []key.Binding {
	return []key.Binding{moveKeys, openKey, reloadKey}
}

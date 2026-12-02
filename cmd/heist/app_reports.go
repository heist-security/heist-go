package main

import (
	"context"
	"fmt"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/heist-security/heist-go/cmd/heist/internal/tui"
	"github.com/heist-security/heist-go/heist"
)

// reportsScreen lists the workspace's reports and saves their PDFs.
type reportsScreen struct {
	frame
	ctx     context.Context
	client  *heist.ClientWithResponses
	reports []reportRow
	loaded  bool
	cursor  rowCursor
}

type reportsLoadedMsg struct{ reports []reportRow }

var saveKey = key.NewBinding(key.WithKeys("s"), key.WithHelp("s", "save PDF"))

func newReportsScreen(ctx context.Context, client *heist.ClientWithResponses) reportsScreen {
	return reportsScreen{frame: newFrame(), ctx: ctx, client: client}
}

func (m reportsScreen) Init() tea.Cmd {
	return tui.Request(func() (tea.Msg, error) {
		rows, err := listReportRows(m.ctx, m.client)
		if err != nil {
			return nil, err
		}
		return reportsLoadedMsg{rows}, nil
	})
}

// listReportRows returns the workspace's reports.
func listReportRows(ctx context.Context, client *heist.ClientWithResponses) ([]reportRow, error) {
	res, err := client.ListReportsWithResponse(ctx, &heist.ListReportsParams{})
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	rows := make([]reportRow, len(*res.JSON200))
	for i, r := range *res.JSON200 {
		rows[i] = newReportRow(r.Id, string(r.ReportType), string(r.Status), r.ScopeName, r.CreatedAt, r.Title)
	}
	return rows, nil
}

func (m reportsScreen) Update(msg tea.Msg) (tui.Screen, tea.Cmd) {
	m.frame.update(msg)
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.cursor.move(0, len(m.reports), m.height)
	case reportsLoadedMsg:
		m.reports, m.loaded = msg.reports, true
		m.cursor.move(0, len(m.reports), m.height)
	case tea.KeyPressMsg:
		selected := m.cursor.pos < len(m.reports)
		switch {
		case m.cursor.key(msg, len(m.reports), m.height):
		case key.Matches(msg, openKey) && selected:
			return m, tui.Push(newReportScreen(m.ctx, m.client, m.reports[m.cursor.pos]))
		case key.Matches(msg, saveKey) && selected:
			return m, m.save(m.reports[m.cursor.pos].ID)
		case key.Matches(msg, reloadKey):
			return m, m.Init()
		}
	}
	return m, nil
}

// newReportScreen shows r's detail, like heist reports get.
func newReportScreen(ctx context.Context, client *heist.ClientWithResponses, r reportRow) detailScreen {
	return newDetailScreen(r.ID, r.Title, func(s styles) (string, error) {
		id, err := parseUUID(r.ID)
		if err != nil {
			return "", err
		}
		res, err := client.GetReportWithResponse(ctx, id)
		if err != nil {
			return "", err
		}
		if res.JSON200 == nil {
			return "", fmt.Errorf("unexpected %s response", res.Status())
		}
		var b strings.Builder
		err = writeReportDetail(&b, s, res)
		return b.String(), err
	})
}

// save saves the report's latest PDF to the current directory, like heist
// reports download.
func (m reportsScreen) save(id string) tea.Cmd {
	return tui.Request(func() (tea.Msg, error) {
		parsed, err := parseUUID(id)
		if err != nil {
			return nil, err
		}
		pdf, err := openReportPDF(m.ctx, m.client, parsed, heist.DownloadReportParams{})
		if err != nil {
			return nil, err
		}
		defer pdf.Close()
		file := id + ".pdf"
		if err := writeFileAtomic(file, pdf); err != nil {
			return nil, err
		}
		return tui.Notice("Saved " + file), nil
	})
}

func (m reportsScreen) View() string {
	return m.list(m.cursor, len(m.reports), m.loaded, func(i int, selected bool) string {
		r := m.reports[i]
		scope := r.Scope
		if scope == "-" {
			scope = ""
		}
		return m.row(selected,
			cell{text: r.Title},
			cell{text: joinDot(r.Type, scope, m.styles().date(r.Created)), width: 40, fg: m.palette.dim},
			cell{text: r.Status, width: 12, fg: m.palette.dim},
		)
	})
}

func (m reportsScreen) Title() string { return fmt.Sprintf("Reports %d", len(m.reports)) }

func (m reportsScreen) Keys() []key.Binding {
	return []key.Binding{moveKeys, openKey, saveKey, reloadKey, pageKeys, endKeys}
}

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

// findingsScreen lists the workspace's findings that match params.
type findingsScreen struct {
	frame
	ctx      context.Context
	client   *heist.ClientWithResponses
	name     string // the screen's title, before the count
	params   heist.ListFindingsParams
	findings []heist.Finding
	loaded   bool
	cursor   rowCursor
}

// findingsLoadedMsg is the findings of the screen titled name. Every open
// findings screen gets it, so each takes only its own.
type findingsLoadedMsg struct {
	name     string
	findings []heist.Finding
}

var retestKey = key.NewBinding(key.WithKeys("R"), key.WithHelp("R", "retest"))

func newFindingsScreen(ctx context.Context, client *heist.ClientWithResponses) findingsScreen {
	return newFilteredFindingsScreen(ctx, client, "Findings", heist.ListFindingsParams{})
}

// newFilteredFindingsScreen lists the findings that match params, titled
// name.
func newFilteredFindingsScreen(ctx context.Context, client *heist.ClientWithResponses, name string, params heist.ListFindingsParams) findingsScreen {
	return findingsScreen{frame: newFrame(), ctx: ctx, client: client, name: name, params: params}
}

func (m findingsScreen) Init() tea.Cmd {
	return tui.Request(func() (tea.Msg, error) {
		var findings []heist.Finding
		for f, err := range m.client.AllFindings(m.ctx, m.params) {
			if err != nil {
				return nil, err
			}
			findings = append(findings, f)
		}
		return findingsLoadedMsg{m.name, findings}, nil
	})
}

func (m findingsScreen) Update(msg tea.Msg) (tui.Screen, tea.Cmd) {
	m.frame.update(msg)
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.cursor.move(0, len(m.findings), m.height)
	case findingsLoadedMsg:
		if msg.name != m.name {
			break
		}
		m.findings, m.loaded = msg.findings, true
		m.cursor.move(0, len(m.findings), m.height)
	case tea.KeyPressMsg:
		switch {
		case m.cursor.key(msg, len(m.findings), m.height):
		case key.Matches(msg, openKey) && m.cursor.pos < len(m.findings):
			f := m.findings[m.cursor.pos]
			return m, tui.Push(newFindingScreen(m.ctx, m.client, f.Id, f.Title))
		case key.Matches(msg, reloadKey):
			return m, m.Init()
		}
	}
	return m, nil
}

// newFindingScreen shows the finding id's detail, like heist findings get,
// and retests it.
func newFindingScreen(ctx context.Context, client *heist.ClientWithResponses, id, title string) detailScreen {
	render := func(s styles) (string, error) {
		parsed, err := parseUUID(id)
		if err != nil {
			return "", err
		}
		res, err := client.GetFindingWithResponse(ctx, findingIDParam(client.GetFindingWithResponse, parsed))
		if err != nil {
			return "", err
		}
		if res.JSON200 == nil {
			return "", fmt.Errorf("unexpected %s response", res.Status())
		}
		var b strings.Builder
		err = writeFindingDetail(&b, s, res.JSON200)
		return b.String(), err
	}
	retest := func() tea.Cmd {
		return tui.Confirm("Retest this finding?", tui.Request(func() (tea.Msg, error) {
			parsed, err := parseUUID(id)
			if err != nil {
				return nil, err
			}
			if _, err := startRetest(ctx, client, parsed); err != nil {
				return nil, err
			}
			return tui.Notice("Retest started"), nil
		}))
	}
	return newDetailScreen(id, oneLine(title), render, detailAction{retestKey, retest})
}

func (m findingsScreen) View() string {
	return m.list(m.cursor, len(m.findings), m.loaded, func(i int, selected bool) string {
		f := m.findings[i]
		sev := string(f.Severity)
		fg := m.palette.severityColor(sev)
		if fg == nil {
			fg = m.palette.dim
		}
		return m.row(selected,
			cell{text: sev, width: 15, fg: fg, bold: true},
			cell{text: oneLine(f.Title)},
			cell{text: statusName(string(f.ValidationStatus)), width: 22, fg: m.palette.statusColor(string(f.ValidationStatus))},
		)
	})
}

func (m findingsScreen) Title() string { return fmt.Sprintf("%s %d", m.name, len(m.findings)) }

func (m findingsScreen) Keys() []key.Binding {
	return []key.Binding{moveKeys, openKey, reloadKey, pageKeys, endKeys}
}

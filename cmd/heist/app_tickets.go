package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
	"github.com/heist-security/heist-go/cmd/heist/internal/tui"
	"github.com/heist-security/heist-go/heist"
)

// ticketListScreen lists the agent tickets of an inbox item.
type ticketListScreen struct {
	frame
	ctx     context.Context
	client  *heist.ClientWithResponses
	tickets []heist.InboxTicket
	cursor  rowCursor
}

func newTicketListScreen(ctx context.Context, client *heist.ClientWithResponses, tickets []heist.InboxTicket) ticketListScreen {
	return ticketListScreen{frame: newFrame(), ctx: ctx, client: client, tickets: tickets}
}

func (m ticketListScreen) Init() tea.Cmd { return nil }

func (m ticketListScreen) Update(msg tea.Msg) (tui.Screen, tea.Cmd) {
	m.frame.update(msg)
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.cursor.move(0, len(m.tickets), m.height)
	case tea.KeyPressMsg:
		switch {
		case m.cursor.key(msg, len(m.tickets), m.height):
		case key.Matches(msg, openKey) && m.cursor.pos < len(m.tickets):
			t := m.tickets[m.cursor.pos]
			return m, tui.Push(newTicketScreen(m.ctx, m.client, t.Id, t.Title))
		}
	}
	return m, nil
}

func (m ticketListScreen) View() string {
	return m.list(m.cursor, len(m.tickets), true, func(i int, selected bool) string {
		t := m.tickets[i]
		return m.row(selected,
			cell{text: oneLine(t.Title)},
			cell{text: orDash(t.AgentName), width: 20, fg: m.palette.dim},
			cell{text: m.styles().date(t.CreatedAt), width: 12, fg: m.palette.dim},
		)
	})
}

func (m ticketListScreen) Title() string { return fmt.Sprintf("Agent tickets %d", len(m.tickets)) }

func (m ticketListScreen) Keys() []key.Binding {
	return []key.Binding{moveKeys, openKey, pageKeys, endKeys}
}

// ticketScreen shows an agent ticket, like heist tickets get, and answers
// it, reports its request as incorrect, retries testing and opens its
// findings. Its keys depend on the ticket, so they apply once it's loaded.
type ticketScreen struct {
	detailScreen
	ctx    context.Context
	client *heist.ClientWithResponses
	ticket *heist.AgentTicket // nil until loaded
}

type (
	// ticketLoadedMsg is a ticket as the API returned it.
	ticketLoadedMsg struct{ ticket heist.AgentTicket }
	// ticketAnsweredMsg is a ticket that was just answered, and the retests
	// answering it requested.
	ticketAnsweredMsg answeredTicket
)

var (
	answerKey    = key.NewBinding(key.WithKeys("a"), key.WithHelp("a", "answer"))
	incorrectKey = key.NewBinding(key.WithKeys("i"), key.WithHelp("i", "report incorrect"))
	retryKey     = key.NewBinding(key.WithKeys("R"), key.WithHelp("R", "retry testing"))
	findingKey   = key.NewBinding(key.WithKeys("o"), key.WithHelp("o", "open finding"))
)

// maxIncorrectReason is the longest reason the API accepts for a request
// reported as incorrect.
const maxIncorrectReason = 2000

func newTicketScreen(ctx context.Context, client *heist.ClientWithResponses, id, title string) ticketScreen {
	return ticketScreen{detailScreen: newDetailScreen(id, oneLine(title), nil), ctx: ctx, client: client}
}

func (m ticketScreen) Init() tea.Cmd {
	return tui.Request(func() (tea.Msg, error) {
		id, err := parseUUID(m.id)
		if err != nil {
			return nil, err
		}
		res, err := getTicket(m.ctx, m.client, id)
		if err != nil {
			return nil, err
		}
		return ticketLoadedMsg{*res.JSON200}, nil
	})
}

func (m ticketScreen) Update(msg tea.Msg) (tui.Screen, tea.Cmd) {
	var cmd tea.Cmd
	switch msg := msg.(type) {
	case ticketLoadedMsg:
		if msg.ticket.Id == m.id {
			m.ticket = &msg.ticket
		}
	case ticketAnsweredMsg:
		if msg.Id == m.id {
			m.ticket = &msg.AgentTicket
			cmd = m.answered(answeredTicket(msg))
		}
	case tea.KeyPressMsg:
		if m.ticket != nil {
			for _, a := range m.actions() {
				if key.Matches(msg, a.key) {
					return m, a.run()
				}
			}
		}
	}
	d, detailCmd := m.detailScreen.Update(msg)
	m.detailScreen = d.(detailScreen)
	switch msg.(type) {
	case ticketLoadedMsg, ticketAnsweredMsg, tea.WindowSizeMsg, tea.BackgroundColorMsg:
		m.render()
	}
	return m, tea.Batch(cmd, detailCmd)
}

// render shows the ticket, rendered by the same function as heist tickets
// get, at the current width and palette.
func (m *ticketScreen) render() {
	if m.ticket == nil {
		return
	}
	var b strings.Builder
	if err := writeTicketDetail(&b, m.styles(), *m.ticket); err != nil {
		b.WriteString(err.Error())
	}
	m.viewport.SetContent(b.String())
}

// actions are the keys that apply to the ticket.
func (m ticketScreen) actions() []detailAction {
	t := *m.ticket
	var actions []detailAction
	switch t.ResponseMode {
	case heist.AgentTicketResponseModeText, heist.AgentTicketResponseModeConfirmation:
		actions = append(actions, detailAction{answerKey, func() tea.Cmd { return m.answer(false) }})
	}
	if t.BlockerCategory != nil {
		actions = append(actions, detailAction{incorrectKey, func() tea.Cmd { return m.answer(true) }})
	}
	if t.CanRetryTesting {
		actions = append(actions, detailAction{retryKey, func() tea.Cmd { return tui.Confirm("Retry testing this ticket's findings?", m.retry()) }})
	}
	if len(t.Findings) > 0 {
		actions = append(actions, detailAction{findingKey, m.openFinding})
	}
	return actions
}

// answer asks for an answer, or with incorrect for the reason the request is
// incorrect, and a confirmation in the same dialog, then sends it.
func (m ticketScreen) answer(incorrect bool) tea.Cmd {
	t := *m.ticket
	var text string
	yes := false
	field := huh.NewText().Value(&text).Lines(5).ExternalEditor(false)
	confirm := "Save the answer?"
	if t.Status == heist.AgentTicketStatusOpen && len(t.Findings) > 0 {
		confirm = fmt.Sprintf("Answer and retest %d linked finding(s)?", len(t.Findings))
	}
	switch {
	case incorrect:
		field.Title("Why is this request incorrect?").CharLimit(maxIncorrectReason).Validate(requireText("a reason"))
		confirm = "Report this request as incorrect?"
	case t.ResponseMode == heist.AgentTicketResponseModeConfirmation:
		field.Title("Confirm it's done").Description("Add a note if you like.")
	default:
		field.Title("Answer").Validate(requireText("an answer"))
	}
	f := huh.NewForm(huh.NewGroup(
		field,
		huh.NewConfirm().Title(confirm).Affirmative("Yes").Negative("No").Value(&yes),
	))
	return tui.Form(f, func() tea.Cmd {
		if !yes {
			return nil
		}
		// Confirmations and incorrect reports apply to the request on
		// screen, as with heist tickets answer.
		hash := ""
		if incorrect || t.ResponseMode == heist.AgentTicketResponseModeConfirmation {
			hash = t.RequestHash
		}
		body := ticketAnswerBody(strings.TrimSpace(text), hash, incorrect)
		return tui.Request(func() (tea.Msg, error) {
			id, err := parseUUID(t.Id)
			if err != nil {
				return nil, err
			}
			res, err := answerTicket(m.ctx, m.client, id, body)
			if err != nil {
				return nil, err
			}
			var answered answeredTicket
			if err := json.Unmarshal(res.Body, &answered); err != nil {
				return nil, err
			}
			return ticketAnsweredMsg(answered), nil
		})
	})
}

// requireText is a form validator that requires non-blank text.
func requireText(what string) func(string) error {
	return func(s string) error {
		if strings.TrimSpace(s) == "" {
			return errors.New("enter " + what)
		}
		return nil
	}
}

// answered reports the outcome of answering the ticket. If answering
// requested no retests and the ticket's tests can be retried, it offers to
// retry them now.
func (m ticketScreen) answered(a answeredTicket) tea.Cmd {
	notice := func(s string) tea.Cmd { return func() tea.Msg { return tui.Notice(s) } }
	verb := "Answered"
	if a.ResponseKind == heist.AgentTicketResponseKindIncorrect {
		verb = "Reported as incorrect"
	}
	if len(a.RetestRequests) > 0 {
		return notice(verb + " · " + retestOutcome(a.RetestRequests))
	}
	if a.CanRetryTesting {
		return tea.Batch(notice(verb), tui.Confirm("Retry testing now?", m.retry()))
	}
	return notice(verb)
}

// retry retries testing the ticket's findings.
func (m ticketScreen) retry() tea.Cmd {
	return tui.Request(func() (tea.Msg, error) {
		id, err := parseUUID(m.id)
		if err != nil {
			return nil, err
		}
		res, err := retryTicketTesting(m.ctx, m.client, id)
		if err != nil {
			return nil, err
		}
		return tui.Notice(retestOutcome(res.JSON200.RetestRequests)), nil
	})
}

// retestOutcome says how many retests were requested.
func retestOutcome(retests []heist.RetestRequest) string {
	failed := 0
	for _, r := range retests {
		if r.Status == heist.RetestRequestStatusFailed {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Sprintf("%d of %d retests couldn't be requested", failed, len(retests))
	}
	return fmt.Sprintf("%d retest(s) requested", len(retests))
}

// openFinding opens the ticket's finding, asking which if it has several.
func (m ticketScreen) openFinding() tea.Cmd {
	findings := m.ticket.Findings
	open := func(i int) tea.Cmd {
		return tui.Push(newFindingScreen(m.ctx, m.client, findings[i].Id, findings[i].Title))
	}
	if len(findings) == 1 {
		return open(0)
	}
	var i int
	options := make([]huh.Option[int], len(findings))
	for j, f := range findings {
		options[j] = huh.NewOption(oneLine(f.Title), j)
	}
	f := huh.NewForm(huh.NewGroup(huh.NewSelect[int]().Title("Open finding").Options(options...).Value(&i)))
	return tui.Form(f, func() tea.Cmd { return open(i) })
}

func (m ticketScreen) Keys() []key.Binding {
	keys := []key.Binding{scrollKeys}
	if m.ticket != nil {
		for _, a := range m.actions() {
			keys = append(keys, a.key)
		}
	}
	return keys
}

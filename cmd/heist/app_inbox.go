package main

import (
	"context"
	"fmt"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
	"github.com/heist-security/heist-go/cmd/heist/internal/tui"
	"github.com/heist-security/heist-go/heist"
)

// inboxScreen lists the workspace inbox, like heist inbox list, and snoozes
// its items.
//
// The API's inbox leaves out snoozed items, and nothing lists them, so an
// item snoozed here stays in the list, marked, until the next reload, and
// can be unsnoozed until then.
type inboxScreen struct {
	frame
	ctx    context.Context
	client *heist.ClientWithResponses
	items  []inboxRow
	loaded bool
	cursor rowCursor
}

// inboxRow is an inbox item as the list shows it.
type inboxRow struct {
	inboxHeader
	summary string
	open    func() tui.Screen // nil if the item opens nothing
	snoozed *time.Time        // when snoozed here, until when
}

type (
	inboxLoadedMsg  struct{ items []inboxRow }
	inboxSnoozedMsg struct {
		id    string
		until time.Time
	}
	inboxUnsnoozedMsg struct{ id string }
)

var (
	snoozeKey   = key.NewBinding(key.WithKeys("z"), key.WithHelp("z", "snooze"))
	unsnoozeKey = key.NewBinding(key.WithKeys("u"), key.WithHelp("u", "unsnooze"))
)

func newInboxScreen(ctx context.Context, client *heist.ClientWithResponses) inboxScreen {
	return inboxScreen{frame: newFrame(), ctx: ctx, client: client}
}

func (m inboxScreen) Init() tea.Cmd {
	return tui.Request(func() (tea.Msg, error) {
		res, err := listInbox(m.ctx, m.client)
		if err != nil {
			return nil, err
		}
		items := make([]inboxRow, len(*res.JSON200))
		for i, item := range *res.JSON200 {
			if items[i], err = newInboxRow(m.ctx, m.client, item); err != nil {
				return nil, err
			}
		}
		return inboxLoadedMsg{items}, nil
	})
}

// newInboxRow describes item with the same summary as heist inbox list. A
// finding opens its detail, and agent tickets the ticket or a list of them.
// Other kinds open nothing yet.
func newInboxRow(ctx context.Context, client *heist.ClientWithResponses, item heist.InboxItem) (inboxRow, error) {
	h, err := decodeInboxHeader(item)
	if err != nil {
		return inboxRow{}, err
	}
	// Plain text: the row styles its cells itself.
	summary, err := inboxSummary(styles{}, h.Kind, item)
	if err != nil {
		return inboxRow{}, err
	}
	row := inboxRow{inboxHeader: h, summary: summary}
	switch h.Kind {
	case string(heist.InboxItem0KindFinding):
		v, err := item.AsInboxItem0()
		if err != nil {
			return row, err
		}
		row.open = func() tui.Screen {
			return newFindingScreen(ctx, client, v.Finding.Id, v.Finding.Title)
		}
	case string(heist.Tickets):
		v, err := item.AsInboxItem4()
		if err != nil {
			return row, err
		}
		switch len(v.Tickets) {
		case 0:
		case 1:
			t := v.Tickets[0]
			row.open = func() tui.Screen {
				return newTicketScreen(ctx, client, t.Id, t.Title)
			}
		default:
			row.open = func() tui.Screen {
				return newTicketListScreen(ctx, client, v.Tickets)
			}
		}
	}
	return row, nil
}

func (m inboxScreen) Update(msg tea.Msg) (tui.Screen, tea.Cmd) {
	m.frame.update(msg)
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.cursor.move(0, len(m.items), m.height)
	case inboxLoadedMsg:
		m.items, m.loaded = msg.items, true
		m.cursor.move(0, len(m.items), m.height)
	case inboxSnoozedMsg:
		m.items = m.setSnoozed(msg.id, &msg.until)
	case inboxUnsnoozedMsg:
		m.items = m.setSnoozed(msg.id, nil)
	case tea.KeyPressMsg:
		var item *inboxRow
		if m.cursor.pos < len(m.items) {
			item = &m.items[m.cursor.pos]
		}
		switch {
		case m.cursor.key(msg, len(m.items), m.height):
		case key.Matches(msg, openKey) && item != nil && item.open != nil:
			return m, tui.Push(item.open())
		case key.Matches(msg, snoozeKey) && item != nil && item.snoozed == nil:
			return m, m.snooze(*item)
		case key.Matches(msg, unsnoozeKey) && item != nil && item.snoozed != nil:
			return m, m.unsnooze(item.ID)
		case key.Matches(msg, reloadKey):
			return m, m.Init()
		}
	}
	return m, nil
}

// setSnoozed returns the items with the item id snoozed until until, or not
// snoozed if until is nil. The items are copied, so earlier copies of m are
// unchanged.
func (m inboxScreen) setSnoozed(id string, until *time.Time) []inboxRow {
	items := append([]inboxRow(nil), m.items...)
	for i := range items {
		if items[i].ID == id {
			items[i].snoozed = until
		}
	}
	return items
}

// snooze asks how long to snooze item for, then snoozes it. Choosing a
// duration confirms it.
func (m inboxScreen) snooze(item inboxRow) tea.Cmd {
	var d time.Duration
	f := huh.NewForm(huh.NewGroup(
		huh.NewSelect[time.Duration]().
			Title("Snooze for the whole workspace").
			Description(item.summary).
			Options(
				huh.NewOption("1 day", 24*time.Hour),
				huh.NewOption("1 week", 7*24*time.Hour),
				huh.NewOption("30 days", 30*24*time.Hour),
			).
			Value(&d),
	))
	return tui.Form(f, func() tea.Cmd {
		return tui.Request(func() (tea.Msg, error) {
			until := now().Add(d).UTC().Truncate(time.Second)
			body := heist.SnoozeInboxItemJSONRequestBody{ReadKey: item.ReadKey, Until: until}
			if _, err := snoozeInboxItem(m.ctx, m.client, item.ID, body); err != nil {
				return nil, err
			}
			return inboxSnoozedMsg{item.ID, until}, nil
		})
	})
}

// unsnooze asks to confirm, then removes the snooze of the item id.
func (m inboxScreen) unsnooze(id string) tea.Cmd {
	return tui.Confirm("Unsnooze this item for the whole workspace?", tui.Request(func() (tea.Msg, error) {
		if _, err := unsnoozeInboxItem(m.ctx, m.client, id); err != nil {
			return nil, err
		}
		return inboxUnsnoozedMsg{id}, nil
	}))
}

func (m inboxScreen) View() string {
	return m.list(m.cursor, len(m.items), m.loaded, func(i int, selected bool) string {
		item := m.items[i]
		at := cell{text: m.styles().time(item.At), width: 18, fg: m.palette.dim}
		summary := cell{text: item.summary}
		if item.snoozed != nil {
			summary.fg = m.palette.dim
			at.text = "until " + item.snoozed.Local().Format("Jan 2")
		}
		return m.row(selected, cell{text: item.Kind, width: 21, fg: m.palette.dim}, summary, at)
	})
}

func (m inboxScreen) Title() string {
	n := 0
	for _, item := range m.items {
		if item.snoozed == nil {
			n++
		}
	}
	return fmt.Sprintf("Inbox %d", n)
}

func (m inboxScreen) Keys() []key.Binding {
	return []key.Binding{moveKeys, openKey, snoozeKey, unsnoozeKey, reloadKey, pageKeys, endKeys}
}

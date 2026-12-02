package main

import (
	"image/color"
	"strings"

	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/heist-security/heist-go/cmd/heist/internal/tui"
	"github.com/heist-security/heist-go/heist"
	"github.com/spf13/cobra"
)

// runTUI runs the interactive app, which plain heist opens when
// promptsAllowed. The shell in internal/tui handles navigation, help,
// dialogs, loading and errors; the screens in the app_*.go files show the
// workspace's data.
func runTUI(cmd *cobra.Command, client *heist.ClientWithResponses) error {
	ctx := cmd.Context()
	app := tui.New(appTheme, newOverviewScreen(ctx, client), newInboxScreen(ctx, client), newFindingsScreen(ctx, client), newReportsScreen(ctx, client))
	_, err := tea.NewProgram(app,
		tea.WithContext(ctx),
		tea.WithInput(cmd.InOrStdin()),
		tea.WithOutput(cmd.OutOrStdout()),
	).Run()
	return err
}

// appTheme is the shell's colors from the CLI's palette.
func appTheme(dark bool) tui.Theme {
	p := newPalette(dark)
	return tui.Theme{Dim: p.dim, Error: p.critical, Success: p.success, Selected: p.selected}
}

// frame is the size and palette a screen draws with, which the shell sends
// to every screen. Screens embed it and call update with every message.
type frame struct {
	width, height int
	palette       palette
}

func newFrame() frame { return frame{palette: newPalette(true)} }

func (f *frame) update(msg tea.Msg) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		f.width, f.height = msg.Width, msg.Height
	case tea.BackgroundColorMsg:
		f.palette = newPalette(msg.IsDark())
	}
}

// styles are the styles for detail views, which are indented by 2 columns.
func (f frame) styles() styles {
	return styles{on: true, width: f.width - 2, palette: f.palette}
}

// rowCursor is the selected row of a list, and the first row shown.
type rowCursor struct{ pos, offset int }

// move moves the cursor by delta within n rows, scrolling so it stays within
// the height rows shown.
func (c *rowCursor) move(delta, n, height int) {
	c.pos = max(0, min(c.pos+delta, n-1))
	c.offset = max(min(c.offset, c.pos), c.pos-height+1, 0)
}

// Keys of every list. moveKeys and pageKeys only describe the keys that
// rowCursor.key handles.
var (
	moveKeys   = key.NewBinding(key.WithKeys("up", "k", "down", "j"), key.WithHelp("↑↓", "move"))
	pageKeys   = key.NewBinding(key.WithKeys("pgup", "b", "pgdown", "f", "space"), key.WithHelp("pgup/pgdn", "page"))
	endKeys    = key.NewBinding(key.WithKeys("home", "g", "end", "G"), key.WithHelp("g/G", "first/last"))
	openKey    = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "open"))
	reloadKey  = key.NewBinding(key.WithKeys("r"), key.WithHelp("r", "reload"))
	scrollKeys = key.NewBinding(key.WithKeys("up", "k", "down", "j"), key.WithHelp("↑↓", "scroll"))
)

// key moves the cursor for a movement key in a list of n rows, shown height
// at a time, and reports whether msg was one.
func (c *rowCursor) key(msg tea.KeyPressMsg, n, height int) bool {
	delta, ok := map[string]int{
		"up": -1, "k": -1, "down": 1, "j": 1,
		"pgup": -height, "b": -height, "pgdown": height, "f": height, "space": height,
		"home": -n, "g": -n, "end": n, "G": n,
	}[msg.String()]
	if ok {
		c.move(delta, n, height)
	}
	return ok
}

// cell is a column of a list row. A width of 0 takes the space the other
// columns leave.
type cell struct {
	text  string
	width int
	fg    color.Color
	bold  bool
}

// row renders a list row in the style of the heist.security terminal
// mockup: a pointer and a light background mark the selected row.
func (f frame) row(selected bool, cells ...cell) string {
	pointer := "  "
	if selected {
		pointer = "> "
	}
	cells = append([]cell{{text: pointer, width: 2}}, cells...)
	flex := f.width
	for _, c := range cells {
		flex -= c.width
	}
	var b strings.Builder
	for i, c := range cells {
		width := c.width
		if width == 0 {
			width = max(flex, 1)
		}
		text := c.text
		if i > 0 { // leave a gap after each column but the pointer
			text = ansi.Truncate(text, width-2, "…")
		}
		style := lipgloss.NewStyle().Width(width).Foreground(c.fg).Bold(c.bold || selected && c.fg == nil)
		if selected {
			style = style.Background(f.palette.selected)
		}
		b.WriteString(style.Render(text))
	}
	return b.String()
}

// list renders the rows of a list from c's offset, n rows in all, with row
// rendering row i.
func (f frame) list(c rowCursor, n int, loaded bool, row func(i int, selected bool) string) string {
	if n == 0 && loaded {
		return f.styles().dim("  Nothing here yet")
	}
	var lines []string
	for i := c.offset; i < min(c.offset+f.height, n); i++ {
		lines = append(lines, row(i, i == c.pos))
	}
	return strings.Join(lines, "\n")
}

// detailScreen shows a finding's or report's detail, rendered by the same
// function as the command that gets it, in a scrollable viewport.
type detailScreen struct {
	frame
	id, title string
	render    func(s styles) (string, error)
	actions   []detailAction
	content   string
	viewport  viewport.Model
}

// detailAction is a key that runs a command on a detail screen, such as
// retesting a finding.
type detailAction struct {
	key key.Binding
	run func() tea.Cmd
}

// detailLoadedMsg is the rendered detail of the finding or report id.
type detailLoadedMsg struct {
	id, content string
}

func newDetailScreen(id, title string, render func(s styles) (string, error), actions ...detailAction) detailScreen {
	vp := viewport.New()
	vp.SoftWrap = true
	return detailScreen{frame: newFrame(), id: id, title: title, render: render, actions: actions, viewport: vp}
}

func (d detailScreen) Init() tea.Cmd {
	s := d.styles()
	return tui.Request(func() (tea.Msg, error) {
		content, err := d.render(s)
		if err != nil {
			return nil, err
		}
		return detailLoadedMsg{id: d.id, content: content}, nil
	})
}

func (d detailScreen) Update(msg tea.Msg) (tui.Screen, tea.Cmd) {
	d.frame.update(msg)
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		d.viewport.SetWidth(d.width - 2)
		d.viewport.SetHeight(d.height)
	case detailLoadedMsg:
		if msg.id == d.id {
			d.viewport.SetContent(msg.content)
		}
	case tea.KeyPressMsg:
		for _, a := range d.actions {
			if key.Matches(msg, a.key) {
				return d, a.run()
			}
		}
		var cmd tea.Cmd
		d.viewport, cmd = d.viewport.Update(msg)
		return d, cmd
	}
	return d, nil
}

func (d detailScreen) View() string {
	return lipgloss.NewStyle().PaddingLeft(2).Render(d.viewport.View())
}

func (d detailScreen) Title() string { return d.title }

func (d detailScreen) Keys() []key.Binding {
	keys := []key.Binding{scrollKeys}
	for _, a := range d.actions {
		keys = append(keys, a.key)
	}
	return keys
}

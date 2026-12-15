// Package tui is the shell of the interactive app that plain heist opens. It
// knows about screens, keys and messages, not about the Heist API: it keeps the
// stack of open screens, draws the header and footer, shows help, dialogs, the
// loading indicator and errors, and leaves the body to the current screen.
package tui

import (
	"image/color"
	"strings"

	"charm.land/bubbles/v2/help"
	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// Screen is one screen of the app, such as a list of findings or one
// finding's detail. The shell draws the header and footer around its View.
//
// Key presses go to the current screen only. Every other message, including
// the body's size as a tea.WindowSizeMsg, the terminal's tea.BackgroundColorMsg
// and the results of Request, goes to every open screen, so a screen ignores
// messages that aren't its own.
type Screen interface {
	// Init returns the screen's first command, such as loading its data. The
	// shell calls it once the screen has its size and background color.
	Init() tea.Cmd
	Update(tea.Msg) (Screen, tea.Cmd)
	// View is the body, at most the size of the last tea.WindowSizeMsg.
	View() string
	// Title names the screen in the header.
	Title() string
	// Keys are the screen's key bindings, most useful first, for the help
	// line and the help overlay.
	Keys() []key.Binding
}

// KeyCapturer is implemented by a screen that takes text input of its own,
// such as a search field. While CapturesKeys returns true, the shell keeps
// only ctrl+c and sends every other key to the screen.
type KeyCapturer interface {
	CapturesKeys() bool
}

// Theme is the colors of the shell's header, footer and dialogs.
type Theme struct {
	Dim      color.Color // secondary text, such as help and inactive tabs
	Error    color.Color // the error mark
	Success  color.Color // the success mark
	Selected color.Color // the background of the focused dialog button
}

var (
	quitKey    = key.NewBinding(key.WithKeys("q"), key.WithHelp("q", "quit"))
	helpKey    = key.NewBinding(key.WithKeys("?"), key.WithHelp("?", "help"))
	backKey    = key.NewBinding(key.WithKeys("esc", "backspace"), key.WithHelp("esc", "back"))
	sectionKey = key.NewBinding(key.WithKeys("tab", "shift+tab"), key.WithHelp("tab", "switch"))
)

// Model is the app: its sections, the screens opened above the current
// section, and the help overlay or dialog shown over them.
type Model struct {
	theme    func(dark bool) Theme
	sections []Screen // the top-level screens, shown as tabs in the header
	section  int
	stack    []Screen // screens opened above the current section, last on top

	width, height int
	background    tea.Msg // the terminal's tea.BackgroundColorMsg, once it answers
	dark          bool

	showHelp bool
	help     help.Model
	form     *huh.Form // a dialog, shown over the current screen
	formDone func() tea.Cmd

	loading int // requests in flight
	spinner spinner.Model
	notice  string // the result of the last request or action, styled
}

// New returns the app with the given sections, the first one open. theme
// returns the shell's colors for a dark or light terminal background.
func New(theme func(dark bool) Theme, sections ...Screen) Model {
	return Model{
		theme:    theme,
		sections: sections,
		dark:     true, // until the terminal reports its background
		help:     help.New(),
		spinner:  spinner.New(spinner.WithSpinner(spinner.Line)),
	}
}

func (m Model) Init() tea.Cmd {
	cmds := []tea.Cmd{tea.RequestBackgroundColor, m.spinner.Tick}
	for _, s := range m.sections {
		cmds = append(cmds, s.Init())
	}
	return tea.Batch(cmds...)
}

type pushMsg struct{ screen Screen }

type backMsg struct{}

type requestMsg struct{ fn func() (tea.Msg, error) }

type requestDoneMsg struct {
	msg tea.Msg
	err error
}

// Notice is a message that shows the result of an action in the footer, such
// as "Saved report.pdf". Return it from a Request to show it once the request
// is done.
type Notice string

// Push opens s above the current screen. To open a screen in a given state,
// such as a list with a filter applied, build it in that state.
func Push(s Screen) tea.Cmd { return func() tea.Msg { return pushMsg{s} } }

// Back closes the current screen and returns to the one below it.
func Back() tea.Cmd { return func() tea.Msg { return backMsg{} } }

// Request runs fn in the background with the loading indicator shown. When
// fn returns, its message goes to the open screens, or its error is shown in
// the footer and the app keeps running. A nil message sends nothing.
func Request(fn func() (tea.Msg, error)) tea.Cmd {
	return func() tea.Msg { return requestMsg{fn} }
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.updateForm(m.dialogSize())
		return m.broadcast(m.bodySize())

	case tea.BackgroundColorMsg:
		m.background, m.dark = msg, msg.IsDark()
		m.updateForm(msg)
		return m.broadcast(msg)

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd

	case pushMsg:
		s, cmd := m.prime(msg.screen)
		m.stack = append(m.stack, s)
		return m, cmd

	case backMsg:
		if len(m.stack) > 0 {
			m.stack = m.stack[:len(m.stack)-1]
		}
		return m, nil

	case requestMsg:
		m.loading++
		m.notice = ""
		return m, func() tea.Msg {
			res, err := msg.fn()
			return requestDoneMsg{res, err}
		}

	case requestDoneMsg:
		m.loading--
		if msg.err != nil {
			m.notice = m.mark(m.theme(m.dark).Error, "✗") + " " + strings.TrimPrefix(msg.err.Error(), "heist: ")
			return m, nil
		}
		if msg.msg == nil {
			return m, nil
		}
		return m.Update(msg.msg)

	case Notice:
		m.notice = m.mark(m.theme(m.dark).Success, "✓") + " " + string(msg)
		return m, nil

	case formMsg:
		return m.openForm(msg)

	case tea.KeyPressMsg:
		return m.keyPress(msg)
	}

	// Huh's own messages, such as moving to the next field, go to the dialog.
	cmd := m.updateForm(msg)
	m, cmd2 := m.broadcast(msg)
	return m, tea.Batch(cmd, cmd2)
}

func (m Model) keyPress(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if msg.String() == "ctrl+c" {
		return m, tea.Quit
	}
	if m.form != nil {
		if msg.String() == "esc" {
			m.form = nil
			return m, nil
		}
		return m, m.updateForm(msg)
	}
	m.notice = ""
	if m.showHelp {
		switch {
		case key.Matches(msg, quitKey):
			return m, tea.Quit
		case key.Matches(msg, helpKey, backKey):
			m.showHelp = false
		}
		return m, nil
	}
	if c, ok := m.current().(KeyCapturer); ok && c.CapturesKeys() {
		return m.updateCurrent(msg)
	}
	switch {
	case key.Matches(msg, quitKey):
		return m, tea.Quit
	case key.Matches(msg, helpKey):
		m.showHelp = true
		return m, nil
	case key.Matches(msg, backKey) && len(m.stack) > 0:
		m.stack = m.stack[:len(m.stack)-1]
		return m, nil
	case key.Matches(msg, sectionKey) && m.switchesSections():
		delta := 1
		if msg.String() == "shift+tab" {
			delta = len(m.sections) - 1
		}
		m.section = (m.section + delta) % len(m.sections)
		return m, nil
	}
	return m.updateCurrent(msg)
}

// switchesSections reports whether tab switches sections: there is more than
// one, and no screen is open above the current one.
func (m Model) switchesSections() bool { return len(m.sections) > 1 && len(m.stack) == 0 }

func (m Model) current() Screen {
	if len(m.stack) > 0 {
		return m.stack[len(m.stack)-1]
	}
	return m.sections[m.section]
}

func (m Model) updateCurrent(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	if n := len(m.stack); n > 0 {
		m.stack[n-1], cmd = m.stack[n-1].Update(msg)
	} else {
		m.sections[m.section], cmd = m.sections[m.section].Update(msg)
	}
	return m, cmd
}

// broadcast sends msg to every open screen.
func (m Model) broadcast(msg tea.Msg) (Model, tea.Cmd) {
	var cmds []tea.Cmd
	for _, screens := range [][]Screen{m.sections, m.stack} {
		for i, s := range screens {
			var cmd tea.Cmd
			screens[i], cmd = s.Update(msg)
			cmds = append(cmds, cmd)
		}
	}
	return m, tea.Batch(cmds...)
}

// prime gives a newly opened screen the body's size and the background color
// that the open screens already have, then initializes it.
func (m Model) prime(s Screen) (Screen, tea.Cmd) {
	var cmds []tea.Cmd
	for _, msg := range []tea.Msg{m.bodySize(), m.background} {
		if msg != nil {
			var cmd tea.Cmd
			s, cmd = s.Update(msg)
			cmds = append(cmds, cmd)
		}
	}
	return s, tea.Batch(append(cmds, s.Init())...)
}

// The layout is a header line, a blank line, the body, a blank line and the
// footer line.
const chromeHeight = 4

func (m Model) bodySize() tea.WindowSizeMsg {
	return tea.WindowSizeMsg{Width: m.width, Height: max(m.height-chromeHeight, 1)}
}

func (m Model) mark(c color.Color, v string) string {
	return lipgloss.NewStyle().Foreground(c).Render(v)
}

func (m Model) View() tea.View {
	theme := m.theme(m.dark)
	dim := lipgloss.NewStyle().Foreground(theme.Dim)
	body := m.bodySize()

	var content string
	switch {
	case m.form != nil:
		content = m.dialogView(theme, body)
	case m.showHelp:
		content = m.helpView(theme)
	default:
		content = m.current().View()
	}
	content = lipgloss.NewStyle().Height(body.Height).MaxHeight(body.Height).MaxWidth(m.width).Render(content)

	footer := m.notice
	if m.loading > 0 {
		footer = dim.Render(m.spinner.View()) + " Loading"
	}
	if footer == "" {
		footer = m.helpLine(theme)
	}

	view := lipgloss.JoinVertical(lipgloss.Left,
		ansi.Truncate(m.header(theme), m.width, "…"), "", content, "", ansi.Truncate("  "+footer, m.width, "…"))
	v := tea.NewView(view)
	v.AltScreen = true
	return v
}

// header shows the sections as tabs, the current one bold, followed by the
// titles of the screens open above it.
func (m Model) header(theme Theme) string {
	dim := lipgloss.NewStyle().Foreground(theme.Dim)
	tabs := make([]string, len(m.sections))
	for i, s := range m.sections {
		if i == m.section {
			tabs[i] = lipgloss.NewStyle().Bold(true).Render(s.Title())
		} else {
			tabs[i] = dim.Render(s.Title())
		}
	}
	var header strings.Builder
	header.WriteString("  " + strings.Join(tabs, "   "))
	for _, s := range m.stack {
		header.WriteString(dim.Render(" › ") + s.Title())
	}
	return header.String()
}

// globalKeys are the shell's keys that apply now.
func (m Model) globalKeys() []key.Binding {
	var keys []key.Binding
	if len(m.stack) > 0 {
		keys = append(keys, backKey)
	}
	if m.switchesSections() {
		keys = append(keys, sectionKey)
	}
	return append(keys, helpKey, quitKey)
}

func (m Model) helpStyles(theme Theme) help.Model {
	h := m.help
	dim := lipgloss.NewStyle().Foreground(theme.Dim)
	h.ShortSeparator = " · "
	h.Styles = help.Styles{
		Ellipsis: dim, ShortKey: dim, ShortDesc: dim, ShortSeparator: dim,
		FullKey: lipgloss.NewStyle().Bold(true), FullDesc: dim, FullSeparator: dim,
	}
	return h
}

// helpLine is the footer's help: as many of the current screen's keys as fit,
// then the global keys.
func (m Model) helpLine(theme Theme) string {
	h := m.helpStyles(theme)
	global := h.ShortHelpView(m.globalKeys())
	h.SetWidth(m.width - 2 - lipgloss.Width(global) - lipgloss.Width(h.ShortSeparator))
	screen := h.ShortHelpView(m.current().Keys())
	if screen == "" {
		return global
	}
	return screen + h.Styles.ShortSeparator.Render(h.ShortSeparator) + global
}

// helpView is the help overlay: the current screen's keys, then the global
// ones.
func (m Model) helpView(theme Theme) string {
	h := m.helpStyles(theme)
	heading := lipgloss.NewStyle().Bold(true)
	view := heading.Render(m.current().Title()) + "\n" + h.FullHelpView([][]key.Binding{m.current().Keys()}) +
		"\n\n" + heading.Render("Everywhere") + "\n" + h.FullHelpView([][]key.Binding{m.globalKeys()})
	return lipgloss.NewStyle().PaddingLeft(2).Render(view)
}

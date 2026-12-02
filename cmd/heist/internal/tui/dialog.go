package tui

import (
	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
	"charm.land/lipgloss/v2"
)

type formMsg struct {
	form *huh.Form
	done func() tea.Cmd
}

// Form shows f as a dialog over the current screen. The dialog gets every key
// but ctrl+c, which quits, and esc, which closes it. When the form is
// completed, the shell runs the command done returns, for example a Request
// that uses the form's values.
//
// Build f with huh.NewForm as usual. The shell sets its theme and width.
func Form(f *huh.Form, done func() tea.Cmd) tea.Cmd {
	return func() tea.Msg { return formMsg{f, done} }
}

// Confirm asks question in a dialog and runs action if the answer is yes. Use
// it before every action that starts work or changes the workspace, such as
// starting a retest or deleting something. No is the default.
func Confirm(question string, action tea.Cmd) tea.Cmd {
	var yes bool
	f := huh.NewForm(huh.NewGroup(
		huh.NewConfirm().Title(question).Affirmative("Yes").Negative("No").Value(&yes),
	))
	return Form(f, func() tea.Cmd {
		if yes {
			return action
		}
		return nil
	})
}

// dialogWidth is the width of a dialog's form, which the border and padding
// surround.
func (m Model) dialogWidth() int { return min(60, max(m.width-8, 20)) }

func (m Model) dialogSize() tea.WindowSizeMsg {
	return tea.WindowSizeMsg{Width: m.dialogWidth(), Height: max(m.bodySize().Height-2, 1)}
}

func (m Model) openForm(msg formMsg) (tea.Model, tea.Cmd) {
	m.form, m.formDone = msg.form, msg.done
	m.form.WithTheme(huh.ThemeFunc(m.huhTheme)).WithWidth(m.dialogWidth())
	cmds := []tea.Cmd{m.form.Init(), m.updateForm(m.dialogSize())}
	if m.background != nil {
		cmds = append(cmds, m.updateForm(m.background))
	}
	return m, tea.Batch(cmds...)
}

// updateForm sends msg to the dialog, if one is open, and closes it once the
// form is completed or aborted. Model holds the form by pointer, so the
// update is seen by every copy of m; closing it needs a pointer receiver.
func (m *Model) updateForm(msg tea.Msg) tea.Cmd {
	if m.form == nil {
		return nil
	}
	_, cmd := m.form.Update(msg)
	switch m.form.State {
	case huh.StateCompleted:
		done := m.formDone
		m.form, m.formDone = nil, nil
		return tea.Batch(cmd, done())
	case huh.StateAborted:
		m.form, m.formDone = nil, nil
	}
	return cmd
}

func (m Model) dialogView(theme Theme, body tea.WindowSizeMsg) string {
	dialog := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).BorderForeground(theme.Dim).
		Padding(0, 1).
		Render(m.form.View())
	return lipgloss.Place(body.Width, body.Height, lipgloss.Center, lipgloss.Center, dialog)
}

// huhTheme styles dialogs with the shell's colors.
func (m Model) huhTheme(dark bool) *huh.Styles {
	theme := m.theme(dark)
	t := huh.ThemeBase(dark)
	dim := lipgloss.NewStyle().Foreground(theme.Dim)
	button := lipgloss.NewStyle().Padding(0, 2).MarginRight(1)
	t.Focused.Base = t.Focused.Base.BorderForeground(theme.Dim)
	t.Focused.Title = t.Focused.Title.Bold(true)
	t.Focused.Description = dim
	t.Focused.ErrorIndicator = t.Focused.ErrorIndicator.Foreground(theme.Error)
	t.Focused.ErrorMessage = t.Focused.ErrorMessage.Foreground(theme.Error)
	t.Focused.FocusedButton = button.Bold(true).Background(theme.Selected)
	t.Focused.BlurredButton = button.Foreground(theme.Dim)
	t.Focused.TextInput.Placeholder = dim
	t.Blurred = t.Focused
	t.Blurred.Base = t.Focused.Base.BorderStyle(lipgloss.HiddenBorder())
	t.Help.ShortKey, t.Help.ShortDesc, t.Help.ShortSeparator = dim, dim, dim
	return t
}

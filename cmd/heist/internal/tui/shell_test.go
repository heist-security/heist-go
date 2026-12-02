package tui

import (
	"errors"
	"image/color"
	"reflect"
	"strings"
	"testing"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

// fakeScreen records the messages it gets.
type fakeScreen struct {
	title    string
	keys     []string // the key presses it got
	got      []tea.Msg
	size     tea.WindowSizeMsg
	captures bool
	inits    int
}

type initMsg struct{ title string }

func (s *fakeScreen) Init() tea.Cmd {
	s.inits++
	return func() tea.Msg { return initMsg{s.title} }
}

func (s *fakeScreen) Update(msg tea.Msg) (Screen, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		s.keys = append(s.keys, msg.String())
	case tea.WindowSizeMsg:
		s.size = msg
	case initMsg:
		s.got = append(s.got, msg)
	}
	return s, nil
}

func (s *fakeScreen) View() string  { return "body of " + s.title }
func (s *fakeScreen) Title() string { return s.title }
func (s *fakeScreen) Keys() []key.Binding {
	return []key.Binding{key.NewBinding(key.WithKeys("x"), key.WithHelp("x", "act"))}
}
func (s *fakeScreen) CapturesKeys() bool { return s.captures }

func testTheme(bool) Theme {
	c := color.Black
	return Theme{Dim: c, Error: c, Success: c, Selected: c}
}

func press(k string) tea.KeyPressMsg {
	switch k {
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab}
	}
	return tea.KeyPressMsg{Code: rune(k[0]), Text: k}
}

// run updates m with msg and then with the messages its commands return,
// except the shell's own requests, which it runs too.
func run(t *testing.T, m tea.Model, msgs ...tea.Msg) tea.Model {
	t.Helper()
	for len(msgs) > 0 {
		var cmd tea.Cmd
		m, cmd = m.Update(msgs[0])
		msgs = append(msgs[1:], drain(cmd)...)
	}
	return m
}

// drain runs cmd and returns its messages, flattening batches and sequences.
func drain(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	msg := cmd()
	if msg == nil {
		return nil
	}
	// tea.Batch and tea.Sequence return their commands as a slice.
	if v := reflect.ValueOf(msg); v.Kind() == reflect.Slice && v.Type().Elem() == reflect.TypeFor[tea.Cmd]() {
		var msgs []tea.Msg
		for i := range v.Len() {
			msgs = append(msgs, drain(v.Index(i).Interface().(tea.Cmd))...)
		}
		return msgs
	}
	return []tea.Msg{msg}
}

func view(m tea.Model) string { return ansi.Strip(m.(Model).View().Content) }

func TestNavigation(t *testing.T) {
	a, b, detail := &fakeScreen{title: "A"}, &fakeScreen{title: "B"}, &fakeScreen{title: "Detail"}
	m := run(t, New(testTheme, a, b), tea.WindowSizeMsg{Width: 80, Height: 24})
	if a.size.Height != 20 || b.size.Height != 20 {
		t.Errorf("body heights %d, %d; want 20", a.size.Height, b.size.Height)
	}

	m = run(t, m, Push(detail)())
	if detail.size.Height != 20 || detail.inits != 1 {
		t.Errorf("pushed screen: size %v, %d inits; want its size before one init", detail.size, detail.inits)
	}
	if v := view(m); !strings.Contains(v, "A   B › Detail") || !strings.Contains(v, "body of Detail") {
		t.Errorf("after push:\n%s", v)
	}
	m = run(t, m, press("tab")) // tab doesn't switch sections above a section
	if v := view(m); !strings.Contains(v, "body of Detail") {
		t.Errorf("tab left the detail:\n%s", v)
	}
	m = run(t, m, press("esc"))
	if v := view(m); !strings.Contains(v, "body of A") {
		t.Errorf("esc didn't go back:\n%s", v)
	}
	m = run(t, m, press("esc")) // at a section, the screen gets esc
	if strings.Join(a.keys, ",") != "esc" {
		t.Errorf("A got keys %v, want esc", a.keys)
	}
	m = run(t, m, press("tab"), press("x"))
	if v := view(m); !strings.Contains(v, "body of B") || strings.Join(b.keys, ",") != "x" {
		t.Errorf("tab then x: B got %v; screen:\n%s", b.keys, v)
	}
}

func TestMessagesReachHiddenScreens(t *testing.T) {
	a, b := &fakeScreen{title: "A"}, &fakeScreen{title: "B"}
	run(t, New(testTheme, a, b), initMsg{"loaded"})
	if len(a.got) != 1 || len(b.got) != 1 {
		t.Errorf("A got %v, B got %v; want the message each", a.got, b.got)
	}
}

func TestRequest(t *testing.T) {
	a := &fakeScreen{title: "A"}
	var m tea.Model = New(testTheme, a)
	m, cmd := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	m, cmd = m.Update(Request(func() (tea.Msg, error) { return initMsg{"done"}, nil })())
	if !strings.Contains(view(m), "Loading") {
		t.Errorf("no loading indicator during a request:\n%s", view(m))
	}
	m = run(t, m, drain(cmd)...)
	if strings.Contains(view(m), "Loading") || len(a.got) != 1 {
		t.Errorf("after the request, A got %v; screen:\n%s", a.got, view(m))
	}

	m = run(t, m, Request(func() (tea.Msg, error) { return nil, errors.New("heist: HTTP 403: FORBIDDEN: no") })())
	if v := view(m); !strings.Contains(v, "✗ HTTP 403: FORBIDDEN: no") {
		t.Errorf("error missing:\n%s", v)
	}
	m = run(t, m, press("x")) // the next key clears it
	if v := view(m); strings.Contains(v, "FORBIDDEN") || !strings.Contains(v, "x act") {
		t.Errorf("error kept after a key:\n%s", v)
	}
	m = run(t, m, Request(func() (tea.Msg, error) { return Notice("Saved"), nil })())
	if v := view(m); !strings.Contains(v, "✓ Saved") {
		t.Errorf("notice missing:\n%s", v)
	}
}

func TestHelp(t *testing.T) {
	a := &fakeScreen{title: "A"}
	m := run(t, New(testTheme, a), tea.WindowSizeMsg{Width: 80, Height: 24}, press("?"))
	if v := view(m); strings.Count(v, "x act") != 2 || !strings.Contains(v, "Everywhere") {
		t.Errorf("help overlay:\n%s", v)
	}
	m = run(t, m, press("x"), press("?"))
	if v := view(m); !strings.Contains(v, "body of A") || len(a.keys) != 0 {
		t.Errorf("after closing help, A got %v; screen:\n%s", a.keys, v)
	}
}

func TestKeyCapture(t *testing.T) {
	a := &fakeScreen{title: "A", captures: true}
	m := run(t, New(testTheme, a), press("q"), press("?"))
	if strings.Join(a.keys, ",") != "q,?" {
		t.Errorf("A got %v, want q and ?", a.keys)
	}
	if _, cmd := m.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}); cmd == nil {
		t.Error("ctrl+c didn't quit while A captures keys")
	}
}

func TestConfirm(t *testing.T) {
	for _, tt := range []struct {
		keys []string
		want bool
	}{
		{[]string{"y"}, true},
		{[]string{"n"}, false},
		{[]string{"esc"}, false},
		{[]string{"enter"}, false}, // no is the default
	} {
		t.Run(strings.Join(tt.keys, ","), func(t *testing.T) {
			a := &fakeScreen{title: "A"}
			m := run(t, New(testTheme, a), tea.WindowSizeMsg{Width: 80, Height: 24},
				Confirm("Delete it?", func() tea.Msg { return initMsg{"deleted"} })())
			if v := view(m); !strings.Contains(v, "Delete it?") {
				t.Fatalf("no dialog:\n%s", v)
			}
			for _, k := range tt.keys {
				msg := press(k)
				if k == "enter" {
					msg = tea.KeyPressMsg{Code: tea.KeyEnter}
				}
				m = run(t, m, msg)
			}
			if v := view(m); strings.Contains(v, "Delete it?") {
				t.Errorf("dialog still open:\n%s", v)
			}
			if got := len(a.got) == 1; got != tt.want || len(a.keys) != 0 {
				t.Errorf("action ran: %v, want %v; A got keys %v", got, tt.want, a.keys)
			}
		})
	}
}

//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image/color"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/vt"
	"github.com/creack/pty"
)

// These tests run the CLI on a pseudo-terminal, the only place styled
// output, progress and the interactive app appear. The other tests write to buffers
// and cover plain output.

var (
	darkBackground  = lipgloss.Color("#1a1a17")
	lightBackground = lipgloss.Color("#ffffff")
)

// terminal is a pseudo-terminal whose output is drawn by a terminal emulator.
// The emulator answers queries such as the background color, like a real
// terminal.
type terminal struct {
	t      *testing.T
	ptmx   *os.File // the terminal side: write keys here
	tty    *os.File // the CLI's stdin, stdout and stderr
	screen *vt.SafeEmulator
	raw    *syncBuffer // everything the CLI wrote, escape sequences included
}

func newTerminal(t *testing.T, background color.Color) *terminal {
	t.Helper()
	const cols, rows = 80, 24 // the smallest terminal the app supports
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	if err := pty.Setsize(ptmx, &pty.Winsize{Cols: cols, Rows: rows}); err != nil {
		t.Fatal(err)
	}
	screen := vt.NewSafeEmulator(cols, rows)
	screen.SetBackgroundColor(background)
	raw := new(syncBuffer)
	go io.Copy(io.MultiWriter(screen, raw), ptmx) // the CLI's output
	// The emulator's answers to queries. The emulator is never closed: its
	// Close races with Read in vt v0.1.0, so this goroutine stays blocked
	// until the test binary exits.
	go io.Copy(ptmx, screen)
	t.Cleanup(func() {
		ptmx.Close()
		tty.Close()
	})
	// Describe the emulator, a truecolor terminal, rather than inheriting the
	// environment of whoever runs the tests: CI sets no TERM, which turns
	// colors off.
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("COLORTERM", "truecolor")
	// CI and HEIST_NO_INPUT turn off styling and the interactive app, and
	// GitHub Actions sets CI.
	for _, v := range []string{"NO_COLOR", "CLICOLOR", "CLICOLOR_FORCE", "CI", noInputEnv} {
		t.Setenv(v, "")
	}
	t.Setenv("PAGER", "cat")
	return &terminal{t: t, ptmx: ptmx, tty: tty, screen: screen, raw: raw}
}

// start runs the CLI on the terminal and returns its exit status when done.
func (term *terminal) start(args ...string) <-chan int {
	return term.startWithInput(term.tty, args...)
}

// startWithInput runs the CLI with its output on the terminal and the given
// stdin.
func (term *terminal) startWithInput(stdin io.Reader, args ...string) <-chan int {
	code := make(chan int, 1)
	go func() { code <- run(args, stdin, term.tty, term.tty) }()
	return code
}

// exitCode waits for a run started on the terminal to end, failing the test
// if it is still running after a few seconds, for example because it opened
// the interactive app.
func (term *terminal) exitCode(code <-chan int) int {
	term.t.Helper()
	select {
	case c := <-code:
		return c
	case <-time.After(5 * time.Second):
		term.t.Fatalf("still running; screen:\n%s", term.text())
		return 0
	}
}

// text is the screen's text, with trailing spaces and blank lines removed.
func (term *terminal) text() string {
	lines := strings.Split(ansi.Strip(term.screen.Render()), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " ")
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n")
}

// waitFor waits until the screen satisfies ok, failing the test after a few
// seconds.
func (term *terminal) waitFor(what string, ok func(screen string) bool) {
	term.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok(term.text()) {
		if time.Now().After(deadline) {
			term.t.Fatalf("timed out waiting for %s; screen:\n%s", what, term.text())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (term *terminal) waitForText(s string) {
	term.t.Helper()
	term.waitFor(strconv.Quote(s), func(screen string) bool { return strings.Contains(screen, s) })
}

func (term *terminal) press(keys string) {
	term.t.Helper()
	if _, err := io.WriteString(term.ptmx, keys); err != nil {
		term.t.Fatal(err)
	}
}

// resize resizes the terminal and sends SIGWINCH, which the kernel sends
// only to a terminal's foreground process: the CLI runs in this process,
// whose terminal this isn't.
func (term *terminal) resize(cols, rows int) {
	term.t.Helper()
	if err := pty.Setsize(term.ptmx, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)}); err != nil {
		term.t.Fatal(err)
	}
	term.screen.Resize(cols, rows)
	if err := syscall.Kill(os.Getpid(), syscall.SIGWINCH); err != nil {
		term.t.Fatal(err)
	}
}

// quit quits the app and checks that it exited cleanly.
func (term *terminal) quit(code <-chan int) {
	term.t.Helper()
	term.press("q")
	if c := term.exitCode(code); c != 0 {
		term.t.Fatalf("exit %d; screen:\n%s", c, term.text())
	}
	if term.screen.IsAltScreen() {
		term.t.Error("the app left the terminal in the alternate screen")
	}
}

// waitForHelp checks that a run of plain heist printed help and exited
// rather than opening the interactive app.
func (term *terminal) waitForHelp(code <-chan int) {
	term.t.Helper()
	if c := term.exitCode(code); c != 0 {
		term.t.Fatalf("plain heist: exit %d; screen:\n%s", c, term.text())
	}
	// Help ends with this line; the top may have scrolled off the screen.
	term.waitForText(`Use "heist [command] --help" for more information about a command.`)
	if term.screen.IsAltScreen() {
		term.t.Error("plain heist opened the interactive app")
	}
}

// syncBuffer is a bytes.Buffer safe for one writer and concurrent readers.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func sameColor(a, b color.Color) bool {
	if a == nil || b == nil {
		return a == b
	}
	ar, ag, ab, _ := a.RGBA()
	br, bg, bb, _ := b.RGBA()
	return ar == br && ag == bg && ab == bb
}

func TestTerminalFindingsList(t *testing.T) {
	for _, tt := range []struct {
		name       string
		background color.Color
		critical   string // the critical severity color for this background
	}{
		{"dark", darkBackground, "#e74355"},
		{"light", lightBackground, "#d42325"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			newFindingsServer(t, finding("a", "CRITICAL", "PUBLISHED"), finding("b", "LOW", "FIXED"))
			term := newTerminal(t, tt.background)
			if code := term.exitCode(term.start("findings", "list")); code != 0 {
				t.Fatalf("exit %d; screen:\n%s", code, term.text())
			}
			want := "CRITICAL  Finding a  open   a\n" +
				"LOW       Finding b  fixed  b\n" +
				"\n" +
				"2 findings · 1 open"
			term.waitFor("the findings list", func(screen string) bool { return strings.TrimSpace(screen) == want })

			// The list starts where the progress line was, at the top.
			if fg := term.screen.CellAt(0, 0).Style.Fg; !sameColor(fg, lipgloss.Color(tt.critical)) {
				t.Errorf("CRITICAL color = %v, want %s", fg, tt.critical)
			}
		})
	}
}

func TestTerminalGenerateWaitShowsProgress(t *testing.T) {
	interval := exportPollInterval
	exportPollInterval = 10 * time.Millisecond
	t.Cleanup(func() { exportPollInterval = interval })
	done := make(chan struct{})
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /reports": respondJSON(http.StatusAccepted, `{"workflowId":"wf","exportId":"`+exportID+`"}`),
		"GET /report-exports/{id}": func(w http.ResponseWriter, r *http.Request) {
			status := "RUNNING"
			select {
			case <-done:
				status = "COMPLETED"
			default:
			}
			respondJSON(http.StatusOK, `{"exportId":"`+exportID+`","workflowId":"wf","runId":null,"status":"`+status+
				`","startedAt":null,"closedAt":null,"failure":null,"reports":[]}`)(w, r)
		},
	})
	term := newTerminal(t, darkBackground)
	code := term.start("reports", "generate", "--wait")
	term.waitForText("Generating reports · 0 reports so far")
	close(done)
	if c := term.exitCode(code); c != 0 {
		t.Fatalf("exit %d; screen:\n%s", c, term.text())
	}
	want := "✓ Reports generated · 0 reports\nexport " + exportID
	term.waitFor("the result", func(screen string) bool { return strings.TrimSpace(screen) == want })
}

// TestTerminalWaitStopsOnSIGTERM checks that SIGTERM stops a command while
// its progress is shown, as it does without progress, rather than leaving
// it polling with nothing on screen.
func TestTerminalWaitStopsOnSIGTERM(t *testing.T) {
	interval := exportPollInterval
	exportPollInterval = 10 * time.Millisecond
	t.Cleanup(func() { exportPollInterval = interval })
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /reports": respondJSON(http.StatusAccepted, `{"workflowId":"wf","exportId":"`+exportID+`"}`),
		"GET /report-exports/{id}": respondJSON(http.StatusOK, `{"exportId":"`+exportID+`","workflowId":"wf","runId":null,"status":"RUNNING",`+
			`"startedAt":null,"closedAt":null,"failure":null,"reports":[]}`),
	})
	// The signal goes to the whole test binary. Subscribing to it here keeps
	// the default action, exiting, from ending the tests.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM)
	t.Cleanup(func() { signal.Stop(sig) })

	term := newTerminal(t, darkBackground)
	code := term.start("reports", "generate", "--wait")
	term.waitForText("Generating reports")
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if c := term.exitCode(code); c != exitTerminated {
		t.Fatalf("exit %d, want %d; screen:\n%s", c, exitTerminated, term.text())
	}
}

// appServer serves two findings, the second's detail, one report, the
// overview's counts and statuses, and the given extra routes, for tests of the
// interactive app. GET /findings applies the severity and status filters.
func appServer(t *testing.T, extra map[string]http.HandlerFunc) {
	t.Helper()
	findings := []string{
		`{"id":"` + findingID + `","title":"Stored XSS","severity":"CRITICAL","validationStatus":"PUBLISHED"}`,
		`{"id":"` + otherFindingID + `","title":"Verbose errors","severity":"LOW","validationStatus":"FIXED"}`,
	}
	routes := map[string]http.HandlerFunc{
		"GET /findings": func(w http.ResponseWriter, r *http.Request) {
			var items []string
			for _, f := range findings {
				q := r.URL.Query()
				if (q.Has("severity") && !strings.Contains(f, `"severity":"`+q.Get("severity")+`"`)) ||
					(q.Has("status") && !strings.Contains(f, `"validationStatus":"`+q.Get("status")+`"`)) {
					continue
				}
				items = append(items, f)
			}
			respondJSON(http.StatusOK, fmt.Sprintf(`{"items":[%s],"total":%d,"page":1,"size":100}`,
				strings.Join(items, ","), len(items)))(w, r)
		},
		// Open findings only: the overview asks for status=PUBLISHED.
		"GET /findings/counts": respondJSON(http.StatusOK, `{"all":1,"open":1,"closed":0,"accepted":0,"compensatingControl":0,`+
			`"bySeverity":{"CRITICAL":1,"HIGH":0,"MEDIUM":0,"LOW":0,"INFORMATIONAL":0}}`),
		"GET /findings/{id}": respondJSON(http.StatusOK, `{"id":"`+otherFindingID+`","title":"Verbose errors",`+
			`"severity":"LOW","validationStatus":"FIXED","category":"web","type":"info","description":"Stack traces leak."}`),
		"GET /reports":                     respondJSON(http.StatusOK, "["+reportJSON+"]"),
		"GET /inbox/count":                 respondJSON(http.StatusOK, `{"count":4}`),
		"GET /inbox":                       respondJSON(http.StatusOK, appInboxJSON),
		"GET /workspace-run":               respondJSON(http.StatusOK, `{"active":true}`),
		"GET /processes":                   respondJSON(http.StatusOK, `[{"workflowProcessId":"w1","status":"RUNNING","tag":"pentest","applicationId":"app-1"}]`),
		"GET /processing":                  respondJSON(http.StatusOK, `{"paused":true}`),
		"GET /domains/verification-status": respondJSON(http.StatusOK, `{"verified":false,"unverifiedDomain":{"id":"d1","domain":"example.com","verified":false,"inScope":true,"autoInclude":false,"createdAt":"","updatedAt":""}}`),
	}
	maps.Copy(routes, extra)
	reportsServer(t, routes)
}

// startFindings starts the app and switches from the overview to the
// findings list.
func startFindings(term *terminal) <-chan int {
	code := term.start() // plain heist opens the app
	term.waitForText("Open findings")
	term.press("\t\t")
	term.waitForText("> CRITICAL       Stored XSS")
	return code
}

const otherFindingID = "6b7c8d9e-0f1a-4b2c-8d4e-5f6a7b8c9d0e"

func TestTerminalApp(t *testing.T) {
	appServer(t, nil)
	term := newTerminal(t, darkBackground)
	code := startFindings(term)

	term.waitForText("> CRITICAL       Stored XSS")
	term.waitForText("Overview   Inbox 3   Findings 2   Reports 1")
	term.press("j")
	term.waitForText("> LOW            Verbose errors")
	term.press("\r")
	term.waitForText("Stack traces leak.")
	if !strings.Contains(term.text(), "LOW  Verbose errors\n  fixed · web · info") {
		t.Errorf("detail heading missing; screen:\n%s", term.text())
	}
	term.waitForText("Overview   Inbox 3   Findings 2   Reports 1 › Verbose errors")
	term.press("\t")
	term.waitForText("Stack traces leak.") // tab does nothing in a detail view
	term.press("\x1b")                     // esc: back to the list
	term.waitForText("> LOW            Verbose errors")
	term.press("\t")
	term.waitForText("> Pentest summary")
	term.press("\x1b[Z") // shift+tab: back to findings
	term.waitForText("> LOW            Verbose errors")
	term.quit(code)
}

func TestTerminalAppHelp(t *testing.T) {
	appServer(t, nil)
	term := newTerminal(t, darkBackground)
	code := startFindings(term)

	term.waitForText("> CRITICAL       Stored XSS")
	term.waitForText("↑↓ move · enter open · r reload")
	term.waitForText("tab switch · ? help · q quit")
	term.press("?")
	term.waitForText("first/last")
	term.waitForText("Everywhere")
	term.press("?")
	term.waitForText("> CRITICAL       Stored XSS")

	// A detail view lists its own keys, and esc instead of tab.
	term.press("j\r")
	term.waitForText("Stack traces leak.")
	term.waitForText("↑↓ scroll · R retest · esc back · ? help · q quit")
	term.press("?")
	term.waitForText("R  retest")
	term.press("\x1b") // esc closes help, then goes back
	term.waitForText("Stack traces leak.")
	term.quit(code)
}

func TestTerminalAppConfirm(t *testing.T) {
	var retests atomic.Int32
	appServer(t, map[string]http.HandlerFunc{
		"POST /findings/{id}/retest": func(w http.ResponseWriter, r *http.Request) {
			if r.PathValue("id") != otherFindingID {
				t.Errorf("retested %s", r.PathValue("id"))
			}
			retests.Add(1)
			respondJSON(http.StatusAccepted, `{"ok":true}`)(w, r)
		},
	})
	term := newTerminal(t, darkBackground)
	code := startFindings(term)

	term.waitForText("> CRITICAL       Stored XSS")
	term.press("j\r")
	term.waitForText("Stack traces leak.")
	for _, cancel := range []string{"n", "\x1b", "\r"} { // no, esc, and enter on the default, No
		term.press("R")
		term.waitForText("Retest this finding?")
		term.press(cancel)
		term.waitFor("the dialog to close", func(screen string) bool {
			return !strings.Contains(screen, "Retest this finding?")
		})
		term.waitForText("Stack traces leak.")
	}
	if n := retests.Load(); n != 0 {
		t.Fatalf("%d retests after cancelling", n)
	}
	term.press("R")
	term.waitForText("Retest this finding?")
	term.press("y")
	term.waitForText("✓ Retest started")
	term.quit(code)
	if n := retests.Load(); n != 1 {
		t.Errorf("%d retests, want 1", n)
	}
}

func TestTerminalAppAPIError(t *testing.T) {
	appServer(t, map[string]http.HandlerFunc{
		"GET /reports": respondJSON(http.StatusForbidden, `{"error":{"code":"FORBIDDEN","message":"Reports need the Viewer role"}}`),
	})
	term := newTerminal(t, darkBackground)
	code := term.start()

	// The overview shows the error, and the parts that loaded.
	term.waitForText("✗ HTTP 403: FORBIDDEN: Reports need the Viewer role")
	term.waitForText("example.com isn't verified")
	term.waitForText("Latest report   –")
	term.press("\t\t") // the app keeps running
	term.waitForText("> CRITICAL       Stored XSS")
	term.press("j")
	term.waitForText("> LOW            Verbose errors")
	term.quit(code)
}

func TestTerminalAppResize(t *testing.T) {
	appServer(t, nil)
	term := newTerminal(t, darkBackground)
	code := startFindings(term)

	term.waitForText("> CRITICAL       Stored XSS")
	// The status column ends at the right edge, and the help line is the
	// last line.
	bottom := func(cols, rows int) func(string) bool {
		return func(screen string) bool {
			lines := strings.Split(screen, "\n")
			return len(lines) == rows && strings.HasSuffix(lines[rows-1], "q quit") &&
				strings.Contains(screen, "Stored XSS"+strings.Repeat(" ", cols-2-15-len("Stored XSS")-22)+"open")
		}
	}
	term.waitFor("the app at 80×24", bottom(80, 24))
	term.resize(120, 40)
	term.waitFor("the app at 120×40", bottom(120, 40))
	term.resize(80, 24)
	term.waitFor("the app at 80×24 again", bottom(80, 24))
	term.quit(code)
}

// TestTerminalNoInput checks each way of turning off prompts and the
// interactive app: plain heist prints help instead, and commands print plain
// output.
func TestTerminalNoInput(t *testing.T) {
	for _, tt := range []struct {
		name  string
		env   map[string]string
		flags []string
	}{
		{name: "--no-input", flags: []string{"--no-input"}},
		{name: "HEIST_NO_INPUT", env: map[string]string{noInputEnv: "1"}},
		{name: "CI", env: map[string]string{"CI": "true"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			newFindingsServer(t, finding("a", "CRITICAL", "PUBLISHED"))
			term := newTerminal(t, darkBackground)
			// newTerminal clears CI and HEIST_NO_INPUT, so set them after it.
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			term.waitForHelp(term.start(tt.flags...))
			if code := term.exitCode(term.start(append([]string{"findings", "list"}, tt.flags...)...)); code != 0 {
				t.Fatalf("findings list: exit %d; screen:\n%s", code, term.text())
			}
			term.waitForText("ID  SEVERITY  STATUS     TITLE\na   CRITICAL  PUBLISHED  Finding a")
		})
	}
}

// TestTerminalStdinNotTerminal checks that plain heist prints help when stdin
// isn't a terminal, while commands stay styled: styling depends on output,
// prompts on input too.
func TestTerminalStdinNotTerminal(t *testing.T) {
	newFindingsServer(t, finding("a", "CRITICAL", "PUBLISHED"))
	term := newTerminal(t, darkBackground)
	term.waitForHelp(term.startWithInput(strings.NewReader("")))
	if code := term.exitCode(term.startWithInput(strings.NewReader(""), "findings", "list")); code != 0 {
		t.Fatalf("findings list: exit %d; screen:\n%s", code, term.text())
	}
	term.waitForText("CRITICAL  Finding a  open  a")
}

// TestTerminalAppNeedsCredentials checks that plain heist without
// credentials prints help and says what the app needs, rather than failing.
func TestTerminalAppNeedsCredentials(t *testing.T) {
	term := newTerminal(t, darkBackground)
	t.Setenv("HEIST_CLIENT_ID", "")
	t.Setenv("HEIST_CLIENT_SECRET", "")
	term.waitForHelp(term.start())
	term.waitForText("To open the interactive app: run heist login")
}

func TestTerminalJSONIsPlain(t *testing.T) {
	newFindingsServer(t, finding("a", "CRITICAL", "PUBLISHED"))
	term := newTerminal(t, darkBackground)
	if code := term.exitCode(term.start("findings", "list", "--json")); code != 0 {
		t.Fatalf("exit %d; screen:\n%s", code, term.text())
	}
	term.waitForText(`"severity": "CRITICAL"`)
	// No styling, progress or cursor control, even if later erased.
	if raw := term.raw.String(); strings.Contains(raw, "\x1b") {
		t.Errorf("--json output has escape sequences: %q", raw)
	}
}

func TestTerminalOverview(t *testing.T) {
	appServer(t, map[string]http.HandlerFunc{"GET /reports/{id}": respondJSON(http.StatusOK, reportJSON)})
	term := newTerminal(t, darkBackground)
	code := term.start()

	// Every part fits at 80×24, the smallest size the app supports.
	for _, want := range []string{
		"> Open findings   CRITICAL       1",
		"LOW            0", // the LOW finding is fixed, not open
		"Inbox           4 item(s)",
		"Runs            Workspace run under way · 1 process(es) running",
		"pentest · application app-1",
		"Processing      Paused",
		"Domains         ✗ example.com isn't verified",
		"Latest report   Pentest summary",
		"↑↓ move · enter open · r reload · tab switch · ? help · q quit",
	} {
		term.waitForText(want)
	}

	// A severity opens the findings list filtered to its open findings.
	term.press("\r")
	term.waitForText("Overview   Inbox 3   Findings 2   Reports 1 › Critical findings 1")
	term.waitForText("> CRITICAL       Stored XSS")
	term.press("\x1b")
	term.waitForText("> Open findings   CRITICAL       1")

	// The cursor skips rows that open nothing, so the inbox and then the
	// latest report follow the severities.
	term.press("jjjjj")
	term.waitForText("> Inbox           4 item(s)")
	term.press("\r")
	term.waitForText("› Inbox 3")
	term.press("\x1b")
	term.waitForText("> Inbox           4 item(s)")
	term.press("j")
	term.waitForText("> Latest report   Pentest summary")
	term.press("\r")
	term.waitForText("› Pentest summary")
	term.press("\x1b")
	term.waitForText("> Latest report   Pentest summary")

	term.press("?")
	term.waitForText("r     reload")
	term.press("?")

	term.resize(120, 40)
	term.waitForText("Workspace run under way · 1 process(es) running")
	term.resize(80, 24)
	term.waitForText("> Latest report   Pentest summary")
	term.quit(code)
}

// appInboxJSON is the inbox of appServer: a finding, a ticket, two tickets
// bundled, and a domain to verify, which opens nothing.
const appInboxJSON = `[` +
	`{"kind":"finding","id":"finding:f2","at":"2026-11-03T00:00:00Z","readKey":"rk1","memberIds":[],` +
	`"finding":{"id":"` + otherFindingID + `","title":"Verbose errors","severity":"LOW"}},` +
	`{"kind":"tickets","id":"tickets:1","at":"2026-11-02T00:00:00Z","readKey":"rk2","memberIds":[],` +
	`"tickets":[{"id":"` + ticketID + `","title":"Need a login"}]},` +
	`{"kind":"domain-verification","id":"domain:d1","at":"2026-11-01T00:00:00Z","readKey":"rk3","memberIds":[],` +
	`"domain":"example.com","domainId":"d1","applications":[]}]`

// startInbox starts the app and switches from the overview to the inbox.
func startInbox(term *terminal) <-chan int {
	code := term.start()
	term.waitForText("Open findings")
	term.press("\t")
	term.waitForText("> finding")
	return code
}

func TestTerminalInbox(t *testing.T) {
	var snoozed, unsnoozed atomic.Int32
	appServer(t, map[string]http.HandlerFunc{
		"POST /inbox/{id}/snooze": func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				ReadKey string    `json:"readKey"`
				Until   time.Time `json:"until"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if r.PathValue("id") != "finding:f2" || body.ReadKey != "rk1" {
				t.Errorf("snoozed %s with read key %q", r.PathValue("id"), body.ReadKey)
			}
			if d := time.Until(body.Until); d < 6*24*time.Hour || d > 8*24*time.Hour {
				t.Errorf("snoozed until %s, want in a week", body.Until)
			}
			if snoozed.Add(1) == 1 { // the first snooze fails
				respondJSON(http.StatusConflict, `{"error":{"code":"STALE_READ_KEY","message":"The item changed"}}`)(w, r)
				return
			}
			respondJSON(http.StatusOK, `{"ok":true}`)(w, r)
		},
		"POST /inbox/{id}/unsnooze": func(w http.ResponseWriter, r *http.Request) {
			unsnoozed.Add(1)
			respondJSON(http.StatusOK, `{"ok":true}`)(w, r)
		},
	})
	term := newTerminal(t, darkBackground)
	code := startInbox(term)

	term.waitForText("Overview   Inbox 3   Findings 2   Reports 1")
	term.waitForText("> finding              LOW Verbose errors")
	term.waitForText("  tickets              Need a login")
	term.waitForText("  domain-verification  verify example.com")
	term.waitForText("↑↓ move · enter open · z snooze")

	// A finding opens its detail.
	term.press("\r")
	term.waitForText("Stack traces leak.")
	term.press("\x1b")
	term.waitForText("> finding")

	// A failed snooze shows the API's error, and the app keeps running.
	term.press("z")
	term.waitForText("Snooze for the whole workspace")
	term.press("j\r") // 1 week
	term.waitForText("✗ HTTP 409: STALE_READ_KEY: The item changed")

	term.press("z")
	term.waitForText("Snooze for the whole workspace")
	term.press("j\r")
	term.waitForText("Inbox 2")
	term.waitForText("until ")
	for _, cancel := range []string{"n", "\x1b"} {
		term.press("u")
		term.waitForText("Unsnooze this item for the whole workspace?")
		term.press(cancel)
		term.waitFor("the dialog to close", func(screen string) bool {
			return !strings.Contains(screen, "Unsnooze this item")
		})
	}
	if n := unsnoozed.Load(); n != 0 {
		t.Fatalf("%d unsnoozes after cancelling", n)
	}
	term.press("u")
	term.waitForText("Unsnooze this item for the whole workspace?")
	term.press("y")
	term.waitForText("Inbox 3")
	term.quit(code)
	if n := unsnoozed.Load(); n != 1 {
		t.Errorf("%d unsnoozes, want 1", n)
	}

	// Nothing opens a domain to verify yet.
	code = startInbox(term)
	term.press("jj\r")
	term.waitForText("> domain-verification")
	if strings.Contains(term.text(), "›") {
		t.Errorf("a domain opened a screen:\n%s", term.text())
	}
	term.quit(code)
}

// ticketServer serves appServer and the ticket of ticketJSON, open and
// unanswered, records the answers it gets, and answers them with ticket and
// the given retests.
func ticketServer(t *testing.T, retests string, retries *atomic.Int32) chan map[string]any {
	t.Helper()
	ticket := strings.NewReplacer(`"status":"answered"`, `"status":"open"`,
		`"answeredAt":"2026-11-02T00:00:00Z"`, `"answeredAt":null`, `"answer":"Wrong app"`, `"answer":null`,
		`"responseKind":"incorrect"`, `"responseKind":"normal"`).Replace(ticketJSON)
	answers := make(chan map[string]any, 2)
	appServer(t, map[string]http.HandlerFunc{
		"GET /agent-tickets/{id}": respondJSON(http.StatusOK, ticket),
		"POST /agent-tickets/{id}/answer": func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			answers <- body
			respondJSON(http.StatusOK, strings.TrimSuffix(ticket, "}")+`,"retestRequests":`+retests+`}`)(w, r)
		},
		"POST /agent-tickets/{id}/retry-testing": func(w http.ResponseWriter, r *http.Request) {
			retries.Add(1)
			respondJSON(http.StatusOK, `{"retestRequests":[{"findingId":"f1","status":"requested"}]}`)(w, r)
		},
	})
	return answers
}

// receive returns the next answer a ticketServer got, failing the test if
// none arrives within a few seconds.
func (term *terminal) receive(answers chan map[string]any) map[string]any {
	term.t.Helper()
	select {
	case body := <-answers:
		return body
	case <-time.After(5 * time.Second):
		term.t.Fatalf("no answer sent; screen:\n%s", term.text())
		return nil
	}
}

// openTicket opens the inbox's ticket.
func openTicket(term *terminal) <-chan int {
	code := startInbox(term)
	term.press("j\r")
	term.waitForText("Sign-in needs an account.")
	term.waitForText("↑↓ scroll · a answer · i report incorrect")
	// The help line has no room for every key; the overlay lists them.
	term.press("?")
	term.waitForText("R  retry testing")
	term.waitForText("o  open finding")
	term.press("?")
	term.waitForText("Sign-in needs an account.")
	return code
}

func TestTerminalTicketAnswer(t *testing.T) {
	var retries atomic.Int32
	answers := ticketServer(t, `[]`, &retries)
	term := newTerminal(t, darkBackground)
	code := openTicket(term)

	term.press("a")
	term.waitForText("Answer and retest 1 linked finding(s)?")
	term.press("\r") // an answer is required
	term.waitForText("enter an answer")
	term.press("Use alice\r")
	term.waitForText("y Yes • n No") // the confirmation has focus
	term.press("y")
	body := term.receive(answers)
	if body["answer"] != "Use alice" || body["requestHash"] != nil || body["responseKind"] != nil {
		t.Errorf("answer body = %v", body)
	}

	// Answering requested no retests, so the app offers to retry.
	term.waitForText("Retry testing now?")
	term.press("n")
	term.waitFor("the dialog to close", func(screen string) bool {
		return !strings.Contains(screen, "Retry testing now?")
	})
	term.waitForText("✓ Answered")
	if n := retries.Load(); n != 0 {
		t.Fatalf("%d retries after declining", n)
	}
	term.press("R")
	term.waitForText("Retry testing this ticket's findings?")
	term.press("y")
	term.waitForText("✓ 1 retest(s) requested")
	term.quit(code)
	if n := retries.Load(); n != 1 {
		t.Errorf("%d retries, want 1", n)
	}
}

func TestTerminalTicketIncorrect(t *testing.T) {
	var retries atomic.Int32
	answers := ticketServer(t, `[{"findingId":"f1","status":"requested"}]`, &retries)
	term := newTerminal(t, darkBackground)
	code := openTicket(term)

	term.press("i")
	term.waitForText("Why is this request incorrect?")
	term.press("Wrong app\r")
	term.waitForText("y Yes • n No")
	term.press("y")
	body := term.receive(answers)
	if body["answer"] != "Wrong app" || body["requestHash"] != "hash1" || body["responseKind"] != "incorrect" {
		t.Errorf("answer body = %v", body)
	}
	term.waitForText("✓ Answered · 1 retest(s) requested") // the response is the open ticket
	term.quit(code)
	if n := retries.Load(); n != 0 {
		t.Errorf("%d retries, want 0", n)
	}
}

// heist login echoes a pasted URL itself, so the user sees it even where the
// terminal doesn't echo, and says when it is signing in.
func TestLoginEchoesPastedURL(t *testing.T) {
	useTempConfig(t)
	srv, _ := authServer(t)
	t.Setenv("HEIST_SERVER_URL", srv.URL+"/external")
	t.Setenv("HEIST_LOGIN_CLIENT_ID", "cli")
	authURLs := make(chan string, 1)
	prev := openBrowser
	t.Cleanup(func() { openBrowser = prev })
	openBrowser = func(u string) error { authURLs <- u; return nil }

	term := newTerminal(t, darkBackground)
	code := term.start("login")
	var authURL string
	select {
	case authURL = <-authURLs:
	case <-time.After(5 * time.Second):
		t.Fatalf("no browser opened; screen:\n%s", term.text())
	}
	u, _ := url.Parse(authURL)
	q := u.Query()
	term.waitFor("the paste prompt", func(s string) bool { return strings.HasSuffix(s, "┃ >") })
	term.press(q.Get("redirect_uri") + "?code=the-code&state=" + url.QueryEscape(q.Get("state")))
	term.waitForText("code=the-code")
	term.press("\r")
	if c := term.exitCode(code); c != 0 {
		t.Fatalf("exit %d; screen:\n%s", c, term.text())
	}
	term.waitForText("Signing in...\n✓ Signed in.")
}

// Raw mode turns Ctrl+C into input, so heist login stops on it itself.
func TestLoginStopsOnCtrlC(t *testing.T) {
	useTempConfig(t)
	srv, _ := authServer(t)
	t.Setenv("HEIST_SERVER_URL", srv.URL+"/external")
	t.Setenv("HEIST_LOGIN_CLIENT_ID", "cli")
	prev := openBrowser
	t.Cleanup(func() { openBrowser = prev })
	openBrowser = func(string) error { return nil }

	term := newTerminal(t, darkBackground)
	code := term.start("login")
	term.waitFor("the paste prompt", func(s string) bool { return strings.HasSuffix(s, "┃ >") })
	term.press("\x03")
	if c := term.exitCode(code); c != exitInterrupted {
		t.Errorf("exit %d, want %d; screen:\n%s", c, exitInterrupted, term.text())
	}
}

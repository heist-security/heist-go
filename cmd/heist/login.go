package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/heist-security/heist-go/heist"
	"github.com/spf13/cobra"
	"golang.org/x/oauth2"
	"golang.org/x/term"
)

// loginClientID is the Heist CLI's public OAuth client at Heist's
// authorization server. HEIST_LOGIN_CLIENT_ID overrides it for other servers.
const loginClientID = "f871d338-3255-40f1-bc5a-db2ba80a3790"

// loginAddr is where heist login receives the browser's redirect. The
// authorization server matches the registered redirect URI exactly, port
// included, so the port is fixed.
const loginAddr = "127.0.0.1:8977"

// tokenClient sends token requests, which don't use a command's context.
var tokenClient = &http.Client{Timeout: 30 * time.Second}

// configDir returns the directory of the CLI's configuration. Tests replace it.
var configDir = func() (string, error) {
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "heist"), err
}

// openBrowser opens url in the user's browser. Tests replace it.
var openBrowser = func(url string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", url).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	default:
		return exec.Command("xdg-open", url).Start()
	}
}

// savedLogin is the sign-in heist login stores, with what refreshing it needs.
type savedLogin struct {
	ClientID string        `json:"client_id"`
	TokenURL string        `json:"token_url"`
	Token    *oauth2.Token `json:"token"`
}

func loginPath() (string, error) {
	dir, err := configDir()
	return filepath.Join(dir, "credentials.json"), err
}

// loadLogin returns the stored sign-in, or nil when there is none.
func loadLogin() (*savedLogin, error) {
	path, err := loginPath()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var login savedLogin
	if err := json.Unmarshal(b, &login); err != nil || login.Token == nil {
		return nil, fmt.Errorf("%s is invalid; run heist login again", path)
	}
	return &login, nil
}

// save writes the sign-in readable only by the user. It replaces the file in
// one step, so a concurrent heist never reads half of it.
func (l *savedLogin) save() error {
	path, err := loginPath()
	if err != nil {
		return err
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "credentials-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (l *savedLogin) config() *oauth2.Config {
	return &oauth2.Config{
		ClientID: l.ClientID,
		Endpoint: oauth2.Endpoint{TokenURL: l.TokenURL, AuthStyle: oauth2.AuthStyleInParams},
	}
}

// loginTokens is a heist.TokenSource for the stored sign-in. It refreshes the
// access token when it expires and saves the new tokens, because each refresh
// token works only once.
type loginTokens struct {
	mu     sync.Mutex
	login  *savedLogin
	source oauth2.TokenSource
}

func newLoginTokens(login *savedLogin) *loginTokens {
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, tokenClient)
	return &loginTokens{login: login, source: login.config().TokenSource(ctx, login.Token)}
}

func (t *loginTokens) Token(context.Context) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	token, err := t.source.Token()
	if err != nil {
		return "", fmt.Errorf("refreshing your sign-in: %w; run heist login again", err)
	}
	if token.AccessToken != t.login.Token.AccessToken {
		t.login.Token = token
		if err := t.login.save(); err != nil {
			return "", fmt.Errorf("saving your sign-in: %w", err)
		}
	}
	return token.AccessToken, nil
}

func newLoginCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "login",
		Short: "Sign in to Heist in your browser",
		Long: `Sign in to Heist in your browser. Commands then act as you in your active
workspace, with your role, until you run heist logout. After switching
workspaces in Heist, run heist login again.

heist login stores your sign-in in the CLI's configuration directory, readable
only by you. It receives the browser's response on ` + loginAddr + `. If the
browser runs on another machine, as in a sandbox or over SSH, open the printed
link there and paste the URL the browser was redirected to back into heist
login. Scripts and CI should use an OAuth app's HEIST_CLIENT_ID and HEIST_CLIENT_SECRET instead.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !promptsAllowed(cmd) {
				return usageErrorf("heist login needs a browser and a terminal; in scripts and CI, set HEIST_CLIENT_ID and HEIST_CLIENT_SECRET")
			}
			login, err := browserLogin(cmd)
			if err != nil {
				return err
			}
			if err := login.save(); err != nil {
				return fmt.Errorf("saving your sign-in: %w", err)
			}
			who := "Signed in"
			if email := tokenEmail(login.Token.AccessToken); email != "" {
				who += " as " + email
			}
			return printResult(cmd, who+".")
		},
	}
}

func newLogoutCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Remove the sign-in stored by heist login",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, err := loginPath()
			if err != nil {
				return err
			}
			if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			return printResult(cmd, "Signed out.")
		},
	}
}

// browserLogin signs the user in with the OAuth 2.0 authorization code flow
// and PKCE, receiving the code on loginAddr or pasted into the terminal.
func browserLogin(cmd *cobra.Command) (*savedLogin, error) {
	ctx := cmd.Context()
	issuer, err := authorizationServer(ctx)
	if err != nil {
		return nil, err
	}
	clientID := os.Getenv("HEIST_LOGIN_CLIENT_ID")
	if clientID == "" {
		clientID = loginClientID
	}
	cfg := &oauth2.Config{
		ClientID:    clientID,
		RedirectURL: "http://" + loginAddr + "/callback",
		Endpoint: oauth2.Endpoint{
			AuthURL:   issuer + "/oauth/authorize",
			TokenURL:  issuer + "/oauth/token",
			AuthStyle: oauth2.AuthStyleInParams,
		},
	}

	state, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	results := make(chan callbackResult, 1)
	send := func(res callbackResult) {
		select {
		case results <- res:
		default:
		}
	}

	// The browser normally delivers the code to loginAddr. When it runs on
	// another machine, or the port is taken, the user pastes the URL it was
	// redirected to instead.
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", loginAddr)
	listening := err == nil
	if listening {
		srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/callback" || r.URL.Query().Get("state") != state {
				http.NotFound(w, r)
				return
			}
			res := parseCallback(r.URL.Query(), state)
			if res.err != nil {
				fmt.Fprintln(w, "Sign-in failed. Return to your terminal.")
			} else {
				fmt.Fprintln(w, "Signed in to the Heist CLI. You can close this tab.")
			}
			send(res)
		})}
		go srv.Serve(listener) //nolint:errcheck // Serve returns when Close stops it.
		defer srv.Close()
	}

	authURL := cfg.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier))
	stderr := cmd.ErrOrStderr()
	if listening {
		fmt.Fprintf(stderr, "Opening your browser to sign in. If it doesn't open, visit:\n\n  %s\n\n", authURL)
		fmt.Fprintln(stderr, "If the browser can't reach this machine, paste the URL it was redirected to here:")
		_ = openBrowser(authURL)
	} else {
		fmt.Fprintf(stderr, "%s is in use, so sign in by visiting:\n\n  %s\n\n", loginAddr, authURL)
		fmt.Fprintln(stderr, "Then paste the URL the browser was redirected to here:")
	}

	readLine, out, done := pasteInput(cmd.InOrStdin(), stderr)
	defer done()
	go readPastedCallback(readLine, out, state, send)

	var res callbackResult
	select {
	case res = <-results:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if res.err != nil {
		return nil, res.err
	}
	token, err := cfg.Exchange(context.WithValue(ctx, oauth2.HTTPClient, tokenClient), res.code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, fmt.Errorf("sign-in failed: %w", err)
	}
	return &savedLogin{ClientID: clientID, TokenURL: cfg.Endpoint.TokenURL, Token: token}, nil
}

type callbackResult struct {
	code string
	err  error
}

// parseCallback reads the authorization server's redirect query.
func parseCallback(q url.Values, state string) callbackResult {
	if e := q.Get("error"); e != "" {
		return callbackResult{err: fmt.Errorf("sign-in failed: %s", strings.TrimSpace(e+" "+q.Get("error_description")))}
	}
	if q.Get("state") != state {
		return callbackResult{err: errors.New("that URL is from a different sign-in; use the link printed above")}
	}
	if q.Get("code") == "" {
		return callbackResult{err: errors.New("that URL has no code")}
	}
	return callbackResult{code: q.Get("code")}
}

// pasteInput returns how heist login reads a pasted URL. On a terminal it
// reads in raw mode and echoes the input itself, because some terminals, as in
// sandboxes, don't. done restores the terminal. out writes alongside the input.
func pasteInput(in io.Reader, stderr io.Writer) (readLine func() (string, error), out io.Writer, done func()) {
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		if state, err := term.MakeRaw(int(f.Fd())); err == nil {
			t := term.NewTerminal(struct {
				io.Reader
				io.Writer
			}{f, stderr}, "> ")
			return t.ReadLine, t, func() {
				fmt.Fprint(stderr, "\r\x1b[K") // clear the prompt if the browser answered
				_ = term.Restore(int(f.Fd()), state)
			}
		}
	}
	scanner := bufio.NewScanner(in)
	return func() (string, error) {
		if scanner.Scan() {
			return scanner.Text(), nil
		}
		return "", io.EOF
	}, stderr, func() {}
}

// readPastedCallback reads lines until one holds the redirect URL. On a
// terminal in raw mode, Ctrl+C and Ctrl+D end the input with io.EOF and stop
// the sign-in; otherwise the browser may still answer.
func readPastedCallback(readLine func() (string, error), out io.Writer, state string, send func(callbackResult)) {
	for {
		line, err := readLine()
		if err != nil {
			if _, raw := out.(*term.Terminal); raw {
				send(callbackResult{err: &exitError{exitInterrupted, "interrupted"}})
			}
			return
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		u, err := url.Parse(line)
		switch {
		case err == nil && u.Query().Get("error") != "":
			send(parseCallback(u.Query(), state))
			return
		case err == nil && u.RawQuery != "":
			res := parseCallback(u.Query(), state)
			if res.err != nil {
				fmt.Fprintf(out, "%v. Paste the whole URL from the browser's address bar:\n", res.err)
				continue
			}
			fmt.Fprintln(out, "Signing in...")
			send(res)
			return
		default:
			fmt.Fprintln(out, "That isn't the URL the browser was redirected to. Paste the whole URL from the browser's address bar:")
		}
	}
}

// authorizationServer returns the issuer the API names in its OAuth protected
// resource metadata (RFC 9728).
func authorizationServer(ctx context.Context) (string, error) {
	server := os.Getenv("HEIST_SERVER_URL")
	if server == "" {
		server = heist.DefaultServerURL
	}
	u, err := url.Parse(server)
	if err != nil {
		return "", fmt.Errorf("HEIST_SERVER_URL: %w", err)
	}
	u.Path = "/.well-known/oauth-protected-resource" + strings.TrimSuffix(u.Path, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	resp, err := tokenClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("finding where to sign in: %w", err)
	}
	defer resp.Body.Close()
	var metadata struct {
		AuthorizationServers []string `json:"authorization_servers"`
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("finding where to sign in: %s returned HTTP %d", u, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&metadata); err != nil || len(metadata.AuthorizationServers) == 0 {
		return "", fmt.Errorf("finding where to sign in: %s names no authorization server", u)
	}
	return strings.TrimSuffix(metadata.AuthorizationServers[0], "/"), nil
}

// tokenEmail returns the email claim of an access token, for display only.
func tokenEmail(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Email string `json:"email"`
	}
	_ = json.Unmarshal(b, &claims)
	return claims.Email
}

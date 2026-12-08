package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/oauth2"
)

func useTempConfig(t *testing.T) {
	t.Helper()
	dir, prev := t.TempDir(), configDir
	configDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { configDir = prev })
}

// authServer fakes the API's protected resource metadata and the
// authorization server's token endpoint. Each refresh token works once and
// is replaced, as Supabase Auth's are.
func authServer(t *testing.T) (*httptest.Server, map[string]bool) {
	t.Helper()
	valid := map[string]bool{}
	n := 0
	issue := func(w http.ResponseWriter) {
		n++
		refresh := fmt.Sprintf("refresh-%d", n)
		valid[refresh] = true
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"access-%d","token_type":"bearer","refresh_token":%q,"expires_in":3600}`, n, refresh)
	}
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/external", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"authorization_servers":[%q]}`, srv.URL+"/auth/v1")
	})
	mux.HandleFunc("POST /auth/v1/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Form.Get("client_id") != "cli" {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			if r.Form.Get("code") != "the-code" || r.Form.Get("code_verifier") == "" {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
		case "refresh_token":
			if !valid[r.Form.Get("refresh_token")] {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			delete(valid, r.Form.Get("refresh_token"))
		}
		issue(w)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, valid
}

func TestBrowserLoginSavesRefreshableSignIn(t *testing.T) {
	useTempConfig(t)
	srv, _ := authServer(t)
	t.Setenv("HEIST_SERVER_URL", srv.URL+"/external")
	t.Setenv("HEIST_LOGIN_CLIENT_ID", "cli")
	prev := openBrowser
	t.Cleanup(func() { openBrowser = prev })
	// The browser approves and follows the redirect back to the CLI.
	openBrowser = func(authURL string) error {
		u, err := url.Parse(authURL)
		if err != nil {
			return err
		}
		q := u.Query()
		if u.Path != "/auth/v1/oauth/authorize" || q.Get("code_challenge_method") != "S256" || q.Get("client_id") != "cli" {
			t.Errorf("authorize URL = %s", authURL)
		}
		go func() {
			resp, err := http.Get(q.Get("redirect_uri") + "?code=the-code&state=" + url.QueryEscape(q.Get("state")))
			if err == nil {
				resp.Body.Close()
			}
		}()
		return nil
	}
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	cmd.SetErr(new(bytes.Buffer))
	login, err := browserLogin(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if err := login.save(); err != nil {
		t.Fatal(err)
	}

	// Two expiries in a row: each refresh must use the token the previous one
	// saved.
	for _, want := range []string{"access-2", "access-3"} {
		saved, err := loadLogin()
		if err != nil {
			t.Fatal(err)
		}
		saved.Token.Expiry = time.Now().Add(-time.Minute)
		if err := saved.save(); err != nil {
			t.Fatal(err)
		}
		saved, _ = loadLogin()
		got, err := newLoginTokens(saved).Token(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("token = %q, want %q", got, want)
		}
	}
	saved, _ := loadLogin()
	if saved.Token.RefreshToken != "refresh-3" {
		b, _ := json.Marshal(saved)
		t.Errorf("saved = %s", b)
	}
}

// stderrFunc calls f with everything written to it.
type stderrFunc func(string)

func (f stderrFunc) Write(p []byte) (int, error) { f(string(p)); return len(p), nil }

func TestLoginTakesPastedURLWhenPortIsBusy(t *testing.T) {
	useTempConfig(t)
	srv, _ := authServer(t)
	t.Setenv("HEIST_SERVER_URL", srv.URL+"/external")
	t.Setenv("HEIST_LOGIN_CLIENT_ID", "cli")
	busy, err := net.Listen("tcp", loginAddr)
	if err != nil {
		t.Skipf("%s unavailable: %v", loginAddr, err)
	}
	t.Cleanup(func() { busy.Close() })
	prev := openBrowser
	t.Cleanup(func() { openBrowser = prev })
	openBrowser = func(string) error { t.Error("opened a browser although the port is busy"); return nil }

	// The user signs in on another machine, mistypes once, then pastes the
	// URL the browser couldn't load.
	in, paste := io.Pipe()
	var log strings.Builder
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	cmd.SetIn(in)
	cmd.SetErr(stderrFunc(func(s string) {
		log.WriteString(s)
		i := strings.Index(s, "http")
		if i < 0 || !strings.Contains(s, "state=") {
			return
		}
		u, err := url.Parse(strings.Fields(s[i:])[0])
		if err != nil {
			t.Error(err)
			return
		}
		q := u.Query()
		go fmt.Fprintf(paste, "not a url\n%s?code=the-code&state=%s\n", q.Get("redirect_uri"), url.QueryEscape(q.Get("state")))
	}))
	login, err := browserLogin(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if login.Token.AccessToken != "access-1" {
		t.Errorf("token = %q", login.Token.AccessToken)
	}
	if !strings.Contains(log.String(), "is in use") || !strings.Contains(log.String(), "isn't the URL") {
		t.Errorf("stderr = %q", log.String())
	}
}

func TestLoginNeedsTerminal(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"login"}, nil, &stdout, &stderr); code != 2 {
		t.Errorf("exit %d, want 2; stderr %q", code, stderr.String())
	}
}

func TestClientCredentialsWinOverSignIn(t *testing.T) {
	useTempConfig(t)
	if err := (&savedLogin{ClientID: "cli", TokenURL: "http://127.0.0.1:1/token", Token: &oauth2.Token{AccessToken: "user"}}).save(); err != nil {
		t.Fatal(err)
	}
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"access_token":"app","token_type":"bearer","expires_in":3600}`)
			return
		}
		auth = r.Header.Get("Authorization")
		fmt.Fprint(w, `{}`)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("HEIST_SERVER_URL", srv.URL)
	t.Setenv("HEIST_TOKEN_URL", srv.URL+"/token")
	for _, tc := range []struct{ id, want string }{{"id", "Bearer app"}, {"", "Bearer user"}} {
		t.Setenv("HEIST_CLIENT_ID", tc.id)
		t.Setenv("HEIST_CLIENT_SECRET", tc.id)
		var stdout, stderr bytes.Buffer
		run([]string{"api", "/findings"}, nil, &stdout, &stderr)
		if auth != tc.want {
			t.Errorf("HEIST_CLIENT_ID=%q: Authorization = %q, want %q; stderr %q", tc.id, auth, tc.want, stderr.String())
		}
	}
}

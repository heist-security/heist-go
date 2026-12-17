package main

import (
	"net/http"
	"strings"
	"testing"
)

const (
	workspaceConfigJSON = `{"id":"c1","workspaceId":"w1","rateLimitRps":10,"allowReservedEmailDomains":false,` +
		`"sendHeistAgentHeader":true,"createdAt":"2026-11-01T00:00:00Z","updatedAt":"2026-11-02T00:00:00Z",` +
		`"newField":"added later"}`
	workspaceConfigDetail = "Rate limit:                    10 requests/second\n" +
		"Allow reserved email domains:  no\n" +
		"Send agent header:             yes\n" +
		"Updated:                       2026-11-02T00:00:00Z\n"
	workspaceContextJSON = `{"contextText":"Test only staging.\nUse the QA tenant.","createdAt":"2026-11-01T00:00:00Z",` +
		`"updatedAt":"2026-11-01T00:00:00Z","newField":"added later"}`
	contextBlocksJSON = `[{"type":"CROSS_WORKSPACE_TESTING","instructions":"","newField":"added later"},` +
		`{"type":"AUTHENTICATION","instructions":"Sign in with SSO.\n` + "Use the admin account only for admin pages, and never change its password or MFA settings." + `"}]`
	authBlockJSON = `{"type":"AUTHENTICATION","instructions":"Sign in with SSO.","newField":"added later"}`
)

func TestWorkspaceConfig(t *testing.T) {
	var bodies []string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /workspace-config":  respondJSON(http.StatusOK, workspaceConfigJSON),
		"POST /workspace-config": captureBody(&bodies, http.StatusOK, workspaceConfigJSON),
	})
	for _, args := range [][]string{
		{"get"},
		{"set", "--rate-limit", "10", "--allow-reserved-email-domains=false"},
	} {
		code, stdout, stderr := runCLI(t, append([]string{"workspace", "config"}, args...)...)
		if code != 0 || stdout != workspaceConfigDetail {
			t.Errorf("%v: exit %d, stderr %q, stdout =\n%s\nwant\n%s", args, code, stderr, stdout, workspaceConfigDetail)
		}
		code, stdout, _ = runCLI(t, append([]string{"workspace", "config"}, append(args, "--json")...)...)
		if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
			t.Errorf("%v --json: exit %d, stdout:\n%s", args, code, stdout)
		}
	}
	// Settings that aren't given are left out, not sent as null, which
	// would restore their defaults.
	runCLI(t, "workspace", "config", "set", "--send-agent-header")
	runCLI(t, "workspace", "config", "set", "--rate-limit", "default")
	want := `{"allowReservedEmailDomains":false,"rateLimitRps":10}` + "\n" +
		`{"allowReservedEmailDomains":false,"rateLimitRps":10}` + "\n" +
		`{"sendHeistAgentHeader":true}` + "\n" +
		`{"rateLimitRps":null}`
	if got := strings.Join(bodies, "\n"); got != want {
		t.Errorf("requests =\n%s\nwant\n%s", got, want)
	}
}

func TestWorkspaceConfigNeverSaved(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /workspace-config": respondJSON(http.StatusOK, "null"),
	})
	code, stdout, stderr := runCLI(t, "workspace", "config", "get")
	want := "Rate limit:                    default\n" +
		"Allow reserved email domains:  yes\n" +
		"Send agent header:             yes\n"
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	code, stdout, _ = runCLI(t, "workspace", "config", "get", "--json")
	if code != 0 || stdout != "null\n" {
		t.Errorf("--json: exit %d, stdout %q", code, stdout)
	}
}

func TestWorkspaceContext(t *testing.T) {
	var bodies []string
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /workspace-context":  respondJSON(http.StatusOK, workspaceContextJSON),
		"POST /workspace-context": captureBody(&bodies, http.StatusOK, workspaceContextJSON),
	})
	file := writeTempFile(t, "From a file.\n")
	for _, tt := range []struct {
		args  []string
		stdin string
	}{
		{[]string{"get"}, ""},
		{[]string{"set", "--text", "Test only staging."}, ""},
		{[]string{"set", "--file", file}, ""},
		{[]string{"set", "--file", "-"}, "From stdin."},
	} {
		code, stdout, stderr := runCLIInput(t, tt.stdin, append([]string{"workspace", "context"}, tt.args...)...)
		if want := "Test only staging.\nUse the QA tenant.\n"; code != 0 || stdout != want {
			t.Errorf("%v: exit %d, stderr %q, stdout =\n%s\nwant\n%s", tt.args, code, stderr, stdout, want)
		}
		code, stdout, _ = runCLIInput(t, tt.stdin, append([]string{"workspace", "context"}, append(tt.args, "--json")...)...)
		if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
			t.Errorf("%v --json: exit %d, stdout:\n%s", tt.args, code, stdout)
		}
	}
	runCLI(t, "workspace", "context", "set", "--text", "")
	want := `{"contextText":"Test only staging."}` + "\n" + `{"contextText":"Test only staging."}` + "\n" +
		`{"contextText":"From a file.\n"}` + "\n" + `{"contextText":"From a file.\n"}` + "\n" +
		`{"contextText":"From stdin."}` + "\n" + `{"contextText":"From stdin."}` + "\n" +
		`{"contextText":""}`
	if got := strings.Join(bodies, "\n"); got != want {
		t.Errorf("requests =\n%s\nwant\n%s", got, want)
	}
}

func TestWorkspaceContextNeverSaved(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /workspace-context": respondJSON(http.StatusOK, "null"),
	})
	code, stdout, stderr := runCLI(t, "workspace", "context", "get")
	if code != 0 || stdout != "" {
		t.Errorf("exit %d, stderr %q, stdout %q", code, stderr, stdout)
	}
	code, stdout, _ = runCLI(t, "workspace", "context", "get", "--json")
	if code != 0 || stdout != "null\n" {
		t.Errorf("--json: exit %d, stdout %q", code, stdout)
	}
}

func TestContextBlocks(t *testing.T) {
	var bodies []string
	setType := ""
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /context-blocks": respondJSON(http.StatusOK, contextBlocksJSON),
		"GET /context-blocks/{type}": func(w http.ResponseWriter, r *http.Request) {
			switch r.PathValue("type") {
			case "AUTHENTICATION":
				respondJSON(http.StatusOK, `{"type":"AUTHENTICATION","instructions":"Sign in with SSO.\n`+
					"Use the admin account only for admin pages, and never change its password or MFA settings."+`"}`)(w, r)
			case "CROSS_WORKSPACE_TESTING":
				respondJSON(http.StatusOK, `{"type":"CROSS_WORKSPACE_TESTING","instructions":"","newField":"added later"}`)(w, r)
			default:
				respondJSON(http.StatusBadRequest, `{"error":{"code":"BAD_REQUEST","message":"Invalid request"}}`)(w, r)
			}
		},
		"POST /context-blocks/{type}": func(w http.ResponseWriter, r *http.Request) {
			setType = r.PathValue("type")
			captureBody(&bodies, http.StatusOK, authBlockJSON)(w, r)
		},
	})

	code, stdout, stderr := runCLI(t, "workspace", "context-blocks", "list")
	want := "TYPE                     INSTRUCTIONS\n" +
		"CROSS_WORKSPACE_TESTING  -\n" +
		"AUTHENTICATION           Sign in with SSO. Use the admin account only for admin page…\n"
	if code != 0 || stdout != want {
		t.Errorf("list: exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	code, stdout, _ = runCLI(t, "workspace", "context-blocks", "list", "--json")
	if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("list --json: exit %d, stdout:\n%s", code, stdout)
	}

	code, stdout, stderr = runCLI(t, "workspace", "context-blocks", "get", "authentication")
	want = "Sign in with SSO.\nUse the admin account only for admin pages, and never change its password or MFA settings.\n"
	if code != 0 || stdout != want {
		t.Errorf("get: exit %d, stderr %q, stdout =\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	code, stdout, _ = runCLI(t, "workspace", "context-blocks", "get", "cross-workspace-testing", "--json")
	if want := "{\n  \"type\": \"CROSS_WORKSPACE_TESTING\",\n  \"instructions\": \"\",\n  \"newField\": \"added later\"\n}\n"; code != 0 || stdout != want {
		t.Errorf("get --json: exit %d, stdout:\n%s", code, stdout)
	}
	code, stdout, stderr = runCLI(t, "workspace", "context-blocks", "get", "nope")
	if code != 1 || stdout != "" || stderr != "heist workspace context-blocks get: HTTP 400: BAD_REQUEST: Invalid request\n" {
		t.Errorf("get unknown: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}

	code, stdout, stderr = runCLIInput(t, "Sign in with SSO.\n", "workspace", "context-blocks", "set", "authentication", "--file", "-")
	if code != 0 || stdout != "Sign in with SSO.\n" || setType != "AUTHENTICATION" {
		t.Errorf("set: exit %d, stderr %q, stdout %q, type %q", code, stderr, stdout, setType)
	}
	code, stdout, _ = runCLI(t, "workspace", "context-blocks", "set", "AUTHENTICATION", "--text", "x", "--json")
	if code != 0 || !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("set --json: exit %d, stdout:\n%s", code, stdout)
	}
	if got, want := strings.Join(bodies, "\n"), `{"instructions":"Sign in with SSO.\n"}`+"\n"+`{"instructions":"x"}`; got != want {
		t.Errorf("requests =\n%s\nwant\n%s", got, want)
	}
}

func TestContextBlocksSetForbidden(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /context-blocks/{type}": respondJSON(http.StatusForbidden, `{"error":{"code":"FORBIDDEN","message":"Editor role required"}}`),
	})
	code, stdout, stderr := runCLI(t, "workspace", "context-blocks", "set", "authentication", "--text", "x")
	if code != 1 || stdout != "" || stderr != "heist workspace context-blocks set: HTTP 403: FORBIDDEN: Editor role required\n" {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestWorkspaceUsageErrors(t *testing.T) {
	t.Setenv("HEIST_CLIENT_ID", "")
	for _, tt := range []struct {
		args []string
		msg  string
	}{
		{[]string{"workspace"}, ""},
		{[]string{"workspace", "config"}, ""},
		{[]string{"workspace", "contxt"}, `unknown command "contxt"; did you mean context?`},
		{[]string{"workspace", "config", "set"}, "expected --rate-limit, --allow-reserved-email-domains or --send-agent-header"},
		{[]string{"workspace", "config", "set", "--rate-limit", "0"}, `--rate-limit: expected a positive number or default, got "0"`},
		{[]string{"workspace", "config", "set", "--send-agent-header=maybe"}, "invalid argument"},
		{[]string{"workspace", "context", "set"}, "expected one of --text or --file"},
		{[]string{"workspace", "context", "set", "--text", "a", "--file", "b"}, "expected one of --text or --file"},
		{[]string{"workspace", "context-blocks", "get"}, "expected one block type"},
		{[]string{"workspace", "context-blocks", "set", "--text", "x"}, "expected one block type"},
	} {
		code, stdout, stderr := runCLI(t, tt.args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, tt.msg) || !strings.Contains(stderr, "Usage:\n  heist workspace") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tt.args, code, stdout, stderr)
		}
	}
}

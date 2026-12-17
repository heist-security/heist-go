package main

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	credID  = "6b7c8d9e-0f1a-4b2c-9d4e-5f6a7b8c9d0e"
	cred2ID = "7c8d9e0f-1a2b-4c3d-8e5f-6a7b8c9d0e1f"
	laneID  = "8d9e0f1a-2b3c-4d4e-9f6a-7b8c9d0e1f2a"
)

const credentialJSON = `{"id":"` + credID + `","type":"BASIC","acceptedInvite":false,` +
	`"loginUrl":"https://app.example.com/login","instructions":null,` +
	`"hint":{"username":"tester@example.com","passwordLength":12,"hasMfa":false},` +
	`"applications":[{"id":"` + appID + `","url":"https://app.example.com/","isPrimary":true,` +
	`"roleLevel":10,"entityId":"` + laneID + `"}],"newField":"added later"}`

// runCLIInput runs the CLI with stdin and returns its exit status and output.
func runCLIInput(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

// captureBody returns a handler that records request bodies and responds
// with status and body.
func captureBody(bodies *[]string, status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*bodies = append(*bodies, strings.TrimSpace(string(b)))
		respondJSON(status, body)(w, r)
	}
}

func writeTempFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCredentialsList(t *testing.T) {
	sms := `{"id":"` + cred2ID + `","type":"SMS","acceptedInvite":false,"loginUrl":null,"instructions":null,` +
		`"hint":{"phone":"701234567","phonePrefix":"+46"},"applications":[]}`
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /credentials": respondJSON(http.StatusOK, "["+credentialJSON+","+sms+"]"),
	})
	code, stdout, stderr := runCLI(t, "credentials", "list")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	want := "ID                                    TYPE   LOGIN               APPLICATIONS\n" +
		credID + "  BASIC  tester@example.com  1\n" +
		cred2ID + "  SMS    +46 701234567       0\n"
	if stdout != want {
		t.Errorf("stdout =\n%s\nwant\n%s", stdout, want)
	}

	code, stdout, stderr = runCLI(t, "credentials", "list", "--json")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if !strings.Contains(stdout, `"newField": "added later"`) {
		t.Errorf("--json dropped fields added later:\n%s", stdout)
	}
}

func TestCredentialsGet(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /credentials/{id}": func(w http.ResponseWriter, r *http.Request) {
			if r.PathValue("id") != credID {
				t.Errorf("id = %q", r.PathValue("id"))
			}
			respondJSON(http.StatusOK, credentialJSON)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "credentials", "get", credID)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	want := "ID:               " + credID + "\n" +
		"Type:             BASIC\n" +
		"Username:         tester@example.com\n" +
		"Password length:  12\n" +
		"MFA:              no\n" +
		"Login URL:        https://app.example.com/login\n" +
		"Accepted invite:  no\n" +
		"\n" +
		"APPLICATION                           URL                       PRIMARY  PRIVILEGE  LANE\n" +
		appID + "  https://app.example.com/  yes      10         " + laneID + "\n"
	if stdout != want {
		t.Errorf("stdout =\n%s\nwant\n%s", stdout, want)
	}
}

func TestCredentialsOptions(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /credentials/options": func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			if got := strings.Join(q["applicationIds"], ","); got != appID+","+app2ID {
				t.Errorf("applicationIds = %q", got)
			}
			if got := q.Get("crossWorkspace"); got != "true" {
				t.Errorf("crossWorkspace = %q", got)
			}
			respondJSON(http.StatusOK, `{"email":null,"phoneNumbers":["+46701234567","+46707654321"]}`)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "credentials", "options", "--application", appID, "--application", app2ID, "--cross-workspace")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	want := "Email:  -\n\nPHONE\n+46701234567\n+46707654321\n"
	if stdout != want {
		t.Errorf("stdout =\n%s\nwant\n%s", stdout, want)
	}
}

func TestCredentialsCreate(t *testing.T) {
	password := writeTempFile(t, "file-pass\r\n")
	token := writeTempFile(t, "tok\n")
	for _, tt := range []struct {
		name  string
		stdin string
		args  []string
		want  string
	}{
		{
			name:  "BASIC from stdin, default applications",
			stdin: "p@ss word\n",
			args:  []string{"--type", "basic", "--username", "u", "--password-file", "-", "--login-url", "https://app.example.com/login"},
			want:  `{"basic":{"password":"p@ss word","username":"u"},"loginUrl":"https://app.example.com/login","type":"BASIC"}`,
		},
		{
			name: "BASIC from a file, no applications",
			args: []string{"--type", "BASIC", "--username", "u", "--password-file", password, "--no-applications"},
			want: `{"applicationIds":[],"basic":{"password":"file-pass","username":"u"},"type":"BASIC"}`,
		},
		{
			name:  "CUSTOM with Heist-assigned email and phone",
			stdin: "from-stdin",
			args: []string{"--type", "CUSTOM", "--instructions", "Sign in with @EMAIL and @TOKEN",
				"--secret-file", "TOKEN=" + token, "--secret-file", "PIN=-", "--application", appID},
			want: `{"applicationIds":["` + appID + `"],"custom":{"secrets":[{"name":"TOKEN","value":"tok"},{"name":"PIN","value":"from-stdin"}]},` +
				`"instructions":"Sign in with @EMAIL and @TOKEN","type":"CUSTOM"}`,
		},
		{
			name: "SMS in a tenant lane",
			args: []string{"--type", "SMS", "--phone", "701234567", "--phone-prefix", "+46", "--entity-id", laneID},
			want: `{"entityId":"` + laneID + `","sms":{"phone":"701234567","phonePrefix":"+46"},"type":"SMS"}`,
		},
		{
			name: "OAUTH2_CLIENT_CREDENTIALS with custom header",
			args: []string{"--type", "OAUTH2_CLIENT_CREDENTIALS", "--client-id", "cid", "--client-secret-file", password,
				"--token-url", "https://id.example.com/token", "--client-auth-method", "basic", "--header-file", "X-Tenant=" + token, "--cross-workspace"},
			want: `{"customHeaders":[{"name":"X-Tenant","value":"tok"}],"isCrossWorkspace":true,` +
				`"oauth2":{"clientAuthMethod":"BASIC","clientId":"cid","clientSecret":"file-pass","tokenUrl":"https://id.example.com/token"},"type":"OAUTH2_CLIENT_CREDENTIALS"}`,
		},
		{
			name: "fields the type doesn't take are left to the API",
			args: []string{"--type", "EMAIL", "--email", "a@tester.heisthq.com", "--password-file", password},
			want: `{"email":{"email":"a@tester.heisthq.com","password":"file-pass"},"type":"EMAIL"}`,
		},
		{
			name: "GOOGLE",
			args: []string{"--type", "GOOGLE"},
			want: `{"type":"GOOGLE"}`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var bodies []string
			reportsServer(t, map[string]http.HandlerFunc{
				"POST /credentials": captureBody(&bodies, http.StatusCreated, credentialJSON),
			})
			code, stdout, stderr := runCLIInput(t, tt.stdin, append([]string{"credentials", "create"}, tt.args...)...)
			if code != 0 {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			if len(bodies) != 1 || bodies[0] != tt.want {
				t.Errorf("request bodies = %q, want %s", bodies, tt.want)
			}
			if !strings.HasPrefix(stdout, "ID:               "+credID+"\n") || strings.Contains(stdout, "test started") {
				t.Errorf("stdout =\n%s", stdout)
			}
		})
	}
}

func TestCredentialsCreateTestStarted(t *testing.T) {
	created := strings.TrimSuffix(credentialJSON, "}") + `,"test":{"applicationId":"` + appID + `","runId":"run-1"}}`
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /credentials": respondJSON(http.StatusCreated, created),
	})
	code, stdout, stderr := runCLI(t, "credentials", "create", "--type", "GOOGLE")
	want := "\nSign-in test started. Check it with: heist credentials test-status " + credID +
		" --application " + appID + " --run run-1\n"
	if code != 0 || !strings.HasPrefix(stdout, "ID:               "+credID+"\n") || !strings.HasSuffix(stdout, want) {
		t.Errorf("exit %d, stderr %q, stdout =\n%s\nwant suffix\n%s", code, stderr, stdout, want)
	}
}

func TestCredentialsCreateUsageErrors(t *testing.T) {
	password := writeTempFile(t, "pass\n")
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{}, "--type is required"},
		{[]string{"--type", "GOOGLE", "--username", "u"}, "--username doesn't apply to GOOGLE credentials"},
		{[]string{"--type", "GOOGLE", "--no-applications", "--application", appID}, "--no-applications and --application can't be used together"},
		{[]string{"--type", "BANK_ID", "--username", "u", "--password-file", "-", "--otp-file", "-"}, "--otp-file: only one secret can be read from stdin"},
		{[]string{"--type", "CUSTOM", "--secret-file", "TOKEN"}, `invalid argument "TOKEN" for "--secret-file" flag: expected NAME=FILE`},
		{[]string{"--type", "OAUTH2_CLIENT_CREDENTIALS", "--client-id", "c", "--client-secret-file", password, "--token-url", "u", "--client-auth-method", "header"}, "--client-auth-method: want BODY or BASIC"},
	} {
		t.Run(tt.want, func(t *testing.T) {
			reportsServer(t, nil)
			code, stdout, stderr := runCLIInput(t, "secret\n", append([]string{"credentials", "create"}, tt.args...)...)
			if code != 2 || stdout != "" {
				t.Errorf("exit %d, stdout %q", code, stdout)
			}
			if !strings.HasPrefix(stderr, "heist credentials create: "+tt.want) {
				t.Errorf("stderr = %q", stderr)
			}
		})
	}
}

func TestCredentialsCreateEmptySecret(t *testing.T) {
	reportsServer(t, nil)
	code, _, stderr := runCLIInput(t, "\n", "credentials", "create", "--type", "BASIC", "--username", "u", "--password-file", "-")
	if code != 1 || stderr != "heist credentials create: --password-file: secret is empty\n" {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}

func TestCredentialsUpdateCustom(t *testing.T) {
	token := writeTempFile(t, "tok\n")
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{
			name: "keep secrets",
			args: []string{"--instructions", "Use @EMAIL"},
			want: `{"email":null,"instructions":"Use @EMAIL","phone":null}`,
		},
		{
			name: "replace secrets",
			args: []string{"--instructions", "Use @TOKEN", "--secret-file", "TOKEN=" + token, "--keep-secret", "PIN,OTHER"},
			want: `{"email":null,"instructions":"Use @TOKEN","phone":null,"secrets":[{"name":"TOKEN","value":"tok"},{"name":"PIN","value":null},{"name":"OTHER","value":null}]}`,
		},
		{
			name: "convert",
			args: []string{"--instructions", "Use @EMAIL", "--email", "a@tester.heisthq.com", "--phone", "+46701234567"},
			want: `{"email":"a@tester.heisthq.com","instructions":"Use @EMAIL","phone":"+46701234567"}`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var bodies []string
			reportsServer(t, map[string]http.HandlerFunc{
				"POST /credentials/{id}/custom": captureBody(&bodies, http.StatusOK, credentialJSON),
			})
			code, _, stderr := runCLI(t, append([]string{"credentials", "update-custom", credID}, tt.args...)...)
			if code != 0 {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			if len(bodies) != 1 || bodies[0] != tt.want {
				t.Errorf("request bodies = %q, want %s", bodies, tt.want)
			}
		})
	}

	reportsServer(t, nil)
	code, _, stderr := runCLI(t, "credentials", "update-custom", credID, "--keep-secret", "PIN")
	if code != 2 || !strings.HasPrefix(stderr, "heist credentials update-custom: --instructions is required\n") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}

func TestCredentialsSetPassword(t *testing.T) {
	var bodies []string
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /credentials/{id}/password": captureBody(&bodies, http.StatusOK, credentialJSON),
	})
	code, _, stderr := runCLIInput(t, "new-pass\n", "credentials", "set-password", credID, "--password-file", "-")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if want := `{"password":"new-pass"}`; len(bodies) != 1 || bodies[0] != want {
		t.Errorf("request bodies = %q, want %s", bodies, want)
	}
}

func TestCredentialsDelete(t *testing.T) {
	deleted := false
	reportsServer(t, map[string]http.HandlerFunc{
		"DELETE /credentials/{id}": func(w http.ResponseWriter, r *http.Request) {
			deleted = r.PathValue("id") == credID
			respondJSON(http.StatusOK, `{"ok":true}`)(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "credentials", "delete", credID)
	if code != 0 || stdout != "" || !deleted {
		t.Errorf("exit %d, stdout %q, stderr %q, deleted %t", code, stdout, stderr, deleted)
	}
}

func TestCredentialsLinkAndUnlink(t *testing.T) {
	var bodies []string
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /credentials/{id}/link":   captureBody(&bodies, http.StatusOK, credentialJSON),
		"POST /credentials/{id}/unlink": captureBody(&bodies, http.StatusOK, credentialJSON),
	})
	for _, args := range [][]string{
		{"link", credID, "--application", appID},
		{"link", credID, "--application", appID, "--cross-workspace"},
		{"link", credID, "--application", appID, "--entity-id", laneID},
		{"unlink", credID, "--application", appID},
	} {
		if code, _, stderr := runCLI(t, append([]string{"credentials"}, args...)...); code != 0 {
			t.Fatalf("%v: exit %d, stderr %q", args, code, stderr)
		}
	}
	want := []string{
		`{"applicationId":"` + appID + `"}`,
		`{"applicationId":"` + appID + `","isCrossWorkspace":true}`,
		`{"applicationId":"` + appID + `","entityId":"` + laneID + `"}`,
		`{"applicationId":"` + appID + `"}`,
	}
	if strings.Join(bodies, "\n") != strings.Join(want, "\n") {
		t.Errorf("request bodies =\n%s\nwant\n%s", strings.Join(bodies, "\n"), strings.Join(want, "\n"))
	}

	code, _, stderr := runCLI(t, "credentials", "link", credID)
	if code != 2 || !strings.HasPrefix(stderr, "heist credentials link: --application is required\n") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}

func TestCredentialsReorder(t *testing.T) {
	second := `{"id":"` + cred2ID + `","type":"API_KEY","acceptedInvite":false,"loginUrl":null,"instructions":null,` +
		`"hint":{"maskedKey":"k-1***","headerName":"X-Api-Key"},"applications":[` +
		`{"id":"` + app2ID + `","url":"https://other.example.com/","isPrimary":true,"roleLevel":0,"entityId":null},` +
		`{"id":"` + appID + `","url":"https://app.example.com/","isPrimary":false,"roleLevel":20,"entityId":"` + laneID + `"}]}`
	var bodies []string
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /applications/{id}/credential-order": func(w http.ResponseWriter, r *http.Request) {
			if r.PathValue("id") != appID {
				t.Errorf("id = %q", r.PathValue("id"))
			}
			captureBody(&bodies, http.StatusOK, "["+second+","+credentialJSON+"]")(w, r)
		},
	})
	code, stdout, stderr := runCLI(t, "credentials", "reorder", "--application", appID, cred2ID, credID)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if want := `{"orderedCredentialIds":["` + cred2ID + `","` + credID + `"]}`; len(bodies) != 1 || bodies[0] != want {
		t.Errorf("request bodies = %q, want %s", bodies, want)
	}
	want := "ID                                    TYPE     LOGIN               PRIMARY  PRIVILEGE  LANE\n" +
		cred2ID + "  API_KEY  X-Api-Key           no       20         " + laneID + "\n" +
		credID + "  BASIC    tester@example.com  yes      10         " + laneID + "\n"
	if stdout != want {
		t.Errorf("stdout =\n%s\nwant\n%s", stdout, want)
	}

	code, _, stderr = runCLI(t, "credentials", "reorder", "--application", appID)
	if code != 2 || !strings.HasPrefix(stderr, "heist credentials reorder: expected one or more credential IDs\n") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}

func credentialTestJSON(status, success, failure string) string {
	return `{"workflowId":"wf","runId":"run-1","status":"` + status + `","startedAt":"2026-11-01T00:00:00Z",` +
		`"closedAt":null,"failure":` + failure + `,"success":` + success + `}`
}

func TestCredentialsTest(t *testing.T) {
	var bodies []string
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /credentials/{id}/test": captureBody(&bodies, http.StatusAccepted, `{"workflowId":"wf","runId":"run-1"}`),
	})
	code, stdout, stderr := runCLI(t, "credentials", "test", credID, "--application", appID)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if want := `{"applicationId":"` + appID + `"}`; len(bodies) != 1 || bodies[0] != want {
		t.Errorf("request bodies = %q, want %s", bodies, want)
	}
	if want := "Test started. Check it with: heist credentials test-status " + credID + " --application " + appID + " --run run-1\n"; stdout != want {
		t.Errorf("stdout = %q, want %q", stdout, want)
	}
}

func TestCredentialsTestWait(t *testing.T) {
	old := credentialPollInterval
	credentialPollInterval = time.Millisecond
	t.Cleanup(func() { credentialPollInterval = old })

	for _, tt := range []struct {
		status, success string
		code            int
		stderr          string
	}{
		{"COMPLETED", "true", 0, ""},
		{"FAILED", "false", exitCredentialFailed, "heist credentials test: test FAILED\n"},
		{"TIMED_OUT", "null", exitCredentialFailed, "heist credentials test: test TIMED_OUT\n"},
		{"PAUSED", "null", exitCredentialFailed, "heist credentials test: test PAUSED\n"},
	} {
		polls := 0
		reportsServer(t, map[string]http.HandlerFunc{
			"POST /credentials/{id}/test": respondJSON(http.StatusAccepted, `{"workflowId":"wf","runId":"run-1"}`),
			"GET /credentials/{id}/test": func(w http.ResponseWriter, r *http.Request) {
				if q := r.URL.Query(); q.Get("applicationId") != appID || q.Get("runId") != "run-1" {
					t.Errorf("query = %s", r.URL.RawQuery)
				}
				polls++
				if polls < 3 {
					respondJSON(http.StatusOK, credentialTestJSON("RUNNING", "null", "null"))(w, r)
					return
				}
				respondJSON(http.StatusOK, credentialTestJSON(tt.status, tt.success, "null"))(w, r)
			},
		})
		code, stdout, stderr := runCLI(t, "credentials", "test", credID, "--application", appID, "--wait")
		if code != tt.code || stderr != tt.stderr {
			t.Errorf("exit %d, stderr %q; want %d, %q", code, stderr, tt.code, tt.stderr)
		}
		if polls != 3 {
			t.Errorf("polled %d times, want 3", polls)
		}
		if !strings.Contains(stdout, "Status:") || !strings.Contains(stdout, " "+tt.status+"\n") {
			t.Errorf("stdout =\n%s", stdout)
		}
	}
}

func TestCredentialsTestStatus(t *testing.T) {
	reportsServer(t, map[string]http.HandlerFunc{
		"GET /credentials/{id}/test": respondJSON(http.StatusOK, credentialTestJSON("FAILED", "false", `"Could not sign in"`)),
	})
	code, stdout, stderr := runCLI(t, "credentials", "test-status", credID, "--application", appID, "--run", "run-1")
	if code != exitCredentialFailed {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	want := "Run:        run-1\n" +
		"Status:     FAILED\n" +
		"Signed in:  no\n" +
		"Started:    2026-11-01T00:00:00Z\n"
	if stdout != want {
		t.Errorf("stdout =\n%s\nwant\n%s", stdout, want)
	}

	reportsServer(t, map[string]http.HandlerFunc{
		"GET /credentials/{id}/test": respondJSON(http.StatusOK, credentialTestJSON("RUNNING", "null", "null")),
	})
	if code, _, stderr := runCLI(t, "credentials", "test-status", credID, "--application", appID, "--run", "run-1"); code != 0 {
		t.Errorf("RUNNING: exit %d, stderr %q", code, stderr)
	}
}

func TestCredentialsSignup(t *testing.T) {
	var bodies []string
	reportsServer(t, map[string]http.HandlerFunc{
		"POST /applications/{id}/signup": captureBody(&bodies, http.StatusAccepted, `{"workflowId":"wf","runId":"run-2"}`),
	})
	code, stdout, stderr := runCLI(t, "credentials", "signup", "--application", appID, "--lane", "second_tenant", "--instructions", "Use the invite page")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if want := `{"instructions":"Use the invite page","lane":"SECOND_TENANT"}`; len(bodies) != 1 || bodies[0] != want {
		t.Errorf("request bodies = %q, want %s", bodies, want)
	}
	if want := "Signup started. Check it with: heist credentials signup-status --application " + appID + " --run run-2\n"; stdout != want {
		t.Errorf("stdout = %q, want %q", stdout, want)
	}
}

func TestCredentialsSignupStatus(t *testing.T) {
	registered := `{"lane":"PRIMARY","ok":true,"credentialId":"` + credID + `","email":"a@tester.heisthq.com"}`
	failed := `{"lane":"SECOND_TENANT","ok":false,"credentialId":null,"email":null}`
	for _, tt := range []struct {
		status, result string
		code           int
	}{
		{"RUNNING", "null", 0},
		{"COMPLETED", `{"ok":true,"accounts":[` + registered + `]}`, 0},
		{"COMPLETED", `{"ok":false,"accounts":[` + registered + `,` + failed + `]}`, exitCredentialFailed},
		// A failed account fails the signup even if the result is ok.
		{"COMPLETED", `{"ok":true,"accounts":[` + registered + `,` + failed + `]}`, exitCredentialFailed},
		{"FAILED", "null", exitCredentialFailed},
	} {
		reportsServer(t, map[string]http.HandlerFunc{
			"GET /applications/{id}/signup": func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("runId") != "run-2" {
					t.Errorf("query = %s", r.URL.RawQuery)
				}
				respondJSON(http.StatusOK, `{"workflowId":"wf","runId":"run-2","status":"`+tt.status+`",`+
					`"startedAt":"2026-11-01T00:00:00Z","closedAt":null,"failure":null,"result":`+tt.result+`}`)(w, r)
			},
		})
		code, stdout, stderr := runCLI(t, "credentials", "signup-status", "--application", appID, "--run", "run-2")
		if code != tt.code {
			t.Errorf("%s: exit %d, want %d, stderr %q", tt.status, code, tt.code, stderr)
		}
		if !strings.Contains(stdout, "Status:   "+tt.status+"\n") {
			t.Errorf("stdout =\n%s", stdout)
		}
		if tt.code == exitCredentialFailed && tt.status == "COMPLETED" {
			want := "LANE           REGISTERED  CREDENTIAL                            EMAIL\n" +
				"PRIMARY        yes         " + credID + "  a@tester.heisthq.com\n" +
				"SECOND_TENANT  no          -                                     -\n"
			if !strings.HasSuffix(stdout, want) {
				t.Errorf("stdout =\n%s\nwant suffix\n%s", stdout, want)
			}
		}
	}
}

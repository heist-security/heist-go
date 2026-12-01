package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/heist-security/heist-go/heist"
	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/spf13/cobra"
)

// exitCredentialFailed is the exit status of `heist credentials test`,
// `test-status` and `signup-status` when the test or signup failed. 1 and 2
// are errors and usage errors.
const exitCredentialFailed = 3

// failedRunStatuses are the credential test and signup statuses that mean the
// run ended without completing.
var failedRunStatuses = []string{"FAILED", "CANCELLED", "TERMINATED", "TIMED_OUT"}

// credentialPollInterval is how often `heist credentials test --wait` checks
// the test's status.
var credentialPollInterval = 5 * time.Second

const secretFileUsage = `Secrets are read from files, never from flag values. A secret file flag
takes a file path, or - for stdin; only one secret can come from stdin. A
single trailing newline is removed.`

func newCredentialsCmd() *cobra.Command {
	cmd := groupCmd(&cobra.Command{
		Use:   "credentials",
		Short: "Manage the credentials Heist tests with",
		Long: `Manage the credentials Heist signs in to applications with. Secret values
are never shown; reveal them in the Heist dashboard.

` + envUsage,
	})
	cmd.AddCommand(
		newCredentialsListCmd(),
		newCredentialsGetCmd(),
		newCredentialsOptionsCmd(),
		newCredentialsCreateCmd(),
		newCredentialsUpdateCustomCmd(),
		newCredentialsSetPasswordCmd(),
		newCredentialsDeleteCmd(),
		newCredentialsLinkCmd(),
		newCredentialsUnlinkCmd(),
		newCredentialsReorderCmd(),
		newCredentialsTestCmd(),
		newCredentialsTestStatusCmd(),
		newCredentialsSignupCmd(),
		newCredentialsSignupStatusCmd(),
	)
	return cmd
}

// writeRows writes a table with a header row.
func writeRows(w io.Writer, headers []string, rows [][]string) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, strings.Join(headers, "\t"))
	for _, row := range rows {
		fmt.Fprintln(tw, strings.Join(row, "\t"))
	}
	return tw.Flush()
}

func orDash(s *string) string {
	if s == nil || *s == "" {
		return "-"
	}
	return oneLine(*s)
}

// credentialLogin returns the identifier a credential signs in with, from
// its hint.
func credentialLogin(c heist.Credential) string {
	h := c.Hint
	for _, s := range []*string{h.Username, h.Email, hintPhone(c), h.ClientId, h.CookieName, h.HeaderName} {
		if s != nil && *s != "" {
			return *s
		}
	}
	return "-"
}

// hintPhone returns a credential's phone number with its prefix, if any.
func hintPhone(c heist.Credential) *string {
	h := c.Hint
	if h.Phone == nil || h.PhonePrefix == nil || *h.PhonePrefix == "" {
		return h.Phone
	}
	phone := *h.PhonePrefix + " " + *h.Phone
	return &phone
}

func writeCredentialsTable(w io.Writer, s styles, creds []heist.Credential) error {
	rows := make([][]string, len(creds))
	for i, c := range creds {
		rows[i] = []string{c.Id, string(c.Type), credentialLogin(c), strconv.Itoa(len(c.Applications))}
	}
	return writeTable(w, s, []string{"ID", "TYPE", "LOGIN", "APPLICATIONS"}, rows)
}

// writeCredentialDetail writes a credential's metadata and its application
// links.
func writeCredentialDetail(w io.Writer, s styles, c *heist.Credential) error {
	fields := fieldWriter{s: s}
	field := func(label string, value *string) {
		if value != nil {
			fields.add(label, oneLine(*value))
		}
	}
	number := func(label string, value *float32) {
		if value != nil {
			fields.add(label, fmt.Sprintf("%g", *value))
		}
	}
	h := c.Hint
	typ := string(c.Type)
	field("ID", &c.Id)
	field("Type", &typ)
	field("Username", h.Username)
	field("Email", h.Email)
	field("Phone", hintPhone(*c))
	number("Password length", h.PasswordLength)
	number("OTP length", h.OtpLength)
	if h.HasMfa != nil {
		fields.add("MFA", yesNo(*h.HasMfa))
	}
	field("Key", h.MaskedKey)
	field("Header", h.HeaderName)
	field("Client ID", h.ClientId)
	field("Token URL", h.TokenUrl)
	field("Scope", h.Scope)
	field("Cookie", h.CookieName)
	if h.SecretNames != nil && len(*h.SecretNames) > 0 {
		names := strings.Join(*h.SecretNames, ", ")
		field("Secrets", &names)
	}
	field("Login URL", c.LoginUrl)
	field("Instructions", c.Instructions)
	fields.add("Accepted invite", yesNo(c.AcceptedInvite))
	if err := fields.write(w); err != nil {
		return err
	}
	if len(c.Applications) == 0 {
		return nil
	}
	rows := make([][]string, len(c.Applications))
	for i, a := range c.Applications {
		rows[i] = []string{a.Id, a.Url, yesNo(a.IsPrimary), roleLevel(a.RoleLevel), orDash(a.EntityId)}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	return writeTable(w, s, []string{"APPLICATION", "URL", "PRIMARY", "PRIVILEGE", "LANE"}, rows)
}

func roleLevel(level *float32) string {
	if level == nil {
		return "-"
	}
	return strconv.FormatFloat(float64(*level), 'g', -1, 32)
}

func newCredentialsListCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List credentials",
		Long:  "List the workspace's credentials and how many applications each is linked to.\n\n" + envUsage,
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := listCredentials(cmd.Context(), client)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeCredentialsTable(w, s, *res.JSON200)
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// listCredentials returns the workspace's credentials. The response has a 200
// body.
func listCredentials(ctx context.Context, client *heist.ClientWithResponses) (*heist.ListCredentialsResponse, error) {
	res, err := client.ListCredentialsWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func newCredentialsGetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Show a credential and its application links",
		Long: `Show a credential's metadata and, for each linked application, whether it is the
primary credential, its privilege level and its tenant lane.

` + envUsage,
		Args: oneArg("credential ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			body, cred, err := getCredential(cmd.Context(), client, id)
			if err != nil {
				return err
			}
			return writeCredential(cmd, asJSON, body, cred)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// writeCredential prints the API's JSON response body if asJSON is set, and
// the credential's details otherwise.
func writeCredential(cmd *cobra.Command, asJSON bool, body json.RawMessage, cred *heist.Credential) error {
	if asJSON {
		return writeJSON(cmd.OutOrStdout(), body)
	}
	return printStyled(cmd, func(w io.Writer, s styles) error {
		return writeCredentialDetail(w, s, cred)
	})
}

func getCredential(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID) (json.RawMessage, *heist.Credential, error) {
	res, err := client.GetCredentialWithResponse(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if res.JSON200 == nil {
		return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res.Body, res.JSON200, nil
}

func newCredentialsOptionsCmd() *cobra.Command {
	var applications uuidsFlag
	var crossWorkspace, asJSON bool
	cmd := &cobra.Command{
		Use:   "options",
		Short: "Show the Heist email and SMS numbers available for new credentials",
		Long: `Show a generated Heist email address and the Heist SMS numbers available for
new credentials. The email is reserved only when a credential is saved with
it, and is - when every generated mailbox name is in use.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var params heist.CredentialCreationOptionsParams
			if len(applications) > 0 {
				ids := []openapi_types.UUID(applications)
				params.ApplicationIds = &ids
			}
			if crossWorkspace {
				var v heist.CredentialCreationOptionsParamsCrossWorkspace
				if err := v.FromCredentialCreationOptionsParamsCrossWorkspace0(true); err != nil {
					return err
				}
				params.CrossWorkspace = &v
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := getCredentialOptions(cmd.Context(), client, params)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeCredentialOptions(w, s, res)
			})
		},
	}
	cmd.Flags().Var(&applications, "application", "for this application, comma-separated or repeated\n(default all in-scope root applications)")
	cmd.Flags().BoolVar(&crossWorkspace, "cross-workspace", false, "get an email for a second tenant")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// getCredentialOptions returns the available Heist email and SMS numbers.
// The response has a 200 body.
func getCredentialOptions(ctx context.Context, client *heist.ClientWithResponses, params heist.CredentialCreationOptionsParams) (*heist.CredentialCreationOptionsResponse, error) {
	res, err := client.CredentialCreationOptionsWithResponse(ctx, &params)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

// writeCredentialOptions writes the available email and SMS numbers. res
// must have a 200 body.
func writeCredentialOptions(w io.Writer, s styles, res *heist.CredentialCreationOptionsResponse) error {
	fields := fieldWriter{s: s}
	fields.add("Email", orDash(res.JSON200.Email))
	if err := fields.write(w); err != nil {
		return err
	}
	if len(res.JSON200.PhoneNumbers) == 0 {
		return nil
	}
	rows := make([][]string, len(res.JSON200.PhoneNumbers))
	for i, p := range res.JSON200.PhoneNumbers {
		rows[i] = []string{p}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	return writeTable(w, s, []string{"PHONE"}, rows)
}

// secretFiles reads secrets from files or stdin. Stdin can be read only once.
type secretFiles struct {
	stdin     io.Reader
	readStdin bool
}

// read returns the secret in path, or stdin for -, without a single trailing
// newline. flag names the flag the path came from, for errors.
func (s *secretFiles) read(flag, path string) (string, error) {
	var b []byte
	var err error
	if path == "-" {
		if s.readStdin {
			return "", usageErrorf("%s: only one secret can be read from stdin", flag)
		}
		s.readStdin = true
		b, err = io.ReadAll(s.stdin)
	} else {
		b, err = os.ReadFile(path)
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w", flag, err)
	}
	v := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	if v == "" {
		return "", fmt.Errorf("%s: secret is empty", flag)
	}
	return v, nil
}

// namedFile is a NAME=FILE flag value.
type namedFile struct{ name, path string }

// namedFilesFlag collects repeated NAME=FILE values.
type namedFilesFlag []namedFile

func (f *namedFilesFlag) String() string {
	s := make([]string, len(*f))
	for i, n := range *f {
		s[i] = n.name + "=" + n.path
	}
	return strings.Join(s, ",")
}

func (f *namedFilesFlag) Type() string { return "name=file" }

func (f *namedFilesFlag) Set(value string) error {
	name, path, ok := strings.Cut(value, "=")
	if !ok || name == "" || path == "" {
		return fmt.Errorf("expected NAME=FILE, got %q", value)
	}
	*f = append(*f, namedFile{name, path})
	return nil
}

// readAll reads each file's secret and returns {"name": …, "value": …}
// objects.
func (f namedFilesFlag) readAll(flag string, secrets *secretFiles) ([]map[string]any, error) {
	out := make([]map[string]any, len(f))
	for i, n := range f {
		v, err := secrets.read(flag+" "+n.name, n.path)
		if err != nil {
			return nil, err
		}
		out[i] = map[string]any{"name": n.name, "value": v}
	}
	return out, nil
}

// credentialTypeFlags lists, for each credential type, the type-specific
// create flags it requires and accepts. Other type-specific flags are
// rejected.
var credentialTypeFlags = map[string]struct{ required, optional []string }{
	"BASIC":                     {required: []string{"username", "password-file"}},
	"HTTP_BASIC":                {required: []string{"username", "password-file"}},
	"EMAIL":                     {required: []string{"email"}},
	"SMS":                       {required: []string{"phone"}, optional: []string{"phone-prefix"}},
	"BANK_ID":                   {required: []string{"username", "password-file", "otp-file"}},
	"MICROSOFT":                 {required: []string{"email"}},
	"GOOGLE":                    {},
	"API_KEY":                   {required: []string{"api-key-file", "header-name"}, optional: []string{"header-prefix"}},
	"OAUTH2_CLIENT_CREDENTIALS": {required: []string{"client-id", "client-secret-file", "token-url"}, optional: []string{"client-auth-method", "scope", "header-name", "header-prefix"}},
	"CUSTOM":                    {optional: []string{"email", "phone", "secret-file"}},
	"STATIC_COOKIE":             {required: []string{"cookie-name", "cookie-value-file"}},
	"ANON":                      {optional: []string{"username"}},
}

// credentialTypeNames are the credential types in the order the API lists
// them.
var credentialTypeNames = []string{
	"BASIC", "HTTP_BASIC", "EMAIL", "SMS", "BANK_ID", "MICROSOFT", "GOOGLE",
	"API_KEY", "OAUTH2_CLIENT_CREDENTIALS", "CUSTOM", "STATIC_COOKIE", "ANON",
}

// createInput holds the flags of `heist credentials create`.
type createInput struct {
	typ, entityID, loginURL, instructions                string
	applications                                         uuidsFlag
	noApplications, crossWorkspace, json                 bool
	headers, secrets                                     namedFilesFlag
	username, email, phone, phonePrefix                  string
	passwordFile, otpFile, apiKeyFile, clientSecretFile  string
	headerName, headerPrefix, clientID, tokenURL         string
	clientAuthMethod, scope, cookieName, cookieValueFile string
}

func (in *createInput) addFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&in.typ, "type", "", "credential `type` (required)")
	f.Var(&in.applications, "application", "link to this application, comma-separated or repeated\n(default all in-scope root applications)")
	f.BoolVar(&in.noApplications, "no-applications", false, "create the credential without linking it to any application")
	f.BoolVar(&in.crossWorkspace, "cross-workspace", false, "put the credential in a new tenant lane")
	f.StringVar(&in.entityID, "entity-id", "", "join the tenant lane with this `id`")
	f.StringVar(&in.loginURL, "login-url", "", "sign-in page `url`")
	f.StringVar(&in.instructions, "instructions", "", "sign-in `instructions`")
	f.Var(&in.headers, "header-file", "send a custom header whose value is in `name=file`, repeated")
	f.StringVar(&in.username, "username", "", "`username` (BASIC, HTTP_BASIC, BANK_ID, ANON)")
	f.StringVar(&in.passwordFile, "password-file", "", "read the password from `file` (BASIC, HTTP_BASIC, BANK_ID)")
	f.StringVar(&in.otpFile, "otp-file", "", "read the OTP secret from `file` (BANK_ID)")
	f.StringVar(&in.email, "email", "", "`email` address (EMAIL, MICROSOFT, CUSTOM)")
	f.StringVar(&in.phone, "phone", "", "`phone` number (SMS, CUSTOM)")
	f.StringVar(&in.phonePrefix, "phone-prefix", "", "phone number `prefix` (SMS)")
	f.StringVar(&in.apiKeyFile, "api-key-file", "", "read the API key from `file` (API_KEY)")
	f.StringVar(&in.headerName, "header-name", "", "header `name` to send the key or token in (API_KEY,\nOAUTH2_CLIENT_CREDENTIALS)")
	f.StringVar(&in.headerPrefix, "header-prefix", "", "header value `prefix` (API_KEY, OAUTH2_CLIENT_CREDENTIALS)")
	f.StringVar(&in.clientID, "client-id", "", "OAuth client `id` (OAUTH2_CLIENT_CREDENTIALS)")
	f.StringVar(&in.clientSecretFile, "client-secret-file", "", "read the OAuth client secret from `file`\n(OAUTH2_CLIENT_CREDENTIALS)")
	f.StringVar(&in.tokenURL, "token-url", "", "OAuth token `url` (OAUTH2_CLIENT_CREDENTIALS)")
	f.StringVar(&in.clientAuthMethod, "client-auth-method", "", "send the client credentials in the request BODY or with\nBASIC authentication (OAUTH2_CLIENT_CREDENTIALS)")
	f.StringVar(&in.scope, "scope", "", "OAuth `scope` (OAUTH2_CLIENT_CREDENTIALS)")
	f.Var(&in.secrets, "secret-file", "add a secret whose value is in `name=file`, repeated (CUSTOM)")
	f.StringVar(&in.cookieName, "cookie-name", "", "cookie `name` (STATIC_COOKIE)")
	f.StringVar(&in.cookieValueFile, "cookie-value-file", "", "read the cookie value from `file` (STATIC_COOKIE)")
	f.BoolVar(&in.json, "json", false, "print the API's JSON response")
}

// body checks the flags and returns the request body, reading secrets from
// their files. It builds the JSON itself because the generated request type
// declares each type's payload as an anonymous struct, which would have to be
// restated here with its JSON tags.
func (in *createInput) body(cmd *cobra.Command, secrets *secretFiles) ([]byte, error) {
	typ := strings.ToUpper(in.typ)
	spec, ok := credentialTypeFlags[typ]
	if !ok {
		if in.typ == "" {
			return nil, usageErrorf("--type is required")
		}
		return nil, usageErrorf("--type: unknown type %q; want one of %s", in.typ, strings.Join(credentialTypeNames, ", "))
	}
	set := cmd.Flags().Changed
	for _, other := range credentialTypeNames {
		s := credentialTypeFlags[other]
		for _, name := range slices.Concat(s.required, s.optional) {
			if set(name) && !slices.Contains(spec.required, name) && !slices.Contains(spec.optional, name) {
				return nil, usageErrorf("--%s doesn't apply to %s credentials", name, typ)
			}
		}
	}
	for _, name := range spec.required {
		if !set(name) {
			return nil, usageErrorf("%s credentials require --%s", typ, name)
		}
	}
	if in.noApplications && len(in.applications) > 0 {
		return nil, usageErrorf("--no-applications and --application can't be used together")
	}
	if in.crossWorkspace && in.entityID != "" {
		return nil, usageErrorf("--cross-workspace and --entity-id can't be used together")
	}
	if set("client-auth-method") {
		in.clientAuthMethod = strings.ToUpper(in.clientAuthMethod)
		if in.clientAuthMethod != "BODY" && in.clientAuthMethod != "BASIC" {
			return nil, usageErrorf("--client-auth-method: want BODY or BASIC")
		}
	}

	body := map[string]any{"type": typ}
	switch {
	case in.noApplications:
		body["applicationIds"] = []string{}
	case len(in.applications) > 0:
		body["applicationIds"] = []openapi_types.UUID(in.applications)
	}
	if in.crossWorkspace {
		body["isCrossWorkspace"] = true
	}
	if in.entityID != "" {
		id, err := parseUUID(in.entityID)
		if err != nil {
			return nil, usageErrorf("--entity-id: %w", err)
		}
		body["entityId"] = id
	}
	if set("login-url") {
		body["loginUrl"] = in.loginURL
	}
	if set("instructions") {
		body["instructions"] = in.instructions
	}
	if len(in.headers) > 0 {
		headers, err := in.headers.readAll("--header-file", secrets)
		if err != nil {
			return nil, err
		}
		body["customHeaders"] = headers
	}

	// payload holds the type-specific fields. Optional flags are included
	// only when set, so that unset fields are omitted rather than sent empty.
	payload := map[string]any{}
	optional := func(key, flag, value string) {
		if set(flag) {
			payload[key] = value
		}
	}
	secret := func(key, flag, path string) error {
		v, err := secrets.read("--"+flag, path)
		payload[key] = v
		return err
	}
	var err error
	switch typ {
	case "BASIC", "HTTP_BASIC":
		payload["username"] = in.username
		err = secret("password", "password-file", in.passwordFile)
		body["basic"] = payload
	case "EMAIL":
		payload["email"] = in.email
		body["email"] = payload
	case "MICROSOFT":
		payload["email"] = in.email
		body["microsoft"] = payload
	case "SMS":
		payload["phone"] = in.phone
		optional("phonePrefix", "phone-prefix", in.phonePrefix)
		body["sms"] = payload
	case "BANK_ID":
		payload["username"] = in.username
		err = errors.Join(
			secret("password", "password-file", in.passwordFile),
			secret("otp", "otp-file", in.otpFile))
		body["bankId"] = payload
	case "API_KEY":
		payload["headerName"] = in.headerName
		optional("headerPrefix", "header-prefix", in.headerPrefix)
		err = secret("apiKey", "api-key-file", in.apiKeyFile)
		body["apiKey"] = payload
	case "OAUTH2_CLIENT_CREDENTIALS":
		payload["clientId"] = in.clientID
		payload["tokenUrl"] = in.tokenURL
		optional("clientAuthMethod", "client-auth-method", in.clientAuthMethod)
		optional("scope", "scope", in.scope)
		optional("headerName", "header-name", in.headerName)
		optional("headerPrefix", "header-prefix", in.headerPrefix)
		err = secret("clientSecret", "client-secret-file", in.clientSecretFile)
		body["oauth2"] = payload
	case "CUSTOM":
		optional("email", "email", in.email)
		optional("phone", "phone", in.phone)
		if len(in.secrets) > 0 {
			payload["secrets"], err = in.secrets.readAll("--secret-file", secrets)
		}
		body["custom"] = payload
	case "STATIC_COOKIE":
		payload["name"] = in.cookieName
		err = secret("value", "cookie-value-file", in.cookieValueFile)
		body["staticCookie"] = payload
	case "ANON":
		optional("username", "username", in.username)
		body["anon"] = payload
	}
	if err != nil {
		return nil, err
	}
	return json.Marshal(body)
}

func newCredentialsCreateCmd() *cobra.Command {
	var in createInput
	cmd := &cobra.Command{
		Use:   "create --type <type> [flags]",
		Short: "Create a credential",
		Long: `Create a credential and show it.

The type is one of ` + strings.Join(credentialTypeNames, ", ") + `.
Each type takes its own flags, listed below:

  BASIC, HTTP_BASIC          --username, --password-file
  EMAIL                      --email, a Heist address on tester.heisthq.com
                             for email OTP or magic-link sign-in
  SMS                        --phone, an available Heist number, and
                             optionally --phone-prefix
  BANK_ID                    --username, --password-file, --otp-file
  MICROSOFT                  --email, a generated Heist address
  GOOGLE                     none
  API_KEY                    --api-key-file, --header-name, and optionally
                             --header-prefix
  OAUTH2_CLIENT_CREDENTIALS  --client-id, --client-secret-file, --token-url,
                             and optionally --client-auth-method, --scope,
                             --header-name, --header-prefix
  CUSTOM                     optionally --email, --phone, --secret-file
  STATIC_COOKIE              --cookie-name, --cookie-value-file
  ANON                       optionally --username

heist credentials options shows the Heist email and SMS numbers available.

CUSTOM credentials are signed in by Heist's agent following --instructions.
Refer to the email, phone and secrets in the instructions as @EMAIL, @PHONE
and @NAME, and never put secret values in them. Without --email and --phone,
Heist assigns a generated email and, while one is free, an SMS number; the
output shows them.

The new credential is linked to every in-scope root application unless
--application or --no-applications is given. It joins the least privileged
position of its tenant lane; change the order with heist credentials reorder.

` + secretFileUsage + `

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			body, err := in.body(cmd, &secretFiles{stdin: cmd.InOrStdin()})
			if err != nil {
				return err
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			resBody, cred, err := createCredential(cmd.Context(), client, body)
			if err != nil {
				return err
			}
			return writeCredential(cmd, in.json, resBody, cred)
		},
	}
	in.addFlags(cmd)
	return cmd
}

// createCredential creates a credential from a JSON request body.
func createCredential(ctx context.Context, client *heist.ClientWithResponses, body []byte) (json.RawMessage, *heist.Credential, error) {
	res, err := client.CreateCredentialWithBodyWithResponse(ctx, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	if res.JSON201 == nil {
		return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res.Body, res.JSON201, nil
}

func newCredentialsUpdateCustomCmd() *cobra.Command {
	var email, phone, instructions string
	var secretFlags namedFilesFlag
	var keep []string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "update-custom <id> --instructions <text>",
		Short: "Edit a CUSTOM credential, or convert a credential to CUSTOM",
		Long: `Edit a CUSTOM credential's instructions and secrets, or convert another
credential to CUSTOM, keeping its ID and application links. Show the updated
credential.

--instructions replaces the existing instructions, so it is required; heist
credentials get <id> shows them. Refer to the email, phone and secrets in the
instructions as @EMAIL, @PHONE and @NAME, and never put secret values in them.

Without --secret-file or --keep-secret, the existing secrets are kept. With
either, the credential's secrets are replaced: --secret-file sets a secret's
value, --keep-secret keeps an existing secret's value, and secrets not named
are removed.

Converting a credential requires a generated Heist --email; --phone is
optional. A CUSTOM credential's email and phone don't change.

` + secretFileUsage + `

` + envUsage,
		Args: oneArg("credential ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}
			if strings.TrimSpace(instructions) == "" {
				return usageErrorf("--instructions is required")
			}
			body := heist.UpdateCustomCredentialJSONRequestBody{Instructions: &instructions}
			if email != "" {
				body.Email = &email
			}
			if phone != "" {
				body.Phone = &phone
			}
			if len(secretFlags) > 0 || len(keep) > 0 {
				secrets := make([]customSecret, 0, len(secretFlags)+len(keep))
				files := secretFiles{stdin: cmd.InOrStdin()}
				for _, f := range secretFlags {
					v, err := files.read("--secret-file "+f.name, f.path)
					if err != nil {
						return err
					}
					secrets = append(secrets, customSecret{Name: f.name, Value: &v})
				}
				for _, name := range keep {
					secrets = append(secrets, customSecret{Name: name})
				}
				body.Secrets = &secrets
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			resBody, cred, err := updateCustomCredential(cmd.Context(), client, id, body)
			if err != nil {
				return err
			}
			return writeCredential(cmd, asJSON, resBody, cred)
		},
	}
	cmd.Flags().StringVar(&instructions, "instructions", "", "sign-in `instructions` (required)")
	cmd.Flags().StringVar(&email, "email", "", "generated Heist `email` for a converted credential")
	cmd.Flags().StringVar(&phone, "phone", "", "Heist `phone` number for a converted credential")
	cmd.Flags().Var(&secretFlags, "secret-file", "set a secret whose value is in `name=file`, repeated")
	cmd.Flags().StringSliceVar(&keep, "keep-secret", nil, "keep the existing secret with this `name`, comma-separated\nor repeated")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// customSecret is an element of UpdateCustomCredentialJSONRequestBody.Secrets.
// A nil Value keeps the existing secret.
type customSecret = struct {
	Name  string  `json:"name"`
	Value *string `json:"value"`
}

func updateCustomCredential(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID, body heist.UpdateCustomCredentialJSONRequestBody) (json.RawMessage, *heist.Credential, error) {
	res, err := client.UpdateCustomCredentialWithResponse(ctx, id, body)
	if err != nil {
		return nil, nil, err
	}
	if res.JSON200 == nil {
		return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res.Body, res.JSON200, nil
}

func newCredentialsSetPasswordCmd() *cobra.Command {
	var passwordFile string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "set-password <id> --password-file <file>",
		Short: "Set a credential's password",
		Long: `Replace a BASIC or HTTP_BASIC credential's password, or set an EMAIL
credential's password, which converts it to BASIC. Show the updated
credential. For CUSTOM credentials, use heist credentials update-custom.

` + secretFileUsage + `

` + envUsage,
		Args: oneArg("credential ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}
			if passwordFile == "" {
				return usageErrorf("--password-file is required")
			}
			secrets := secretFiles{stdin: cmd.InOrStdin()}
			password, err := secrets.read("--password-file", passwordFile)
			if err != nil {
				return err
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			body, cred, err := setCredentialPassword(cmd.Context(), client, id, password)
			if err != nil {
				return err
			}
			return writeCredential(cmd, asJSON, body, cred)
		},
	}
	cmd.Flags().StringVar(&passwordFile, "password-file", "", "read the password from `file` (required)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func setCredentialPassword(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID, password string) (json.RawMessage, *heist.Credential, error) {
	res, err := client.SetCredentialPasswordWithResponse(ctx, id, heist.SetCredentialPasswordJSONRequestBody{Password: password})
	if err != nil {
		return nil, nil, err
	}
	if res.JSON200 == nil {
		return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res.Body, res.JSON200, nil
}

func newCredentialsDeleteCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "delete <id>",
		Short: "Delete a credential",
		Long:  "Delete a credential and all its application links.\n\n" + envUsage,
		Args:  oneArg("credential ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			return deleteCredential(cmd.Context(), client, id)
		},
	}
}

func deleteCredential(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID) error {
	res, err := client.DeleteCredentialWithResponse(ctx, id)
	if err != nil {
		return err
	}
	if res.JSON200 == nil {
		return fmt.Errorf("unexpected %s response", res.Status())
	}
	return nil
}

// applicationFlag returns the ID in a required --application flag.
func applicationFlag(value string) (openapi_types.UUID, error) {
	if value == "" {
		return openapi_types.UUID{}, usageErrorf("--application is required")
	}
	id, err := parseUUID(value)
	if err != nil {
		return id, usageErrorf("--application: %w", err)
	}
	return id, nil
}

func newCredentialsLinkCmd() *cobra.Command {
	var application, entityID string
	var crossWorkspace, asJSON bool
	cmd := &cobra.Command{
		Use:   "link <id> --application <application-id>",
		Short: "Link a credential to an application",
		Long: `Link a credential to an application, and show the credential. The link joins
the application's default tenant lane unless --cross-workspace or --entity-id
is given.

` + envUsage,
		Args: oneArg("credential ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}
			body := heist.LinkCredentialJSONRequestBody{}
			if body.ApplicationId, err = applicationFlag(application); err != nil {
				return err
			}
			if crossWorkspace && entityID != "" {
				return usageErrorf("--cross-workspace and --entity-id can't be used together")
			}
			if crossWorkspace {
				body.IsCrossWorkspace = &crossWorkspace
			}
			if entityID != "" {
				entity, err := parseUUID(entityID)
				if err != nil {
					return usageErrorf("--entity-id: %w", err)
				}
				body.EntityId = &entity
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			resBody, cred, err := linkCredential(cmd.Context(), client, id, body)
			if err != nil {
				return err
			}
			return writeCredential(cmd, asJSON, resBody, cred)
		},
	}
	cmd.Flags().StringVar(&application, "application", "", "application `id` (required)")
	cmd.Flags().BoolVar(&crossWorkspace, "cross-workspace", false, "put the link in a new tenant lane")
	cmd.Flags().StringVar(&entityID, "entity-id", "", "join the tenant lane with this `id`")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func linkCredential(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID, body heist.LinkCredentialJSONRequestBody) (json.RawMessage, *heist.Credential, error) {
	res, err := client.LinkCredentialWithResponse(ctx, id, body)
	if err != nil {
		return nil, nil, err
	}
	if res.JSON200 == nil {
		return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res.Body, res.JSON200, nil
}

func newCredentialsUnlinkCmd() *cobra.Command {
	var application string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "unlink <id> --application <application-id>",
		Short: "Unlink a credential from an application",
		Long: `Remove a credential's link to an application, and show the credential. The
credential and its other links are kept. If it was the application's primary
credential, Heist chooses another.

` + envUsage,
		Args: oneArg("credential ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}
			app, err := applicationFlag(application)
			if err != nil {
				return err
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			resBody, cred, err := unlinkCredential(cmd.Context(), client, id, app)
			if err != nil {
				return err
			}
			return writeCredential(cmd, asJSON, resBody, cred)
		},
	}
	cmd.Flags().StringVar(&application, "application", "", "application `id` (required)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

func unlinkCredential(ctx context.Context, client *heist.ClientWithResponses, id, app openapi_types.UUID) (json.RawMessage, *heist.Credential, error) {
	res, err := client.UnlinkCredentialWithResponse(ctx, id, heist.UnlinkCredentialJSONRequestBody{ApplicationId: app})
	if err != nil {
		return nil, nil, err
	}
	if res.JSON200 == nil {
		return nil, nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res.Body, res.JSON200, nil
}

func newCredentialsReorderCmd() *cobra.Command {
	var application string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "reorder --application <application-id> <credential-id>...",
		Short: "Set the privilege order of an application's credentials",
		Long: `Order the credentials in one of an application's tenant lanes from most to
least privileged, and show them. The first is the lane's primary credential.

Give every credential in exactly one lane; heist credentials get <id> shows
each link's lane. A subset of a lane, or credentials from more than one lane,
is rejected.

` + envUsage,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) == 0 {
				return usageErrorf("expected one or more credential IDs")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := applicationFlag(application)
			if err != nil {
				return err
			}
			ids := make([]openapi_types.UUID, len(args))
			for i, arg := range args {
				if ids[i], err = parseUUID(arg); err != nil {
					return usageError{err}
				}
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := reorderCredentials(cmd.Context(), client, app, ids)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeLane(w, s, app.String(), *res.JSON200)
			})
		},
	}
	cmd.Flags().StringVar(&application, "application", "", "application `id` (required)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// reorderCredentials sets the privilege order of one of an application's
// tenant lanes. The response has a 200 body.
func reorderCredentials(ctx context.Context, client *heist.ClientWithResponses, app openapi_types.UUID, ids []openapi_types.UUID) (*heist.ReorderApplicationCredentialsResponse, error) {
	res, err := client.ReorderApplicationCredentialsWithResponse(ctx, app, heist.ReorderApplicationCredentialsJSONRequestBody{OrderedCredentialIds: ids})
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

// writeLane writes credentials with their link to the application app.
func writeLane(w io.Writer, s styles, app string, creds []heist.Credential) error {
	rows := make([][]string, len(creds))
	for i, c := range creds {
		rows[i] = []string{c.Id, string(c.Type), credentialLogin(c), "-", "-", "-"}
		for _, a := range c.Applications {
			if strings.EqualFold(a.Id, app) {
				rows[i][3] = yesNo(a.IsPrimary)
				rows[i][4] = roleLevel(a.RoleLevel)
				rows[i][5] = orDash(a.EntityId)
			}
		}
	}
	return writeTable(w, s, []string{"ID", "TYPE", "LOGIN", "PRIMARY", "PRIVILEGE", "LANE"}, rows)
}

func newCredentialsTestCmd() *cobra.Command {
	var application string
	var wait, asJSON bool
	cmd := &cobra.Command{
		Use:   "test <id> --application <application-id>",
		Short: "Test signing in with a credential",
		Long: `Test signing in to a linked application with a credential. Without --wait,
print the test's run ID and return; check it with heist credentials
test-status. With --wait, wait for the test to finish and show its outcome.

API_KEY, HTTP_BASIC, OAUTH2_CLIENT_CREDENTIALS, STATIC_COOKIE and ANON
credentials are not tested. Fails if the credential is already being tested on
the application. Requires the Editor or Admin role and a plan that can run
pentests.

Exit status:
  0   Success; with --wait, the test signed in
  1   Error, for example an API or authentication failure
  2   Invalid usage
  3   With --wait, the test did not confirm sign-in, or ended without
      completing. A FAILED test can be caused by a test error rather than the
      credential.

` + envUsage,
		Args: oneArg("credential ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}
			app, err := applicationFlag(application)
			if err != nil {
				return err
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			started, err := startCredentialTest(cmd.Context(), client, id, app)
			if err != nil {
				return err
			}
			if !wait {
				if asJSON {
					return writeJSON(cmd.OutOrStdout(), json.RawMessage(started.Body))
				}
				check := fmt.Sprintf("heist credentials test-status %s --application %s --run %s", id, app, started.JSON202.RunId)
				return printStyled(cmd, func(w io.Writer, s styles) error {
					return writeStarted(w, s, "Test started.", check)
				})
			}
			params := heist.GetCredentialTestParams{ApplicationId: app, RunId: started.JSON202.RunId}
			res, err := waitForCredentialTest(cmd, client, id, params)
			if err != nil {
				return err
			}
			return writeCredentialTestResult(cmd, asJSON, true, res)
		},
	}
	cmd.Flags().StringVar(&application, "application", "", "application `id` to sign in to (required)")
	cmd.Flags().BoolVar(&wait, "wait", false, "wait for the test to finish and show its outcome")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// startCredentialTest starts testing a credential on an application. The
// response has a 202 body.
func startCredentialTest(ctx context.Context, client *heist.ClientWithResponses, id, app openapi_types.UUID) (*heist.TestCredentialResponse, error) {
	res, err := client.TestCredentialWithResponse(ctx, id, heist.TestCredentialJSONRequestBody{ApplicationId: app})
	if err != nil {
		return nil, err
	}
	if res.JSON202 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

// getCredentialTest returns a credential test attempt. The response has a 200
// body.
func getCredentialTest(ctx context.Context, client *heist.ClientWithResponses, id openapi_types.UUID, params heist.GetCredentialTestParams) (*heist.GetCredentialTestResponse, error) {
	res, err := client.GetCredentialTestWithResponse(ctx, id, &params)
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

// waitForCredentialTest polls a credential test every credentialPollInterval
// until it is no longer RUNNING, showing its progress unless output is plain,
// and returns its final state.
func waitForCredentialTest(cmd *cobra.Command, client *heist.ClientWithResponses, id openapi_types.UUID, params heist.GetCredentialTestParams) (*heist.GetCredentialTestResponse, error) {
	var res *heist.GetCredentialTestResponse
	err := withProgress(cmd, joinDot("Testing credential "+id.String(), "run "+params.RunId), func(ctx context.Context, progress progressFunc) error {
		for {
			var err error
			res, err = getCredentialTest(ctx, client, id, params)
			if err != nil {
				return err
			}
			if res.JSON200.Status != "RUNNING" {
				return nil
			}
			progress(joinDot("Testing credential "+id.String(), string(res.JSON200.Status), "run "+params.RunId), 0, 0)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(credentialPollInterval):
			}
		}
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// writeCredentialTestResult prints a credential test's state, and returns an
// exitError if the test failed. If finished is set, as it is once --wait
// stops polling, any status other than COMPLETED is also a failure. res must
// have a 200 body.
func writeCredentialTestResult(cmd *cobra.Command, asJSON, finished bool, res *heist.GetCredentialTestResponse) error {
	var err error
	if asJSON {
		err = writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
	} else {
		err = printStyled(cmd, func(w io.Writer, s styles) error {
			return writeCredentialTest(w, s, res)
		})
	}
	if err != nil {
		return err
	}
	r := res.JSON200
	failed := slices.Contains(failedRunStatuses, string(r.Status)) || (r.Success != nil && !*r.Success)
	if failed || (finished && r.Status != "COMPLETED") {
		return &exitError{exitCredentialFailed, fmt.Sprintf("test %s", r.Status)}
	}
	return nil
}

// writeCredentialTest writes a credential test's state. res must have a 200
// body.
func writeCredentialTest(w io.Writer, s styles, res *heist.GetCredentialTestResponse) error {
	r := res.JSON200
	fields := fieldWriter{s: s}
	field := func(label string, value *string) {
		if value != nil {
			fields.add(label, oneLine(*value))
		}
	}
	fields.add("Run", oneLine(r.RunId))
	fields.add("Status", string(r.Status))
	if r.Success != nil {
		fields.add("Signed in", yesNo(*r.Success))
	}
	fields.add("Started", s.time(oneLine(r.StartedAt)))
	if r.ClosedAt != nil {
		fields.add("Closed", s.time(oneLine(*r.ClosedAt)))
	}
	field("Failure", r.Failure)
	return fields.write(w)
}

func newCredentialsTestStatusCmd() *cobra.Command {
	var application, run string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "test-status <id> --application <application-id> --run <run-id>",
		Short: "Show a credential test's outcome",
		Long: `Show the state of a credential test started by heist credentials test.
COMPLETED means the test signed in. The test is no longer found once its
history expires.

Exit status:
  0   Success, and the test has not failed (it may still be RUNNING)
  1   Error, for example an API or authentication failure, or no test has
      this run ID
  2   Invalid usage
  3   The test did not confirm sign-in, or ended without completing. A FAILED
      test can be caused by a test error rather than the credential.

` + envUsage,
		Args: oneArg("credential ID"),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parseUUID(args[0])
			if err != nil {
				return usageError{err}
			}
			app, err := applicationFlag(application)
			if err != nil {
				return err
			}
			if run == "" {
				return usageErrorf("--run is required")
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := getCredentialTest(cmd.Context(), client, id, heist.GetCredentialTestParams{ApplicationId: app, RunId: run})
			if err != nil {
				return err
			}
			return writeCredentialTestResult(cmd, asJSON, false, res)
		},
	}
	cmd.Flags().StringVar(&application, "application", "", "application `id` the test signs in to (required)")
	cmd.Flags().StringVar(&run, "run", "", "the test's run `id`, as printed by heist credentials test\n(required)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// signupLanes are the tenant lanes a signup can register an account for.
var signupLanes = []string{"PRIMARY", "SECOND_TENANT", "LOWER_PRIVILEGE"}

func newCredentialsSignupCmd() *cobra.Command {
	var application, lane, instructions string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "signup --application <application-id>",
		Short: "Let Heist sign up for test accounts on an application",
		Long: `Start signing up for test accounts on an application, saved as credentials.
Signup runs in the background; check it with heist credentials signup-status.

Without --lane, Heist registers an account for each lane: ` + strings.Join(signupLanes, ", ") + `.
One signup runs per workspace at a time. Requires the Editor or Admin role and
a plan that can run pentests.

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			app, err := applicationFlag(application)
			if err != nil {
				return err
			}
			var body heist.StartCredentialSignupJSONRequestBody
			if lane != "" {
				l := strings.ToUpper(lane)
				if !slices.Contains(signupLanes, l) {
					return usageErrorf("--lane: want one of %s", strings.Join(signupLanes, ", "))
				}
				v := heist.StartCredentialSignupJSONBodyLane(l)
				body.Lane = &v
			}
			if instructions != "" {
				body.Instructions = &instructions
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := startSignup(cmd.Context(), client, app, body)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			}
			check := fmt.Sprintf("heist credentials signup-status --application %s --run %s", app, res.JSON202.RunId)
			return printStyled(cmd, func(w io.Writer, s styles) error {
				return writeStarted(w, s, "Signup started.", check)
			})
		},
	}
	cmd.Flags().StringVar(&application, "application", "", "application `id` (required)")
	cmd.Flags().StringVar(&lane, "lane", "", "register one account for this `lane` (default all lanes)")
	cmd.Flags().StringVar(&instructions, "instructions", "", "`instructions` to help Heist sign up")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// startSignup starts a signup on an application. The response has a 202 body.
func startSignup(ctx context.Context, client *heist.ClientWithResponses, app openapi_types.UUID, body heist.StartCredentialSignupJSONRequestBody) (*heist.StartCredentialSignupResponse, error) {
	res, err := client.StartCredentialSignupWithResponse(ctx, app, body)
	if err != nil {
		return nil, err
	}
	if res.JSON202 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

func newCredentialsSignupStatusCmd() *cobra.Command {
	var application, run string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "signup-status --application <application-id> --run <run-id>",
		Short: "Show a signup's state and the accounts it registered",
		Long: `Show the state of a signup started by heist credentials signup and, once it
has COMPLETED, the account registered for each lane. Passwords are never
shown. The signup is no longer found once its history expires.

Exit status:
  0   Success, and the signup has not failed (it may still be RUNNING)
  1   Error, for example an API or authentication failure, or no signup has
      this run ID
  2   Invalid usage
  3   The signup ended without completing, or completed but failed to
      register an account

` + envUsage,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			app, err := applicationFlag(application)
			if err != nil {
				return err
			}
			if run == "" {
				return usageErrorf("--run is required")
			}

			client, err := newClient()
			if err != nil {
				return err
			}
			res, err := getSignup(cmd.Context(), client, app, run)
			if err != nil {
				return err
			}
			if asJSON {
				err = writeJSON(cmd.OutOrStdout(), json.RawMessage(res.Body))
			} else {
				err = printStyled(cmd, func(w io.Writer, s styles) error {
					return writeSignup(w, s, res)
				})
			}
			if err != nil {
				return err
			}
			r := res.JSON200
			if slices.Contains(failedRunStatuses, string(r.Status)) {
				return &exitError{exitCredentialFailed, fmt.Sprintf("signup %s", r.Status)}
			}
			if r.Result == nil {
				return nil
			}
			// Check each account too: a completed signup can contain failed
			// accounts.
			failed := !r.Result.Ok
			for _, a := range r.Result.Accounts {
				failed = failed || !a.Ok
			}
			if failed {
				return &exitError{exitCredentialFailed, "signup failed to register an account"}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&application, "application", "", "application `id` (required)")
	cmd.Flags().StringVar(&run, "run", "", "the signup's run `id`, as printed by heist credentials\nsignup (required)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the API's JSON response")
	return cmd
}

// getSignup returns a signup attempt. The response has a 200 body.
func getSignup(ctx context.Context, client *heist.ClientWithResponses, app openapi_types.UUID, run string) (*heist.GetCredentialSignupResponse, error) {
	res, err := client.GetCredentialSignupWithResponse(ctx, app, &heist.GetCredentialSignupParams{RunId: run})
	if err != nil {
		return nil, err
	}
	if res.JSON200 == nil {
		return nil, fmt.Errorf("unexpected %s response", res.Status())
	}
	return res, nil
}

// writeSignup writes a signup's state and its accounts. res must have a 200
// body.
func writeSignup(w io.Writer, s styles, res *heist.GetCredentialSignupResponse) error {
	r := res.JSON200
	fields := fieldWriter{s: s}
	fields.add("Run", oneLine(r.RunId))
	fields.add("Status", string(r.Status))
	fields.add("Started", s.time(oneLine(r.StartedAt)))
	if r.ClosedAt != nil {
		fields.add("Closed", s.time(oneLine(*r.ClosedAt)))
	}
	if r.Failure != nil {
		fields.add("Failure", oneLine(*r.Failure))
	}
	if err := fields.write(w); err != nil {
		return err
	}
	if r.Result == nil || len(r.Result.Accounts) == 0 {
		return nil
	}
	rows := make([][]string, len(r.Result.Accounts))
	for i, a := range r.Result.Accounts {
		rows[i] = []string{string(a.Lane), yesNo(a.Ok), orDash(a.CredentialId), orDash(a.Email)}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	return writeTable(w, s, []string{"LANE", "REGISTERED", "CREDENTIAL", "EMAIL"}, rows)
}

// writeStarted writes that a background run started and the command that
// checks on it. Plain output is one line: "<started> Check it with: <check>".
func writeStarted(w io.Writer, s styles, started, check string) error {
	if !s.on {
		_, err := fmt.Fprintf(w, "%s Check it with: %s\n", started, check)
		return err
	}
	_, err := fmt.Fprintf(w, "%s\n%s\n", s.ok(started), s.dim("  Check it with: "+check))
	return err
}

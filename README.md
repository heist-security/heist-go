# heist-go

The Go SDK and `heist` CLI for the [Heist](https://heist.security) external REST
API.

- `heist/`: the SDK package, `github.com/heist-security/heist-go/heist`. It
  provides the REST client and request/response types, authentication, error
  helpers, and pagination.
- `cmd/heist/`: the CLI, built on the SDK.
- `api/`: the published OpenAPI snapshot the SDK is generated from.

The SDK (`github.com/heist-security/heist-go`) and the CLI
(`github.com/heist-security/heist-go/cmd/heist`) are separate Go modules with
their own version tags, so SDK users don't inherit the CLI's dependencies.

## Using the SDK

```sh
go get github.com/heist-security/heist-go@latest
```

Create an OAuth app in **Settings → OAuth apps** in Heist and authenticate with
its client ID and secret:

```go
tokens := &heist.ClientCredentials{
	ClientID:     os.Getenv("HEIST_CLIENT_ID"),
	ClientSecret: os.Getenv("HEIST_CLIENT_SECRET"),
}
client, err := heist.New(tokens, heist.Config{
	UserAgent: "my-tool/1.0",
})
if err != nil {
	return err
}

res, err := client.GetFindingWithResponse(ctx, findingID)
if heist.IsNotFound(err) {
	return fmt.Errorf("finding %s not found", findingID)
} else if err != nil {
	return err
}
fmt.Println(res.JSON200.Title, res.JSON200.Severity)

for finding, err := range client.AllFindings(ctx, heist.ListFindingsParams{}) {
	if err != nil {
		return err
	}
	fmt.Println(finding.Id, finding.Severity, finding.Title)
}

critical, err := client.CountFindings(ctx, heist.ListFindingsParams{
	Severity: &[]heist.ListFindingsParamsSeverity{heist.ListFindingsParamsSeverityCRITICAL},
})
```

`heist.New` returns the generated `*heist.ClientWithResponses`. Every API
operation is an `<Operation>WithResponse` method, and shared API objects have
named types such as `heist.Finding` and `heist.Credential`. Every non-2xx
response is returned as `*heist.APIError` with the HTTP status and the API's
error code and message, so a nil error means the success field (`JSON200`,
`JSON201` or `JSON202`) is set. `heist.StatusCode(err)` and
`heist.IsNotFound(err)` inspect errors.

To attach a JSON or YAML documentation file, pass its text as `Content` to
`AddApplicationDocumentation` or as `DocumentationContent` to
`CreateApplication`, up to 5 MB. `client.UploadApplicationDocumentation(ctx,
filename, content)` is deprecated and goes away when the upload route reaches
its sunset date: it uploads the file and returns the `fileId` to pass instead. It requests a signed
upload URL from the API, then PUTs the file there with the configured HTTP
client but without the Heist access token.

`heist.ClientCredentials` exchanges the client ID and secret for an access token
at `heist.DefaultTokenURL` with the OAuth 2.0 `client_credentials` grant, using
`golang.org/x/oauth2`. It caches the token and requests a new one shortly before
it expires. Set its `TokenURL` to use a different token endpoint. To use an
access token you already have, pass `heist.StaticToken(token)` instead, or
implement `heist.TokenSource` to supply tokens another way.

Responses decode leniently: fields and enum values added by later API releases
are accepted, so a pinned SDK keeps working against a newer service.

`heist.APIVersion` is the `info.version` of the API contract the SDK was
generated from: its release date, or `4` for contracts published before
release dates. It identifies the contract only and carries no compatibility
meaning. The SDK release version is independent of it.

## Installing the CLI

With Homebrew on macOS or Linux:

```sh
brew install heist-security/tap/heist
heist version
```

Or with Go:

```sh
go install github.com/heist-security/heist-go/cmd/heist@latest
```

Binaries for Linux, macOS and Windows are attached to each
[CLI release](https://github.com/heist-security/heist-go/releases).

Sign in with your Heist account in the browser:

```sh
heist login    # opens the browser; stores your sign-in for later commands
heist logout   # removes it
```

Commands then act as you in your active workspace, with your role. After
switching workspaces in Heist, run `heist login` again. `heist login` receives
the browser's response on `127.0.0.1:8977`, and stores the tokens in
`credentials.json` in the CLI's configuration directory (for example
`~/.config/heist` on Linux), readable only by you. The CLI refreshes the access
token as needed.

If the browser runs on another machine, as in a sandbox or over SSH, or the
port is taken, open the printed link in any browser and sign in. The browser
then fails to load `http://127.0.0.1:8977/callback?...`; paste that URL from its
address bar into `heist login`.

Scripts and CI use an OAuth app instead: set `HEIST_CLIENT_ID` and
`HEIST_CLIENT_SECRET`. When they are set, they take precedence over the sign-in.
`heist login` needs a terminal and a browser, so it exits with a usage error
under `--no-input`, `HEIST_NO_INPUT` or `CI`.

`heist api` sends an authenticated request to any API path and writes the
response body to stdout:

```sh
heist api '/findings?severity=high'
heist api --input domain.json /domains   # POST unless -X is given
```

`heist findings` lists, shows, counts, retests, and triages findings with the
same credentials:

```sh
heist findings list --severity high,critical --search login
heist findings list --fail-on high   # exit 3 if an open finding is HIGH or above
heist findings get <id>
heist findings counts
heist findings retest <id>
heist findings retest-status <id>    # exit 3 if the retest failed
heist findings accept-risk <id> --reason "Internal tool only"
heist findings compensating-control <id> --reason "WAF rule 1234"
heist findings false-positive <id> --comment "Input is never rendered"
heist findings history <id>          # status changes, oldest first
```

`<id>` is a finding's UUID or its reference, such as `F-012`, the same one the
Heist app and reports show. `list` and `get` print it.

`list` follows pagination and prints every matching finding unless `--limit`
is given. `--fail-on <severity>` exits with status 3 when any finding matching
the filters is at or above that severity. It only counts open (`PUBLISHED`)
findings unless `--status` is given. Errors exit with 1 and usage errors with 2.
`counts` shows the API's status counts and open findings by severity.

`retest` returns as soon as the retest starts, and fails if one is already
running. `retest-status` shows the latest retest and the current finding. It
exits with status 3 when the retest ended without completing (`FAILED`,
`CANCELLED`, `TERMINATED`, or `TIMED_OUT`); `NOT_STARTED` means no retest is
retained, not that one succeeded. `accept-risk`, `compensating-control` and
`false-positive` print the updated finding; Heist reviews a false-positive
report before closing the finding. Retesting and changing a finding's status
require the Editor or Admin role. Pass `--json` to any findings command for
JSON output.

`heist inbox` shows what needs attention, and `heist tickets` answers the
questions and blockers Heist's agents raise:

```sh
heist inbox list                       # priority order; snoozed items left out
heist inbox count
heist inbox snooze <id> --until 72h    # or an RFC 3339 time
heist inbox unsnooze <id>
heist tickets list --status open
heist tickets get <id>                 # question, response, findings and request hash
heist tickets answer <id> --answer "Use the alice@example.com account"
heist tickets answer <id> --answer - < answer.txt
heist tickets answer <id>              # confirm a prerequisite you viewed
heist tickets answer <id> --incorrect --answer "This app isn't ours"  # after tickets get
heist tickets retry <id>               # retest the findings of an answered ticket
```

Snoozes apply to the whole workspace. `answer` reads the answer from `--answer`,
or from stdin with `--answer -`. A confirmation applies to the request you
viewed: `tickets get` records the ticket's request hash for 30 days, and
`answer` sends it unless `--request-hash` is given. If the request has changed
since, the API rejects the confirmation until you view the ticket again.
`--incorrect` reports the agent's request as incorrect for tickets with a
blocker category, whatever their response mode, with a reason of up to 2,000
characters; it also needs a viewed ticket or `--request-hash`. A later answer
without `--incorrect` replaces the report.
`answer` and `retry` exit with status 3 when a retest couldn't be requested, and
require the Editor or Admin role.

`heist apps` lists, shows, and adds applications, includes them in or
excludes them from testing, and manages their documentation and git
repository:

```sh
heist apps list --in-scope --search api
heist apps get <id>                         # details and documentation status
heist apps security-summary <id>            # security check results by category
heist apps create --url https://app.example.com --documentation-file openapi.yaml
heist apps include <id> <id>                # or exclude
heist apps scope-processing --wait <id>     # exit 3 if processing failed
heist apps documentation add <id> --file openapi.yaml   # or --url
heist apps documentation retry <id> <documentation-id>
heist apps documentation delete <id> <documentation-id>
heist apps repository attach <id> --provider github --owner acme --name shop
heist apps repository detach <id>
```

`list` follows pagination and prints every matching application unless
`--limit` is given. `create` adds an in-scope main target; it can link an
existing credential (`--credential`), attach documentation from a URL or a
local JSON or YAML file, and set domain auto-include (`--auto-include` or
`--auto-include=false`). `include` and `exclude` update each application on
its own; if any fails, the others are still updated and the command exits
with 1. Including an application starts processing its discoveries;
`scope-processing` shows the latest processing and exits with status 3 when
it `FAILED` or `STOPPED`. With `--wait` it waits until processing is no
longer `IN_PROGRESS`, and also exits 3 unless it `FINISHED`.

`documentation add` needs the application to have credentials, directly or
through a parent; `--parent` chooses the parent whose credentials to use.
Documentation is processed in the background, and `retry` processes it again,
for example after adding credentials. `repository attach` enrolls the
repository in code review and replaces any repository already linked;
`--project` is required for Azure DevOps.

`heist scope rules` manages the URL rules that allow or block testing; a
`BLOCK` rule takes precedence:

```sh
heist scope rules list
heist scope rules get <id>
heist scope rules create --block 'example.com/admin/**'   # or --allow
heist scope rules delete <id>
```

`heist routes` lists and shows the routes Heist has discovered, archives
routes so Heist stops testing them, and deletes archived routes:

```sh
heist routes list --type rest_endpoint --severity high,critical
heist routes list --archived
heist routes get <id>
heist routes archive <id> <id>
heist routes delete-archived <id> <id>      # permanent; skips unarchived routes
```

Archiving and deleting routes require the Admin role. Pass `--json` to any
apps, scope, or routes command that prints data for the API's JSON.

`heist domains` lists domains, sets automatic inclusion, and verifies domain
ownership with a DNS TXT record:

```sh
heist domains list
heist domains get <id>
heist domains status                      # exit 3 if an in-scope domain is unverified
heist domains auto-include <id> --on      # or --off
heist domains challenge --create <id>     # issue or show the TXT record
heist domains challenge --value <id>      # only the record value, for DNS tools
heist domains verify <id>                 # exit 3 if the domain isn't verified
```

`challenge` reads the existing TXT record and fails if none has been issued;
`--create` issues one. Publish the record with your DNS provider, then run
`verify`. Changing auto-include, reading or issuing a challenge, and
verifying require the Admin role. Pass `--json` to any domains command for the
API's JSON response.

`heist reports` lists, generates, and downloads PDF reports, and manages report
scopes:

```sh
heist reports list
heist reports get <id>                      # the report and its PDF versions
heist reports generate --application <id>   # prints the export ID
heist reports generate --wait               # waits, then prints the export status
heist reports export-status <export-id>     # exit 3 if the export failed
heist reports download -o report.pdf <id>   # default <id>.pdf; -o - for stdout
heist reports scopes create --name Prod --application <id>,<id>
heist reports scopes update --name Production <scope-id>   # keeps its applications
```

`generate` includes all in-scope applications unless `--application` is
given, and returns as soon as generation starts. Run `export-status` until the
status is `COMPLETED`, or pass `--wait` to `generate` to wait for the export
to end and print its status as `export-status` does. `export-status` exits
with status 3 when the export ended without completing (`FAILED`,
`CANCELLED`, `TERMINATED`, or `TIMED_OUT`). Errors exit with 1, including an
export ID that is unknown or whose history has expired, and usage errors
with 2. Generating reports and changing scopes require
the Admin role and a plan with reports. Pass `--json` to any command that
prints data for the API's JSON response.

`heist credentials` manages the credentials Heist signs in to applications
with. Secret values are never printed:

```sh
heist credentials list
heist credentials get <id>                  # metadata and application links
heist credentials options                   # Heist email and SMS numbers
heist credentials create --type BASIC --username alice --password-file - < pw.txt
heist credentials create --type CUSTOM --instructions "Sign in with @EMAIL" --no-applications
heist credentials update-custom <id> --instructions "…" --secret-file TOKEN=token.txt
heist credentials set-password <id> --password-file pw.txt
heist credentials delete <id>
heist credentials link <id> --application <app-id>
heist credentials unlink <id> --application <app-id>
heist credentials reorder --application <app-id> <id> <id>   # most privileged first
heist credentials test <id> --application <app-id> --wait   # exit 3 if it failed
heist credentials test-status <id> --application <app-id> --run <run-id>
heist credentials signup --application <app-id>
heist credentials signup-status --application <app-id> --run <run-id>
```

Secrets are read from files given to `--password-file`, `--secret-file` and the
other `-file` flags, never from flag values; use `-` to read one secret from
stdin. `create` links the new credential to every in-scope root application
unless `--application` or `--no-applications` is given; `heist credentials
create --help` lists each type's flags. A CUSTOM credential created without
`--email` and `--phone` gets a Heist-assigned email and, while one is free, an
SMS number. `update-custom` replaces the instructions, so `--instructions` is
required; it keeps the existing secrets unless `--secret-file` or
`--keep-secret` is given. `reorder` takes every credential in one of the
application's tenant lanes. `test` and `signup` return as soon as they start;
`test --wait` waits for the outcome. `test --wait`, `test-status` and
`signup-status` exit with status 3 when the test or signup failed.

`heist code` connects code providers, lists the repositories and branches
they can access, manages the repositories enrolled in code review, and lists
the dependencies found in them:

```sh
heist code connect-link --provider github   # prints only the URL to open
heist code repositories --provider github
heist code branches --provider github --search release acme/api
heist code review list
heist code review add --provider github acme/api acme/web
heist code review add --provider azure_devops acme/Platform/api   # organization/project/name
heist code review set-scope <id> --include '*.ts' --exclude '*.test.ts'
heist code review remove <id>
heist code dependencies list --vulnerable --severity critical,high
heist code dependencies list --repository acme/api --ecosystem npm --search lodash
heist code dependencies get <id>
```

Providers are `github`, `github_enterprise`, `bitbucket` and `azure_devops`;
connect GitHub Enterprise in the Heist dashboard. Open a connect link within
10 minutes, signed in to Heist with the workspace active. `repositories` and
`branches` fail until the provider is connected. `branches` follows pagination
and prints every branch unless `--limit` is given. `review add` enrolls
nothing if any repository isn't available from its provider. `set-scope`
replaces both pattern lists, so a list that isn't given is cleared.
`dependencies list` follows pagination and prints every dependency unless
`--limit` is given; `--vulnerable=false` lists packages without advisories.
Without filters, it says so when no repository has been scanned yet.

`heist pentests` starts on-demand pentests, shows their check results, and sets
how often pentests run and the weekly time windows they may start in:

```sh
heist pentests graybox                 # in-scope root applications; prints the workflow ID
heist pentests whitebox                # active code review repositories
heist pentests checks list --status failed --bucket auth,access
heist pentests checks get <id>         # summary, evidence and referenced findings
heist pentests checks summary --application <id>   # counts by category bucket
heist pentests schedule get
heist pentests schedule set --graybox weekly --whitebox on_demand
heist pentests windows list
heist pentests windows create --day mon --start 9 --end 17 --timezone Europe/Oslo
heist pentests windows delete <id>
heist pentests windows replace --file windows.json   # a JSON array; - for stdin
```

`graybox` prints the running pentest's workflow ID if one is already running;
`whitebox` fails instead. Testing budgets apply. `checks list` includes
required coverage that hasn't been tested yet (`PENDING`), follows pagination,
and prints every matching check unless `--limit` is given. `schedule set` keeps
the current value of a frequency that isn't given. With no time windows,
pentests may start at any time. `replace` accepts the output of `windows list
--json`, and an empty array removes every window.

`heist processes` shows what Heist is running:

```sh
heist processes list                   # running processes
heist processes past --limit 50        # ended processes, newest first
heist processes run-status             # whether a workspace run is under way
```

`list` can be empty between batches of a workspace run, so check `run-status`
too. `past` follows pagination and prints every ended process unless `--limit`
is given.

`heist processing` pauses and resumes the workspace's testing:

```sh
heist processing status
heist processing pause                 # returns once processing has stopped
heist processing resume
```

While processing is paused, Heist starts no new testing work. Pausing cancels
running agent pentests and validations; other work continues after `resume`.
Pausing can take about a minute. If it fails, processing stays paused and
`pause` can be run again.

`heist coverage`, `heist traces` and `heist exploration` show how much Heist
has tested and what its agents did:

```sh
heist coverage list                    # by repository and root application
heist traces list --agent <name> --lookback 2h
heist traces agents                    # agent names to filter on
heist traces events <thread-id>        # what one agent run did, in order
heist traces events --after 42 <thread-id>   # only events after seq 42
heist traces get-event <thread-id> <event-id>  # with tool call and reasoning
heist exploration list --session <id>  # pages agents visited, oldest first
```

`coverage list` counts files reviewed for code review repositories and required
checks resolved for root applications; resolved checks include skip decisions.
`traces list` returns at most 50 runs. `traces events` and `exploration list`
follow pagination and print every item unless `--limit` is given; pass the last
`SEQ` printed to `--after` to read only newer events from a running agent.
Sensitive values in trace events are masked when they are recorded.

`heist traffic` shows the requests Heist sent while testing, the network
traffic and WebSocket messages it captured while exploring, and the injection
points it found:

```sh
heist traffic request-log list --application <id> --source sqli_probe
heist traffic request-log get <id>               # with request and response bodies
heist traffic network-events list --route <id> --status 500
heist traffic network-events get <id>            # with headers and bodies
heist traffic websocket-messages list --direction outgoing
heist traffic websocket-messages get <id>        # with the payload
heist traffic injection-points list --route <id>
```

The `list` commands for the request log, network events and WebSocket messages
follow pagination and print every item unless `--limit` is given.

`heist workspace` manages the workspace's worker settings, and the context and
context blocks Heist's agents use when testing it:

```sh
heist workspace config get
heist workspace config set --rate-limit 20 --allow-reserved-email-domains=false
heist workspace config set --rate-limit default --send-agent-header=true
heist workspace context get > context.md
heist workspace context set --file context.md   # or --text "…"; - for stdin
heist workspace context-blocks list
heist workspace context-blocks get authentication
heist workspace context-blocks set authentication --file auth.md
```

`config set` changes only the settings given; `--rate-limit default` removes
the rate limit override. Empty text clears the context or a context block.

`heist usage` shows usage for the current billing period, pentest route usage
for the current UTC calendar month and code reviews in a date range, and sets
monthly limits:

```sh
heist usage get
heist usage pentest-routes
heist usage code-review --start 2026-11-01T00:00:00Z --end 2026-12-01T00:00:00Z
heist usage set-limit file-reviews 5000   # FILE_REVIEWS, ENDPOINT_CHECKS or PR_REVIEWS
```

Changing the pentest schedule, time windows, worker settings and usage limits
requires the Admin role; starting a pentest, pausing or resuming processing,
setting the context and context blocks, connecting code providers, listing
their repositories and branches, and changing code review repositories
require the Editor role. Pass `--json` to any code, pentests, processes,
processing, coverage, traces, exploration, workspace or usage command that
prints data for the API's JSON response.

`heist feedback` sends product feedback or a feature request to the Heist
team, 1 to 2,000 characters; `-` reads it from stdin:

```sh
heist feedback "The findings list needs a filter by application"
heist feedback - < feedback.txt
```

In a terminal, output is formatted for reading: lists lead with severity and
title, statuses read as `open` or `fixed`, IDs and other details are dimmed,
and output taller than the terminal opens in `$PAGER` (default `less`; set
`PAGER=cat` to turn it off). Commands that wait on the API show a spinner or
progress bar on stderr. When stdout isn't a terminal, with `--json`, or when
`--no-input`, `HEIST_NO_INPUT=1` or `CI` is set, commands print the plain text
or JSON shown above with no animation. Exit codes are the same either way. Set
`NO_COLOR` to turn off colors.

Run `heist` with no command in a terminal to open the interactive app, which
is in early development. It opens on an overview of what needs attention:
open findings by severity, the inbox, runs, processing, domain verification
and the latest report. It also lists findings and reports, opens their
details and saves report PDFs. When stdin or stdout isn't a terminal, or when
`--no-input`, `HEIST_NO_INPUT=1` or `CI` is set, `heist` prints help instead
and exits 0. Without credentials, it prints help and the variables to set.
Agents often run commands in a pseudo-terminal, which counts as a terminal,
so they should set `HEIST_NO_INPUT=1` and use `heist help` or `heist --help`,
which always print help.

Flags can go before or after arguments. Long flags take two dashes
(`--json`); single-letter flags take one (`-o`, `-X`). Run `heist help`, or
`heist <command> --help` at any level, for every command, flag and environment
variable. `heist completion <shell>` prints a shell completion script for bash,
zsh, fish or PowerShell.

## Development

Requires Go (version in `go.mod`) and `make`. No Heist credentials, private
repositories, or network access to Heist are needed.

```sh
make deps          # download modules; the only step that needs the network
make check         # everything CI runs
make check-sdk     # SDK: gofmt, vet, tests
make check-cli     # CLI: build to dist/heist, gofmt, vet, tests
make generate      # regenerate heist/openapi.gen.go from api/openapi.json
```

After `make deps`, builds, tests, and generation work offline, for example
with `GOPROXY=off`. CI runs every check this way.

`cmd/heist/go.work` builds the CLI against the SDK in this checkout, so run Go
commands for the CLI from `cmd/heist/` and CLI changes can use unreleased SDK
changes. `go install` and CLI release builds ignore the workspace and use the
SDK version in `cmd/heist/go.mod`; a CLI release needs that version to provide
everything the CLI uses (see [Releases](#releases)).

### OpenAPI snapshot

`api/openapi.json` is a byte-for-byte copy of the contract published at
`https://openapi.heist.security/latest.json`. Heist replaces that document on
every service release, so the SHA-256, not the URL, identifies the contract the
SDK was generated from. There are no major versions: Heist deprecates an
operation or field with a sunset date before removing it, marked
`deprecated: true` and `x-sunset` in the contract. `api/openapi.lock.json`
records the source URL and SHA-256; a test checks them against the file, and
that the `heist.APIVersion` constant matches the snapshot's `info.version`.
Generation reads only the committed file and never fetches a schema.

To pick up the latest published contract:

```sh
go run ./internal/cmd/update-openapi
# set APIVersion in heist/client.go to the printed info.version
make generate
make check
```

Commit the snapshot, lock file, and regenerated code together.

`make generate` runs [oapi-codegen](https://github.com/oapi-codegen/oapi-codegen)
on the snapshot unchanged, configured by `heist/oapi-codegen.yaml`. The
generator is pinned in `tools/go.mod`, a separate module, so SDK consumers don't
inherit its dependencies. Never edit `heist/openapi.gen.go` directly.

## Releases

Releases are Git tags on `main` using semantic versioning. SDK tags are
`vMAJOR.MINOR.PATCH`; CLI tags are `cmd/heist/vMAJOR.MINOR.PATCH`. While the
SDK API is still settling, releases use `v0.x.y`, and minor versions may break
compatibility.

[release-please](https://github.com/googleapis/release-please) keeps one
release PR open on `main` for both modules, with each one's next version and
changelog. They come from the Conventional Commit titles of merged PRs: `feat:`
bumps the minor version and `fix:` the patch version while releases are `v0.x`.
A change under `cmd/heist/` counts for the CLI; any other change counts for the
SDK. Merging the release PR releases every module it lists. The **Release**
workflow then:

1. Creates the tags and draft GitHub releases.
2. Runs every check. For a CLI release, it also tests and builds binaries for
   Linux, macOS and Windows (amd64 and arm64) without build caches and without
   the workspace, as `go install` would.
3. Records signed build provenance for each CLI binary, uploads the binaries
   and `SHA256SUMS`, and publishes the releases.

Don't push release tags by hand. If the workflow fails after creating the
drafts, use **Re-run failed jobs**: a full re-run finds no new release and
skips the build.

A CLI release builds against the SDK version in `cmd/heist/go.mod`.
release-please rebuilds the release PR on every push to `main`
(`always-update`), and each time the **Release** workflow runs
`make pin-sdk` and commits the result to it. That sets the requirement to
the SDK version in the release PR, so the CLI is released against the SDK
released with it. The new SDK version has no tag yet, so `tools/localsdk`
builds the module from the PR's commit, the way the Go module proxy builds it
from the tag. That gives `go.sum` the hashes of the module the tag will
publish. If they didn't match, the release's CLI build would fail before the
CLI release was published. The SDK release would already be out, so the fix
is another release.

A release with only SDK changes still updates `cmd/heist/go.mod`. The CLI
releases that change with its next release.

Verify a downloaded binary with:

```sh
gh attestation verify heist_v0.4.0_linux_amd64 --repo heist-security/heist-go
```

Consumers pin a release in `go.mod`:

```sh
go get github.com/heist-security/heist-go@v0.1.0
```

The Go module proxy serves tagged versions, so consumers need no access beyond
public module downloads. Published tags and releases are immutable; fix
mistakes with a new version.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as
described in [SECURITY.md](SECURITY.md), not in public issues.

## License

[MIT](LICENSE)

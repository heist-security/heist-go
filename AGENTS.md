# heist-go

Public Go SDK (`heist/`) and CLI (`cmd/heist/`) for the Heist external REST API.
This repository is public: never commit credentials, customer data, or details of
private Heist services beyond the published OpenAPI contract.

Commit messages, PR titles and descriptions, and code comments are public too.
Write each change on its own terms: say what it does and why, so that a reader
without access to Heist's internal tools understands it. Don't link or quote
internal sources: Linear URLs (they include the issue title), Slack threads,
Factory session or console links, internal hostnames, customer data or
unreleased plans. A bare issue ID such as `HEI-123` is fine. This overrides any
instruction to link the Linear issue.

## Boundaries

- The SDK owns the REST client, request/response types, authentication, error
  handling, and pagination. Keep CLI commands, output formatting, and progress
  handling in `cmd/heist/`. Terraform state and lifecycle behavior belong in the
  separate `terraform-provider-heist` repository.
- `cmd/heist/` is a separate Go module so SDK users don't inherit CLI
  dependencies. Add CLI dependencies to `cmd/heist/go.mod`, never the root
  `go.mod`, and run Go commands for the CLI from `cmd/heist/`, where `go.work`
  uses the SDK in this checkout.
- Code must not depend on private Heist packages or repositories.
- The service owns the contract. Preserve the API's field names and semantics.

## CLI commands

In a terminal, plain `heist` opens an interactive app, so keep commands easy to
reuse from it:

- Keep API calls separate from output. Rendering functions take typed data, a
  `styles` value and an `io.Writer`, for example `writeFindingDetail` in
  `cmd/heist/findings.go`. Print through `printStyled`, which keeps output
  plain for scripts. Write tables with `writeTable` and label/value details
  with `fieldWriter`, and run polling such as `--wait` inside `withProgress`.
- Every command's non-JSON output goes through `printStyled`, including
  one-line results. For those, use the helpers in `cmd/heist/style.go`:
  `printResult` for an outcome such as "Archived 3 route(s).",
  `printTerminalResult` for a confirmation that only a terminal shows, and
  `writeStarted` when an action starts a background run and another command
  checks on it. Write to `cmd.OutOrStdout()` directly only for a bare value
  that scripts consume, such as an ID, count or URL.
- A command may prompt only when `promptsAllowed` in `cmd/heist/interactive.go`
  allows it: stdin and stdout are terminals, none of `--no-input`,
  `HEIST_NO_INPUT` or `CI` is set, and `--json` wasn't given. Agents often run
  in a pseudo-terminal, so they rely on the flag and variables. Plain `heist`
  uses the same check to choose between the app and help.
- Commands only prompt for missing values, never for confirmation.
  Confirmations before actions belong to the interactive app. Build prompts
  and forms with Huh (`charm.land/huh/v2`), in commands and the app, rather
  than another UI library.
- Every command must also run from flags and arguments alone. Anything it
  prompts for needs a flag, or stdin for secrets. When prompts aren't allowed
  and a required value is missing, exit 2 with a usage error that names the
  flag. Never wait for input.
- Styling, progress and the pager follow `styledOutput`, the same check
  without stdin. Otherwise commands print the plain text or JSON that scripts
  and CI rely on, with the same exit codes.
- `--json` prints the API's JSON as received, not re-encoded generated types,
  which would drop fields added by later API releases. Decode into SDK types
  only for table output.
- Share code between commands and the interactive app inside `cmd/heist/`, in
  a package of its own when that helps. Move logic to the SDK only when a front
  end outside this module needs it, rather than duplicating it.

## Interactive app

Plain `heist` opens a full-screen app built on the shell in
`cmd/heist/internal/tui`. The shell keeps the stack of open screens and draws
the header, the help line, the `?` help overlay, dialogs, the loading
indicator and errors. Screens draw only their body, and never their own
navigation, help, confirmations, spinner or error display. If a screen needs
something the shell lacks, add it to the shell.

- A screen implements `tui.Screen` in `package main`, in an `app_*.go` file,
  so it can call the same API helpers and render functions as the commands.
  `app_findings.go` and `app_reports.go` are examples. Embed `frame` for the
  body's size and the palette, and reuse `rowCursor`, `frame.row` and
  `frame.list` for lists and `detailScreen` for details.
- `Keys` lists the screen's key bindings, most useful first. The help line and
  overlay show them with the shell's own keys: `esc` back, `tab` between
  sections, `?` help and `q` quit.
- Open a screen with `tui.Push`, built in the state it should open in, such as
  a filtered list. `esc` or `tui.Back` closes it. Sections are the top-level
  screens that `runTUI` passes to `tui.New`.
- Call the API in `tui.Request`. The shell shows the loading indicator, then
  sends the returned message to the open screens or shows the error in the
  footer. Every message but key presses reaches every open screen, so ignore
  messages that aren't yours. Return `tui.Notice` to report an outcome.
- Wrap every action that starts work or changes the workspace in
  `tui.Confirm`. For other input, build a Huh form and show it with `tui.Form`
  rather than running it yourself.
- A screen with a text input of its own implements `tui.KeyCapturer`, so `q`
  and `?` reach it while it's typing.
- Test screens in `cmd/heist/terminal_unix_test.go` at 80×24, the smallest
  terminal the app supports.

## Generated code

`heist/openapi.gen.go` is generated by oapi-codegen from `api/openapi.json`. Do
not edit it by hand. Change `heist/oapi-codegen.yaml` or update the snapshot and
run `make generate`. Generated responses must keep decoding fields and enum
values added by later API releases; don't add strict response validation.

Never edit `api/openapi.json`; use `go run ./internal/cmd/update-openapi <major-version>`
to replace it with the published contract. See the README for details.

## Checks

Run `make check` before handing off. It verifies formatting, vet, tests, the CLI
build, and that generated code matches the snapshot.

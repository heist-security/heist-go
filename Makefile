.PHONY: check check-sdk check-cli check-generated lint generate build deps vulncheck pin-sdk

# Run every offline check CI runs. CI also runs vulncheck.
check: check-generated check-sdk check-cli lint

# Download the SDK, CLI, code generator and linter modules. This is the only step that
# needs the network.
deps:
	go mod download
	cd cmd/heist && go mod download
	cd tools && go mod download
	cd tools/lint && go mod download

# SDK: format, vet, and test the public package and the snapshot tooling.
check-sdk:
	test -z "$$(gofmt -l heist internal)"
	go vet ./heist/... ./internal/...
	go test ./heist/... ./internal/...

# CLI: build, format, vet, and test. cmd/heist is its own module; its go.work
# builds it against the SDK in this checkout.
check-cli: build
	test -z "$$(gofmt -l cmd)"
	cd cmd/heist && go vet ./...
	cd cmd/heist && go test ./...

# Fail if generated code is stale relative to api/openapi.json.
check-generated: generate
	git diff --exit-code -- heist go.mod go.sum tools
	test -z "$$(git ls-files --others --exclude-standard -- heist)"

# Lint the SDK and the CLI with golangci-lint (.golangci.yml), pinned in its
# own module so its dependencies stay apart from the other tools. go tool
# -modfile doesn't work in the CLI's workspace, so build the linter once and
# run it in each module.
lint:
	go build -modfile=tools/lint/go.mod -o dist/golangci-lint github.com/golangci/golangci-lint/v2/cmd/golangci-lint
	dist/golangci-lint run ./...
	cd cmd/heist && ../../dist/golangci-lint run ./...

# Report known vulnerabilities in reachable code. Queries vuln.go.dev, so it
# needs network access and is not part of the offline check target. The CLI is
# scanned without the workspace, against the dependency versions it ships with.
vulncheck:
	go tool -modfile=tools/go.mod govulncheck ./...
	cd cmd/heist && GOWORK=off go tool -modfile=../../tools/go.mod govulncheck ./...

generate:
	go generate ./...

build:
	cd cmd/heist && go build -o ../../dist/heist .

# Make the CLI require the SDK version in .release-please-manifest.json, so a
# release PR releases the CLI against the SDK released with it. Before that
# version's tag exists, tools/localsdk serves the SDK at HEAD from a local
# GOPROXY directory, built as the Go module proxy will build it from the tag,
# so go.sum matches the published module. A temporary module cache keeps that
# local copy out of the real one. Needs the network and jq.
pin-sdk:
	@set -e; \
	version="v$$(jq -r '.["."]' .release-please-manifest.json)"; \
	tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
	proxy=https://proxy.golang.org; \
	if ! git ls-remote --exit-code --tags origin "refs/tags/$$version" >/dev/null; then \
		(cd tools && go run ./localsdk -repo .. -rev HEAD -version "$$version" -dir "$$tmp/proxy"); \
		proxy="file://$$tmp/proxy,$$proxy"; \
	fi; \
	cd cmd/heist; \
	export GOWORK=off GOFLAGS=-modcacherw GOMODCACHE="$$tmp/modcache" GOPROXY="$$proxy" \
		GONOSUMDB=github.com/heist-security/heist-go; \
	go get "github.com/heist-security/heist-go@$$version"; \
	go mod tidy

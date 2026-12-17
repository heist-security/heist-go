# Changelog

## [0.19.0](https://github.com/heist-security/heist-go/compare/v0.18.0...v0.19.0) (2026-12-17)


### ⚠ BREAKING CHANGES

* **cli:** `heist reports scopes` is now `heist pentests scopes`, and the SDK's ReportScope types and methods are now PentestScope.

### Features

* **cli:** move scopes to `heist pentests scopes` and add repositories ([#90](https://github.com/heist-security/heist-go/issues/90)) ([454d7ea](https://github.com/heist-security/heist-go/commit/454d7ea9a570df089938b1a19d38bbf69c4e95d2))

## [0.18.0](https://github.com/heist-security/heist-go/compare/v0.17.0...v0.18.0) (2026-12-17)


### ⚠ BREAKING CHANGES

* **sdk:** CreateCredentialResponse.JSON201 is *CreatedCredential instead of *Credential.

### Features

* **sdk:** update the OpenAPI snapshot to 2026-12-17 ([#86](https://github.com/heist-security/heist-go/issues/86)) ([3c073a7](https://github.com/heist-security/heist-go/commit/3c073a71b63075da33e71d63f366bdef9f3e793b))

## [0.17.0](https://github.com/heist-security/heist-go/compare/v0.16.1...v0.17.0) (2026-12-17)


### ⚠ BREAKING CHANGES

* **sdk:** the *Params* string enum and union types for boolean query parameters are now *bool, and InboxItem0 to InboxItem7 are replaced by named variants such as InboxFindingItem.

### Features

* **sdk:** update the OpenAPI snapshot for the HEI-1102 API fixes ([#82](https://github.com/heist-security/heist-go/issues/82)) ([815aae7](https://github.com/heist-security/heist-go/commit/815aae77c4adbee8f27cd9656738205aa45f7dfc))

## [0.16.1](https://github.com/heist-security/heist-go/compare/v0.16.0...v0.16.1) (2026-12-15)


### Bug Fixes

* **deps:** update module github.com/oapi-codegen/runtime to v1.10.0 ([#72](https://github.com/heist-security/heist-go/issues/72)) ([418ad34](https://github.com/heist-security/heist-go/commit/418ad348beee8a6cb40f2f0f985632215b4b3592))

## [0.16.0](https://github.com/heist-security/heist-go/compare/v0.15.0...v0.16.0) (2026-12-15)


### Features

* **cli:** list and show dependencies and their advisories (HEI-974) ([#71](https://github.com/heist-security/heist-go/issues/71)) ([e0a995b](https://github.com/heist-security/heist-go/commit/e0a995bf19c93c8bf5da42889db035413b7e8fca))

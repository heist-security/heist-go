# Changelog

## [0.18.1](https://github.com/heist-security/heist-go/compare/cmd/heist/v0.18.0...cmd/heist/v0.18.1) (2026-12-17)


### Bug Fixes

* **cli:** drop workarounds for API inconsistencies fixed in SDK v0.17.0 ([#92](https://github.com/heist-security/heist-go/issues/92)) ([7e5dc03](https://github.com/heist-security/heist-go/commit/7e5dc0321384d417ce76eaf52c27ab86849d7dab))

## [0.18.0](https://github.com/heist-security/heist-go/compare/cmd/heist/v0.17.0...cmd/heist/v0.18.0) (2026-12-17)


### ⚠ BREAKING CHANGES

* **cli:** `heist reports scopes` is now `heist pentests scopes`, and the SDK's ReportScope types and methods are now PentestScope.

### Features

* **cli:** move scopes to `heist pentests scopes` and add repositories ([#90](https://github.com/heist-security/heist-go/issues/90)) ([454d7ea](https://github.com/heist-security/heist-go/commit/454d7ea9a570df089938b1a19d38bbf69c4e95d2))
* **cli:** print the sign-in test started by credentials create ([#83](https://github.com/heist-security/heist-go/issues/83)) ([8fe9c15](https://github.com/heist-security/heist-go/commit/8fe9c153caedba74076c16c0f4cb089aa91a6409))

## [0.17.0](https://github.com/heist-security/heist-go/compare/cmd/heist/v0.16.0...cmd/heist/v0.17.0) (2026-12-17)


### ⚠ BREAKING CHANGES

* **sdk:** CreateCredentialResponse.JSON201 is *CreatedCredential instead of *Credential.

### Features

* **sdk:** update the OpenAPI snapshot to 2026-12-17 ([#86](https://github.com/heist-security/heist-go/issues/86)) ([3c073a7](https://github.com/heist-security/heist-go/commit/3c073a71b63075da33e71d63f366bdef9f3e793b))

## [0.16.0](https://github.com/heist-security/heist-go/compare/cmd/heist/v0.15.2...cmd/heist/v0.16.0) (2026-12-17)


### ⚠ BREAKING CHANGES

* **sdk:** the *Params* string enum and union types for boolean query parameters are now *bool, and InboxItem0 to InboxItem7 are replaced by named variants such as InboxFindingItem.

### Features

* **sdk:** update the OpenAPI snapshot for the HEI-1102 API fixes ([#82](https://github.com/heist-security/heist-go/issues/82)) ([815aae7](https://github.com/heist-security/heist-go/commit/815aae77c4adbee8f27cd9656738205aa45f7dfc))

## [0.15.2](https://github.com/heist-security/heist-go/compare/cmd/heist/v0.15.1...cmd/heist/v0.15.2) (2026-12-16)


### Bug Fixes

* **cli:** clearer --fail-on help and negative set-limit error ([#78](https://github.com/heist-security/heist-go/issues/78)) ([84de7bf](https://github.com/heist-security/heist-go/commit/84de7bfbfe138985e47fc3af23253a7371713b0f))
* **deps:** update module charm.land/bubbletea/v2 to v2.3.0 ([#79](https://github.com/heist-security/heist-go/issues/79)) ([90eb398](https://github.com/heist-security/heist-go/commit/90eb398377192228a189fb647c0934ebd4434874))
* **deps:** update module github.com/heist-security/heist-go to v0.16.1 ([#63](https://github.com/heist-security/heist-go/issues/63)) ([33f21d7](https://github.com/heist-security/heist-go/commit/33f21d701a273feeaf4803d0e9b10672589530de))
* **deps:** update module github.com/spf13/pflag to v1.1.0 ([#80](https://github.com/heist-security/heist-go/issues/80)) ([75c208f](https://github.com/heist-security/heist-go/commit/75c208f885f698a6189999950d4f4aebd39d86af))

## [0.15.1](https://github.com/heist-security/heist-go/compare/cmd/heist/v0.15.0...cmd/heist/v0.15.1) (2026-12-15)


### Bug Fixes

* **deps:** update module github.com/oapi-codegen/runtime to v1.10.0 ([#72](https://github.com/heist-security/heist-go/issues/72)) ([418ad34](https://github.com/heist-security/heist-go/commit/418ad348beee8a6cb40f2f0f985632215b4b3592))

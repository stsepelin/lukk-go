# Testing lukk-go

The [verification commands](#verification) run from the module root. See [mutation testing](#mutation-testing), [PHP parity](#php-parity) and [compatibility and test scope](#compatibility-and-test-scope) for individual checks and their prerequisites.

## Verification

See the [architecture and security review](REVIEW.md) for the scope, regression tests and operational limits of the December 2026 review.

```sh
go mod verify
go vet -tags 'integration conformance' ./...
go test -count=1 ./...
scripts/databases.sh --mariadb --coverage
go test -tags mutation ./scripts
go run -tags mutation ./scripts -report mutation-report.json
```

The coverage command requires Docker and writes `coverage.out`. It runs every Go package with the race detector and the integration tag, including SQLite, PostgreSQL, MySQL and MariaDB. The final count combines hits for each block across test binaries. Any uncovered statement fails the check, even if `go tool cover` rounds the percentage to 100.0%. Run `go test -tags integration ./...` for a local pass without Docker, or `scripts/databases.sh` for the two server databases alone.

## Mutation testing

Run the complete module from its root with the existing Go toolchain.

```sh
go run scripts/mutation.go -report mutation-report.json
# Recheck one file or location while working on a failure.
go run scripts/mutation.go -match '^sessions\.go:63:' -jobs 2
```

The [runner](scripts/runner.go) discovers packages with `go list -tags integration ./...`. It instruments production Go files in a temporary build overlay, including packages exercised only through their callers. It changes one operator per test process. The [operators](scripts/instrument.go) reverse equality and logical operators, remove negation, move comparison boundaries and swap numeric addition and subtraction. Constant expressions and string concatenation stay intact. The runner leaves the checkout unchanged apart from an explicitly requested report.

The baseline runs each top-level test and records which sites it reaches. Each mutant runs only the tests that reached its site, stopping at the first confirmed failure. The runner clears the three database server test URLs in those processes. The SQLite integration tests and dialect recorders run locally. Real server concurrency, browser and PHP conformance checks run separately.

Every selected mutation counts toward the 100% threshold. A test failure after activating the mutation counts as a kill. After a batch times out or exits unexpectedly, the runner tries the affected tests individually. Only a confirmed test failure can turn that result into a kill. The report marks these retries with `Retried`. Survivors, uncovered sites and unresolved process failures or timeouts fail the check. A failed build, failed baseline or empty selection stops the run. The optional JSON report contains each location, operator change, status and the failing test when available. The **Go backend** workflow enforces the full 100% threshold on pushes, pull requests and manual runs. Its job summary lists the counts by outcome.

## PHP parity

[PHP test inventory and parity checks](PHP_TESTS.md) lists the reference suites and their closest Go tests.

Compare the registered routes, actions, event names, response contracts and maintenance commands with the sibling PHP package. The action inventory maps 28 PHP actions to context-first Go methods. The two remaining policies run inside Go actions. Login rechecks the account and password under lock, and password step-up checks the account’s MFA requirements before issuing a proof or changing a password. This inventory check catches changes to the public surface. It does not evaluate request behavior.

```sh
go test -count=1 -tags conformance -run '^TestPHP(Contract|TestInventory)$' -v
```

The integration suite replays 668 HTTP requests across 84 scenarios from `testdata/scenarios.json`. The reference trace was generated from the sibling PHP working tree based on `ed3035e`. Each backend resolves its own credentials, OTPs, reset links and confirmation proofs. Scenarios include pinned credential changes with missing or mismatched confirmation proofs, the separate account erasure grant, application password rules, host-defined credentials, replacement registration rules, a custom login response, secure, custom-named and local cookies, bcrypt costs before and after login with automatic upgrades enabled and disabled, a host password change during two-factor login, and co-issued tokens with missing, numeric and malformed claims. The trace compares status codes, validation messages and summaries, token claim names and lifetimes, user-resource abilities, session rotations, lockout metadata, cookie attributes, `WWW-Authenticate` challenges and `Retry-After` values in timed scenarios. Timed cases advance both backends’ clocks to compare reset link replacement and expiry, expired reset exports, claim deadlines, replay grace, temporary lockout release, access expiry, MFA age after refresh and the last usable second of confirmation and OTP challenges. Both suites assert the cache headers on built-in responses containing private data and the public cache lifetime and content type of the key set. The trace omits generated secrets and absolute timestamps.

Three real-ceremony PHP passkey cases check cross-origin confirmation, a wrong owner handle and a repeated signature counter. Three additional PHP guard cases compare inherited settings, overrides, and explicit zeros. They check the secondary route list, login and refresh lifetimes, failed passwords, and the per-account challenge limit across distinct callers. Ten command observations check release outcomes, pruning, secret output and key generation without saving key material.

The tests below require PHP CLI with OpenSSL. The link, token and session-record comparisons also need the sibling PHP package and Composer dependencies. The record comparison checks 29 values against PHP, including legacy lists, invalid timestamps, Unicode, escaped slashes and exact length limits. The link test uses Laravel’s URL generator and verifies signatures in both directions. The token comparison covers independently issued PHP sessions and signs and verifies tokens in both directions for HS256/384/512, RS256/384/512 and ES256/384. ES512 compares public P-521 keys only. The installed PHP JWT library lacks ES512 signing and verification. Go also checks a future issued-at time even when the token specifies a valid not-before time.

```sh
go test -count=1 -tags conformance ./cmd/lukk -run '^TestPHPEncryptedSigningKey$' -v
go test -count=1 -tags 'integration conformance' -run '^TestPHP(TokenConformance|TokenBoundaries|VerificationLink|SessionAuthentication)$' -v
```

To check the HTTP, guard and command results against a fresh PHP run, use the sibling checkout with its Composer development dependencies and the local Docker image `php:8.5-cli-bookworm`. The script copies the testbench into a disposable container with networking disabled. It leaves the PHP checkout untouched.

```sh
scripts/compare-php.sh
```

Run `scripts/compare-cases.sh` to execute all Pest datasets with targeted observations in a temporary copy. It requires PHP CLI, the sibling Composer installation, Docker with PostgreSQL 17 and a free loopback port 55432. The script creates two databases on the same disposable PostgreSQL server so the two packages can run registration races independently. The [case report](testdata/php-cases.tsv) lists the operations compared for each case. The [runtime list](testdata/php-runtime.tsv) explains each case without a direct comparison. The replay rejects new gaps and stale entries even when refreshing the report. See [PHP_TESTS.md](PHP_TESTS.md) for what those comparisons establish.

When intentionally changing the contract or adding scenarios, run `scripts/compare-php.sh --update` and review the resulting trace. The command also runs the Go comparison. The normal integration suite uses the saved trace without Docker or a PHP checkout.

The following checks require the sibling `../lukk-js` workspace with its existing pnpm dependencies. The browser suite also requires built client packages, OpenSSL and Playwright Chromium. Set `LUKK_CHROMIUM` to use an existing executable. Keep ports 3100, 3101, 8010 and 8443 free. Tests use temporary databases and loopback servers.

```sh
go test -count=1 -tags conformance -run '^TestClient$' -v
go test -count=1 -tags 'integration conformance' -run '^Test(PasskeyAction|ExternalPasskey|PHPCredential)Conformance$' -v
LUKK_RUN_NUXT=1 go test -count=1 -tags conformance -run '^TestNuxt$' -timeout 12m -v
```

The client suite covers both token transports with HS256, ES256, ES384, RS256 and all three ML-DSA parameter sets plus a minimal configuration. Use Node 24.11 or newer for the independent AKP key checks. The direct passkey action test uses Node 24 to run the sibling client's TypeScript software authenticator. It creates a credential, signs in, checks replay rejection and confirms the new session. The external passkey test checks that registration and confirmation stay bound to the co-issued session. The PHP credential test also requires PHP CLI and the sibling's Composer dependencies. It registers a software authenticator through the PHP package, imports its encrypted credential and signs in with Go. It checks PHP bcrypt passwords and recovery codes using the same account. The browser suite builds and tests the existing Nuxt BFF/SSR, direct SPA and generated static apps. Feature-dependent tests skip when their feature is off.

## Compatibility and test scope

Direct refresh callers can use `errors.As` with `*lukk.InvalidRefreshTokenError` to distinguish `unknown`, `expired`, `revoked`, `reuse` and `unclaimed` for internal metrics. Keep the reason private. The HTTP response is the same 401 for all five. A shared family revocation observed during rotation is recorded locally before the refusal commits. Expiry of the shared marker cannot restore the session.

Rotation checks expiry, replay grace and first-use deadlines after acquiring the database locks. If a live token’s grant conflicts with the preflight read, `errors.Is(err, lukk.ErrRefreshReadConflict)` identifies a rolled-back operation. The caller can retry with the same refresh token. The default fork threshold is three live successors and the minimum is two. A failed fork listener is logged after commit and the caller still receives its token pair.

Session families and token history omit pinned grants and authentication methods from automatic JSON output. `ExportAccount` explicitly includes the sign-in methods and time when known. Each method must fit in 64 bytes and the PHP-escaped JSON list in 256 bytes. Go keeps ordinary methods space-separated. Opaque names containing whitespace or NUL use a tab marker followed by the JSON list contents so they cannot introduce extra factors. Go checks the stored methods again before rotation and export.

The built-in refresh repository stores rotation times as Unix seconds. Custom repositories that read a local datetime without an offset can call `ResolveRotationTime(read, now)` with the writer’s location on `read`. If a clock change repeats an hour, the helper selects the latest matching instant up to five seconds ahead of the reading host. If every candidate is later, it preserves the input instant.

A custom repository can supply `AuthenticationJSON` on `models.Family` and `models.SessionRecord` when it holds PHP-format sign-in evidence. Use `SessionAuthentication.Encode()` and `DecodeSessionAuthentication` for the object with `amr` and `auth_time`, or read an older bare list. A nil pointer uses the Go columns. An explicitly empty record means the evidence is unknown. A missing sign-in time stays absent on refresh and cannot satisfy recent MFA. This option does not import sessions.

Passkey ceremonies use the same WebAuthn implementation for HTTP and direct Go callers. The default ceremony issues a fresh 16-byte challenge for each registration, login and confirmation. For registration, send the returned creation options to the browser. For login and confirmation, send the request options and keep the returned ceremony ID with that operation. Pass the browser's JSON credential as a `map[string]any`. A `PasskeyAssertion` pairs that credential with its ceremony ID. A failed verification consumes the ceremony. Request fresh options before retrying.

The installed guard uses Laravel Go's stateless request authentication. Standalone routers can also apply `auth.Via(server.Authenticate)` followed by `RequireConfirmation()`. Confirmation checks the guard that authenticated the request. Lukk manages its own refresh families and session-bound confirmation proofs. A Laravel session cookie alone cannot authenticate a Lukk bearer route. Guards using the same account store share passwords, TOTP and recovery codes. Installed multi-guard packages scope passkeys to the selected guard. Use distinct host models and namespaces or separate connections for independent accounts. Guard names alone do not restrict membership.

The database script starts disposable MySQL 8.4 and PostgreSQL 17 containers on loopback. It tests the Laravel database cache adapter and real row locks with competing registration, login, refresh and revocation requests. CI also uses `--mariadb` to include MariaDB 11.4 with InnoDB snapshot isolation enabled. To exercise another MariaDB version, set `LUKK_TEST_MARIADB` to a fresh `mariadb://` database and run `go test -count=1 -race -tags integration -run '^TestDatabaseEngines$/^MARIADB$' .` directly. Never point these tests at populated databases.

The workflow requires 100% statement coverage across the Go module. The client and browser tests need the sibling checkout and run separately. The [PHP inventory](PHP_TESTS.md) maps 120 of 123 test files to related Go checks. Three files cover PHP tooling or language conventions. This mapping tracks test subjects and cannot establish assertion-by-assertion equivalence. The Go package supports public UUIDs and ULIDs over numeric local keys and uses its own database schema. The offline importer accepts supported accounts and credentials from the host. It does not transfer active sessions. PHP model subclasses, PHP session rows, and PHP service-container bindings cannot be reused directly.

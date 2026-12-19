# PHP test comparison

Pest lists 2,147 cases across 123 files, including expanded datasets. The table maps each file to a Go test covering the same subject, or marks it PHP-specific. A link is a starting point for review. It does not imply that every assertion in that file has been ported.

## What the case report measures

[php-cases.tsv](testdata/php-cases.tsv) contains one row per expanded Pest case. The first column is its exact identity from Pest, including the dataset. The second column lists operations whose observed PHP results were compared with Go. A dash points to the exact case in [php-runtime.tsv](testdata/php-runtime.tsv), which names the relevant Go check where one exists and explains the platform difference.

The comparison executes the original PHP assertions. [The observer](testdata/observe-cases.php) wraps selected calls in a temporary testbench. [The Go replay](php_cases_test.go) checks the results for those same inputs. Validation uses the original form payloads, configured identifier and uniqueness preconditions. For invalid UTF-8 identifiers, the observer transports the original bytes as Base64 and skips its own uniqueness query. Go restores the bytes before validating the request. [The guard replay](php_guard_cases_test.go) uses two host providers with colliding IDs and compares account survival, exported data, credential lookup, deletion and duplicate handling. Observing a helper in an endpoint test establishes the helper result only. It does not prove that the entire endpoint or each assertion is identical.

The current run matched **23,874 observations from 2,115 of 2,147 cases**. Pest executed 7,320 assertions during the replay. A case may invoke several compared operations, or invoke the same one repeatedly. An observation can also compare a public outcome across different representations. For example, PHP shields stack parameters and Go checks credential disclosure in errors, formatting and structured logs.

The [runtime checks](php_runtime_cases_test.go) account for the other 32 cases separately. All run in Pest. The replay runs the corresponding Go tests for 14 cases involving schema probes, guard configuration and disabled routes. The other 18 cover PHP tooling and framework facilities only. These include seven PHPUnit mutation-filter cases, two Composer checks, six Artisan publishing checks, the cached configuration merge, a PHP source scan and the package class extensibility check. The report rejects a new gap, a duplicate, a stale entry or a missing native test even during `--update`. The two groups are excluded from the direct comparison count. Standalone Go CI runs `TestRecordedCaseInventory` against the saved report, including the native checks. Live replay requires the sibling PHP checkout.

| Area | Cases with at least one comparison | What the replay checks |
| --- | ---: | --- |
| Multi-guard account deletion | 12 / 12 | [Account and session ownership](php_guard_cases_test.go), [credential isolation, duplicate handling, challenge rejection and pruning](php_passkey_cases_test.go) |
| Lockout feature and repository | 86 / 86 | [Operator actions and committed counters](php_config_cases_test.go), [release events, overlapping writes and stored state](php_lockout_cases_test.go) |
| Registration on PostgreSQL | 4 / 4 | [Competing inserts and updates](php_registration_cases_test.go) on separate connections, caller transaction survival, and an unrelated unique index |
| Registration action | 12 / 12 | [Duplicate wording, insert races, unrelated unique constraints and caller transaction survival](php_registration_cases_test.go) |
| Passkey repository, challenge store, WebAuthn ceremony and integration | 54 / 54 | [Metadata, counters, origin and response checks](php_passkey_cases_test.go), [single use and competing pulls](php_challenge_cases_test.go) |
| TOTP provider and recovery codes | 22 / 22 | [Seed format, provisioning, code acceptance, replay and factor removal](php_factor_cases_test.go), plus recovery set sizing |
| JWT asymmetric keys | 29 / 29 | [Key loading, reuse and verification using fresh synthetic keys](php_token_cases_test.go) |
| Key and secret commands | 20 / 20 | [Exit status, key layout and environment file changes](php_command_cases_test.go) |
| Response contracts | 13 / 13 | [Token transport, cookie flags, caching and redirects](php_response_cases_test.go) |
| Repeated local hour | 16 / 16 | [Local rotation time resolution](php_cases_test.go) and [separate native rotation tests](php_regressions_test.go) |

The PHP replay works on temporary copies. Registration races use two separate databases on one disposable PostgreSQL server. The [Go tests](registration_test.go) also check the caller’s final write and commit or rollback on MySQL and PostgreSQL. It uses synthetic inputs and compares credential properties without saving private keys, authenticators or issued tokens in the case report. Two fixtures can reach the same committed counter or rejection through different database locking or library exception paths. The replay compares the recorded outcomes.

## Runtime differences

- PHP checks Laravel cache broker invalidation without a SQL reset table. Go uses its configured reset repository. Replay observes shared operations within these cases. Laravel cache semantics, log serialization and the PHP class extensibility check stay in Pest.

- A Go database user has a positive local ID. `SubjectUsers` can bind public strings such as `"0"` or `"-5"` to that ID. A malformed negative integer is rejected before a lookup.
- The standalone CLI loads one active signing key and optionally a matching public key. Go applications can use `Config.SetPublicKeys` for named PEM sources or `Config.Previous` for parsed verification keys.
- PHP can boot with no cached Lukk configuration block. Registering a Go package requires explicit issuer, audience and signing material. A typed Go guard has one account provider. The custom provider comparison uses `HostUsers.ProviderScope` to distinguish selection rules for two bindings to the same namespace. The test does not require an LDAP server.
- PHP stores recovery codes in a list. Go counts spendable digest rows, excluding malformed lengths. A passkey timeout sent as a string cannot populate the Go integer field. The comparison checks the omitted timeout after that type error. An absent token leaves the password assurance check idle. A password action still requires authentication.
- The session replay compares issuance times, deadlines and outcomes. Go stores issuance state in SQL and prunes it explicitly. PHP uses expiring cache entries. The PostgreSQL snapshot control exercises the engine directly. [Revocation tests](refresh_repository_test.go) separately check late arrivals, empty batches and transaction rollback.
- PHP reads Eloquent provider configuration and can inspect multiple hashing drivers. Go uses typed providers and verifies bounded bcrypt and Argon2id hashes. [Argon2id interoperability](argon2id_conformance_test.go) checks the PHP and Go encoders against each other. Both take a conservative approach to opaque passwords and use the strongest available account factor for passkey confirmation.
- Go checks issued-at even when a token has a not-before claim. A two-factor challenge requires the original sign-in binding, and login requires its configured lockout store throughout verification. Optional account export and cleanup tolerate absent counter tables.
- PHP uses a cache marker for each TOTP seed and code. Go records the last accepted time step under a database lock. Both reject immediate replay. Go also rejects older steps after a newer one succeeds, even within the configured drift window.
- PHP and Go use different recovery-code storage, credential serialization and transliteration tables. The Go tests check the relevant public behavior. Some PHP-only reflection, service-container and Composer assertions have no direct Go equivalent.

## Missing tests in the PHP reference suite

[Three additional Pest cases](testdata/PhpPasskeyTest.php) now run against the PHP package through `scripts/compare-php.sh`. They live alongside the Go conformance fixtures so the original PHP suite stays unchanged.

| Scenario | Existing PHP coverage | Additional check |
| --- | --- | --- |
| Cross-origin confirmation | `Feature/PasskeyIntegrationTest.php:80` rejects cross-origin registration and login. | Sign a real step-up challenge with `crossOrigin: true` and require HTTP 422 with no confirmation token. |
| Mismatched user handle | `Feature/PasskeyIntegrationTest.php:304` checks matching and omitted handles. | Present a valid assertion with a different owner handle and require HTTP 422 with no confirmation token. |
| Repeated nonzero counter | `Feature/PasskeyTest.php:225` uses the fake ceremony. `Feature/PasskeyIntegrationTest.php:72` tests an advancing counter. | Sign two distinct challenges with the same nonzero counter. Require one success, one refusal and exactly one clone event. |

The [Go ceremony tests](passkeys_test.go) exercise the same outcomes using an independent software authenticator.

## Missing Go checks added from PHP

- **Registration conflicts.** `Concurrency/RegisterRaceTest.php:108` keeps unrelated unique violations as storage errors. Go previously returned an identifier validation error for every unique constraint. [TestRegistrationConflict](registration_test.go) checks both outcomes on SQLite, MySQL and PostgreSQL.
- **Deletion veto.** `Feature/AccountDeletionTest.php:136` requires a listener failure to preserve the account while its sessions stay revoked. [TestListenerFailureBoundaries](middleware_failures_test.go) checks the user, access token and refresh token after the veto.
- **Lockout timing.** `Unit/DatabaseLockoutRepositoryTest.php:125` covers an application clock behind the stored lock. [TestLockoutClockSkew](lockouts_test.go) checks the PHP retry hint while preserving the enforcement deadline.
- **Recovery code format.** `Unit/RecoveryCodeTest.php:9` requires two groups of ten alphanumeric characters. [TestRecoveryCodeFormat](php_regressions_test.go) checks 50 distinct values. Previously issued codes remain redeemable.
- **Other newly exercised cases** include the three rotation outcomes in `Feature/RepeatedHourTest.php:69–106`, the guest response without an Accept header in `Feature/JsonErrorRenderingTest.php:21`, cross-origin WebAuthn in `Feature/PasskeyIntegrationTest.php:80`, the login spelling variants in `Concurrency/IdentifierRespellingTest.php` and all 13 reset validation rows in `Unit/ResetPasswordRequestTest.php`.
- **Read isolation.** `Unit/PreReadIsolationTest.php:23,91` and `Feature/PasswordRaceTest.php:179` exercise stale reads. [TestAuthenticationWithLaggingReplica](php_regressions_test.go) uses separate SQLite databases for a current writer and an empty replica with sticky reads off. [TestRefreshPreflightCannotRunHooksInsideTransaction](rotation_test.go) covers a mismatch between preflight and locked reads.
- **Request validation.** [TestRequestRules](request_rules_test.go) exercises the form, challenge, passkey and identifier rule groups from `Unit/FormRequestRulesTest.php` and registration field checks from `Unit/RegisterRequestTest.php`. It checks field errors and messages. PHP also inspects framework rule names.

## Additional parity checks

| PHP source under `tests/` | Go regression coverage |
| --- | --- |
| `Isolated/AccountDeletionMultiGuardTest.php` | [Account erasure and database upgrades](guard_erasure_test.go), [installed guard credentials](passkey_guards_test.go) and [host provider identities](host_users_test.go) cover separate and shared owners, rollback, ID reuse and orphan pruning. |
| `Unit/PasskeyAssuranceTest.php` | [Passkey assurance](passkey_assurance_test.go) checks password placeholders, custom providers, credential verification and step-up options. |
| `Feature/LoginTest.php` | [Login regressions](custom_auth_parity_test.go) cover malformed login data, custom authentication refusal and failed optional password upgrades. |
| `Feature/TwoFactorTest.php` | [Two-factor behavior](twofactor_parity_test.go) covers missing seeds, stale confirmation, challenge budgets, verification changes, concurrent redemption and session revocation. |
| `Unit/DatabaseLockoutRepositoryTest.php` | [Counter operations](lockout_parity_test.go) cover release races, retry timing, missing targets, legacy timestamps and pruning. [TestReservationRollsBackPendingIdentifierLock](reservation_failure_test.go) checks that a failed reservation rolls back the identifier lock. |
| `Unit/TokenTest.php`, `Unit/SessionAuthenticationTest.php` | [Signed token boundary comparison](token_boundaries_conformance_test.go) and [session method storage](session_methods_test.go) cover fractional timestamps, numeric strings, invalid Unicode and opaque authentication method names. |
| `Unit/FormRequestRulesTest.php`, `Unit/RegisterRequestTest.php`, `Unit/ResetPasswordRequestTest.php` | [Validation replay](php_cases_test.go) compares field messages in order. The shared HTTP scenarios also check summaries and response shapes. |
| `Feature/AccountExportTest.php:289,301`, `Feature/AccountDeletionTest.php:362,376,481,493` | [Account artifacts](account_artifacts_test.go) cover expired requests, absent tables, and custom passkey storage. [Reset storage](reset_repository_test.go) checks the selected database and isolation between accounts. |
| `Feature/PasswordResetTest.php:172,363,383,416`, `Feature/ChangePasswordTest.php:576–621` | [Reset storage](reset_repository_test.go) checks concurrent redemption, email changes, resend limits, and broker outages. [Directory tests](host_connection_test.go) check rollback on a shared directory and reset connection. [Shared scenarios](testdata/scenarios.json) compare timed link replacement and revocation after password changes against PHP. |
| `Unit/RotateRefreshTokenTest.php:424–525` | [Rotation](rotation_test.go) checks conflicts with and without mint callbacks, retries, deadlines crossed while waiting for locks, fork thresholds and listener failures. |
| `Unit/DatabaseRefreshTokenRepositoryTest.php:40` | [Revocation](revocation_test.go) inserts a session during denylist publication and verifies that the local write affects exactly the published families. |
| `Unit/TokenTest.php:319,489` | [Configuration](cmd/lukk/main_test.go), [wire claims](issuer_test.go) and [PHP token exchange](tokens_conformance_test.go) cover numeric lifetimes and empty audience entries. |
| `Isolated/RouteManifestTest.php:55,67,100` | [Package routes](package_test.go) run host API middleware on both guards and the named email verification link, including a browser redirect. |
| `Feature/AbilitiesTest.php:280,350,375,903,1032` | [Middleware](middleware_failures_test.go), [assumed grants](verified_token_test.go) and [local pin enforcement](issuer_test.go) cover guests, other guard models, edited principals, empty grants and a custom issuer omitting the pin. |
| `Feature/AbilitiesTest.php:1246–1350` | [Ability diagnostics](policy_test.go) test escaped names, invalid UTF-8, truncation boundaries and the deduplicated grant size. |
| `Unit/AbilitiesTest.php:132,185–205`, `Unit/RateLimitKeyTest.php` | [Direct policy lookups](mint_policy_test.go) check absent and empty grants, callback context, canonical subjects, transaction visibility and application overrides. [Caller keys](throttle_test.go) cover partial bytes, prefix bounds and exact address embeddings. |
| `Unit/UnclaimedSessionsWindowTest.php:22`, `Unit/ChallengeTokenTest.php:375` | [Claim windows](config_test.go) check the lower and upper clock tolerance bounds before calculating deadlines. |
| `Feature/PasswordNormalizationTest.php:90,199,265` | [Password policy tests](password_policy_test.go) check Laravel defaults, custom messages, rule failures, validation of the stored spelling, and reset link reuse after a rejected password. The HTTP comparison uses a mixed case, number and length policy on all three write paths. |
| `Feature/LoginTest.php:578–671,797–813`, `Feature/ChangePasswordTest.php:426–465` | [Password races and derivation costs](password_login_test.go) cover simultaneous upgrades, reset conflicts, spellings, attempt counts, and subject reassignment. [Shared scenarios](testdata/scenarios.json) compare stored bcrypt costs after successful and failed logins. |
| `Feature/ConfigDegradationTest.php:220`, `Unit/RefreshCookieTest.php` | [Application defaults](authentication_test.go), [standalone overrides](cmd/lukk/main_test.go) and [cookie scenarios](differential_test.go) cover issuer and RP labels, custom cookie names, rotation and logout. |
| `Concurrency/RegisterRaceTest.php:41,75,93` | [Registration transactions](registration_test.go) cover duplicate sign-ups under repeatable read, a changed row, savepoints, caller commit and rollback, and deferred notification. The provider tests also cover Laravel host users. |
| `Feature/LoginSpellingTest.php:94–159` | [Login spelling](login_spelling_test.go) covers integer phone columns, leading zeroes, signs, decimals, stringable and opaque model fields, custom providers and lockout accounting. |
| `Feature/PasskeyIntegrationTest.php:291,328` | [Ceremony timeouts](passkey_timeout_test.go) check all three response shapes and expiry with signed assertions. [CLI settings](cmd/lukk/main_test.go) cover malformed strings where untyped input enters Go. |
| `Feature/AccountExportTest.php:143,151` | [Account counters](account_lockouts_test.go) exercise unpublished tables and a PHP-format lockout table. Export and erasure use the same guard and public subject, including pre-0.7 plaintext counters. |
| `Isolated/AccountDeletionMultiGuardTest.php:24,115,159` | [Host accounts](host_users_test.go) exercise separate namespaces with colliding IDs and emails, signed ceremonies, export, erasure and pruning. A shared namespace intentionally shares the account. |
| `Concurrency/ChangePasswordObserverTest.php`, `Isolated/AccountDeletionCrossConnectionTest.php` | [Directory tests](host_connection_test.go) exercise native model observers, rollback after a deletion veto or failed local write, and successful erasure across two connections. |
| `Feature/TwoFactorTest.php:57,983`, `Unit/RecoveryCodesTest.php` | [Enrollment limits and seed handling](enrollment_test.go) and [trusted recovery operations](recovery_test.go) cover pending factors, concurrent use, wrong guesses without writes and cancellation. |
| `Feature/RotateSchemaProbeTest.php` | [Refresh query capture](rotation_test.go) checks the first rotation against a fixed schema. Go uses migrations and has no runtime optional-column discovery. |
| `Unit/QueuedEventSerializationTest.php`, `Unit/SensitiveParameterTest.php` | [Stored Laravel queue payloads](events_queue_test.go) omit credentials. [Go diagnostics](redaction_test.go) redact credential structs passed to fmt and slog. Raw arguments have no PHP-style sensitive parameter attribute. |
| `Unit/TestSuiteLayoutTest.php` | [Suite discovery](suite_test.go) checks test files against Go's build tags. |
| `Unit/RotateRefreshTokenTest.php:146,166,194` | [In-flight revocation and rejection reasons](rotation_test.go) cover early and late denylist changes, failed reads and writes, replay after marker expiry, and one uniform HTTP error. |
| `Unit/HubTest.php`, `Feature/AccountExportTest.php` | [Refresh history](sessions_test.go) checks individual token rows, rotation, revocation, guard ownership and repository failures. [Serialization](models/models_test.go) omits sensitive fields. |
| `Unit/AmrClaimTest.php`, `Unit/SessionAuthenticationTest.php` | [Method limits and record decoding](session_authentication_test.go) and [repository rotation](sessions_test.go) cover malformed records, old lists, time zero, missing sign-in time, step-up and export. The [live PHP comparison](session_authentication_conformance_test.go) checks the encoded results byte for byte. |
| `Unit/VerifiedTokenTest.php`, `Isolated/MultiGuardAbilitiesTest.php` | [Verified tokens](verified_token_test.go) cover per-request lookup, active guard selection, ambiguous grants, model identity, database isolation and independent snapshots. |

Three files are specific to PHP tooling or language conventions. `Unit/ClassExtensibilityTest.php` enforces PHP class extensibility. Go uses interfaces for extension. `Unit/OptionalDependencyTest.php` checks Composer suggestions at runtime. Go resolves imports at build time and uses `go mod verify` for module integrity. `Unit/MutationFilterTest.php` checks Pest's filtering expressions. The [Go mutation runner](scripts/runner.go) uses the Go syntax tree.

## Reproducing the comparison

Run `vendor/bin/pest --list-tests --colors=never` in the sibling PHP package to count cases. Run `go test -count=1 -tags conformance -run '^TestPHP(Contract|TestInventory)$' .` here to check the PHP surface and test-file inventory. Run `scripts/compare-php.sh` for the live response comparison. The inventory check detects added, removed and renamed files and broken Go references. For the full case comparison, run `scripts/compare-cases.sh` from the Go module. It needs a local PHP CLI and Composer-installed sibling, Docker, and port 55432 free for the disposable PostgreSQL 17 test server. It refuses to enable the PHP concurrency suite until its own database starts. The script compares the exact case roster and operation lists against the checked-in report. Use `LUKK_CASE_REPORT="$PWD/cases.new.tsv" scripts/compare-cases.sh` to inspect changes. Review the differences before refreshing with `scripts/compare-cases.sh --update`. A renamed dataset changes the report even if the case count stays the same.

## File inventory

| PHP test file under `tests/` | Cases | Related Go test |
| --- | ---: | --- |
| `Concurrency/ChangePasswordObserverTest.php` | 1 | [TestDirectoryAccounts](host_connection_test.go) |
| `Concurrency/CoIssuerTokenTest.php` | 29 | [TestCoIssuedSessionActions](external_sessions_test.go) |
| `Concurrency/IdentifierRespellingTest.php` | 16 | [TestIdentifierRespellings](php_regressions_test.go) |
| `Concurrency/LockoutRaceTest.php` | 1 | [TestSessionRaces](race_test.go) |
| `Concurrency/RefreshRevokeRaceTest.php` | 9 | [TestRefreshCallbacksCanRevokeBeforeRotation](rotation_test.go) |
| `Concurrency/RegisterRaceTest.php` | 4 | [TestRegistrationCallerTransaction](registration_test.go) |
| `Feature/AbilitiesTest.php` | 96 | [TestGuardAbilityMiddleware](middleware_test.go) |
| `Feature/AccountDeletionTest.php` | 31 | [TestListenerFailureBoundaries](middleware_failures_test.go) |
| `Feature/AccountExportTest.php` | 23 | [TestAccountRepositoryBoundaries](account_boundaries_test.go) |
| `Feature/AuthEndpointsTest.php` | 42 | [TestPHPBehavior](differential_test.go) |
| `Feature/AuthenticatorEventsTest.php` | 8 | [TestLaravelGuardAndLoginLifecycle](authentication_test.go) |
| `Feature/BcryptLengthTest.php` | 32 | [TestPasswordLengthAsStored](security_test.go) |
| `Feature/CachePasswordBrokerTest.php` | 8 | [TestResetStore](reset_repository_test.go) |
| `Feature/ChangePasswordTest.php` | 33 | [TestPasswordActions](step_up_test.go) |
| `Feature/ConfigDegradationTest.php` | 94 | [TestInvalidConfig](config_test.go) |
| `Feature/ConfirmationTest.php` | 25 | [TestSessionBoundConfirmationAndClaim](routes_test.go) |
| `Feature/Console/GenerateKeysTest.php` | 7 | [TestGenerateKeys](commands_test.go) |
| `Feature/Console/GenerateSecretTest.php` | 14 | [TestSecretCommandEnvironment](commands_test.go) |
| `Feature/Console/PruneTest.php` | 4 | [TestPruneCommand](commands_integration_test.go) |
| `Feature/Console/ReleaseLockoutTest.php` | 13 | [TestReleaseCommandIdentifiers](commands_integration_test.go) |
| `Feature/ContractSwapTest.php` | 6 | [TestConfiguredStoresOwnLookups](repository_test.go) |
| `Feature/CookieModeLoginCsrfTest.php` | 19 | [TestGuardCookieTransport](responses_test.go) |
| `Feature/EmailVerificationTest.php` | 16 | [TestVerificationActions](verification_test.go) |
| `Feature/GuardTest.php` | 42 | [TestLaravelPackage](package_test.go) |
| `Feature/JsonErrorRenderingTest.php` | 3 | [TestGuestJSONWithoutAccept](php_regressions_test.go) |
| `Feature/JwksTest.php` | 10 | [TestPublicVerifierAlgorithms](issuer_test.go) |
| `Feature/LockoutTest.php` | 54 | [TestLockoutContract](security_test.go) |
| `Feature/LoginSpellingTest.php` | 8 | [TestLoginSpelling](login_spelling_test.go) |
| `Feature/LoginTest.php` | 66 | [TestAuthenticationActions](authentication_test.go) |
| `Feature/LogoutTest.php` | 63 | [TestLogoutReuse](throttle_test.go) |
| `Feature/ModelConnectionTest.php` | 8 | [TestGuardConnectionMaintenance](package_test.go) |
| `Feature/MultiGuardConfigTest.php` | 8 | [TestGuardSettings](package_test.go) |
| `Feature/PasskeyIntegrationTest.php` | 17 | [TestPasskeySignedCeremonies](passkeys_test.go) |
| `Feature/PasskeyTest.php` | 81 | [TestPasskeyActions](passkey_actions_test.go) |
| `Feature/PasswordNormalizationTest.php` | 23 | [TestStoredPasswordRules](extensions_test.go) |
| `Feature/PasswordRaceTest.php` | 23 | [TestChallengeBoundToPassword](enrollment_test.go) |
| `Feature/PasswordResetTest.php` | 28 | [TestResetChecksEmailAndPasskeysAtomically](account_boundaries_test.go) |
| `Feature/PasswordStepUpLevelTest.php` | 55 | [TestSignInTimeForPasswordStepUp](tokens_test.go) |
| `Feature/RateLimitTest.php` | 24 | [TestSubjectBudgets](throttle_test.go) |
| `Feature/RegistrationTest.php` | 26 | [TestRegistrationPolicyRefusals](registration_test.go) |
| `Feature/RepeatedHourTest.php` | 16 | [TestRefreshDuringRepeatedHour](php_regressions_test.go) |
| `Feature/RetryAfterTest.php` | 5 | [TestLockoutClockSkew](lockouts_test.go) |
| `Feature/RotateSchemaProbeTest.php` | 8 | [TestRefreshQueries](rotation_test.go) |
| `Feature/ScheduleTest.php` | 2 | [TestPruneCommandSchedule](commands_integration_test.go) |
| `Feature/SessionClaimTest.php` | 35 | [TestSessionBoundConfirmationAndClaim](routes_test.go) |
| `Feature/TwoFactorTest.php` | 75 | [TestTwoFactorReplayAndRecovery](routes_test.go) |
| `Isolated/AccountDeletionCrossConnectionTest.php` | 3 | [TestDirectoryAccounts](host_connection_test.go) |
| `Isolated/AccountDeletionDisabledTest.php` | 1 | [TestDisabledFeatureRoutes](routes_test.go) |
| `Isolated/AccountDeletionMultiGuardTest.php` | 12 | [TestInstalledHostGuards](host_users_test.go) |
| `Isolated/ChangePasswordDisabledTest.php` | 1 | [TestDisabledActions](account_boundaries_test.go) |
| `Isolated/CustomPathTest.php` | 1 | [TestGuardRouteIsolation](guard_parity_test.go) |
| `Isolated/DegradedIdentityTest.php` | 6 | [TestInvalidSubjectMapping](user_provider_test.go) |
| `Isolated/FalsyGuardsTest.php` | 1 | [TestGuardRouteIsolation](guard_parity_test.go) |
| `Isolated/LimiterConfigTest.php` | 6 | [TestSubjectBudgets](throttle_test.go) |
| `Isolated/LimiterDefaultsTest.php` | 9 | [TestLoginThrottle](routes_test.go) |
| `Isolated/LogoutAllDisabledTest.php` | 3 | [TestDisabledFeatureRoutes](routes_test.go) |
| `Isolated/MultiGuardAbilitiesTest.php` | 10 | [TestGuardAbilityMiddleware](middleware_test.go) |
| `Isolated/MultiGuardTest.php` | 28 | [TestLaravelPackage](package_test.go) |
| `Isolated/MultiGuardTwoFactorTest.php` | 9 | [TestPerGuardTwoFactor](guard_parity_test.go) |
| `Isolated/PasskeyPruneMultiGuardTest.php` | 5 | [TestInstalledHostGuards](host_users_test.go) |
| `Isolated/PerGuardSecurityConfigTest.php` | 2 | [TestGuardVerificationAndWindows](guard_parity_test.go) |
| `Isolated/RegisterDisabledTest.php` | 1 | [TestDisabledActions](account_boundaries_test.go) |
| `Isolated/RouteManifestTest.php` | 2 | [TestPHPContract](php_contract_test.go) |
| `Isolated/RoutesOffTest.php` | 3 | [TestDisabledActions](account_boundaries_test.go) |
| `Isolated/TwoFactorPerGuardTest.php` | 3 | [TestPerGuardTwoFactor](guard_parity_test.go) |
| `Isolated/TwoFactorUnsetTest.php` | 4 | [TestUnsetTwoFactor](guard_parity_test.go) |
| `Isolated/UserProviderResolutionTest.php` | 2 | [TestLaravelUsers](laravel_users_test.go) |
| `Isolated/UsernameTest.php` | 4 | [TestUsernameRegistration](routes_test.go) |
| `Unit/AbilitiesTest.php` | 20 | [TestGrants](policy_test.go) |
| `Unit/AmrClaimTest.php` | 8 | [TestAuthenticationMethodBounds](session_authentication_test.go) |
| `Unit/AsymmetricTokenTest.php` | 29 | [TestPHPTokenConformance](tokens_conformance_test.go) |
| `Unit/CacheDenylistTest.php` | 3 | [TestCacheDenylistExpiry](cache_denylist_test.go) |
| `Unit/CacheStoreGuardTest.php` | 4 | [TestCacheDenylistConfiguration](cache_denylist_test.go) |
| `Unit/ChallengeTokenTest.php` | 35 | [TestSessionBoundConfirmationAndClaim](routes_test.go) |
| `Unit/ChallengeTwoFactorTest.php` | 3 | [TestVerifyFactorWithoutMinting](enrollment_test.go) |
| `Unit/ClassExtensibilityTest.php` | 1 | PHP-specific |
| `Unit/ConfigMergeTest.php` | 3 | [TestGuardKeyInheritance](guard_parity_test.go) |
| `Unit/DatabaseLockoutRepositoryTest.php` | 32 | [TestDatabaseLockoutParity](lockout_parity_test.go) |
| `Unit/DatabaseRefreshTokenRepositoryTest.php` | 12 | [TestRotationCannotOverwritePreviousTimestamp](rotation_test.go) |
| `Unit/DenylistTtlTest.php` | 33 | [TestFamilyDenialLifetimes](issuance_test.go) |
| `Unit/ExtraGuardRoutesTest.php` | 2 | [TestGuardRouteIsolation](guard_parity_test.go) |
| `Unit/FormRequestRulesTest.php` | 63 | [TestRequestRules](request_rules_test.go) |
| `Unit/GuardIsolationTest.php` | 3 | [TestGuardContext](guard_parity_test.go) |
| `Unit/HubTest.php` | 13 | [TestGuardContext](guard_parity_test.go) |
| `Unit/LockoutConfigTest.php` | 5 | [TestInvalidConfig](config_test.go) |
| `Unit/LoginRateLimiterTest.php` | 25 | [TestLoginLimitAndIdentifierLock](throttle_test.go) |
| `Unit/LongestAccessTtlTest.php` | 4 | [TestLongestAccessTTL](issuance_test.go) |
| `Unit/LukkHubConfigTest.php` | 56 | [TestGuardSettings](package_test.go) |
| `Unit/MutationFilterTest.php` | 7 | PHP-specific |
| `Unit/NonVerifyingUserTest.php` | 2 | [TestHostAccounts](host_users_test.go) |
| `Unit/OptionalDependencyTest.php` | 2 | PHP-specific |
| `Unit/PasskeyAssuranceTest.php` | 34 | [TestPasskeyAccountAssurance](passkey_assurance_test.go) |
| `Unit/PasskeyCeremonyConfigTest.php` | 2 | [TestSigningAndVerificationSettings](security_boundaries_test.go) |
| `Unit/PasskeyChallengeStoreTest.php` | 12 | [TestPasskeyChallengePayloads](passkeys_test.go) |
| `Unit/PasskeyRepositoryTest.php` | 17 | [TestPasskeyStorage](repository_test.go) |
| `Unit/PreReadIsolationTest.php` | 2 | [TestAuthenticationWithLaggingReplica](php_regressions_test.go) |
| `Unit/ProviderDefaultsTest.php` | 18 | [TestLaravelPackage](package_test.go) |
| `Unit/ProviderWiringTest.php` | 40 | [TestInstalledHostGuards](host_users_test.go) |
| `Unit/QueuedEventSerializationTest.php` | 8 | [TestQueuedAuthenticationEvents](events_queue_test.go) |
| `Unit/RateLimitKeyTest.php` | 7 | [TestCallerBuckets](throttle_test.go) |
| `Unit/ReadsLogoutCredentialsTest.php` | 4 | [TestLogoutCookieDeduplication](throttle_test.go) |
| `Unit/RecoveryCodeTest.php` | 1 | [TestRecoveryCodeFormat](php_regressions_test.go) |
| `Unit/RecoveryCodesTest.php` | 15 | [TestRecoveryModelActions](recovery_test.go) |
| `Unit/RefreshCookieTest.php` | 20 | [TestCustomCookieResponse](responses_test.go) |
| `Unit/RegisterActionTest.php` | 12 | [TestRegistrationCreatorRollback](registration_test.go) |
| `Unit/RegisterRequestTest.php` | 21 | [TestRegistrationPolicyRefusals](registration_test.go) |
| `Unit/ResetPasswordRequestTest.php` | 13 | [TestResetPasswordRequestRules](php_regressions_test.go) |
| `Unit/ResponseTest.php` | 13 | [TestResponseContracts](responses_test.go) |
| `Unit/RevokeAllSessionsTest.php` | 8 | [TestSessionManagementActions](extensions_test.go) |
| `Unit/RevokeSessionTest.php` | 3 | [TestVerifyOnlyAndDenylist](race_test.go) |
| `Unit/RotateRefreshTokenTest.php` | 37 | [TestRotateStorageFailures](rotation_test.go) |
| `Unit/SensitiveParameterTest.php` | 38 | [TestCredentialDiagnostics](redaction_test.go) |
| `Unit/SessionAuthenticationTest.php` | 8 | [TestSessionAuthentication](session_authentication_test.go) |
| `Unit/StartSessionTest.php` | 5 | [TestStartSessionRequiresStableIdentity](sessions_test.go) |
| `Unit/TestSuiteLayoutTest.php` | 1 | [TestSuiteLayout](suite_test.go) |
| `Unit/TokenTest.php` | 51 | [TestPHPTokenConformance](tokens_conformance_test.go) |
| `Unit/TwoFactorProviderTest.php` | 7 | [TestFactorProviderFailureAndIdentityChanges](factor_boundaries_test.go) |
| `Unit/UnclaimedSessionsWindowTest.php` | 17 | [TestClaimBoundaries](policy_test.go) |
| `Unit/UserResourceTest.php` | 5 | [TestUserResourceProjection](package_test.go) |
| `Unit/VerifiedTokenTest.php` | 7 | [TestVerifiedTokens](verified_token_test.go) |
| `Unit/VerifyEmailRequestTest.php` | 2 | [TestVerificationAndNotificationFailures](account_boundaries_test.go) |
| `Unit/VerifyTwoFactorChallengeTest.php` | 19 | [TestVerifyFactorWithoutMinting](enrollment_test.go) |
| `Unit/WebAuthnCeremonyTest.php` | 8 | [TestPasskeyActionConformance](passkey_conformance_test.go) |

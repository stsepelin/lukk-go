# Architecture and security review

19 December 2026 · Laravel Go v0.4.0 · local package and sibling PHP and Nuxt checkouts

## Architecture

Keep the current package boundaries. The root package exposes context-first actions, request guards and repository contracts. The HTTP adapters and direct callers share the same transaction and policy code. The executable, migrations, persistence models and internal settings have separate packages. Laravel Go owns request authentication through `auth.Via`. The request principal holds verified identity and grants, while `models.User` implements Laravel's account interfaces and contains private storage fields.

The critical boundary is the guard's selected database. A model ID alone cannot identify the account across connections. Repository calls inside a transaction must use the supplied context, and the caller owns the commit. The tests below cover both package-managed and host-managed transactions.

## Findings and corrections

| Priority | Finding and change | Regression evidence |
| --- | --- | --- |
| High | A remembered grant could follow the same model ID into another database. Model lookups now require the same connection and pool. Secondary guards retain ability enforcement when the default guard uses a resolver. | `TestRememberedTokenFollowsAccountStore`, `TestGuardResolverInheritance` |
| High | MariaDB [snapshot conflicts](https://mariadb.com/docs/server/server-usage/storage-engines/innodb/innodb-system-variables#innodb_snapshot_isolation) could interrupt concurrent logout, registration and factor verification. Reset and OTP owner hints are rechecked under lock. Duplicate registration probes preserve a caller's snapshot. Logout acquires both sets of locks before publishing revocations. Only a marked pre-publication conflict on a package-owned transaction can retry, with three attempts total. Cancellation, rollback failure and external publication errors prevent retry. | `checkLogoutSnapshot`, `TestSecondLogoutLookupFailure`, `TestSnapshotRollbackFailure`, `TestRegistrationProbePreservesCallerSnapshot` |
| High | MySQL could omit a concurrent login from password-reset revocation. A locking writer read now includes sessions committed before the account lock. The old query failed this test on MySQL 8.4. | `TestDatabaseEngines` → `checkResetRevocationSnapshot` |
| High | Account deletion could run on an ended transaction or miss a new session between revocation and erasure. Erasure waits for commit, uses the selected pool and repeats shared revocation under the account lock. | `TestErasureWaitsForOuterCommit`, `TestErasurePublishesInterveningSession` |
| High | A custom verifier could carry another server's session classification into a local check. The receiving server copies the claims and applies its own policy. | `TestVerifierClassificationIsLocal` |
| Medium | Lock waits and slow factor verification could outlive a deadline. Session checks refresh the time and recheck revocations. An expired challenge rolls back factor consumption. | `TestSessionRecheckedUnderLock`, `TestChallengeDeadlineAfterLock`, `TestFactorExpiresDuringVerification` |
| Medium | Invalid named connections and typed nil adapters could fail on first use. Setup rejects those configurations. Registration validation uses the selected connection. | `TestGuardConnectionValidation`, `TestRejectTypedNilAdapters`, `TestRegistrationValidationUsesGuardConnection` |
| Medium | Caller-owned key buffers and diagnostic output could expose or change credentials. Setup copies HMAC and encryption bytes and origins, checks key separation and redacts sensitive values in formatting and logs. | `TestGuardOwnsSecretBuffers`, `TestCredentialDiagnostics` |

The Go scanner identified a call path into the affected IDNA code in [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051). Updating existing modules to `x/net` v0.64.0 and `x/crypto` v0.60.0 cleared the scan. The module list gained no new entries.

## Security recheck

The follow-up review covered verifier claims, guard isolation, credential handling, session deadlines, reset revocation and deferred erasure. It found one additional startup error. An interface holding a nil password policy pointer could pass validation and panic when Laravel invoked the rule. The new `TestRejectTypedNilAdapters` case failed before the correction and passed afterward. A genuinely omitted policy still selects Laravel's default rule. No further actionable findings remained in the reviewed safeguards.

## Cross-repository security review

The review used selected authentication, session, input validation and privacy controls from [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/), the specifications below and the installed framework contracts. The scope was local code, package configuration, release guidance and synthetic tests. It excluded production data, hosting infrastructure and legal certification.

| Priority | Finding and correction | Evidence and standard |
| --- | --- | --- |
| Major | Simultaneous logins could exhaust the PHP identifier and account counters in different orders, leaving fewer password checks than configured. Both default stores now reserve the two slots in one transaction. | PHP `LockoutRaceTest` and `DatabaseLockoutRepositoryTest`, Go [reservation rollback tests](reservation_failure_test.go) |
| Major | PHP could report successful revocation after a refused cache write. It now raises an error and rejects production stores known to split revocation history or lack atomic claims. | PHP `src/Support/CacheDenylist.php:43`, `CacheStoreGuard.php:52` and `:61`. ASVS 5.0 V7.4.1 and [RFC 7009 §2.2](https://www.rfc-editor.org/rfc/rfc7009.html#section-2.2) inform the failure handling. Lukk is a first-party protocol. |
| Major | PHP could notify processors of an erasure that the caller subsequently rolled back. `AccountDeleted` now implements Laravel's [after-commit event contract](https://laravel.com/docs/13.x/events#dispatching-events-after-database-transactions). | PHP `src/Events/AccountDeleted.php` and `tests/Feature/AccountDeletionTest.php:123` exercise outer rollback and commit. |
| Major | Go accepted high-cost stored hashes outside the configured range. Initial and concurrent credential checks now reject bcrypt costs above 16 before expensive work. | `passwords.go:103`, `TestStoredPasswordCostBounds`. This ceiling is a package resource limit. See [OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) and [Laravel hashing](https://laravel.com/docs/13.x/hashing). |
| Major | A WebAuthn ceremony could expire during verification. Go rechecks the server deadline for registration, sign-in and step-up. | `passkeys.go:223` and `:381`, `TestPasskeyDeadlineDuringVerification`. [WebAuthn Level 3 §§7.1–7.2](https://www.w3.org/TR/webauthn-3/#sctn-rp-operations) covers ceremony verification. |
| Major | Go could accept identical OTP digits at overlapping steps. It now rejects these repeats. Both backends enforce the project's one-step live drift limit. | `twofactor.go:65`, `TestFactorReplayAcrossOverlappingSteps`, PHP `src/LukkServiceProvider.php:276`. [RFC 6238 §5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2) and [NIST SP 800-63B-4 §3.1.4.2](https://pages.nist.gov/800-63-4/sp800-63b.html) cover replay. |
| Major | Nuxt shared-store errors could disclose session identifiers or connection details. Proxy diagnostics also included request paths. The handlers now select safe fields. | Nuxt `src/runtime/server/ended-sessions.ts:166` and `proxy-utils.ts:397`. [RFC 9110 §17.8](https://www.rfc-editor.org/rfc/rfc9110.html#section-17.8) and [OWASP logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude). |
| Minor | A session-bearing render sent no-store without varying on the cookie. Nuxt now merges the variation and reapplies the headers at render completion. | Nuxt `src/runtime/server/hydrate.ts:66` and `session-renew.integration.test.ts`. [RFC 9111 §4.1](https://www.rfc-editor.org/rfc/rfc9111.html#section-4.1). |
| Major | The docs described unqualified erasure and showed a retained row with a usable password. The example was removed. The guide now separates access from portability and explains guard scope, queue retention, restored backups and reconciliation. | Docs `docs/account-deletion.md:45` and `:135`, `docs/events.md:102`, `docs/privacy.md`. PHP `src/Actions/DeleteAccount.php:77` and `src/Auth/LoginRateLimiter.php:180`. [GDPR Articles 5, 15, 17, 20, 25 and 32](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng). |

### Decisions for deployment

- PHP delegates password hashing to its configured provider. Go verifies bounded bcrypt and Argon2id hashes. Standalone servers default to Argon2id for new passwords unless a bcrypt cost or driver is selected. Login conversion from bcrypt is opt-in. Confirm that every reader supports Argon2id before enabling it. Inventory algorithms and costs before a switch. Use cost 10 or higher for bcrypt in production, benchmark the default of 12 and handle unsupported credentials through a verified reset. Avoid silent truncation at [bcrypt's 72-byte limit](https://www.php.net/manual/en/function.password-hash.php).
- Both backends retain NFKC to preserve existing password semantics. NIST recommends NFC. The default eight-character minimum alone does not meet the single-factor profile. Require at least 15 for password-only access and screen new passwords against a blocklist. Hosts must apply these rules consistently to registration, reset and change.
- PHP relies on shared atomic replay markers. Go locks the account and records a monotonic step. Their rejection behavior can differ after clock rollback. Keep clocks synchronized and test cache outages. PHP and Go also use different encrypted credential representations. Never share raw credential tables across backends.
- Validate the CDN and browser configuration against [Nuxt serialization](https://nuxt.com/docs/4.x/api/composables/use-state), [Vue template safety](https://vuejs.org/guide/best-practices/security.html) and [OWASP CSRF guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html). The refresh grace period is a deliberate departure from [RFC 9700 §4.14.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2). The Nuxt rotation journal is process-local.

### Signing and post-quantum migration

Both key generators now default to RSA-3072 for new RS256 keys. They also support ES384 with P-384 and ML-DSA-44, ML-DSA-65 and ML-DSA-87. Existing keys and the HS256 token default are unchanged. Plan rotations around the pinned algorithm, token lifetime and client cookie limits. Neither RSA nor ECDSA is post-quantum secure.

Follow [NIST’s migration priorities](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security). Use [patched Go toolchains](https://go.dev/blog/go-256ecc-pqc) and verify hybrid TLS negotiation at the actual termination points, including proxies. Keep passkeys enabled per [FIDO guidance](https://fidoalliance.org/why-passkeys-remain-essential-as-cryptography-evolves/). The [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) adapters use Go crypto/mldsa and PHP OpenSSL. Verification pins the parameter set and publishes AKP public keys. Test per-hop header capacity before a switch. Nuxt seals the entire session before splitting it into up to six cookies.

## Follow-up security review

- The standalone server now uses a [15-character minimum and optional offline blocklist](cmd/lukk/password_policy.go). [Action tests](cmd/lukk/password_policy_integration_test.go) cover normalization, registration, reset, change and existing credentials. Hosted applications still configure their own password rules.
- For AI integrations, the service executing the action must enforce the grant, tenant and object policy. [Pinned-ability gates](middleware.go#L83) permit ordinary unpinned sessions by design. Require an authenticated integration identity and explicit abilities on automation-only routes. Keep bearer credentials outside the model. Obtain independent, single-use authorization for sensitive actions and bind it to the caller, action and exact target. See [OWASP agent controls](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html).
- [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) separates key establishment and signature migration. [TLS tests](cmd/lukk/tls_test.go#L70) exercise TLS 1.3 handshakes and resumption, including rejection of classical-only peers in required-hybrid mode. [PHP token tests](tokens_conformance_test.go#L21) cover all three ML-DSA parameter sets. Host infrastructure, key custody and downstream verifier support still require deployment testing.

The follow-up passed race checks on all four engines, with 6,584 of 6,584 statements covered. All 3,246 Go mutations were detected. [PHP replay](PHP_TESTS.md) compared 23,874 observations from 2,115 of 2,147 cases. The client passed all 15 configurations and all 54 Chrome checks across the four browser modes.

## Verification

The following table records the original review before the follow-up.

| Check | Local result |
| --- | --- |
| Build, formatting, vet, module verification and tidy diff | Passed |
| Race-enabled integration suite with SQLite, PostgreSQL 17, MySQL 8.4.11 and MariaDB 11.4.13 | 6,559 of 6,559 statements executed across the test binaries. Three additional race-enabled runs passed on fresh MariaDB 13.1.2 databases with default snapshot isolation. |
| Go mutation tests | 530 baseline tests reached all 3,237 sites across five packages. Tests detected all 3,237 mutations (100%), including all 51 in `policy.go`. 3 interrupted cases were caught by individual test failures on retry. No survivors, uncovered sites, unresolved timeouts or runner errors remained. |
| PHP reference suite | 2,136 cases passed with 7,264 assertions. PHPStan level 8 reported no errors. |
| PHP 8.6 coverage | 3,151 of 3,151 executable statements across 189 files with PostgreSQL enabled. The CLI used an isolated Xdebug 3.6.0alpha1 build. |
| PHP full mutation run | 4,601 of 4,601 mutations detected across 139 files. No timeouts. Pest ran 2,076 tests in the mutation suite. The 60 database concurrency cases ran separately. |
| PHP concurrency | All 60 concurrency tests passed on PostgreSQL 17 and 18.1. On MySQL 8.4.11 and 9.7.2, 52 tests passed on each and eight PostgreSQL-only cases were skipped. |
| Dependency checks | Go, Composer, pnpm and npm reported no known advisories after the lockfile updates. The JavaScript and docs audits initially reported 35 and eight findings respectively, including transitive and build-time packages. |
| Documentation | VitePress built and all 358 internal anchor checks passed. |
| Case replay | 23,759 matching observations from 2,105 cases, 14 paired runtime checks, 17 PHP-only cases |
| HTTP and public contracts | The PHP comparison passed 91 tests with 1,698 assertions and matched 668 responses, three guard policies and the command results. Inventories matched for 30 routes, 30 actions, 16 events, six responses and four commands. |
| JavaScript mutations | Core caught 630 of 630. Nuxt killed all 4,418 scored mutations with zero timeouts and zero survivors. |
| JavaScript client and Nuxt | 198 core tests, 1,543 Nuxt unit tests and 31 integration tests passed. All 15 Go client configurations passed with feature-specific skips. Node independently verified the ML-DSA public keys and signatures. Chrome passed 54 scenarios across the HS256 and ML-DSA-44 BFFs, SPA and static builds. |

The previous full Go run left 151 of 3,264 mutations undetected. New tests caught 98 on unchanged lines. The other 53 were on lines refactored to share checks or simplify conditions, including credential rechecks, recovery ownership and transaction retries. The same mutation operators and 100% threshold apply to the revised code.

See [verification instructions](TESTING.md#verification) to repeat the checks.

## Operational limits

- Use the `mariadb://` scheme for MariaDB. The disposable MariaDB 13.1.2 tests used default REPEATABLE READ with InnoDB snapshot isolation enabled. CI explicitly enables snapshot isolation on MariaDB 11.4 and checks the effective settings. The registration conflict probe can use an additional writer connection for up to one second. A failed probe preserves the original unique constraint error.
- The PHP 8.6 coverage driver is an isolated Xdebug preview. CI uses PHP 8.5 for coverage and mutation testing.
- When an outer transaction owns the commit, monitor after-commit errors. Erasure can fail after revocation is durable. Separate host databases and external denylists cannot participate in a single atomic SQL commit.
- Review application-supplied providers, key custody, co-issuer trust and per-guard denylist namespaces at deployment. This review used synthetic accounts and disposable databases.
- Treat RSA and ECDSA keys as immutable once passed to a server or verifier. Rotate them by constructing a replacement instance.
- The [PHP comparison](PHP_TESTS.md) distinguishes direct comparisons, runtime-specific equivalents and PHP-only tooling. Statement coverage measures execution. It cannot establish equivalence for every possible input, deployment or concurrent schedule.

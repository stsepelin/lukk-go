# lukk-go

A Laravel Go backend for the existing Lukk Nuxt and TypeScript clients. This independent module provides a reusable package and a loopback API executable. The client contract is exercised against the sibling `lukk-js` checkout.

## Install v0.1.0

For a Laravel Go application, add the module at the matching tag once it is published.

```sh
go get github.com/stsepelin/lukk-go@v0.1.0
```

For the standalone executable, run `go install github.com/stsepelin/lukk-go/cmd/lukk@v0.1.0` or follow the source checkout instructions below. Read the [release notes](CHANGELOG.md) for client compatibility and migration guidance.

## Run locally

Requires Go 1.27 or newer. Use Go 1.27.5 or a newer patched toolchain for the [updated TLS defaults](https://go.dev/blog/go-256ecc-pqc). From this directory, start a development instance with registration enabled.

```sh
export LUKK_SECRET="$(openssl rand -hex 32)"
export LUKK_FEAT_REGISTRATION=true
go run ./cmd/lukk
```

The server listens on `127.0.0.1:8000`, exposes `GET /up`, mounts the auth API at `/auth`, and serves the authenticated user at `/user`. It creates `lukk.sqlite` in the working directory. Choose another port with `LUKK_PORT` and another database with `LUKK_DB`. Set `LUKK_ISSUER` and `LUKK_AUDIENCE` to stable, distinct values per deployment. The local defaults are both `http://127.0.0.1:8000`.

There are no seeded users or test helpers in the executable. Register with `POST /auth/register` using JSON fields `name`, `email`, `password` and `password_confirmation`. The standalone command requires at least 15 characters after NFKC normalization for new passwords. The input is capped at 255 characters. Standalone servers default to Argon2id for new passwords. Bcrypt deployments also require the normalized value to fit in 72 bytes. See [password hashing](#password-hashing) before upgrading. A legacy password matching only its first 72 bytes requires a reset. Set `LUKK_USERNAME` or `Config.Identifier` to the request field used for login, such as `username` or `employee_id`. Use a plain ASCII field name without the word `password`. The built-in provider maps every non-email field to the existing username column. In that mode, registration requires an email when verification or password reset is enabled.

Registration and login trim identifiers and preserve their case. The user provider and database collation determine whether lookups are case-sensitive. The built-in tables use case-sensitive comparisons. Set `LUKK_LOWERCASE_IDENTIFIERS=true` or `Config.LowercaseIdentifiers` for installations that previously stored lowercase identifiers. Rate limits and lockouts continue to group case variants.

Keep keys stable across restarts. Store them outside Git. Set up HTTPS on the browser-facing origin. The executable is intended for local development and binds to loopback only.

### TLS 1.3 on loopback

The standalone listener uses HTTP when all three TLS settings are empty. To serve HTTPS, provide a certificate chain and its matching private key in PEM files. Restrict key access to the service account and restart after rotating the pair.

```sh
export LUKK_TLS_CERT_FILE=/run/secrets/lukk-tls-chain.pem
export LUKK_TLS_KEY_FILE=/run/secrets/lukk-tls-key.pem
export LUKK_TLS_MODE=require-hybrid
go run ./cmd/lukk
```

With the file pair set, the default `prefer-hybrid` uses Go's TLS 1.3 group preferences and permits classical fallback. `require-hybrid` accepts only X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024. Missing files, unreadable or mismatched keys and invalid modes fail startup. Neither mode changes JWT signing, SMTP or a host application's TLS settings. Configure the public issuer and audience separately.

Use the certificate's hostname and a trusted CA for the proxy, health check and Nuxt upstreams. Verify every TLS termination point separately. See the [deployment checks](https://stsepelin.github.io/lukk-docs/deployment#hybrid-tls).

## Switch the Nuxt backend

In BFF mode the existing Nuxt module needs the authentication URL and the upstream for protected routes to point at the same backend. For an app with the API proxy enabled, the corresponding configuration is:

```ts
lukk: {
  mode: 'bff',
  baseURL: 'http://127.0.0.1:8000/auth',
  api: { path: '/api', target: 'http://127.0.0.1:8000' },
  user: { endpoint: '/api/user' },
}
```

Keep `NUXT_LUKK_SESSION_PASSWORD` configured on the Nuxt server. The existing BFF fixture reads `NUXT_LUKK_BASE_URL` and `NUXT_LUKK_API_TARGET`, so changing the two upstream values is enough. If your app uses `/api/me`, mount `auth.User()` at `/me` instead.

In direct mode set `LUKK_COOKIE_MODE=true`, and proxy `/auth/**` and `/user` to this server on the same HTTPS origin as Nuxt. Use `baseURL: '/auth'` and `user: { endpoint: '/user' }`. Direct mode sends only the access token in JSON and uses a Secure, HttpOnly, SameSite=Strict `__Host-refresh` cookie.

The refresh cookie defaults to `__Host-refresh`. To match a PHP application's `lukk.cookie.refresh_name`, set `Config.CookieName` or `LUKK_COOKIE_REFRESH_NAME`. Additional guards append their guard name. Prefer the `__Host-` prefix so browsers enforce the host and path restrictions.

Keep `LUKK_COOKIE_SECURE` unset or true in production. For local HTTP only, `LUKK_COOKIE_SECURE=false` or `Config.CookieSecure = new(false)` disables Secure and removes the `__Host-` or `__Secure-` prefix. The standalone command also treats an explicitly empty value or `0` as false. The cookie stays host-only at `/` regardless of Laravel's session domain. Rotation preserves the original family deadline.

**Choose one backend per deployment.** The Go schema, users, challenges and session families are independent of PHP. Switching upstreams requires the corresponding accounts and a fresh sign-in. Do not load-balance one session between PHP and Go or point this module at PHP's database.

## Feature settings

| Capability | Configuration |
| --- | --- |
| Access and refresh | `LUKK_ACCESS_TTL=900`, `LUKK_REFRESH_TTL=2592000`, `LUKK_GRACE=30`, `LUKK_CLAIM_SECONDS=0`. Durations are seconds. Set `LUKK_GRACE=0` to allow retries only within the original rotation second. The standalone command truncates fractional access lifetimes to whole seconds and defaults to 900 for nonnumeric input. |
| Fork alerts | `LUKK_FORK_THRESHOLD=3` sets how many live refresh tokens a family can hold before an alert. The minimum is two. |
| Audience | The issuer and verifier trim the comma-separated `LUKK_AUDIENCE` entries and skip empty strings and `0`, matching PHP. At least one audience must remain. |
| Co-issued access tokens | Set `LUKK_LOCAL_SESSIONS_ONLY=true` to require a live local refresh family on every authenticated request. The default permits trusted co-issuers as described below. |
| Signing | `LUKK_ALGORITHM` defaults to HS256. For HS256, HS384 or HS512 use a random `LUKK_SECRET` of at least 32, 48 or 64 bytes respectively. For RS256, RS384, RS512, ES256, ES384, ES512, ML-DSA-44, ML-DSA-65 or ML-DSA-87 set `LUKK_PRIVATE_KEY` and optionally `LUKK_ACTIVE_KID`. Omitting the ID uses the default. An explicitly empty ID fails at startup. Use RSA keys of at least 2048 bits or the corresponding EC curve (P-256, P-384 or P-521). Both the private key and optional matching `LUKK_PUBLIC_KEY` accept inline PEM, a file path or PHP’s `@/path/to/key.pem` syntax. For an encrypted PKCS#8 private key (PBES2), set `LUKK_KEY_PASSPHRASE`. The process loads and validates the keys once at startup. Restart it after rotating a key file. Public keys are available from `GET /auth/jwks`. |
| Public user IDs | `LUKK_SUBJECT_TYPE=integer` keeps numeric IDs. Choose `uuid` or `ulid` for newly registered users. Read the migration notes below before switching an existing database. |
| Registration | Off by default. Enable with `LUKK_FEAT_REGISTRATION=true`. |
| Password confirmation and changes | `LUKK_CONFIRM_TTL=300` and `LUKK_CONFIRM_MFA_MAX_AGE=86400` are seconds. For accounts with a second factor, password step-up requires a recent multi-factor sign-in. Refresh keeps the original sign-in time. Set the maximum age to `0` or use `Config.ZeroMFAMaxAge` to allow only the sign-in second, subject to clock skew. |
| TOTP and recovery | Enable with `LUKK_FEAT_2FA=true`. Set `LUKK_ENCRYPTION_KEY` to an independent base64-encoded 32-byte key, e.g. generated once with `openssl rand -base64 32`. |
| Passkeys | Set `LUKK_PASSKEY_RP_ID`, comma-separated `LUKK_PASSKEY_ORIGINS` and the encryption key. Use the Nuxt browser origin, including its port. User verification defaults to required. `LUKK_PASSKEY_UV` also accepts `preferred` or `discouraged`. A possession-only login cannot claim MFA. |
| Abilities | Enable with `LUKK_FEAT_ABILITIES=true`. Populate grants via `SetAbilities` in application code. |
| Email verification and password reset | Set `LUKK_FEAT_EMAIL_VERIFICATION=true` or `LUKK_FEAT_PASSWORD_RESET=true` and configure delivery below. Both features default to off. |

Access JWTs carry `typ=at+jwt`, a family ID, timestamps and the authentication methods. Each protected request using a locally issued JWT checks the live family. Refresh secrets are random and stored as SHA-256 digests. Grace-window siblings keep their original family expiry. Reuse outside grace revokes that family before the 401 response. The optional `OnReuse` callback runs after commit. Sign-in, reset, confirmation and challenge limits persist in the configured database. Rate limits use Laravel Go's resolved client IP. Configure trusted proxies in the host app before relying on forwarded client addresses.

`LUKK_PASSKEY_CHALLENGE_TTL` sets the browser prompt timeout in seconds (default 300). The server allows 30 additional seconds for delivery. Nonpositive values omit the browser hint. Malformed settings behave like explicit zero, leaving only the delivery window. Values of −30 or less expire immediately. In Go, use `Config.PasskeyTTL` for seconds and `ZeroPasskeyTTL` for an explicit zero.

A positive `LUKK_CLAIM_SECONDS` sets the first-use window. As in PHP, its effective duration is at least 60 seconds and at least the access lifetime plus `LUKK_LEEWAY` (5 seconds by default). Zero disables the deadline. The server clamps the tolerance to 0–300 seconds for access tokens, password confirmation proofs and OTP login challenges. Use `Server.Leeway()` to pass the effective duration to `NewVerifierWithLeeway`, which requires a whole number of seconds in that range.

The login limiter strips invisible marks, lowercases and transliterates identifiers, and hashes the result when it exceeds 190 bytes. An upgrade can change the bucket for long or non-ASCII identifiers until old counters expire. The Go and PHP transliteration tables differ for some scripts. Go preserves unknown characters to keep unrelated identifiers distinct.

The failure timing settings `LUKK_LOGIN_TIMEBOX_MICROS` and `LUKK_RESET_TIMEBOX_MICROS` default to 500000 and 1000000 microseconds. An explicit zero disables that delay. Keep timing protection enabled in production.

The standalone command accepts the PHP rate settings. Use `LUKK_LOGIN_MAX_ATTEMPTS`, `LUKK_LOGIN_IP_MAX_ATTEMPTS`, `LUKK_LOGIN_ACCOUNT_MAX_ATTEMPTS` and `LUKK_LOGIN_DECAY` for the caller, address and account budgets. The other prefixes for `_MAX_ATTEMPTS` and `_DECAY` are `LUKK_2FA`, `LUKK_CONFIRM`, `LUKK_REFRESH`, `LUKK_PASSKEY`, `LUKK_VERIFY`, `LUKK_RESET` and `LUKK_REGISTER`. Set these directly on the package with `Config.Limits` and `RateLimit{Attempts: 5, DecaySeconds: 60}`. A zero value inherits the default.

IPv6 caller keys default to a /64. The server clamps `LUKK_RATE_LIMIT_IPV6_PREFIX` to /32–/128, including prefixes that split a byte. IPv4-mapped and well-known NAT64 addresses use the embedded IPv4 address. A successful login clears only the caller’s failed attempts. Login and confirmation check their budgets before password verification. Logout meters failed refresh-token lookups separately from rotation. A newly revoked bearer can end a session even if that budget is exhausted. A replayed bearer cannot bypass the limit.

### Standalone email delivery

Set `MAIL_HOST`, `MAIL_PORT` (default 587) and `MAIL_FROM_ADDRESS`. When authentication is required, set both `MAIL_USERNAME` and `MAIL_PASSWORD`. The standalone sender requires STARTTLS and certificate verification for remote servers and for all authenticated connections. Only an unauthenticated loopback development sink can receive plaintext. Delivery is synchronous, with a ten-second timeout. For queued delivery use the installed package and a custom `Notify` callback.

- Verification requires an independent random `LUKK_URL_KEY` of at least 32 bytes. Set `LUKK_AUTH_URL` to the public API origin including its auth prefix. The default uses the issuer and configured auth path. Set `LUKK_VERIFY_URL` to redirect browsers after verification, `LUKK_VERIFY_EXPIRE` to the link lifetime in minutes, and `LUKK_VERIFY_BLOCK_LOGIN=true` to withhold sessions until verified.
- Password reset requires `LUKK_RESET_URL` pointing to the frontend reset page. `LUKK_RESET_REVOKE_SESSIONS` defaults to true. Enable `LUKK_RESET_REVOKE_PASSKEYS` to remove registered credentials as well.

The standalone server keeps password reset requests in the challenge table by default. To use a dedicated table, set `LUKK_RESET_BROKER=members`. Startup and maintenance commands migrate `lukk_resets_members` on the configured database. The name accepts 1–32 lowercase letters, digits or underscores. Set `LUKK_RESET_TTL` and `LUKK_RESET_THROTTLE` in seconds. Defaults are 3600 and 60. A throttle of zero allows immediate replacement. Changing brokers leaves existing requests in the previous store.

## Install in Laravel Go

Add the package to the application's options and register the driver for the application's database. Use the existing Laravel migration command to create Lukk's tables. This example uses `go.laravel.com/auth`, `config`, `db`, `db/sqlite`, `routing` and `web` alongside `github.com/stsepelin/lukk-go`.

```go
options := laravel.Options{
    Drivers: []db.Driver{sqlite.Driver},
    Packages: []laravel.Package{lukk.Package{
        Default: lukk.Config{
            Issuer: "https://api.example.com",
            Audience: "orders",
            SigningKey: []byte(os.Getenv("LUKK_SECRET")),
            Abilities: true,
        },
    }},
    Routes: laravel.Routes{API: func(r *routing.Router, _ *config.Config) {
        r.Get("/user", func(req *web.Request) *web.Response {
            return lukk.From(req).User()(req)
        })
        r.Middleware(auth.Via(lukk.Authenticate), lukk.RequireAbilities("orders.read")).
            Get("/orders", func(req *web.Request) *web.Response {
                return web.JSON(map[string]any{"owner": req.User[lukk.Principal]().AuthIdentifier()})
            })
    }},
}
```

By default the package mounts the authentication endpoints at `/auth`. Each guard uses the host’s API middleware and keeps its configured path independent of `Routes.APIPrefix`. The named route `lukk.verification.verify` accepts a signed email link and negotiates a browser redirect or JSON response. The example's application routes live under the framework API prefix. Configure the Nuxt user endpoint accordingly. `RequireAbility` accepts any requested grant. `RequireAbilities` requires all of them. Use `RequireConfirmation()` or `RequireVerifiedEmail()` after the request guard for sensitive application routes.

The stateless guard follows [Laravel Go’s request authentication pattern](https://laravel.com/go/docs/authentication). Both `auth.Via(lukk.Authenticate)` and `Server.Protect` populate `auth.User[lukk.Principal](req)`, `auth.ID(req)` and `req.User[lukk.Principal]()`. Use `auth.RequireVerifiedEmail{}` for Laravel's default 403 response or `lukk.RequireVerifiedEmail()` for Lukk's 409 response. The principal contains no password or remember token. The persisted `models.User` also implements `auth.MustVerifyEmail` and exposes the stored hash through `AuthPassword()`. Keep this model out of event payloads and logs.

Use `principal.VerifiedClaims()` to read a snapshot of the verified token. It returns nil for identities without a bearer token. Read custom values from `claims.Extra` as `json.RawMessage`. The principal’s JSON representation omits the claims. Keep sensitive claim values out of logs.

For applications that check a model against the current request, add `lukk.RecordToken()` immediately after `auth.Via(lukk.Authenticate)`. `Server.Protect` already records its token. After authorizing a second bearer with another guard's `ClaimSession`, keep its principal on a derived context with `ctx = lukk.WithVerifiedToken(ctx, principal)`. This leaves Laravel’s current user and the parent context unchanged. Do not retain these contexts between requests.

- `lukk.From(ctx).TokenForGuard(ctx, "staff")` selects that guard only. Use this method when the audience matters.
- `CurrentToken(ctx)` prefers the selected guard and otherwise returns a single unambiguous token. It returns nil on ambiguity.
- `TokenForUser(ctx, user)` checks the active database pool, configured connection, native model type and identifier. `TokenAbilities(ctx, user).Can("orders.read")` answers for that model. When multiple guards match, the selected guard breaks the tie. A missing or ambiguous match grants nothing. An assumed test principal without verified claims does not register a bearer.

In tests, `server.ActingAs(req, lukk.Principal{ID: 1, Abilities: lukk.Abilities{"orders.read"}})` returns a derived request with the selected guard. An explicit list simulates a pinned token, including an empty list. Both forms of `ActingAs` panic if asked to simulate abilities outside a Go test binary. A nil list supplies only the user. The simulated grant has `Assumed` set and disappears from policy lookups when a real bearer is recorded. It cannot satisfy confirmation middleware. The simpler `lukk.ActingAs` sets the Laravel test user without selecting a guard.

Use `principal.Can(name)`, `CanAny(names...)` or `CanAll(names...)` on a verified principal. Both multi-ability checks refuse an empty list. `AbilitiesFromScope` separates grants on literal spaces and `Abilities.Scope()` validates grants for issuance. To gate only fixed grants after authentication, use `RequirePinnedAbility(lukk.AbilitySessions)`. Derived logins pass through. Adding `lukk.AlwaysGate` to the middleware arguments keeps the gate active when `DisableAuthGates` is set. Use only trusted route configuration for these arguments. The gates and `Can` methods read the verified scope even if a handler edits the public principal fields. A changed subject, local ID or guard invalidates the grant. If a custom issuer omits `pin` on a local family, a matching stored scope still enforces the pin. `principal.Pinned` reports the effective restriction and `VerifiedClaims()` preserves what the issuer signed.

An invalid ability error quotes only the offending name, escaped and limited to 120 encoded bytes before the truncation marker. Treat these diagnostics as application log data. The offline importer omits the rejected value.

When using multiple guards, put `lukk.UseGuard("staff")` before `auth.Via(lukk.Authenticate)` on a host route. The selector only chooses the guard. Authentication still runs through Laravel. Package routes and `Server.Protect` select their own guard automatically, so `lukk.From(req)` sees that guard in hooks and response renderers. Outside a request, `ctx, err := lukk.WithGuard(parent, "staff")` scopes the selection to a derived context. Handle an unknown guard as an error. An empty name selects the application default and the parent context remains unchanged.

Registration, password changes and resets apply Laravel Go's `laravel.Options.Password` to the NFKC-normalized password. Pass the application context to direct actions so `rule.Password` can resolve your policy. Hosted applications inherit the framework minimum of eight characters unless they configure a policy. For production single-factor accounts set a minimum of 15, for example `Config.PasswordPolicy` with `rule.Password.Min(15)`, and add a blocklist for common, expected and compromised passwords. [NIST SP 800-63B-4 §3.1.1.2](https://pages.nist.gov/800-63-4/sp800-63b.html#passwordver) recommends NFC. Both Lukk backends retain NFKC for compatibility. The 72-byte bcrypt ceiling can also restrict long Unicode passwords. A replacement `Hooks.RegistrationRules` policy owns registration validation. Existing passwords can still be checked after a policy change.

**Standalone upgrade.** Version 0.1.0 of `cmd/lukk` raises the minimum for new passwords from 8 to 15 Unicode code points after normalization. Update validation hints in your clients. Registration, changes and resets apply the same rule. Existing passwords remain usable for sign-in and confirmation. Installing the library in a Laravel Go application leaves the host policy in control.

Set `LUKK_PASSWORD_BLOCKLIST_FILE` to a trusted local UTF-8 file of common, compromised and service-specific values. Put one complete value per line, without a header or comments. Spaces and case matter. Empty lines are skipped. The server indexes the NFKC-normalized entries in memory at startup and compares entire candidate passwords locally. Keep the list sized for the server's memory budget, refresh it regularly and restart to apply changes. A missing, empty, unreadable or malformed configured list stops startup. Leaving the variable unset applies the length rule alone. Use a maintained blocklist when deploying password authentication.

### Password hashing

**Upgrade notice.** Standalone servers without an explicit cost or driver write Argon2id for new registrations, changes and resets. Set `LUKK_PASSWORD_DRIVER=bcrypt` or `Config.PasswordDriver = "bcrypt"` before upgrading if an older server or another application must still read these rows. Once Argon2id rows exist, rolling back to a bcrypt-only reader requires a compatible verifier or a verified password reset.

- Select `argon2id` or `bcrypt` with `Config.PasswordDriver` or the standalone `LUKK_PASSWORD_DRIVER`. An explicit `PasswordCost` or `BCRYPT_ROUNDS` selects bcrypt when the driver is omitted. Laravel Go packages inherit the application's bcrypt cost by default. Explicitly select Argon2id only if every consumer of the host password column supports it.
- Both drivers verify supported bcrypt and Argon2id credentials. Successful logins can raise work factors within the selected algorithm. Go never rehashes Argon2id as bcrypt on login. To upgrade bcrypt rows during successful login, select Argon2id and enable `Config.MigrateBcrypt` or `LUKK_MIGRATE_BCRYPT=true`. Login uses the password spelling that verified, only after a full match. An old password matching only its first 72 bytes requires a reset.
- To disable all login rehashing, set `Config.RehashOnLogin = new(false)` or `LUKK_REHASH_ON_LOGIN=false`. Additional guards inherit the primary guard's policy unless overridden. Plan the rollout for all guards sharing a password column.
- Argon2id defaults to 65536 KiB, four passes and one lane. Tune `Config.Argon2id` using `Argon2idOptions{Memory: 65536, Time: 4, Threads: 1}` or the standalone variables `LUKK_ARGON_MEMORY`, `LUKK_ARGON_TIME` and `LUKK_ARGON_THREADS`. Zero selects the default. New hashes require 19456–131072 KiB, 2–8 passes and 1–4 lanes. The process admits two concurrent Argon2id derivations across all guards. Benchmark memory, concurrency and login timing under load, including the cost of checking each imported recovery code.
- Argon2id verification accepts PHP's version 19 PHC format with a 16-byte salt, 32-byte output and the same upper limits. Older records can use as little as eight KiB per lane and one pass. Malformed or excessive parameters fail before allocation. Bcrypt costs must be 4–16, with 12 as the bcrypt default and at least 10 recommended in production. Inventory stored formats and work factors before switching. See the [OWASP password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).

Go keeps stronger hashes. When a concurrent login updates a hash, Lukk rechecks the credential outside the transaction and verifies the new hash under lock before granting a session, confirming a password or changing it. A further change during the retry fails closed.

Authenticator and passkey labels default to Laravel's application name. The standalone command reads `APP_NAME` with a fallback of `Laravel`. Override the labels with `OTPIssuer` and `RPName` or with `LUKK_2FA_ISSUER` and `LUKK_PASSKEY_RP_NAME`.


### Database and commands

The loopback executable accepts a Laravel database URL in `LUKK_DATABASE_URL` for PostgreSQL, MySQL, MariaDB or SQLite. Use `mariadb://` for MariaDB so the driver selects its snapshot handling. Without it, `LUKK_DB` selects a local SQLite file. The package uses the application's connection. Declare each named `Config.Connection` in the Laravel database configuration before registration. With `New` or `NewWithDatabase`, leave the connection name empty and pass the database directly. Run `MigrateDatabase` on each separate named connection before using it. In a standalone embedding use `Connect`, `MigrateDatabase` and `NewWithDatabase`. The original SQLite helpers remain available.

The following commands are available both in the Laravel command registry and through the standalone executable. Generate keys only in a secure terminal. Keep private keys and generated secrets out of logs.

```sh
go run ./cmd/lukk lukk:secret --show
go run ./cmd/lukk lukk:keygen --algorithm=ES256 --kid=next
go run ./cmd/lukk lukk:prune --lockout-days=30
go run ./cmd/lukk lukk:release user@example.com --purpose=login
go run ./cmd/lukk lukk:release 42 --purpose=two_factor
```

- `lukk:secret` prompts before replacing an existing secret in `.env`. An empty value or the literal `false` needs no confirmation. Use `--force` or `-f` for unattended replacement, or `--show` to print a secret without writing a file. The standalone executable reads the process environment. Export settings before starting it.
- `lukk:keygen` generates RSA-3072 for RS256 by default. Choose ES384 for P-384, ES256 for P-256, or ML-DSA-44, ML-DSA-65 or ML-DSA-87 for post-quantum signatures. ML-DSA uses seed-only PKCS #8, RFC 9964 AKP public keys and an empty signing context. [Check transport and verifier compatibility](https://stsepelin.github.io/lukk-docs/security#ml-dsa) before deployment. Existing RSA keys remain valid. Check cookie and header sizes when rotating to a larger key. Save both PEM blocks securely. The output includes example file paths and a generated key ID unless you specify `--kid`.
- `lukk:release` accepts a login identifier or, for `confirm` and `two_factor`, the public user ID. Select a named guard with `--guard`. It reports a released lock or a cleared failure counter. A missing counter exits with an error. Application calls to `Server.Release` remain idempotent.
- Installed applications schedule `lukk:prune` daily unless `DisableScheduling` is set. It visits all guards and their connections, committing a separate transaction for each guard. It removes expired refresh families, expired temporary locks, stale unlocked counters (minimum one day), orphaned passkeys and expired internal records. Revoked refresh tokens stay until expiry. Linked passkeys are removed only when their owning host account is missing, including a check for accounts hidden by the authentication filter.
- `Server.PruneWithReport(ctx, days)` returns counts for refresh tokens including spent parents, lockout rows and orphaned passkeys. A custom repository with an error-only pruning method returns no count, shown as `-1` in the report and `count unavailable` at the console. `Server.Prune` returns just the error.

### Public identities

The default `DatabaseUsers` provider uses the local positive integer ID. To generate UUIDs or ULIDs on registration, import `go.laravel.com/str` and set `cfg.Users = lukk.SubjectUsers{Generate: str.UUID}` or use `str.ULID`. The unique mapping in `lukk_subjects` is created in the registration transaction. An ID collision rolls back the new account.

`Principal.ID` and `TokenContext.UserID` remain local database keys. Use `Principal.AuthIdentifier()` or `TokenContext.Subject` for the public identity. The JWT subject, verification link, user resource, account export and user lockout events use the public identity. The default user resource and export keep numeric JSON IDs. For your own profile endpoint, embed `lukk.UserResource` and initialize it with `principal.Resource()`. It exposes the public ID, nullable email verification status and any applicable grant on the principal’s own token. Absent abilities mean the feature is unused. An empty array means the token has no abilities. UUIDs and ULIDs are strings.

For an existing database, run the migrations and bind each existing local user with `users.Bind(ctx, localID, publicID)` on its Laravel connection before enabling `SubjectUsers`. Use a transaction and keep the original spelling. Never reuse an ID. The provider rejects missing mappings and aliases. Changing the public subject invalidates old access tokens and verification links. Revoke existing refresh families when changing identity schemes. Configure each guard sharing the same identity scheme with the same provider.

Applications can implement `UserProvider` or embed `DatabaseUsers` and override individual lookups. Custom subjects use 1–255 ASCII characters. They may start with a letter or digit and contain letters, digits, dots, underscores, tildes and hyphens. Canonical negative integers such as `-5` are also accepted. Use a mapped provider for public subjects such as `0` or `-5`. Local database keys remain positive. Implement `SubjectRegistrar` to persist a new mapping in the registration transaction. Password updates, factors and foreign keys still require a local `lukk_users` row.

To reuse a Laravel provider backed by `lukk_users`, pass the same provider instance explicitly in the guard configuration. This example uses `go.laravel.com/auth` and `github.com/stsepelin/lukk-go/models`.

```go
provider := auth.ModelUsers[models.User]{Username: "email"}
cfg.Users = lukk.LaravelUsers{Provider: provider}
```

Set the provider's login column to the actual storage column. For example, a request field named `employee_id` can use `Username: "username"`. A host can embed `auth.ModelUsers[models.User]` and override lookup methods to filter accounts. `FindForLogin` selects login candidates, `Find` checks account access for live sessions and `FindByEmail` controls both sending and redeeming reset links. Return `nil, nil` for a Laravel provider miss. The adapter translates this to Lukk's repository convention. Password changes, resets and upgrades call `UpdatePassword` within the locked transaction. Lukk's bearer guard does not issue remember cookies.

### Application-owned account models

Use `HostUsers[U]` for native Laravel Go models. By default the model uses the guard’s connection. For example, an application with a `Member` model implementing `auth.MustVerifyEmail` can set up registration and login as follows. Here `models.User` comes from `github.com/stsepelin/lukk-go/models`.

```go
members := lukk.HostUsers[Member]{
    Namespace: "members",
    Provider:  auth.ModelUsers[Member]{},
    Profile: func(m Member) lukk.HostProfile {
        return lukk.HostProfile{Name: m.Name, Email: m.Email}
    },
    New: func(ctx context.Context, u models.User, fields map[string]any) (Member, error) {
        return Member{Name: u.Name, Email: *u.Email, Password: string(u.Password)}, nil
    },
}
cfg.Users = members
```

- Set `HostUsers.ProviderScope` to a stable, non-secret name for any custom provider filters that change which accounts are visible. Guards sharing a namespace must agree on the model, directory and scope. The field identifies a policy for comparison. Your provider still applies the filters. Use distinct namespaces for independent account sets.
- Use a model struct whose `AuthIdentifier()` returns its primary key. Use a permanent namespace of 1–48 letters, digits, underscores or hyphens per account store. Never recycle primary keys or namespaces. A guard for a separate admins table can use `HostUsers[Admin]` with namespace `"admins"`. The same public ID and email can exist in both tables.
- Run the package migrations before upgrading. The sixth migration adds a nullable unique `provider_key` to `lukk_users`. Existing local rows stay local. Login and reset lookups link existing native accounts automatically. For a trusted action before the first lookup, call `members.Link(ctx, subject)` with a Laravel database context. Use the returned local key only for APIs expecting a local ID.
- The host model owns the password and profile. Lukk keeps a separate local key, handle, factors, grants and session state. Set `Profile.Username` and the provider's login column for username login. `EmailForVerification` takes precedence for verifying models. Other models return `email_verified: null` and skip the verification gate. Use `lukk.RequireVerifiedEmail()` to honor this distinction in middleware.
- `New` is required when registration is enabled. Return an unsaved model using the prepared password hash. On a shared connection, Lukk inserts it and creates the link in one transaction. Map only fields you intend to persist. Use `Hooks.RegistrationRules` for custom validation. The adapter uses `model.Delete` unless `Hooks.DeleteUserUsing` handles native deletion. On success Lukk removes the linked state. A failed deletion rolls back that transaction, while previously committed session revocations remain in force.

#### Separate user directory

Set `members.Connection = "directory"` before assigning `cfg.Users` to use a named Laravel connection. For standalone use, set `members.Database` to an open Laravel database pool and keep it open for the life of the server. Choose one option. Leave both unset when the host shares Lukk’s database. Run the host model migrations in the directory and the package migrations on the guard’s connection. Give each directory its own namespace.

Lukk directs native account operations, including `Hooks.DeleteUserUsing`, to the directory transaction. A failure during an action rolls back both transactions. The directory commits first. A failure between commits can leave the two databases inconsistent. Use a shared connection when a single atomic commit is required. With separate connections, call `Register` outside a caller-owned transaction so a later rollback cannot leave an orphaned directory account.

### Upgrading an existing Go installation

The built-in login lookup compares the spelling in the model with the submitted identifier using the same normalization as the rate limiter. An integer phone number stored as `5550100` must be entered as `5550100`. Custom providers and authentication hooks can resolve their own aliases.

Run the package migrations. The seventh migration adds nullable AAGUID and transport metadata to passkeys. Existing rows without metadata export nulls. New registrations store up to eight distinct transport hints and accept encoded credential IDs up to 255 bytes. Account export reads only public summaries, even if a credential cannot be decrypted.

The eighth migration records the owning guard on identifier locks and makes account lockout purposes case-sensitive on MySQL and MariaDB. Existing identifier digests cannot reveal their guard. Automatic expiry pruning skips those held rows until another failure records the guard. Operators can still release them by identifier.

Account export and deletion tolerate absent lockout tables. When the built-in store encounters a PHP-format `lukk_lockouts` table in an isolated database, those two actions also recognize guard-specific public IDs, hashed identifiers and legacy `idn:` counters. Export returns only purposes, counts and timestamps. Authentication and pruning still require the Go schema.

The ninth migration adds a nullable `external_binding` column to `lukk_challenges` for confirmations and passkey ceremonies initiated by co-issued access tokens. Run the package migrations before upgrading. Existing local challenges keep their family foreign key and cascade.

The tenth migration records locally issued family IDs and access lifetimes in `lukk_issuance`. Existing families are marked as local. New markers survive account deletion and refresh pruning until the family and its access tokens expire, including clock skew. They contain no account ID or token secret. If earlier versions issued tokens whose family rows are already gone, use `LocalSessionsOnly` until those tokens expire. Finish migrating all writers before enabling co-issued tokens.

The eleventh migration adds a nullable creation time to `lukk_tokens`. Account export now reports each refresh rotation and grace-window sibling in creation order, with the original authentication time. Older records have a null creation time. Custom stores can implement `RefreshHistoryRepository` for the same detail. Stores implementing only `RefreshTokenRepository` continue to export family summaries.

The twelfth migration makes refresh family ownership nullable. Account erasure deletes the initiating guard’s history. If the underlying shared account is removed, its sibling families lose their owner. They cannot authenticate or be claimed by a new account reusing that ID. They expire through normal pruning. Separate providers that happen to assign the same public subject keep their accounts and working sessions. Guard-specific lockout erasure leaves other guards’ counters untouched when the account remains. Physically deleting a shared account also removes its user-bound counters through the foreign key.

The thirteenth migration adds guard ownership to passkeys. In a multi-guard package, older credentials with no recorded guard are excluded from lookup, export and guard-specific cleanup. Backfill ownership only from a trusted source or arrange re-enrollment. Credential IDs remain globally unique. A single-guard package and standalone servers retain their shared credential store. Keep deployments sharing the same store on the same guard configuration.

The fourteenth migration permits a missing creation time on a passkey. Run all pending migrations before serving requests. Code that constructs a `models.Passkey` now supplies `Created` as a pointer to Unix seconds. Use `nil` for unknown and `new(int64(0))` for the Unix epoch. JSON serialization of the model omits the AAGUID. The authenticated account export includes it when available.

New access tokens use UUIDs for `jti` and `fid`, a string for a single `aud` and an array for multiple audiences. The default issuer generates a 64-character hexadecimal refresh secret. Existing URL-safe refresh secrets remain usable.

Review any `scope` values set by `Hooks.TokenClaimsUsing` or `SessionOptions.Claims`. As in PHP, a trusted application can now supply a space-separated scope when abilities are off and the session is unpinned. This grant affects ability middleware. Set `Abilities: true` to reserve scope for Lukk grants. A pin, even an empty one, always takes precedence. The `pin` claim itself is reserved.

Additional guards now inherit the primary path. Set `Path: "staff/auth"` explicitly to keep a former automatic `/staff/auth` mount. Startup rejects overlapping routes unless both guards specify distinct domains.

Restart any unfinished two-factor login after upgrading. A challenge is now bound to the password state at sign-in, so changing a password in the host invalidates an outstanding challenge without spending a code. Additional guards now suffix the cookie name as PHP does. A browser using an earlier name such as `__Host-staff-refresh` needs a fresh login for that guard.

### Importing PHP accounts offline

Use `Server.ImportPHP` with a trusted, complete snapshot from one PHP guard and a separate, migrated Go database. An application must select eligible users and collect all their factors from its own models. Check account restrictions, access grants and guard membership before importing. The public account export omits credentials. Never expose the importer as an HTTP endpoint or log its input.

Configure `cfg.Users = lukk.SubjectUsers{Generate: str.UUID}` before constructing the server. Keep that provider enabled after import. It preserves PHP subjects while letting the database allocate new local keys. Use the same public subject mapping on guards sharing the account store. Use a new signing key, URL key and factor encryption key for Go.

```go
// sourceKey comes from the PHP application's secret store.
// Use the cipher configured in that application.
source, err := crypt.New(sourceKey, crypt.AES256CBC)
if err != nil { return err }
snapshot := lukk.PHPSnapshot{
    Guard: "api", RPID: "example.com", OTPWindow: 1,
    Users: users, // []lukk.PHPUser populated by the host
}
return server.ImportPHP(ctx, snapshot, source)
```

Import `go.laravel.com/crypt` for the source encrypter. Pass nil for password-only batches. Map timestamps to Unix seconds and nullable values to pointers. Populate the Go structs directly. Their secret fields are excluded from JSON.

| PHP source | Go field and validation |
| --- | --- |
| `getAuthIdentifier()` | Preserve its exact string spelling in `Subject`. Numeric subjects can differ from Go database keys. |
| Name, email, login column and `email_verified_at` | `Name`, `Email`, `Username` and `Verified`. Put a custom non-email identifier in `Username`. The importer lowercases and trims identifiers and refuses collisions. |
| Account grants | `Abilities` accepts approved account grants. Never derive them from a presented token. |
| Password and unused recovery hashes | `PasswordHash` and `RecoveryHashes` accept [bounded bcrypt and Argon2id hashes](#password-hashing). Decode the PHP recovery JSON into a string slice first. Passwordless accounts require a passkey. |
| `two_factor_secret` and `two_factor_confirmed_at` | `EncryptedTOTP` and `Confirmed` preserve pending and confirmed enrollment. The built-in profile uses a 160-bit Base32 seed. Supply the original drift window as `PHPSnapshot.OTPWindow` (0–10 for historical imports only). Codes through the later of the two windows at import are refused to prevent replay. |
| Passkey rows | For each `PHPPasskey`, supply `ID`, `Name`, `EncryptedPublicKey`, `SignCount`, `Created` and `LastUsed`. Keep the same relying party ID and compatible origins. The importer checks Spomky ES256 or RS256 records against the subject and credential ID. The original user handle must fit in 43 bytes. It retains the higher counter and the verification and backup flags. |

Stop writes to the source before the final snapshot. Test a representative sample against a disposable destination first. Each call inserts one batch in a transaction. An invalid or conflicting row rolls back the batch. Resolve unsupported credentials with the account owner before switching traffic. Never omit an enrolled factor to make an import pass. The Go service seals imported TOTP and WebAuthn data under its own key. It checks legacy recovery hashes outside the transaction and spends each matching code under lock. Regeneration replaces the remaining hashes with native codes.

Plan for fresh sign-in. Active sessions, shared cache entries, lockout history, pending challenges, verification links and reset links stay with the source application. Keep suspended or locked accounts excluded until the host has enforced its access policy on Go.

### Calling the package directly

When the account and security state share a connection, `Register` joins a caller transaction on that connection. It uses savepoints and defers events and verification delivery until the outer commit. Keep the returned credentials private until that commit succeeds. A rollback discards the registration and its session.

Use `From(ctx)` in a Laravel application or a configured standalone `Server`. Registration, login, challenge completion, password and email verification actions share their validation, rate limits and transactions with HTTP. Pass a stable trusted caller key such as the resolved client IP. The HTTP adapter runs `RateLimitKeyUsing` and handles the refresh cookie. Direct calls return the raw token pair, including the refresh secret. Never serialize it blindly to a browser.

Credential structs such as `Registration`, `TokenPair` and `Enrollment` redact their contents when passed directly to `fmt` or `slog`. Individual strings, extracted fields and explicit JSON encoding can still expose credentials. Keep them out of logs.

Only `LoginResult.Pair != nil` grants access. Exchange a challenge token with `CompleteChallenge` to sign in. A successful registration can also return `Registered` and `RequiresVerification` without a session. Use `errors.As` with `*lukk.AuthError` to read field errors, status and retry duration. Laravel handlers can pass that error to `web.Fail`. Keep other errors private.

For trusted account operations, including two-factor enrollment, the caller must authorize the public subject, enforce any required recent confirmation and protect the transport. Prefer the built-in routes when accepting untrusted browser requests.

| Operation | Behavior |
| --- | --- |
| `Register(ctx, caller, registration)` | Creates an account. `Registration.Extra` supplies application fields to hooks. |
| `Attempt(ctx, caller, identifier, password)` | Checks the password, lockouts and verification policy. Returns a session or a pending challenge. |
| `AttemptWith(ctx, caller, fields)` | Accepts extra credentials for an application authenticator. |
| `CompleteChallenge(ctx, caller, challenge)` | Uses a single TOTP or recovery code to finish a pending login. |
| `VerifyTwoFactorChallenge(ctx, caller, challenge)` | Consumes the same pending challenge and returns its owner without issuing a session. |
| `ChallengeTwoFactor(ctx, subject, caller, code, recoveryCode)` | Checks one factor for a subject the host already authenticated. Never take the subject from an untrusted request. This action returns the principal without creating a session. |
| `ConfirmPassword(ctx, caller, access, password)` | Checks the live grant and the account's MFA requirements, then issues a short-lived proof for this session. |
| `ChangePassword(ctx, caller, access, change)` | Rechecks the current password and session, invalidates pending challenges and revokes other sessions on this guard. |
| `SendEmailVerification(ctx, caller, access)` | Resends a verification link for the unverified session holder. |
| `VerifyEmail(ctx, caller, link)` | Accepts a signed `*url.URL` and verifies the address once. |
| `SendResetLink(ctx, caller, email)` | Requests delivery without disclosing whether the account exists. |
| `ResetPassword(ctx, caller, reset)` | Consumes the link and applies the configured session and passkey revocations. |
| `EnableTwoFactor(ctx, subject)` | Returns a provisioning URI and recovery codes for a pending enrollment. |
| `ConfirmTwoFactor(ctx, subject, caller, code)` | Activates enrollment after the first valid TOTP. |
| `CountRecoveryCodes(ctx, access)` | Checks the account grant and returns the remaining and configured recovery-code counts. |
| `RegenerateRecoveryCodes(ctx, subject)` | Requires pending or confirmed enrollment, replaces the codes and emits `RecoveryCodesGenerated`. Show the returned codes once. |
| `GenerateRecoveryCodes(ctx, subject, count)` | Trusted storage operation. Replaces 1–100 codes even before enrollment. Leaves the factor inactive if it was inactive and sends no notification. |
| `RecoveryCodesRemaining(ctx, subject)` | Returns the number of unspent codes for a trusted caller. |
| `UseRecoveryCode(ctx, subject, code)` | Spends one code atomically. This trusted operation skips login policy, notifications and attempt limits and grants no session. Use `CompleteChallenge` for sign-in. |
| `TwoFactorSecret(ctx, subject)` | Reads the plaintext seed for trusted provider code. Keep it off HTTP routes and out of logs. Use `models.User.HasEnabledTwoFactor()` to check confirmation without reading the seed. |
| `DisableTwoFactor(ctx, subject, except)` | Reports whether a confirmed factor was removed. When confirmed, revokes all guard sessions except the trusted family supplied, or all if empty. |
| `ListPasskeys(ctx, access)` | Returns credential IDs, names and last-use times for this account. |
| `DeletePasskey(ctx, access, proof, id)` | Checks the confirmation proof and revokes other sessions only when a credential was removed. |
| `StartPasskeyRegistration(ctx, access, proof)` | Checks the session and confirmation proof before starting credential creation. |
| `FinishPasskeyRegistration(ctx, access, proof, name, credential)` | Rechecks the proof and registers the browser credential for that session's account. |
| `StartPasskeyLogin(ctx, caller)` | Returns discoverable login options and a single-use ceremony ID. |
| `FinishPasskeyLogin(ctx, caller, assertion)` | Verifies the credential and returns a `LoginResult`. A possession-only key may require an additional challenge. |
| `StartPasskeyConfirmation(ctx, caller, access)` | Issues assertion options bound to this session. |
| `FinishPasskeyConfirmation(ctx, caller, access, assertion)` | Verifies an allowed credential and issues a confirmation proof. |
| `StartSessionForSubject(ctx, subject, opts)` | Starts a session after the application has authenticated the subject. |
| `Verify(ctx, access)` | Checks the signature, local subject, revocation and any local family and grant without claiming the session. |
| `ClaimSession(ctx, access)` | Authenticates and applies the first-use deadline. A refused token returns a nil principal. |
| `RotateRefreshToken(ctx, raw)` | Returns a new token pair. Reuse outside grace commits revocation. Check refusals with `errors.Is(err, lukk.ErrInvalidRefreshToken)`. Storage and signing failures roll back the rotation. |
| `EndSession(ctx, access, refreshTokens, caller)` | Accepts a bearer and up to two refresh secrets. Supply a stable trusted caller key. A `LogoutRateLimitError` carries the retry duration. |
| `CustomClaimsFor(ctx, tokenContext)` | Reads proposed application claims before the issuer filters reserved names. |
| `AbilitiesFor(ctx, tokenContext)` | Returns the current derived grant. A nil result means abilities are disabled. An enabled guard can grant an empty list. |
| `RateLimitKey(request)` | Uses the same callback and normalized IP fallback as the HTTP throttles. |
| `SetAbilitiesForSubject(ctx, subject, grants)` | Changes the grant derived by future mints. |
| `LongestAccessTTL(ctx)` | Reports the longest access lifetime in seconds still in use on this guard. Returns zero when no recorded token remains live. |
| `SessionsForSubject(ctx, subject)` | Lists this guard’s session families for an authorized subject, including retained revocation history. |
| `RefreshTokensForSubject(ctx, subject)` | Reads one metadata row per retained token on this guard, including rotated and revoked rows. Requires `RefreshHistoryRepository`. |
| `RevokeOtherSessions(ctx, access)` | Checks the bearer and its session grant. Keeps the caller's family. Returns 409 if the bearer names no family. |
| `RevokeAllSessions(ctx, access)` | Ends local sessions and the presenting bearer, subject to the session grant and `DisableLogoutAll`. |
| `RevokeSessionsForSubject(ctx, subject, except)` | Revokes families on the selected guard. Use an empty exception to revoke all. |
| `ExportAccount(ctx, subject)` | Returns the same data as the protected account export. |
| `DeleteAccount(ctx, subject)` | Commits revocation on the initiating guard before erasing the shared local account. A failed erasure rolls back account and credential changes. Sessions already revoked stay revoked. |

When a caller owns the database transaction, account erasure waits for the outermost commit. A rollback discards the callback. A successful response inside that transaction means erasure is scheduled. Deferred work gets a separate 30-second context deadline so that ending the request does not cancel it. A failure after commit leaves the original revocations in place. Laravel Go's `DB.Commit` returns an `*db.AfterCommitError`, while `db.Transaction` sends it to the application's error reporter. Monitor that reporter and reconcile failed erasures without replaying the committed transaction.

For a trusted policy lookup, pass `lukk.TokenContext{Subject: subject, FamilyID: familyID}` or supply the local `UserID`. The server validates the account and rejects a conflicting subject or guard. These helpers do not authenticate a bearer or verify family ownership. Use `TokenAbilities` for the grant on a verified token. A pinned grant cannot be derived.

### Extension points

- Use `Package.GuardNames()` to list declared names before installation. Use `GuardNames(ctx)`, `DefaultGuard(ctx)` and `IsMultiGuard(ctx)` to inspect installed guards. `From(ctx).GuardName()` returns the active selection.
- `Package.Guards` accepts additional session-only configurations. Give each guard a distinct non-integer name and audience. Additional guards inherit cookie mode, security and the base name, then append the guard name, for example `__Host-refresh-staff`. Use `BodyMode: true` to select body transport for an additional guard. For example, use `Guards: []lukk.Config{{Guard: "staff", Audience: "staff", Path: "staff/auth"}}`. Omitted path, domain, connection, login field, issuer and user provider inherit the default. Set `WildcardDomain: true` without `Domain` to remove an inherited host restriction. Omit `SigningKey`, `KeyID` and `Previous` to inherit signing material and the default algorithm. `Algorithm` can pin another method compatible with the inherited key. A guard supplying its own signing key uses only its own key set. List installed guards in declaration order with `GuardNames(ctx)` and resolve one with `Guard(ctx, name)`. Inspect the resolved server with `GuardName()`, `UsernameField()`, `UsesAbilities()` and `EnforcesTwoFactor()`.
- Guards inherit token and challenge lifetimes, rate limits by field, lockout, verification, passkey and ability policies before defaults are applied. The minimum claim window uses each guard’s own access lifetime and leeway. A default `Hooks.AbilitiesUsing` enables ability checks on secondary guards. Configure their own resolvers if needed or explicitly set `DisableAbilities` to opt out. Application callbacks, response renderers, custom token issuers and verifiers, and storage repositories must be configured per guard.
- Use `NoClaimDeadline`, `NoGrace`, `NoLeeway`, `ZeroMFAMaxAge`, `ZeroPasskeyTTL`, `NoLoginTimebox`, `ExactOTP`, `DisableLockout` or `NoLockoutRelease` to override an inherited value with zero. Use `AllowUnverified`, `DisableAbilities`, `DisablePasskeys`, `EnableLogoutAll` or `EnableAuthGates` to override the corresponding inherited policy. Contradictory settings fail at startup.
- Additional guards inherit the default two-factor setting and encryption key when omitted. Set `TwoFactor: true` to enable enrollment. With both flags unset, enrolled users still have to complete a challenge and management routes stay closed. Keep the encryption key available for existing TOTP secrets. **Explicitly setting `DisableTwoFactor: true` allows password-only login even for enrolled users on that guard.** It leaves enrollment intact. In the standalone command, an explicit `LUKK_FEAT_2FA=false` opts out. An unset or blank setting never opts out.
- `Hooks.AuthenticateUsing` returns the authenticated local user ID, or zero to refuse. For custom credentials, use `Hooks.AuthenticateCredentials` instead. It receives the field name, normalized identifier, raw fields and HTTP request when available. A refusal never falls back to local password verification.
- `Hooks.RegistrationConflict(ctx, field, value)` formats the duplicate identifier message. It receives the submitted value both when validation detects an existing account and when another registration wins the insert race. Return an empty string for the default message.
- `RegisterValidation` adds field errors to the default policy. Use its context for queries on the selected guard’s database. For a replacement policy, configure `Hooks.RegistrationRules` instead. Return only validated fields or an error. Use `lukk.ValidationError(fields)` with Laravel Go’s `validation.Errors` to preserve field order, multiple messages per field and the Laravel summary. Direct callers can inspect `AuthError.Validation` or read the first message per field from `AuthError.Fields`. Keep registration rules free of side effects. If normalization changes the password, the built-in creator runs the rules again with `RegistrationInput.CheckingStoredPassword` set and all matching confirmation fields normalized. Only password errors from that pass apply. A custom creator owns the stored spelling and its password policy. The default creator still requires a name, a valid identifier and a password supported by the configured hashing driver. Pair custom account shapes with `RegisterUsing`. `RegisterUsing` must insert the supplied new user with its generated handle using the transaction context. `model.Create(ctx, user)` works with the supplied model. `DeleteUserUsing` owns any retained identity fields. A returned error rolls the transaction back.
- `TokenClaimsUsing` and `AbilitiesUsing` receive the guard, public subject, local user ID and family at issuance. A pinned grant skips ability derivation. Use the supplied context for database work. `StartSessionWith` takes trusted authentication methods and first-token claims. Never populate these from client assertions. `RateLimitKeyUsing` selects the caller identity.
- `Config.Responses` provides per-guard renderers for `Login`, `Register`, `Refresh`, `TwoFactorChallenge`, `EmailVerification` and `Logout`. They run after commit. A completed two-factor or passkey login uses `Login`. A register-only result has a nil `Pair`. The logout boolean reports whether to clear the cookie. Unset renderers retain the defaults. `Hooks.ResponseUsing` can then replace successful responses. In cookie mode the pair supplied to a renderer omits the refresh secret. Lukk adds the cookie to the final successful response. After rendering, successful 2xx authentication responses receive `Cache-Control: no-store, private` and `Pragma: no-cache`, including custom login responses. Use the default JSON shape with the standard Nuxt client.
- `Config.TokenIssuer` controls access-token signing, refresh secret generation and hashing. Embed `JWTIssuer{SigningKey: cfg.SigningKey}` to override one operation. Sign the supplied JWT unchanged. A custom issuer must produce a signature verifiable with the configured keys. Use at least 32 cryptographically random bytes per refresh secret, encoded as hexadecimal or unpadded base64url. Changing the hash function makes old refresh secrets unresolvable.
- `Config.TokenVerifier` authenticates incoming access tokens. Implement `Verify` to check the signature, algorithm, key and token type. Return nil claims for a refusal and an error for a service failure. The server still checks issuer, audience, required timestamps, subject, local session ownership and grant.
- `Config.Denylist` optionally shares revocations with other services alongside local enforcement. Give each guard its own namespace. `Revoked` checks either ID or both in one call. `RevokeToken` and `RevokeFamily` receive absolute expiry times. Writes must be idempotent and preserve longer expiries. Use the transaction context for database operations. An external write may survive a database rollback. A store failure aborts authentication or revocation.
- `NewCacheDenylist(store, "shop-api")` accepts a Laravel Go `cache.Store`. Give the result to both `Config.Denylist` and the public-key verifier. Choose a separate namespace for each application and guard, using 1–48 letters, digits, underscores or hyphens. The adapter supplies the cache prefix and uses atomic compare-and-swap to preserve the longest revocation. Its key format is specific to Go services.
- Use a shared persistent store with consistent reads and no early eviction. The adapter rejects Laravel’s memory, discard and failover stores. In a Go test binary, `NewTestingCacheDenylist("shop-api")` creates an isolated in-memory store per call. For the database driver, install Laravel’s cache tables and use the writer connection. Avoid flushing the store while revoked tokens could still be valid. The local database continues to enforce revocations independently.
- `Config.RefreshTokens`, `Config.Passkeys` and `Config.Lockouts` select repositories. Embed `DatabaseRefreshTokens`, `DatabasePasskeys` or `DatabaseLockouts` to override individual operations. The refresh contract now includes family lookup, creation, claims, rotation, revocation, export, erasure and pruning. Implementations of the earlier four-method interface must add the new methods or embed the default.
- In custom repositories, use `ErasureGuard(ctx)` for refresh and lockout deletion. Use `PasskeyGuard(ctx)` for every credential operation, including pruning. An empty passkey scope means a shared store. Pass the original transaction context when delegating to an embedded repository.
- Use the supplied Laravel connection and transaction context. Leave commit and rollback to the caller. Return `sql.ErrNoRows` for a missing record. A custom refresh repository must make the exact pinned grant readable within the transaction, including an empty grant. A missing or changed pin aborts session creation. Rotation locks the user, family and token in that order. Credential updates must compare the previous encrypted value and reject stale writes. Use `Server.Prune` to include configured repositories.
- `Config.RecoveryCodes` defaults to 8. Explicit counts are clamped to 1–100. `Config.OTPWindow` defaults to one step on either side of the current code and is capped at one 30-second step in either direction. A custom OTP provider must check only the supplied step and have no side effects. Go checks for repeated digits across overlapping steps as well as a previously consumed counter. In Go the zero values select defaults. Use `ExactOTP: true` to accept only the current step. The CLI treats an explicit zero for `LUKK_2FA_RECOVERY_CODES` as one recovery code. A missing `LUKK_2FA_WINDOW` uses the default. Zero, negative or malformed values require the exact step.
- `Config.OTP` selects a TOTP provider. `Config.Ceremony` selects a WebAuthn implementation.
- Subscribe with `laravel.Listen(func(ctx context.Context, e lukk.Event) error { ... })` or `Hooks.OnEvent`. The sixteen Lukk events carry audit metadata. `AccountDeleting` runs inside the transaction. Other events follow a successful Lukk transaction. `AccountDeleted.Identifier` and `PasskeyRegistered.Name` can contain personal data. Keep them out of logs. For lockouts, `Subject` distinguishes the user counter from the hashed identifier counter. Send account notices only for the user counter.
- Password attempts emit Laravel's `auth.AttemptingLogin`, `auth.LoginFailed[lukk.Principal]`, `auth.LoginThrottled` and `auth.CredentialsValidated[lukk.Principal]` as applicable. A completed session emits `auth.LoggedIn[lukk.Principal]` and `auth.UserAuthenticated[lukk.Principal]` after commit. A pending challenge or a refresh does not emit a new login. The request guard also emits `UserAuthenticated` on successful bearer authentication.
- A successful reset notification emits `auth.PasswordResetLinkSent[lukk.Principal]`. A password change emits `auth.OtherDevicesLoggedOut[lukk.Principal]` after revocation.
- The installed package also dispatches Laravel Go’s `auth.Registered[lukk.Principal]`, `auth.EmailVerified[lukk.Principal]` and `auth.PasswordReset[lukk.Principal]`. Verification is idempotent. A password reset dispatches a deletion event per removed credential when `RevokePasskeysOnReset` is enabled.
- `RevokeAccess`, `RevokeSession` and `RevokeSessions` invalidate a single access token, a refresh family, or a subject's sessions. `NewVerifier` accepts public RSA, EC or ML-DSA keys by key ID and a shared revocation checker. A `Server` implements that checker using the guard’s database and optional shared store. Use `auth.Via` for local request authentication and claim-window enforcement.
- `Config.Algorithm` and `VerifierConfig.Algorithm` pin the signing method. Defaults are HS256 for a signing secret, RS256 for RSA and the matching method for EC or ML-DSA. All verification keys must match the algorithm. Use `NewVerifierWithConfig` to select RS384 or RS512. `VerifierConfig.Leeway` accepts 0–300 whole seconds, with zero meaning exact expiry. `NewVerifier` defaults to five seconds. Match the issuer's leeway. Both `Server.JWKS` and `Verifier.JWKS` serve the public keys.
### Trusted co-issuers

The built-in JWT verifier accepts an access token from another service trusted to sign for the configured issuer and audience. This grants that service authority to assert a local identity, abilities and authentication methods. Set `Config.LocalSessionsOnly` or `LUKK_LOCAL_SESSIONS_ONLY=true` to require a local session. Additional guards inherit this restriction. A custom `Config.TokenVerifier` always requires a local session.

- The subject must be a nonempty string that resolves to an account on this guard. The token must have a valid `exp`. Co-issued tokens may omit `iat` and `nbf`. Both are checked when present. Claim names are case-sensitive. The verifier accepts scalar `jti`, `fid` and audience values using PHP’s string conversion. Use strings for interoperable IDs.
- Include a unique `jti` and a stable `fid` whenever possible. A trusted token missing both is accepted until expiry and cannot be individually revoked. It never exempts a logout request from refresh lookup limits.
- A locally issued family ID requires a live family, matching owner and grant. Other services can independently issue UUIDs and 43-character family IDs. A co-issued token creates no local refresh session. Confirmation proofs and passkey ceremonies bind to the account, guard and family. Without a family they bind to the account and guard.
- Logout ends the presented family, or only the token when there is no family. `RevokeAccess` requires a `jti`. Use `RevokeSession` to end a family by ID. With no family, `DELETE /auth/sessions/others` returns 409 and leaves local sessions untouched. With an external family it ends all local sessions on this guard and keeps the caller.
- `DELETE /auth/sessions` ends the account's tracked sessions on this guard and the presented token or family. Other co-issued tokens without a matching identifier cannot be enumerated locally. Configure `Config.Denylist` with a shared `RevocationStore` to propagate revocations between services. Family revocations cover the configured access lifetime, the longest still-live lifetime recorded for this guard, and the remaining validity of a presented bearer, plus leeway. Set `AccessTTL` to cover any longer lifetimes minted by other services.

### Mount directly on a router

Initialize once at startup. The example assumes an existing Laravel Go `*routing.Router`, application context and config. Close the returned database when the application shuts down.

```go
db, err := lukk.Open("lukk.sqlite")
if err != nil { return err }
if err := lukk.Migrate(ctx, db); err != nil { return err }
auth, err := lukk.New(db, cfg)
if err != nil { return err }
auth.Routes(router.Prefix("/auth"))
router.Get("/user", auth.User())
router.Get("/orders", auth.Protect(func(r *web.Request, p lukk.Principal) *web.Response {
    if !p.Can("orders.read") {
        return web.JSON(map[string]string{"message": "Forbidden"}).WithStatus(403)
    }
    return web.JSON(map[string]any{"owner": p.AuthIdentifier()})
}))
```

Mount on a stateless API route group without session-cookie encryption or browser form CSRF middleware. Keep the cookie domain unset. Schedule `lukk.Prune(ctx, db)` periodically. The standalone command runs it at startup and hourly. Use `lukk.Open` for SQLite foreign keys and immediate transactions. SQLite serializes writers, including the authorization transaction. Check throughput under your own workload.

- Configure `Config.SigningKey` with an HMAC secret as a byte slice, an RSA private key, an ECDSA private key on P-256, P-384 or P-521, or a `*mldsa.PrivateKey` from Go’s `crypto/mldsa`. Servers and verifiers retain pointers to RSA and ECDSA keys. Keep those keys immutable and construct a replacement instance when rotating them. Use `Previous` for older public keys of the same algorithm. To load a named key ring, set the private key first and call `cfg.SetPublicKeys(activeID, sources)`. Pass a `map[string]string` of public PEMs, file paths or `@path` references. Missing or unreadable older files are skipped. The active key must match the signer. An error leaves the previous configuration intact. Supply a separate `EncryptionKey` as raw bytes for encrypted factors.
- Laravel installations default to Laravel mail. For a custom transport, supply `Notify(ctx, email, kind, link) error` to enqueue delivery. The kind is `verify` or `reset`. Treat the URL as a secret. The callback runs after commit. Notification failures are logged without the link and give the same HTTP response. Monitor the queue and make delivery retryable.
- For verification set `EmailVerification`, `AuthURL` including the auth prefix, and an independent random `URLKey` of at least 32 bytes. `VerifiedURL` redirects browser clicks with `verified=1`. Existing query parameters on the verification destination and reset page are preserved. JSON clients get 204. Signed verification URLs use Laravel’s address fingerprint inside the HMAC signature. Older Go links remain valid until expiry. `BlockUnverified` withholds login until verified. For password resets set `PasswordReset` and the frontend `ResetURL`. Links expire in one hour by default.
- `LockoutAttempts` enables consecutive-failure locks up to a maximum of 100 attempts. Zero disables them. In the CLI, `LUKK_FEAT_LOCKOUT=true` defaults to 100 and clamps `LUKK_LOCKOUT_MAX_ATTEMPTS` to 1–100. An explicit false disables locking. With the switch omitted, a positive cap enables locking. An absent, invalid or non-positive `LUKK_LOCKOUT_RELEASE_AFTER` requires manual release. The database repository reserves login attempts before password verification or an application authenticator runs. The last allowed attempt may succeed and clear the count without emitting a lock event. Custom lockout stores can implement `ReservesLockoutAttempts` for the same concurrency limit. Stores implementing only `LockoutRepository` count failures after verification. Set `ReleaseAfter` in seconds for temporary locks. A password reset clears password locks. A valid recovery code clears a TOTP lock. `RateMultiplier` scales per-minute limits.
- Only call `StartSession(ctx, userID, grants)` after independently authenticating the user. A nil grant derives on each mint. An empty non-nil slice pins the session to zero permissions. Pinned sessions need `lukk.sessions`, `lukk.account` or `lukk.account.delete` for the corresponding operations.
- Account export and deletion cover the tables in this module. Integrate domain-specific records separately. Deleting a shared identity disables authentication for that identity in every guard. Use distinct host models and namespaces or separate database connections for unrelated users.

### Password reset storage

The default `DatabaseResetTokens{}` uses `lukk_challenges` and needs no additional migration. To select a dedicated table, run `migrations.CreateResetTokens(ctx, "member_resets")` once in a host migration on the selected writer. Use the same table in the guard configuration.

```go
cfg.ResetTokens = lukk.DatabaseResetTokens{Table: "member_resets"}
cfg.ResetConnection = "directory" // named Laravel Go connection
cfg.ResetTTL = 3600
cfg.ResetThrottle = 60
```

Omit `ResetConnection` to use the guard's database. A standalone application can supply a `*db.DB` pool in `ResetDatabase`. Set `NoResetThrottle` to allow immediate resends. A custom `ResetTokenRepository` can replace the database implementation. The Go schema stores token and address digests alongside a local account ID. Give independent user databases separate tables because their IDs may overlap. Additional guards on the same connection inherit the primary store unless explicitly configured.

The server checks the current address, locks the account and spends a live link once. Export shows only the request time for the current address, including expired requests until pruning. Deletion removes the account's requests even when new resets are disabled. Password changes log alternate broker cleanup failures and still succeed, as in PHP. In that case an older link can remain usable until expiry. Monitor these failures.

A shared writer keeps changes in one transaction. When the broker and user directory share a connection, both use the same transaction. With separate databases an action error rolls back pending writes, but commits cannot be atomic across connections. Redemption commits a separate broker first, so a later commit failure may require a new link.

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

### Mutation testing

Run the complete module from its root with the existing Go toolchain.

```sh
go run scripts/mutation.go -report mutation-report.json
# Recheck one file or location while working on a failure.
go run scripts/mutation.go -match '^sessions\.go:63:' -jobs 2
```

The [runner](scripts/runner.go) discovers packages with `go list -tags integration ./...`. It instruments production Go files in a temporary build overlay, including packages exercised only through their callers. It changes one operator per test process. The [operators](scripts/instrument.go) reverse equality and logical operators, remove negation, move comparison boundaries and swap numeric addition and subtraction. Constant expressions and string concatenation stay intact. The runner leaves the checkout unchanged apart from an explicitly requested report.

The baseline runs each top-level test and records which sites it reaches. Each mutant runs only the tests that reached its site, stopping at the first confirmed failure. The runner clears the three database server test URLs in those processes. The SQLite integration tests and dialect recorders run locally. Real server concurrency, browser and PHP conformance checks run separately.

Every selected mutation counts toward the 100% threshold. A test failure after activating the mutation counts as a kill. After a batch times out or exits unexpectedly, the runner tries the affected tests individually. Only a confirmed test failure can turn that result into a kill. The report marks these retries with `Retried`. Survivors, uncovered sites and unresolved process failures or timeouts fail the check. A failed build, failed baseline or empty selection stops the run. The optional JSON report contains each location, operator change, status and the failing test when available. The **Go backend** workflow enforces the full 100% threshold on pushes, pull requests and manual runs. Its job summary lists the counts by outcome.

### PHP parity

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

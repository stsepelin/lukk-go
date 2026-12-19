# Upgrading lukk-go

Review the [release notes](CHANGELOG.md) and back up your database before applying migrations. Test the upgrade on a copy. For a new installation, start with the [setup guide](GUIDE.md).

- [Upgrading an existing Go installation](#upgrading-an-existing-go-installation)
- [Importing PHP accounts offline](#importing-php-accounts-offline)

## Upgrading an existing Go installation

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

## Importing PHP accounts offline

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
| Password and unused recovery hashes | `PasswordHash` and `RecoveryHashes` accept [bounded bcrypt and Argon2id hashes](GUIDE.md#password-hashing). Decode the PHP recovery JSON into a string slice first. Passwordless accounts require a passkey. |
| `two_factor_secret` and `two_factor_confirmed_at` | `EncryptedTOTP` and `Confirmed` preserve pending and confirmed enrollment. The built-in profile uses a 160-bit Base32 seed. Supply the original drift window as `PHPSnapshot.OTPWindow` (0–10 for historical imports only). Codes through the later of the two windows at import are refused to prevent replay. |
| Passkey rows | For each `PHPPasskey`, supply `ID`, `Name`, `EncryptedPublicKey`, `SignCount`, `Created` and `LastUsed`. Keep the same relying party ID and compatible origins. The importer checks Spomky ES256 or RS256 records against the subject and credential ID. The original user handle must fit in 43 bytes. It retains the higher counter and the verification and backup flags. |

Stop writes to the source before the final snapshot. Test a representative sample against a disposable destination first. Each call inserts one batch in a transaction. An invalid or conflicting row rolls back the batch. Resolve unsupported credentials with the account owner before switching traffic. Never omit an enrolled factor to make an import pass. The Go service seals imported TOTP and WebAuthn data under its own key. It checks legacy recovery hashes outside the transaction and spends each matching code under lock. Regeneration replaces the remaining hashes with native codes.

Plan for fresh sign-in. Active sessions, shared cache entries, lockout history, pending challenges, verification links and reset links stay with the source application. Keep suspended or locked accounts excluded until the host has enforced its access policy on Go.

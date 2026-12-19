# Changelog

## v0.1.0 · 2026-12-19

Initial release of the Laravel Go backend for Lukk. The module path is `github.com/stsepelin/lukk-go`. The library and the standalone development server ship together under the MIT license.

### Included

- Laravel Go request guards, context-aware actions, guard-specific configuration, repositories, migrations and the `cmd/lukk` loopback server.
- Session rotation and revocation, ability checks, account export and deletion, verification and reset flows, lockouts, TOTP, recovery codes and passkeys.
- Argon2id and bcrypt support, optional migration on login, algorithm-pinned JWT verification, JWKS and opt-in ML-DSA-44, ML-DSA-65 and ML-DSA-87. The TLS listener supports preferred and required hybrid key exchange.

### Rollout

1. Use Go 1.27.5 or a newer patched toolchain and Laravel Go v0.4.0. Follow the [setup guide](GUIDE.md#run-locally). Registration is opt-in. The standalone listener uses HTTP on loopback unless configured with a certificate and private key.
2. Run the package migrations on the intended database. If you ran an untagged checkout, back up the database, review the [migration history](UPGRADE.md#upgrading-an-existing-go-installation) and test the upgrade on a copy. PHP and Go have separate schemas. Changing the API endpoint does not migrate accounts or active sessions.
3. The standalone server uses Argon2id by default unless a driver or bcrypt cost selects another policy. New passwords require 15 code points after normalization. Configure `LUKK_PASSWORD_BLOCKLIST_FILE` for local blocklist checks. Existing credentials remain usable. Embedded applications set their own policy.
4. Use `lukk-core` and `lukk-nuxt` 0.13.0 together. For ML-DSA, update verifiers and all BFF instances first. Test combined session and confirmation headers through every proxy. Keep the prior signing configuration until the coordinated switch.

### Compatibility

The [PHP comparison](PHP_TESTS.md) records shared behavior and runtime-specific cases. This release does not provide drop-in compatibility with PHP model classes, service-container bindings or session tables.

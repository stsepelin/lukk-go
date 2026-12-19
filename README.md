# lukk-go

[![Latest Version](https://img.shields.io/github/v/release/stsepelin/lukk-go?style=flat-square)](https://github.com/stsepelin/lukk-go/releases/latest)
[![Tests](https://img.shields.io/github/actions/workflow/status/stsepelin/lukk-go/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/stsepelin/lukk-go/actions/workflows/tests.yml)
[![Coverage gate](https://img.shields.io/badge/coverage%20gate-100%25-brightgreen.svg?style=flat-square)](.github/workflows/tests.yml)
[![Go Version](https://img.shields.io/github/go-mod/go-version/stsepelin/lukk-go?style=flat-square)](go.mod)
[![License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE.md)
[![Go Reference](https://pkg.go.dev/badge/github.com/stsepelin/lukk-go.svg)](https://pkg.go.dev/github.com/stsepelin/lukk-go)

JWT authentication for **first-party Laravel Go apps** where you own both the client and the API. Install Lukk in a Laravel Go application or run the standalone API on loopback. Both use the same [TypeScript and Nuxt clients](https://github.com/stsepelin/lukk-js) as [Lukk for PHP](https://github.com/stsepelin/lukk).

> **Unofficial, independent package.** The Laravel team has no affiliation with this project. References to Laravel describe framework compatibility.

> **Pre-1.0 — expect breaking changes.** Minor releases may change the API, configuration or database schema. Pin an exact version and read the [upgrade guide](UPGRADE.md) and [changelog](CHANGELOG.md) before upgrading.

## Features

- **Short-lived access JWTs** with issuer, audience and algorithm checks on each request.
- **Rotating refresh tokens** with reuse detection and a grace window for concurrent requests from multiple tabs or Nuxt SSR.
- **Session management** to list devices, revoke individual sessions or sign out everywhere.
- **Optional [two-factor authentication](https://stsepelin.github.io/lukk-docs/go/two-factor-authentication)** with TOTP and recovery codes, plus **[passkeys](https://stsepelin.github.io/lukk-docs/go/passkeys)** for WebAuthn sign-in.
- **Account management** with registration, email verification, password resets, data export and account deletion.
- **Laravel Go integration** with request guards, ability middleware, events, migrations and [custom user providers](GUIDE.md#application-owned-account-models).

## Token model

| Token | Default behavior |
| --- | --- |
| **Access token** | HS256 JWT valid for 15 minutes. Lukk checks the signature, claims and revocation state on each authenticated request. |
| **Refresh token** | Opaque 256-bit secret stored as a SHA-256 digest. Each rotation issues a new secret within the original 30-day session. Reuse after the 30-second grace window revokes the whole token family. |

When other services need to verify tokens, use RSA, ECDSA or ML-DSA signing keys and publish the public keys at `GET /auth/jwks`. See [key generation](GUIDE.md#database-and-commands) and [deployment](https://stsepelin.github.io/lukk-docs/go/deployment).

## Requirements

- Go 1.27 or newer. The module specifies the Go 1.27.5 toolchain.
- Laravel Go v0.4.0 for the application package.
- SQLite for the standalone command. A host application can also use PostgreSQL, MySQL or MariaDB.

## Quick start

### Install v0.1.0

From your Laravel Go application, install the package and generate a signing secret once. Store it securely and use the same value on all instances.

```sh
go get github.com/stsepelin/lukk-go@v0.1.0
export LUKK_SECRET="$(openssl rand -hex 32)"
```

Add `lukk.Package` to your application's `laravel.Options` and run the host's migrations. This SQLite example mounts the authentication endpoints at `/auth` and protects `GET /api/me` under the default API prefix. Set `Registration: true` in `lukk.Config` if you want to allow public sign-ups.

```go
options := laravel.Options{
    Drivers: []db.Driver{sqlite.Driver},
    Packages: []laravel.Package{lukk.Package{
        Default: lukk.Config{
            Issuer:     "https://api.example.com",
            Audience:   "orders",
            SigningKey: []byte(os.Getenv("LUKK_SECRET")),
        },
    }},
    Routes: laravel.Routes{API: func(r *routing.Router, _ *config.Config) {
        r.Middleware(auth.Via(lukk.Authenticate)).Get("/me", func(req *web.Request) *web.Response {
            return web.JSON(map[string]any{"id": req.User[lukk.Principal]().AuthIdentifier()})
        })
    }},
}
```

Import `os`, `github.com/stsepelin/lukk-go` as `lukk`, `go.laravel.com` as `laravel` and the framework's `auth`, `config`, `db`, `db/sqlite`, `routing` and `web` packages. See [installing in Laravel Go](GUIDE.md#install-in-laravel-go) for the Nuxt user endpoint and ability checks.

### Run locally

To try Lukk without a host application, start the standalone server in an empty directory with registration enabled.

```sh
export LUKK_SECRET="$(openssl rand -hex 32)"
export LUKK_FEAT_REGISTRATION=true
go run github.com/stsepelin/lukk-go/cmd/lukk@v0.1.0
```

The server creates `lukk.sqlite` in the working directory. Check `http://127.0.0.1:8000/up`, register at `POST /auth/register` and send the returned access token as a bearer token to `GET /user`. See [local setup](GUIDE.md#run-locally) for request fields and [connecting Nuxt](GUIDE.md#switch-the-nuxt-backend) for client settings.

## Documentation

Start with [installation](https://stsepelin.github.io/lukk-docs/go/installation) or open the [Go API reference](https://pkg.go.dev/github.com/stsepelin/lukk-go). Use the PHP / Go switch in the documentation to compare the two backends.

Documentation for AI assistants is available in [llms.txt](https://stsepelin.github.io/lukk-docs/llms.txt) and [llms-full.txt](https://stsepelin.github.io/lukk-docs/llms-full.txt).

### Calling the package directly

Use `lukk.From(ctx)` in a Laravel Go application or a configured `*lukk.Server` in a standalone service. See the [package guide](GUIDE.md) for [feature settings](GUIDE.md#feature-settings), [operations and transaction boundaries](GUIDE.md#calling-the-package-directly) and [extension points](GUIDE.md#extension-points).

### Upgrading an existing Go installation

Back up your database and review the [migration history](UPGRADE.md#upgrading-an-existing-go-installation). PHP and Go use separate schemas. Changing the Nuxt API URL leaves existing accounts and sessions on the original backend. See [importing PHP accounts offline](UPGRADE.md#importing-php-accounts-offline) if you have accounts to move.

## Password hashing

The standalone command defaults to Argon2id with 64 MiB of memory, four passes and one lane. Setting `BCRYPT_ROUNDS` without a driver selects bcrypt. The Laravel Go package inherits the application's bcrypt cost by default.

Use `LUKK_PASSWORD_DRIVER` for the standalone command or `Config.PasswordDriver` in a host application. Check the [password compatibility and migration notes](GUIDE.md#password-hashing) before changing drivers.

## Testing

```sh
go mod verify
go vet -tags 'integration conformance' ./...
go test -count=1 ./...
```

See the [testing guide](TESTING.md) for database integration tests, the 100% statement coverage check, mutation testing and [PHP parity checks](PHP_TESTS.md).

## Acknowledgements

Lukk for Go follows the [PHP package](https://github.com/stsepelin/lukk) and the request authentication model of [Laravel Go](https://laravel.com/go). It uses [golang-jwt](https://github.com/golang-jwt/jwt) for JWTs, [pquerna/otp](https://github.com/pquerna/otp) for TOTP and [go-webauthn](https://github.com/go-webauthn/webauthn) for passkeys.

## License

The MIT License (MIT). See [LICENSE.md](LICENSE.md).

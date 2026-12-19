// Package models provides Laravel Go models for Lukk's identity and session data.
package models

import (
	"strconv"

	"go.laravel.com/auth"
)

var _ auth.MustVerifyEmail = User{}

type User struct {
	// ProviderVerified is populated in memory for host models that only
	// expose a boolean through auth.MustVerifyEmail.
	ProviderVerified bool    `db:"-" json:"-"`
	ProviderKey      *string `json:"-"`
	ID               int64   `json:"id"`
	Name             string  `json:"name"`
	Email            *string `json:"email"`
	Username         *string `json:"username"`
	Password         []byte  `json:"-"`
	Handle           string  `json:"-"`
	Verified         *int64  `json:"verified"`
	TOTP             []byte  `db:"totp" json:"-"`
	Confirmed        *int64  `json:"-"`
	LastStep         *int64  `json:"-"`
	Scope            string  `json:"-"`
}

func (User) TableName() string { return "lukk_users" }

// AuthIdentifier addresses the local primary key. A guard may expose a
// different public subject on the authenticated principal.
func (u User) AuthIdentifier() string  { return strconv.FormatInt(u.ID, 10) }
func (u User) AuthPassword() string    { return string(u.Password) }
func (User) AuthRememberToken() string { return "" }
func (u User) HasVerifiedEmail() bool  { return u.Verified != nil || u.ProviderVerified }

// HasEnabledTwoFactor distinguishes a confirmed factor from pending enrollment.
func (u User) HasEnabledTwoFactor() bool { return len(u.TOTP) != 0 && u.Confirmed != nil }

func (u User) EmailForVerification() string {
	if u.Email == nil {
		return ""
	}
	return *u.Email
}

type Family struct {
	GuardName                 string
	ID                        string
	UserID                    int64
	Created, Expires          int64
	Claimed, Revoked, Rotated *int64
	AMR                       string  `db:"amr" json:"-"`
	Scope                     *string `json:"-"`
	// AuthenticationJSON optionally supplies a PHP-compatible session
	// authentication record from a custom repository, even if empty.
	AuthenticationJSON *string `db:"-" json:"-"`
}

func (Family) TableName() string { return "lukk_families" }

type RefreshToken struct {
	Digest           []byte `json:"-"`
	Family           string
	Created, Rotated *int64
}

func (RefreshToken) TableName() string  { return "lukk_tokens" }
func (RefreshToken) PrimaryKey() string { return "digest" }

// SessionRecord is the metadata of one refresh token, without its digest.
type SessionRecord struct {
	ID, GuardName             string
	UserID                    int64
	Authenticated, Expires    int64
	Created, Rotated, Revoked *int64
	AMR                       string `db:"amr" json:"-"`
	// AuthenticationJSON optionally supplies a PHP-compatible session
	// authentication record from a custom repository, even if empty.
	AuthenticationJSON *string `db:"-" json:"-"`
}

// Passkey metadata can outlive an account or predate timestamp tracking.
// Only the explicit account export includes the authenticator fingerprint.
type Passkey struct {
	ID         string            `json:"credential_id"`
	UserID     int64             `json:"user_id"`
	Name       *string           `json:"name"`
	Created    *int64            `json:"created_at"`
	LastUsed   *int64            `json:"last_used_at"`
	AAGUID     *string           `db:"aaguid" json:"-"`
	Transports PasskeyTransports `json:"transports"`
	Credential []byte            `json:"-"`
}

func (Passkey) TableName() string { return "lukk_credentials" }

type Challenge struct {
	Digest           []byte `json:"-"`
	Kind             string
	UserID           *int64
	Family           *string
	ExternalBinding  []byte `json:"-"`
	Created, Expires int64
	Payload          []byte `json:"-"`
}

func (Challenge) TableName() string  { return "lukk_challenges" }
func (Challenge) PrimaryKey() string { return "digest" }

// Lockout stores consecutive failures. UserID and Purpose form the
// account key. Identifier counters share the same timestamps but have
// a separate, hashed key. FirstFailed is unknown for pre-upgrade rows.
type Lockout struct {
	UserID      int64
	Purpose     string
	Attempts    int
	FirstFailed *int64
	LastFailed  int64
	Locked      *int64
}

func (Lockout) TableName() string { return "lukk_lockouts" }

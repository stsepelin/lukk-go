package lukk

import (
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp/totp"
)

// TwoFactorProvider performs the algorithm-specific part of TOTP. Replay
// prevention and single-use recovery codes are enforced by the service.
// Validate must check only the supplied time step without consuming it.
// The service may also check overlapping steps for repeated digits.
type TwoFactorProvider interface {
	Generate(issuer, account string) (secret, uri string, err error)
	Validate(secret, code string, at time.Time) (bool, error)
}
type TOTPProvider struct{}

func (TOTPProvider) Generate(issuer, account string) (string, string, error) {
	key, err := totp.Generate(totp.GenerateOpts{Issuer: issuer, AccountName: account, SecretSize: 20})
	if err != nil {
		return "", "", err
	}
	// Escape each label separately. An issuer can contain a slash or
	// colon, and an email may contain a literal plus.
	encode := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	label := encode(issuer)
	uri := "otpauth://totp/" + label + ":" + encode(account) + "?secret=" + key.Secret() + "&issuer=" + label + "&algorithm=SHA1&digits=6&period=30"
	return key.Secret(), uri, nil
}
func (TOTPProvider) Validate(secret, code string, at time.Time) (bool, error) {
	if len(code) != 6 {
		return false, nil
	}
	// The PHP provider requires at least sixteen base32 characters.
	// The underlying Go decoder also accepts padded and trimmed seeds.
	if len(secret) < 16 || strings.IndexFunc(secret, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '2' && r <= '7')
	}) >= 0 {
		return false, errors.New("invalid stored TOTP seed")
	}
	return totp.ValidateCustom(code, secret, at, totp.ValidateOpts{Period: 30, Digits: 6})
}

type WebAuthnCeremony interface {
	BeginRegistration(webauthn.User, ...webauthn.RegistrationOption) (*protocol.CredentialCreation, *webauthn.SessionData, error)
	CreateCredential(webauthn.User, webauthn.SessionData, *protocol.ParsedCredentialCreationData) (*webauthn.Credential, error)
	BeginDiscoverableLogin(...webauthn.LoginOption) (*protocol.CredentialAssertion, *webauthn.SessionData, error)
	BeginLogin(webauthn.User, ...webauthn.LoginOption) (*protocol.CredentialAssertion, *webauthn.SessionData, error)
	ValidateDiscoverableLogin(webauthn.DiscoverableUserHandler, webauthn.SessionData, *protocol.ParsedCredentialAssertionData) (*webauthn.Credential, error)
	ValidateLogin(webauthn.User, webauthn.SessionData, *protocol.ParsedCredentialAssertionData) (*webauthn.Credential, error)
}

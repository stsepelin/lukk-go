package lukk

import (
	"fmt"
	"log/slog"
)

// Don't let diagnostics serialize credentials, even with %#v or a JSON
// slog handler. Explicit JSON encoding retains the public wire contract.
const redacted = "[REDACTED]"

func (TokenPair) Format(s fmt.State, _ rune)         { _, _ = s.Write([]byte(redacted)) }
func (LoginResult) Format(s fmt.State, _ rune)       { _, _ = s.Write([]byte(redacted)) }
func (LoginCredentials) Format(s fmt.State, _ rune)  { _, _ = s.Write([]byte(redacted)) }
func (Challenge) Format(s fmt.State, _ rune)         { _, _ = s.Write([]byte(redacted)) }
func (PasswordChange) Format(s fmt.State, _ rune)    { _, _ = s.Write([]byte(redacted)) }
func (PasswordReset) Format(s fmt.State, _ rune)     { _, _ = s.Write([]byte(redacted)) }
func (Registration) Format(s fmt.State, _ rune)      { _, _ = s.Write([]byte(redacted)) }
func (RegistrationInput) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(redacted)) }
func (Enrollment) Format(s fmt.State, _ rune)        { _, _ = s.Write([]byte(redacted)) }
func (PasskeyAssertion) Format(s fmt.State, _ rune)  { _, _ = s.Write([]byte(redacted)) }
func (Server) Format(s fmt.State, _ rune)            { _, _ = s.Write([]byte(redacted)) }
func (claims) Format(s fmt.State, _ rune)            { _, _ = s.Write([]byte(redacted)) }
func (Config) Format(s fmt.State, _ rune)            { _, _ = s.Write([]byte(redacted)) }
func (Package) Format(s fmt.State, _ rune)           { _, _ = s.Write([]byte(redacted)) }
func (JWTIssuer) Format(s fmt.State, _ rune)         { _, _ = s.Write([]byte(redacted)) }
func (PHPUser) Format(s fmt.State, _ rune)           { _, _ = s.Write([]byte(redacted)) }
func (PHPPasskey) Format(s fmt.State, _ rune)        { _, _ = s.Write([]byte(redacted)) }
func (PHPSnapshot) Format(s fmt.State, _ rune)       { _, _ = s.Write([]byte(redacted)) }

func (TokenPair) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (LoginResult) LogValue() slog.Value       { return slog.StringValue(redacted) }
func (LoginCredentials) LogValue() slog.Value  { return slog.StringValue(redacted) }
func (Challenge) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (PasswordChange) LogValue() slog.Value    { return slog.StringValue(redacted) }
func (PasswordReset) LogValue() slog.Value     { return slog.StringValue(redacted) }
func (Registration) LogValue() slog.Value      { return slog.StringValue(redacted) }
func (RegistrationInput) LogValue() slog.Value { return slog.StringValue(redacted) }
func (Enrollment) LogValue() slog.Value        { return slog.StringValue(redacted) }
func (PasskeyAssertion) LogValue() slog.Value  { return slog.StringValue(redacted) }
func (Server) LogValue() slog.Value            { return slog.StringValue(redacted) }
func (claims) LogValue() slog.Value            { return slog.StringValue(redacted) }
func (Config) LogValue() slog.Value            { return slog.StringValue(redacted) }
func (Package) LogValue() slog.Value           { return slog.StringValue(redacted) }
func (JWTIssuer) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (PHPUser) LogValue() slog.Value           { return slog.StringValue(redacted) }
func (PHPPasskey) LogValue() slog.Value        { return slog.StringValue(redacted) }
func (PHPSnapshot) LogValue() slog.Value       { return slog.StringValue(redacted) }

func (VerifiedToken) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(redacted)) }
func (VerifiedToken) LogValue() slog.Value       { return slog.StringValue(redacted) }

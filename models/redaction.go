package models

import (
	"fmt"
	"log/slog"
)

// Don't let diagnostics serialize credentials, even with %#v or a JSON
// slog handler. Explicit JSON encoding retains the public wire contract.
const redacted = "[REDACTED]"

func (User) Format(s fmt.State, _ rune)         { _, _ = s.Write([]byte(redacted)) }
func (Passkey) Format(s fmt.State, _ rune)      { _, _ = s.Write([]byte(redacted)) }
func (Challenge) Format(s fmt.State, _ rune)    { _, _ = s.Write([]byte(redacted)) }
func (RefreshToken) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(redacted)) }

func (User) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Passkey) LogValue() slog.Value      { return slog.StringValue(redacted) }
func (Challenge) LogValue() slog.Value    { return slog.StringValue(redacted) }
func (RefreshToken) LogValue() slog.Value { return slog.StringValue(redacted) }

func (Family) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(redacted)) }
func (Family) LogValue() slog.Value       { return slog.StringValue(redacted) }

func (SessionRecord) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(redacted)) }
func (SessionRecord) LogValue() slog.Value       { return slog.StringValue(redacted) }

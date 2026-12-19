package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"unicode/utf8"

	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"golang.org/x/text/unicode/norm"
)

// The standalone server allows password-only accounts. Embedded applications
// supply their own Laravel policy. Login never runs new-password validation.
type passwordPolicy struct {
	blocked map[[sha256.Size]byte]struct{}
}

func (p passwordPolicy) Validate(ctx context.Context, field validation.Field) error {
	if err := rule.Password.Min(15).Validate(ctx, field); err != nil {
		return err
	}
	// Lukk already normalized this candidate. This is an exact lookup in a
	// public dictionary, independent of how account passwords are hashed.
	if _, ok := p.blocked[sha256.Sum256([]byte(field.String()))]; ok {
		return &validation.Failure{Rule: "password.blocked", Message: "This password is on the blocklist. Choose a different password."}
	}
	return nil
}

func loadPasswordPolicy(path string) (passwordPolicy, error) {
	if path == "" {
		return passwordPolicy{}, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return passwordPolicy{}, errors.New("cannot open LUKK_PASSWORD_BLOCKLIST_FILE")
	}
	defer file.Close()

	blocked := make(map[[sha256.Size]byte]struct{})
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		word := lines.Bytes()
		if !utf8.Valid(word) {
			return passwordPolicy{}, errors.New("invalid UTF-8 in LUKK_PASSWORD_BLOCKLIST_FILE")
		}
		if len(word) != 0 {
			blocked[sha256.Sum256(norm.NFKC.Bytes(word))] = struct{}{}
		}
	}
	if lines.Err() != nil || len(blocked) == 0 {
		return passwordPolicy{}, errors.New("unreadable or empty LUKK_PASSWORD_BLOCKLIST_FILE")
	}
	return passwordPolicy{blocked: blocked}, nil
}

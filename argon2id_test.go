package lukk

import (
	"context"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// Created with PHP password_hash("lukk test", PASSWORD_ARGON2ID, ...).
const legacyArgon = "$argon2id$v=19$m=8192,t=1,p=1$d29SSWhsV1VDQ1l4OE1RMw$vVy1a2grDvzCCZmf/8c/HohWiI9SNYfoA9e6D+Xav2k"

func TestArgon2idLimits(t *testing.T) {
	var c Config
	if err := c.passwordDefaults(); err != nil || c.PasswordDriver != "argon2id" || c.Argon2id != (Argon2idOptions{65536, 4, 1}) {
		t.Fatal("default Argon2id policy", err)
	}
	for _, bad := range []Config{
		{PasswordDriver: "argon2i"}, {PasswordDriver: "bcrypt", MigrateBcrypt: true}, {PasswordDriver: "bcrypt", Argon2id: Argon2idOptions{Time: 3}},
		{Argon2id: Argon2idOptions{Memory: 19455}}, {Argon2id: Argon2idOptions{Memory: 131073}},
		{Argon2id: Argon2idOptions{Time: 1}}, {Argon2id: Argon2idOptions{Time: 9}}, {Argon2id: Argon2idOptions{Threads: -1}}, {Argon2id: Argon2idOptions{Threads: 5}},
	} {
		if _, err := configure(Config{Issuer: "test", Audience: "lukk", SigningKey: []byte(secret()), PasswordDriver: bad.PasswordDriver, MigrateBcrypt: bad.MigrateBcrypt, Argon2id: bad.Argon2id}); err == nil {
			t.Fatal("accepted invalid password configuration")
		}
	}
	guard := Config{Guard: "admin", Argon2id: Argon2idOptions{Time: 6}}
	c.MigrateBcrypt = true
	if err := guard.inheritGuard(c); err != nil || guard.PasswordDriver != "argon2id" || guard.Argon2id != (Argon2idOptions{65536, 6, 1}) || !guard.MigrateBcrypt {
		t.Fatal("password settings not inherited", err)
	}
	other := Config{Guard: "legacy", PasswordCost: 10}
	if err := other.inheritGuard(c); err != nil || other.passwordDefaults() != nil || other.PasswordDriver != "bcrypt" || other.MigrateBcrypt {
		t.Fatal("explicit bcrypt guard overridden")
	}
	if c.Argon2id.upgrades(Argon2idOptions{65537, 1, 1}) || c.Argon2id.upgrades(Argon2idOptions{65536, 4, 2}) {
		t.Fatal("upgrade would downgrade a parameter")
	}
	check := passwordChecker(t.Context())
	if !check("lukk test", legacyArgon) || check("lukk tess", legacyArgon) {
		t.Fatal("could not verify PHP hash")
	}
	for _, change := range [][2]string{
		{"v=19", "v=16"}, {"argon2id", "argon2i"}, {"m=8192", "m=819200"}, {"m=8192", "m=2147483648"}, {"m=8192", "m=08192"},
		{"m=8192", "m=7"}, {"t=1", "t=0"}, {"t=1", "t=9"}, {"p=1", "p=0"}, {"p=1", "p=5"}, {"RMw$", "RMx$"}, {"Xav2k", "Xav2l"}, {"Xav2k", "Xav2k="},
	} {
		bad := strings.Replace(legacyArgon, change[0], change[1], 1)
		if supportedHash(bad) || check("lukk test", bad) {
			t.Fatalf("accepted noncanonical or unsafe hash for %s", change[1])
		}
	}
	if !supportedHash(strings.Replace(legacyArgon, "m=8192,t=1,p=1", "m=131072,t=8,p=4", 1)) {
		t.Fatal("upper limit rejected")
	}
}

func TestArgon2idAdmissionCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for range cap(argonSlots) {
		argonSlots <- struct{}{}
		defer func() { <-argonSlots }()
	}
	s := Server{cfg: Config{PasswordDriver: "argon2id", Argon2id: Argon2idOptions{65536, 4, 1}}}
	if h, err := s.makePassword(ctx, "password"); h != "" || !errors.Is(err, context.Canceled) {
		t.Fatal("waiting hash ignored cancellation", err)
	}
	if passwordChecker(ctx)("lukk test", legacyArgon) {
		t.Fatal("cancelled verification succeeded")
	}
}

func TestPasswordParameterEdges(t *testing.T) {
	if !(Argon2idOptions{32, 1, 4}).supported() {
		t.Fatal("minimum memory per lane excluded")
	}
	old := Argon2idOptions{65536, 3, 1}
	for _, next := range []Argon2idOptions{{65536, 4, 1}, {65537, 3, 1}, {65536, 3, 2}} {
		if !next.upgrades(old) {
			t.Errorf("single parameter upgrade rejected: %v", next)
		}
	}
	// bcrypt only consumes its first 72 bytes. Never accept a longer spelling
	// that shares the prefix, including for imported recovery codes.
	candidate := strings.Repeat("a", 72)
	hash, err := bcrypt.GenerateFromPassword([]byte(candidate), 4)
	if err != nil {
		t.Fatal(err)
	}
	check := passwordChecker(t.Context())
	if !check(candidate, string(hash)) || check(candidate+"b", string(hash)) {
		t.Fatal("incorrect bcrypt length boundary")
	}
}

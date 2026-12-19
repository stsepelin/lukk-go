package main

import (
	"testing"

	"github.com/stsepelin/lukk-go"
)

func TestArgon2idSettings(t *testing.T) {
	t.Setenv("LUKK_ALGORITHM", "HS256")
	t.Setenv("LUKK_PASSWORD_DRIVER", "argon2id")
	t.Setenv("LUKK_ARGON_MEMORY", "32768")
	t.Setenv("LUKK_ARGON_TIME", "3")
	t.Setenv("LUKK_ARGON_THREADS", "2")
	t.Setenv("LUKK_MIGRATE_BCRYPT", "true")
	c, err := configuration()
	if err != nil || c.PasswordDriver != "argon2id" || c.Argon2id != (lukk.Argon2idOptions{Memory: 32768, Time: 3, Threads: 2}) || !c.MigrateBcrypt {
		t.Fatal("unexpected password settings", err)
	}
}

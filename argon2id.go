package lukk

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"go.laravel.com/hash"
	"golang.org/x/crypto/argon2"
)

// Argon2idOptions applies to newly generated hashes. Memory is in KiB,
// Time counts passes and Threads selects the number of lanes. Zero fields
// take Laravel's defaults (65536, 4, 1).
type Argon2idOptions struct {
	Memory, Time, Threads int
}

func (c *Config) passwordDefaults() error {
	if c.PasswordDriver == "" {
		c.PasswordDriver = "argon2id"
		if c.PasswordCost != 0 {
			c.PasswordDriver = "bcrypt"
		}
	}
	if c.PasswordDriver != "argon2id" && c.PasswordDriver != "bcrypt" {
		return errors.New("password driver must be argon2id or bcrypt")
	}
	if c.PasswordDriver == "bcrypt" && (c.MigrateBcrypt || c.Argon2id != (Argon2idOptions{})) {
		return errors.New("Argon2id settings and bcrypt migration require the argon2id password driver")
	}
	c.PasswordCost = cmp.Or(c.PasswordCost, 12)
	if c.PasswordDriver == "argon2id" {
		a := &c.Argon2id
		a.Memory = cmp.Or(a.Memory, 65536)
		a.Time = cmp.Or(a.Time, 4)
		a.Threads = cmp.Or(a.Threads, 1)
		if a.Memory < 19456 || a.Time < 2 || !a.supported() {
			return errors.New("Argon2id requires 19456–131072 KiB, 2–8 passes and 1–4 lanes")
		}
	}
	return nil
}

// Validate even imported rows before calling IDKey, which allocates based
// on these parameters. A weaker legacy hash can still be verified and upgraded.
func (a Argon2idOptions) supported() bool {
	return a.Threads >= 1 && a.Threads <= 4 && a.Time >= 1 && a.Time <= 8 && a.Memory >= 8*a.Threads && a.Memory <= 131072
}

func (a Argon2idOptions) upgrades(old Argon2idOptions) bool {
	return a != old && a.Memory >= old.Memory && a.Time >= old.Time && a.Threads >= old.Threads
}

// Limit active work across all guards. A queued request can leave when its
// context expires. IDKey itself runs to completion once admitted.
var argonSlots = make(chan struct{}, 2)

func (a Argon2idOptions) derive(ctx context.Context, password string, salt []byte) ([]byte, error) {
	select {
	case argonSlots <- struct{}{}:
		defer func() { <-argonSlots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return argon2.IDKey([]byte(password), salt, uint32(a.Time), uint32(a.Memory), uint8(a.Threads), 32), nil
}

func (s *Server) makePassword(ctx context.Context, password string) (string, error) {
	if s.cfg.PasswordDriver != "argon2id" {
		return s.hasher().Make(password)
	}
	a := s.cfg.Argon2id
	var salt [16]byte
	rand.Read(salt[:])
	key, err := a.derive(ctx, password, salt[:])
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, a.Memory, a.Time, a.Threads, base64.RawStdEncoding.EncodeToString(salt[:]), base64.RawStdEncoding.EncodeToString(key)), nil
}

// PHP password_hash uses canonical PHC strings with a 16-byte salt and a
// 32-byte tag. Reject noncanonical base64 and overlong numbers before hashing.
var argonShape = regexp.MustCompile(`^\$argon2id\$v=19\$m=([1-9][0-9]{0,5}),t=([1-8]),p=([1-4])\$([a-zA-Z0-9+/]{22})\$([a-zA-Z0-9+/]{43})$`)

type argonHash struct {
	params    Argon2idOptions
	salt, key []byte
}

func parseArgon2id(encoded string) (argonHash, bool) {
	m := argonShape.FindStringSubmatch(encoded)
	if m == nil {
		return argonHash{}, false
	}
	memory, _ := strconv.Atoi(m[1])
	a := Argon2idOptions{Memory: memory, Time: int(m[2][0] - '0'), Threads: int(m[3][0] - '0')}
	b64 := base64.RawStdEncoding.Strict()
	salt, errSalt := b64.DecodeString(m[4])
	key, errKey := b64.DecodeString(m[5])
	return argonHash{a, salt, key}, a.supported() && errSalt == nil && errKey == nil
}

func supportedHash(encoded string) bool {
	if supportedBcrypt(encoded) {
		return true
	}
	_, ok := parseArgon2id(encoded)
	return ok
}

// Used by login, concurrent rechecks, step-up and imported recovery codes.
func passwordChecker(ctx context.Context) func(string, string) bool {
	return func(candidate, encoded string) bool {
		if strings.HasPrefix(encoded, "$argon2id$") {
			h, ok := parseArgon2id(encoded)
			if !ok {
				return false
			}
			key, err := h.params.derive(ctx, candidate, h.salt)
			return err == nil && subtle.ConstantTimeCompare(key, h.key) == 1
		}
		return len(candidate) <= hash.MaxBytes && supportedBcrypt(encoded) && hash.Check(candidate, encoded)
	}
}

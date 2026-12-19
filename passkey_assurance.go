package lukk

import (
	"regexp"
	"strconv"
	"strings"

	"go.laravel.com/auth"
)

// An OTP and a possession-only passkey are the same kind of factor. The
// account's strongest step-up therefore depends on its password and whether
// any enrolled credential has demonstrated user verification.
func (u passkeyUser) requiresVerification(users UserProvider) bool {
	return u.hasVerifiedKey() || usablePasskeyPassword(users, u.password)
}

func (u HostUsers[U]) stockPasswords() bool { return stockModelUsers(u.Provider) }
func (u LaravelUsers) stockPasswords() bool { return stockModelUsers(u.Provider) }

func stockModelUsers[U auth.Authenticatable](provider auth.Users[U]) bool {
	switch provider.(type) {
	case auth.ModelUsers[U], *auth.ModelUsers[U]:
		return true
	}
	return false
}

// A custom provider may use an opaque password representation. Only treat
// a nonempty placeholder as absent for a known stock provider.
func usablePasskeyPassword(users UserProvider, password []byte) bool {
	if len(password) == 0 {
		return false
	}
	switch u := users.(type) {
	case DatabaseUsers, *DatabaseUsers, SubjectUsers, *SubjectUsers:
	case interface{ stockPasswords() bool }:
		if !u.stockPasswords() {
			return true
		}
	default:
		return true
	}
	return recognizedPassword(string(password))
}

// Recognize imported PHP password formats for assurance only. Never invoke
// a password derivation with a work factor taken from untrusted metadata.
var (
	cryptWork   = regexp.MustCompile(`^\$(2[abxy]?\$|[56]\$rounds=)([0-9]+)\$`)
	legacyCrypt = regexp.MustCompile(`^(?:[./A-Za-z0-9]{13}|\$2[x]?\$[0-9]{2}\$[./A-Za-z0-9]{53}|\$1\$[^$]{0,8}\$[./A-Za-z0-9]{22}|\$5\$(?:rounds=[0-9]+\$)?[^$]{0,16}\$[./A-Za-z0-9]{43}|\$6\$(?:rounds=[0-9]+\$)?[^$]{0,16}\$[./A-Za-z0-9]{86})$`)
)

func recognizedPassword(hash string) bool {
	if bcryptShape.MatchString(hash) || strings.HasPrefix(hash, "$argon2id$") || strings.HasPrefix(hash, "$argon2i$") || strings.HasPrefix(hash, "_") {
		return true
	}
	if matches := cryptWork.FindStringSubmatch(hash); matches != nil {
		work, _ := strconv.ParseUint(matches[2], 10, 64) // overflow saturates above either limit
		if matches[1][0] == '2' && work > 12 || work > 5000 {
			return true
		}
	}
	return legacyCrypt.MatchString(hash)
}

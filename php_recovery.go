package lukk

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"

	"go.laravel.com/hash"
)

// Keep PHP's salted hashes inside the sealed enrollment. Each hash has a
// separate single-use marker in the regular recovery table. A raw Base32
// enrollment never starts with this prefix.
const phpFactorPrefix = "\x00lukk.php.v1\x00"

func (s *Server) sealImportedFactor(seed string, hashes []string, handle string) []byte {
	if len(hashes) != 0 {
		seed = phpFactorPrefix + seed + "\x00" + strings.Join(hashes, "\x00")
	}
	return s.box.Seal(nil, nil, []byte(seed), []byte(handle))
}

func (s *Server) openFactor(a *account) (string, []string, error) {
	if s.box == nil {
		return "", nil, errors.New("two-factor encryption key is unavailable")
	}
	plain, err := s.box.Open(nil, nil, a.totp, []byte(a.handle))
	if err != nil {
		return "", nil, err
	}
	data, imported := strings.CutPrefix(string(plain), phpFactorPrefix)
	if !imported {
		return data, nil, nil
	}
	seed, rest, found := strings.Cut(data, "\x00")
	if !found {
		return "", nil, errors.New("invalid imported enrollment")
	}
	return seed, strings.Split(rest, "\x00"), nil
}

func phpRecoveryDigest(handle, hash string) []byte {
	return digest("\x00php-recovery\x00" + handle + "\x00" + hash)
}

type recoveryCheck struct {
	id     int64
	handle string
	match  string
}

// Reserve the account budget before expensive password checks. The final
// transaction rechecks the challenge, identity and marker under lock.
func (q *request) prepareRecovery(ctx context.Context, subject, code string) (recoveryCheck, error) {
	var check recoveryCheck
	if code == "" {
		return check, nil
	}
	var hashes []string
	var refusal *AuthError
	err := q.withTransaction(ctx, func() error {
		a, _, err := q.factorAccount(subject)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !a.factorEnabled() || q.cfg.BlockUnverified && q.verifiesEmail() && !a.verified {
			return nil
		}
		_, hashes, err = q.openFactor(a)
		// Ordinary recovery remains possible when the old sealing key was lost.
		if err != nil || len(hashes) == 0 {
			return nil
		}
		check.id, check.handle = a.id, a.handle
		key := "otp-account:" + a.handle
		until, err := q.reserveLimit(q.tx, key, 5, 1)
		if until > 0 {
			refusal = q.rateError(key, until)
		}
		return err
	})
	if err != nil {
		return recoveryCheck{}, err
	}
	if refusal != nil {
		return recoveryCheck{}, refusal
	}
	return check.matchHashes(ctx, code, hashes)
}

func (check recoveryCheck) matchHashes(ctx context.Context, code string, hashes []string) (recoveryCheck, error) {
	if len(code) <= hash.MaxBytes && !strings.ContainsRune(code, 0) {
		for _, stored := range hashes {
			if err := ctx.Err(); err != nil {
				return recoveryCheck{}, err
			}
			if passwordChecker(ctx)(code, stored) {
				check.match = stored
				break
			}
		}
	}
	return check, nil
}

// Drop the salted hash on the same commit as its single-use marker. Read the
// current enrollment so concurrent spends of other codes cannot restore them.
func (q *request) forgetImportedCode(match string) error {
	seed, hashes, err := q.openFactor(q.a)
	if err != nil {
		return err
	}
	i := slices.Index(hashes, match)
	if i < 0 {
		return errors.New("inconsistent imported recovery marker")
	}
	sealed := q.sealImportedFactor(seed, slices.Delete(hashes, i, i+1), q.a.handle)
	_, err = q.tx.Exec("UPDATE lukk_users SET totp=? WHERE id=?", sealed, q.a.id)
	return err
}

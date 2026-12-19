//go:build integration

package lukk

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"golang.org/x/crypto/bcrypt"
)

func bcryptForLogin(t *testing.T, password string, cost int) string {
	t.Helper()
	encoded, err := (hash.Hasher{Rounds: cost}).Make(password)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestLoginDerivationBudget(t *testing.T) {
	f := setup(t, func(c *Config) { c.PasswordCost = 5; c.RehashOnLogin = new(false) })
	weak := bcryptForLogin(t, "password", 4)
	current := bcryptForLogin(t, "password", 5)
	for _, tc := range []struct {
		stored, guess string
		want          []int
	}{
		{weak, "wrong", []int{4, 5}},
		{weak, "ｗrong", []int{4, 4, 5, 5}},
		{weak, strings.Repeat("x", 73), []int{4, 5}},
		{current, "wrong", []int{5}},
		{current[:4] + "17" + current[6:], "wrong", []int{5}},
		{current, "ｗrong", []int{5, 5}},
		{"", "ｗrong", []int{5, 5}},
		{weak[:7] + strings.Repeat("!", 53), "wrong", []int{5}},
	} {
		var costs []int
		check := func(password, encoded string) bool {
			cost, err := bcrypt.Cost([]byte(encoded))
			if err != nil {
				t.Fatal(err)
			}
			if cost > 5 {
				t.Fatalf("unexpected derivation requested with cost %d", cost)
			}
			costs = append(costs, cost)
			return f.hasher().CheckLogin(password, encoded)
		}
		q := &request{Server: f.Server}
		if candidate, _ := q.matchPassword(check, []byte(tc.stored), tc.guess, true); candidate != "" || q.checked != nil || !slices.Equal(costs, tc.want) {
			t.Fatalf("failed login performed checks at costs %v, want %v", costs, tc.want)
		}
	}
}

func TestStoredPasswordCostBounds(t *testing.T) {
	encoded := bcryptForLogin(t, "password", 4)
	for _, cost := range []string{"03", "04", "16", "17", "31"} {
		value := encoded[:4] + cost + encoded[6:]
		want := cost == "04" || cost == "16"
		if _, ok := passwordCost([]byte(value)); ok != want || supportedBcrypt(value) != want {
			t.Fatalf("inconsistent stored password policy for cost %s", cost)
		}
	}
}

func TestRehashOnLoginOverride(t *testing.T) {
	enabled := false
	base := Config{RehashOnLogin: &enabled}
	f := setup(t, func(c *Config) {
		c.Guard = "members"
		c.PasswordCost = 5
		if err := c.inheritGuard(base); err != nil {
			t.Fatal(err)
		}
		c.Registration = true
	})
	enabled = true
	f.register(t)
	stored := bcryptForLogin(t, "password", 4)
	if _, err := f.db.Exec(t.Context(), "UPDATE lukk_users SET password=? WHERE id=1", []byte(stored)); err != nil {
		t.Fatal(err)
	}
	f.call(t, 200, "POST", "/auth/login", creds(), "", "")
	user, err := f.cfg.Users.FindByID(f.db.Context(t.Context()), 1)
	if err != nil || string(user.Password) != stored {
		t.Fatal("login ignored disabled rehash setting", err)
	}
	override := Config{Guard: "admin", RehashOnLogin: new(true)}
	if err := override.inheritGuard(Config{RehashOnLogin: new(false)}); err != nil || !*override.RehashOnLogin {
		t.Fatal("explicit rehash override lost", err)
	}
}

// Return the snapshot read for the first check while committing a competing
// password update before the credential verdict acquires its lock.
type competingUpgrade struct {
	DatabaseUsers
	winner  string
	lookups int
}

func (p *competingUpgrade) FindByIdentifier(ctx context.Context, field, value string) (models.User, error) {
	user, err := p.DatabaseUsers.FindByIdentifier(ctx, field, value)
	if err == nil && p.winner != "" {
		p.lookups++
		if p.lookups == 1 {
			_, err = db.Exec(ctx, "UPDATE lukk_users SET password=? WHERE id=?", []byte(p.winner), user.ID)
		}
	}
	return user, err
}

func TestLoginUpgradeRace(t *testing.T) {
	for _, tc := range []struct {
		name, original, presented, winner string
		locks, status                     int
	}{
		{"same password", "password", "password", "password", 0, 200},
		{"normalized spelling", "password", "ｐassword", "password", 1, 200},
		{"legacy spelling", "ｐassword", "ｐassword", "ｐassword", 1, 200},
		{"different spelling", "ｐassword", "ｐassword", "password", 1, 422},
		{"password reset", "password", "password", "replacement", 1, 422},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &competingUpgrade{}
			f := setup(t, func(c *Config) {
				c.Users = p
				c.PasswordCost = 5
				c.LockoutAttempts = tc.locks
				c.NoLoginTimebox = true
			})
			f.register(t)
			ctx := t.Context()
			if _, err := f.db.Exec(ctx, "UPDATE lukk_users SET password=? WHERE id=1", []byte(bcryptForLogin(t, tc.original, 4))); err != nil {
				t.Fatal(err)
			}
			p.winner = bcryptForLogin(t, tc.winner, 5)
			in := creds()
			in["password"] = tc.presented
			f.call(t, tc.status, "POST", "/auth/login", in, "", "")
			user, err := p.FindByID(f.db.Context(ctx), 1)
			if err != nil || !bytes.Equal(user.Password, []byte(p.winner)) || p.lookups != 3 {
				t.Fatal("competing write lost or retry count incorrect", err, p.lookups)
			}
			if tc.locks == 0 {
				return
			}
			key := LockoutSubject{UserID: 1, Purpose: "login", Guard: f.GuardName()}
			row, err := f.cfg.Lockouts.Find(f.db.Context(ctx), key)
			if tc.status == 200 {
				if !errors.Is(err, sql.ErrNoRows) {
					t.Fatal("reservation survived a valid login", err)
				}
			} else if err != nil || row.Attempts != 1 || row.Locked == nil {
				t.Fatal("incorrect failed attempt count", row, err)
			}
		})
	}
}

// Simulate a change between the initial session check and the password
// verdict. The first read retains the hash seen before that change.
type competingPasswordChange struct {
	DatabaseUsers
	winner string
}

func (p *competingPasswordChange) FindByID(ctx context.Context, id int64) (models.User, error) {
	user, err := p.DatabaseUsers.FindByID(ctx, id)
	if err == nil && p.winner != "" {
		_, err = db.Exec(ctx, "UPDATE lukk_users SET password=? WHERE id=?", []byte(p.winner), id)
		p.winner = ""
	}
	return user, err
}

func TestPasswordChangeRechecksConcurrentHash(t *testing.T) {
	for _, tc := range []struct {
		name, path, winner string
		status             int
	}{
		{"change after rehash", "password", "password", 200},
		{"change after reset", "password", "recovered", 422},
		{"confirmation after rehash", "confirm-password", "password", 200},
		{"confirmation after reset", "confirm-password", "recovered", 422},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &competingPasswordChange{}
			f := setup(t, func(c *Config) { c.Users = p; c.LockoutAttempts = 1 })
			token, _ := f.register(t)
			winner := bcryptForLogin(t, tc.winner, 5)
			p.winner = winner
			input := object{"password": "ｐassword"}
			if tc.path == "password" {
				input = object{"current_password": "ｐassword", "password": "requested", "password_confirmation": "requested"}
			}
			f.call(t, tc.status, "POST", "/auth/"+tc.path, input, token, "")
			ctx := f.db.Context(t.Context())
			user, err := p.DatabaseUsers.FindByID(ctx, 1)
			if err != nil || p.winner != "" {
				t.Fatal("missing interleaved update", err)
			}
			if tc.status == 200 && tc.path == "password" {
				if !hash.Check("requested", string(user.Password)) {
					t.Fatal("change did not persist")
				}
			} else if string(user.Password) != winner {
				t.Fatal("concurrent update overwritten")
			}
			key := LockoutSubject{UserID: 1, Purpose: "confirm", Guard: f.GuardName()}
			row, err := f.cfg.Lockouts.Find(ctx, key)
			if tc.status == 422 && (err != nil || row.Attempts != 1 || row.Locked == nil) {
				t.Fatal("reset refusal must count exactly once", row, err)
			}
			if tc.status == 200 && !errors.Is(err, sql.ErrNoRows) {
				t.Fatal("successful proof left a lockout", err)
			}
		})
	}
}

// A directory must never reassign a public subject. Even if it does, a
// co-issued bearer has no local family owner to catch the reassignment.
type movedSubject struct {
	DatabaseUsers
	owner int64
}

func (p *movedSubject) ResolveSubject(ctx context.Context, subject string) (int64, error) {
	if subject == "member" {
		return p.owner, nil
	}
	return p.DatabaseUsers.ResolveSubject(ctx, subject)
}

func (p *movedSubject) Subject(ctx context.Context, id int64) (string, error) {
	if id == p.owner {
		return "member", nil
	}
	return p.DatabaseUsers.Subject(ctx, id)
}

func (p *movedSubject) FindByID(ctx context.Context, id int64) (models.User, error) {
	user, err := p.DatabaseUsers.FindByID(ctx, id)
	if err == nil && p.owner == 1 {
		// Move only after this transaction has finished resolving its user.
		err = db.AfterCommit(ctx, func(context.Context) error { p.owner = 2; return nil })
	}
	return user, err
}

func TestPasswordChangeRejectsReassignedSubject(t *testing.T) {
	p := &movedSubject{}
	f := setup(t, func(c *Config) { c.Users = p })
	f.register(t)
	second := creds()
	second["email"] = "other@example.com"
	f.call(t, 200, "POST", "/auth/register", second, "", "")
	p.owner = 1
	token := coIssued(t, f.Server, "member", "change", nil)
	err := f.ChangePassword(t.Context(), "client", token, PasswordChange{"password", "new-password", "new-password"})
	requireRefusal(t, err, 401, "")
	if p.owner != 2 {
		t.Fatal("subject did not move")
	}
	for _, id := range []int64{1, 2} {
		user, err := p.DatabaseUsers.FindByID(f.db.Context(t.Context()), id)
		if err != nil || !hash.Check("password", string(user.Password)) {
			t.Fatal("wrong account changed", id, err)
		}
	}
}

func TestPasswordChangeRejectsUnresolvedSubject(t *testing.T) {
	// The new subject mapping points to a missing account, while the
	// original account still exists. Do not treat this as a deletion.
	p := &movedSubject{}
	f := setup(t, func(c *Config) { c.Users = p })
	f.register(t)
	p.owner = 1
	token := coIssued(t, f.Server, "member", "unlinked", nil)
	err := f.ChangePassword(t.Context(), "client", token, PasswordChange{"password", "new-password", "new-password"})
	requireRefusal(t, err, 401, "")
	user, err := p.DatabaseUsers.FindByID(f.db.Context(t.Context()), 1)
	if p.owner != 2 || err != nil || !hash.Check("password", string(user.Password)) {
		t.Fatal("unresolved subject changed the original account", err)
	}
}

// Hold both unlocked reads until the callers have seen the same weak hash.
type parallelLogins struct {
	DatabaseUsers
	ready   chan struct{}
	release chan struct{}
}

func (p parallelLogins) FindByIdentifier(ctx context.Context, field, value string) (models.User, error) {
	user, err := p.DatabaseUsers.FindByIdentifier(ctx, field, value)
	if err == nil && !db.InTransaction(ctx) {
		select {
		case p.ready <- struct{}{}:
		case <-ctx.Done():
			return models.User{}, ctx.Err()
		}
		select {
		case <-p.release:
		case <-ctx.Done():
			return models.User{}, ctx.Err()
		}
	}
	return user, err
}

func TestSimultaneousLoginUpgrades(t *testing.T) {
	f := setup(t, func(c *Config) { c.PasswordCost = 5 })
	f.register(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, err := f.db.Exec(ctx, "UPDATE lukk_users SET password=? WHERE id=1", []byte(bcryptForLogin(t, "password", 4))); err != nil {
		t.Fatal(err)
	}
	p := parallelLogins{ready: make(chan struct{}, 2), release: make(chan struct{})}
	f.cfg.Users = p
	results := make(chan error, 2)
	for _, caller := range []string{"first", "second"} {
		go func() {
			result, err := f.Attempt(ctx, caller, "user@example.com", "password")
			if err == nil && result.Pair == nil {
				err = errors.New("missing token pair")
			}
			results <- err
		}()
	}
	for range 2 {
		select {
		case <-p.ready:
		case err := <-results:
			t.Fatal("login ended before both reads", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	close(p.release)
	for range 2 {
		if err := <-results; err != nil {
			t.Error("concurrent login failed", err)
		}
	}
	user, err := p.FindByID(f.db.Context(ctx), 1)
	if err != nil || !strings.HasPrefix(user.AuthPassword(), "$2y$05$") || !hash.Check("password", user.AuthPassword()) {
		t.Fatal("upgrade not persisted", err)
	}
}

// Interleave a committed change after the initial session check and before
// the password action acquires its second lock.
type changeSessionRace struct {
	DatabaseUsers
	after func() error
}

func (u *changeSessionRace) FindByID(ctx context.Context, id int64) (models.User, error) {
	user, err := u.DatabaseUsers.FindByID(ctx, id)
	if err == nil && u.after != nil {
		after := u.after
		u.after = nil
		err = db.AfterCommit(ctx, func(context.Context) error { return after() })
	}
	return user, err
}

func TestPasswordChangeRechecksSessionAfterDeletion(t *testing.T) {
	for _, tc := range []struct {
		name, query string
		status      int
		field       string
	}{
		{"account deleted", "DELETE FROM lukk_users WHERE id=1", 422, "current_password"},
		{"family revoked", "UPDATE lukk_families SET revoked=1", 401, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			race := &changeSessionRace{}
			f := setup(t, func(c *Config) { c.Users = race })
			access, _ := f.register(t)
			change := func(token string) error {
				return f.ChangePassword(ctx, "client", token, PasswordChange{CurrentPassword: "password", Password: "new-password-1", PasswordConfirmation: "new-password-1"})
			}
			requireRefusal(t, change("invalid"), 401, "")
			race.after = func() error {
				_, err := f.db.ExecContext(ctx, tc.query)
				return err
			}
			requireRefusal(t, change(access), tc.status, tc.field)
			if race.after != nil {
				t.Fatal("session check never completed")
			}
			requireRefusal(t, change(access), 401, "")
		})
	}
}

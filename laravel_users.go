package lukk

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strconv"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/auth"
	"go.laravel.com/db"
)

// LaravelUsers adapts a Laravel auth.Users provider backed by lukk_users.
// Configure the provider's login column to match Config.Identifier. The
// provider may filter accounts or resolve aliases. Lukk retains ownership
// of the locked account, its public subject and its session state.
type LaravelUsers struct {
	DatabaseUsers
	Provider auth.Users[models.User]
}

var _ UserProvider = LaravelUsers{}

func (u LaravelUsers) validateHost(Config) error {
	if missingProvider(u.Provider) {
		return errors.New("Laravel user provider is required")
	}
	return nil
}

func (u LaravelUsers) FindByID(ctx context.Context, id int64) (models.User, error) {
	if u.Provider == nil {
		return models.User{}, errors.New("Laravel user provider is required")
	}
	ctx = db.Writer(ctx)
	locked, err := u.DatabaseUsers.FindByID(ctx, id)
	if err != nil {
		return models.User{}, err
	}
	user, err := u.Provider.Find(ctx, strconv.FormatInt(id, 10))
	if err != nil {
		return models.User{}, err
	}
	if user == nil || user.ID != id {
		return models.User{}, sql.ErrNoRows
	}
	return locked, nil
}

func (u LaravelUsers) FindByIdentifier(ctx context.Context, _ string, value string) (models.User, error) {
	if u.Provider == nil {
		return models.User{}, errors.New("Laravel user provider is required")
	}
	return u.lookup(ctx, value, u.Provider.FindForLogin)
}

func (u LaravelUsers) FindForReset(ctx context.Context, email string) (models.User, error) {
	if u.Provider == nil {
		return models.User{}, errors.New("Laravel user provider is required")
	}
	return u.lookup(ctx, email, u.Provider.FindByEmail)
}

func (u LaravelUsers) lookup(ctx context.Context, value string, find func(context.Context, string) (*models.User, error)) (models.User, error) {
	ctx = db.Writer(ctx)
	candidate, err := find(ctx, value)
	if err != nil {
		return models.User{}, err
	}
	if candidate == nil || candidate.ID <= 0 {
		return models.User{}, sql.ErrNoRows
	}
	if !db.InTransaction(ctx) {
		return *candidate, nil
	}
	// Never trust a stale identifier or password read before acquiring the
	// account lock. Apply Find's account policy on every live session as well.
	locked, err := u.FindByID(ctx, candidate.ID)
	if err != nil {
		return models.User{}, err
	}
	if locked.EmailForVerification() != candidate.EmailForVerification() || !sameUsername(locked.Username, candidate.Username) || !bytes.Equal(locked.Password, candidate.Password) {
		return models.User{}, sql.ErrNoRows
	}
	return locked, nil
}

func sameUsername(a, b *string) bool {
	return a == b || a != nil && b != nil && *a == *b
}

// UpdatePassword uses the provider inside the account transaction.
func (u LaravelUsers) UpdatePassword(ctx context.Context, user *models.User, hash string) error {
	if u.Provider == nil {
		return errors.New("Laravel user provider is required")
	}
	return u.Provider.UpdatePassword(ctx, user, hash)
}

// PasswordUpdater optionally persists a replacement hash for a locked
// account. A successful update must change both the stored and supplied user.
type PasswordUpdater interface {
	UpdatePassword(context.Context, *models.User, string) error
}

func (q *request) savePassword() error {
	if updater, ok := q.cfg.Users.(PasswordUpdater); ok {
		u, err := q.cfg.Users.FindByID(q.tx.ctx, q.a.id)
		if err != nil {
			return err
		}
		if u.ID != q.a.id || !bytes.Equal(u.Password, q.a.password) {
			return errors.New("account changed before password update")
		}
		if err := updater.UpdatePassword(q.tx.ctx, &u, string(q.hashed)); err != nil {
			return err
		}
		if !bytes.Equal(u.Password, q.hashed) {
			return errors.New("user provider did not update password")
		}
	} else if err := q.saveLocalPassword(q.tx.ctx); err != nil {
		return err
	}
	q.a.password = q.hashed
	return nil
}

func (q *request) saveLocalPassword(ctx context.Context) error {
	res, err := db.Exec(ctx, "UPDATE lukk_users SET password=? WHERE id=? AND password=?", q.hashed, q.a.id, q.a.password)
	if err != nil {
		return err
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return errors.New("account changed before password update")
	}
	return nil
}

// ResetUserProvider lets providers apply a separate email lookup policy
// even when the login identifier is an email address.
type ResetUserProvider interface {
	FindForReset(context.Context, string) (models.User, error)
}

func (q *request) resetAccount() (*account, error) {
	if provider, ok := q.cfg.Users.(ResetUserProvider); ok {
		u, err := provider.FindForReset(q.tx.ctx, q.email())
		if err != nil {
			return nil, err
		}
		return accountFromUser(q.tx, u)
	}
	return byIdentifier(q.tx, "email", q.email())
}

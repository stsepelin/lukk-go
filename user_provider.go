package lukk

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strconv"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
	"go.laravel.com/model"
)

// UserProvider resolves credentials and public identities for one guard.
// Return sql.ErrNoRows for a miss. Find methods must lock the user in a
// transaction. Subject and ResolveSubject must be stable inverses. A public
// subject may never be reassigned to another local account.
type UserProvider interface {
	FindByID(context.Context, int64) (models.User, error)
	FindByIdentifier(ctx context.Context, field, value string) (models.User, error)
	Subject(context.Context, int64) (string, error)
	ResolveSubject(context.Context, string) (int64, error)
}

// DatabaseUsers uses the local account key as the JWT subject. Embed it to
// customize identifier lookup or map local keys to application UUIDs or ULIDs.
type DatabaseUsers struct{}

func (DatabaseUsers) FindByID(ctx context.Context, id int64) (models.User, error) {
	query := model.Query[models.User]().WhereNull("provider_key")
	if db.InTransaction(ctx) {
		query = query.LockForUpdate()
	}
	user, err := query.Find(db.Writer(ctx), id)
	if db.IsNotFound(err) {
		err = sql.ErrNoRows
	}
	return user, err
}

func (DatabaseUsers) FindByIdentifier(ctx context.Context, field, value string) (models.User, error) {
	if !validLoginField(field) {
		return models.User{}, errors.New("unknown login identifier field")
	}
	query := model.Query[models.User]().WhereNull("provider_key").Where(databaseLoginColumn(field), "=", value)
	if db.InTransaction(ctx) {
		query = query.LockForUpdate()
	}
	user, err := query.First(db.Writer(ctx))
	if db.IsNotFound(err) {
		err = sql.ErrNoRows
	}
	return user, err
}

func (DatabaseUsers) Subject(_ context.Context, id int64) (string, error) {
	if id <= 0 {
		return "", sql.ErrNoRows
	}
	return strconv.FormatInt(id, 10), nil
}

func (DatabaseUsers) ResolveSubject(_ context.Context, subject string) (int64, error) {
	return numericSubject(subject)
}

// Subjects also appear as a single path segment in signed verification links.
// A host may expose a signed decimal identifier. The native database's
// own keys are still checked separately by numericSubject.
var safeSubject = regexp.MustCompile(`^(?:[A-Za-z0-9][A-Za-z0-9._~-]{0,254}|-[1-9][0-9]{0,253})$`)

func (s *Server) resolveSubject(ctx context.Context, subject string) (int64, error) {
	if !safeSubject.MatchString(subject) {
		return 0, sql.ErrNoRows
	}
	id, err := s.cfg.Users.ResolveSubject(ctx, subject)
	if err != nil {
		return 0, err
	}
	canonical, err := s.cfg.Users.Subject(ctx, id)
	if err != nil {
		return 0, err
	}
	if id <= 0 || canonical != subject {
		return 0, sql.ErrNoRows
	}
	return id, nil
}

func (s *Server) subjectFor(ctx context.Context, id int64) (string, error) {
	subject, err := s.cfg.Users.Subject(ctx, id)
	if err != nil {
		return "", err
	}
	if id <= 0 || !safeSubject.MatchString(subject) {
		return "", errors.New("invalid public subject")
	}
	resolved, err := s.cfg.Users.ResolveSubject(ctx, subject)
	if err != nil {
		return "", err
	}
	if resolved != id {
		return "", errors.New("inconsistent public subject mapping")
	}
	return subject, nil
}

func (p Principal) publicID() any {
	// A native model's public key can differ from its private Lukk state ID.
	if p.server != nil {
		if _, ok := p.server.cfg.Users.(hostAccounts); ok {
			if id, err := numericSubject(p.Subject); err == nil {
				return id
			}
			return p.Subject
		}
	}
	if p.Subject == "" || p.Subject == strconv.FormatInt(p.ID, 10) {
		return p.ID
	}
	return p.Subject
}

// SubjectRegistrar is an optional UserProvider extension. It runs once for
// newly registered local users, before login and verification, in the same
// transaction as user creation.
type SubjectRegistrar interface {
	RegisterSubject(context.Context, int64) error
}

// SubjectUsers stores public identifiers independently of local database keys.
// Set Generate to str.UUID or str.ULID. Bind existing identities before
// enabling this provider on a populated database.
type SubjectUsers struct {
	DatabaseUsers
	Generate func() string
}

func (u SubjectUsers) RegisterSubject(ctx context.Context, id int64) error {
	if u.Generate == nil {
		return errors.New("public subject generator required for registration")
	}
	return u.Bind(ctx, id, u.Generate())
}

// Bind adds a mapping on the supplied Laravel connection. It never replaces
// an existing subject or user. The caller must ensure IDs are never recycled.
func (SubjectUsers) Bind(ctx context.Context, id int64, subject string) error {
	if id <= 0 || !safeSubject.MatchString(subject) {
		return errors.New("invalid public subject mapping")
	}
	_, err := db.Exec(ctx, "INSERT INTO lukk_subjects(user_id,subject) VALUES(?,?)", id, subject)
	return err
}

func (SubjectUsers) Subject(ctx context.Context, id int64) (string, error) {
	return selectRecord[string](ctx, "SELECT subject FROM lukk_subjects WHERE user_id=?", id)
}

func (SubjectUsers) ResolveSubject(ctx context.Context, subject string) (int64, error) {
	return selectRecord[int64](ctx, "SELECT user_id FROM lukk_subjects WHERE subject=?", subject)
}

package lukk

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strings"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/model"
)

// HostUsers authenticates against an application's Laravel Go model.
// Namespace identifies the account store independently of the guard.
// Never reuse a namespace for another table or recycle a host primary key.
// U must be a model struct whose AuthIdentifier returns its primary key.
type HostUsers[U auth.Authenticatable] struct {
	Namespace string
	// ProviderScope identifies a custom directory's account selection rules.
	// Guards sharing a namespace must agree on this non-secret identifier.
	// Use a separate namespace for independently scoped accounts.
	ProviderScope string
	// By default the host shares the guard's database. Set Connection for
	// a named Laravel connection or Database for a standalone directory.
	Connection string
	Database   *db.DB
	Provider   auth.Users[U]
	// Profile supplies the fields not covered by Laravel's auth contracts.
	// For MustVerifyEmail models EmailForVerification takes precedence.
	Profile func(U) HostProfile
	// New builds an unsaved model from validated fields and the prepared user.
	// Use the supplied Password hash. Lukk performs the insert in its transaction.
	New func(context.Context, models.User, map[string]any) (U, error)
}

type HostProfile struct {
	Name, Email, Username string
}

type hostAccounts interface {
	UserProvider
	PasswordUpdater
	ResetUserProvider
	validateHost(Config) error
	findHostLogin(context.Context, *Config, string) (models.User, error)
	hostStore() hostStore
	directory() hostSource
	existingHostSubjects(context.Context, []string) ([]string, error)
	linkedSubject(string) (string, error)
	verifiesEmail() bool
	createHost(context.Context, models.User, map[string]any) (int64, error)
	deleteHost(context.Context, string) error
	verifyHost(context.Context, string, string) error
}

func (s *Server) verifiesEmail() bool {
	host, ok := s.cfg.Users.(hostAccounts)
	return !ok || host.verifiesEmail()
}

type hostStore struct {
	namespace, scope string
	model            reflect.Type
	directory        hostSource
}

func (h HostUsers[U]) hostStore() hostStore {
	return hostStore{namespace: h.Namespace, scope: h.ProviderScope, model: reflect.TypeFor[U](), directory: h.directory()}
}

func (h HostUsers[U]) verifiesEmail() bool {
	var user U
	_, ok := any(user).(auth.MustVerifyEmail)
	return ok
}

// A typed nil pointer inside an interface still compares unequal to nil.
func missingProvider(provider any) bool {
	v := reflect.ValueOf(provider)
	return !v.IsValid() || (v.Kind() == reflect.Pointer || v.Kind() == reflect.Func) && v.IsNil()
}

func (h HostUsers[U]) validateHost(c Config) error {
	if !guardName.MatchString(h.Namespace) || missingProvider(h.Provider) {
		return errors.New("host accounts require a valid namespace and Laravel user provider")
	}
	if h.Database != nil && (h.Connection != "" || h.Database.InTransaction()) {
		return errors.New("host database must be a pool without a named connection")
	}
	if c.Registration && h.New == nil {
		return errors.New("host registration requires HostUsers.New")
	}
	if c.Hooks.RegisterUsing != nil {
		return errors.New("use HostUsers.New instead of RegisterUsing for host accounts")
	}
	if c.EmailVerification && h.verifiesEmail() {
		if _, ok := h.Provider.(auth.EmailVerifier[U]); !ok {
			return errors.New("host provider must implement auth.EmailVerifier")
		}
	}
	return nil
}

// Only the link and Lukk-specific security state are stored locally. In
// particular, no copy of a host password can grant access through another guard.
func (h HostUsers[U]) insert(ctx context.Context, subject string) (int64, error) {
	if !safeSubject.MatchString(subject) {
		return 0, errors.New("invalid host subject")
	}
	key := h.Namespace + ":" + subject
	state := models.User{ProviderKey: &key, Handle: secret(), Password: []byte{}}
	if err := model.Create(ctx, &state); err != nil {
		return 0, err
	}
	return state.ID, nil
}

func (h HostUsers[U]) Subject(ctx context.Context, id int64) (string, error) {
	query := "SELECT provider_key FROM lukk_users WHERE id=? AND provider_key IS NOT NULL"
	if db.InTransaction(ctx) {
		query = forUpdate(ctx, query)
	}
	key, err := selectRecord[string](ctx, query, id)
	if err != nil {
		return "", err
	}
	return h.linkedSubject(key)
}

func (h HostUsers[U]) ResolveSubject(ctx context.Context, subject string) (int64, error) {
	if !safeSubject.MatchString(subject) {
		return 0, sql.ErrNoRows
	}
	return h.linkedID(ctx, subject, db.InTransaction(ctx))
}

func (h HostUsers[U]) linkedID(ctx context.Context, subject string, lock bool) (int64, error) {
	query := "SELECT id FROM lukk_users WHERE provider_key=?"
	if lock {
		query = forUpdate(ctx, query)
	}
	return selectRecord[int64](ctx, query, h.Namespace+":"+subject)
}

// Link provisions Lukk state for a pre-existing, eligible account. Login and
// password reset do this automatically. Direct actions may call Link first.
func (h HostUsers[U]) Link(ctx context.Context, subject string) (int64, error) {
	if !guardName.MatchString(h.Namespace) || h.Provider == nil || !safeSubject.MatchString(subject) {
		return 0, errors.New("invalid host identity")
	}
	ctx = db.Writer(ctx)
	user, err := h.Provider.Find(db.Writer(h.directory().context(ctx)), subject)
	if err != nil {
		return 0, err
	}
	if user == nil || (*user).AuthIdentifier() != subject {
		return 0, sql.ErrNoRows
	}
	return h.link(ctx, subject)
}

func (h HostUsers[U]) link(ctx context.Context, subject string) (int64, error) {
	// An unlocked miss avoids a MySQL gap lock before the unique insert.
	id, err := h.linkedID(ctx, subject, false)
	if !errors.Is(err, sql.ErrNoRows) {
		return id, err
	}
	// A savepoint lets PostgreSQL continue after a concurrent first login
	// wins the unique insert. A locking read sees the winner on MySQL too.
	err = db.Transaction(ctx, func(tx context.Context) error {
		var e error
		id, e = h.insert(tx, subject)
		return e
	})
	if db.IsUniqueViolation(err) {
		return h.ResolveSubject(ctx, subject)
	}
	return id, err
}

func (h HostUsers[U]) profile(user U) HostProfile {
	var profile HostProfile
	if h.Profile != nil {
		profile = h.Profile(user)
	}
	if v, ok := any(user).(auth.MustVerifyEmail); ok {
		profile.Email = v.EmailForVerification()
	}
	return profile
}

// The state row is locked before the host row. Recheck provider eligibility
// and compare the password under lock, even after an unlocked login lookup.
func (h HostUsers[U]) host(ctx context.Context, subject string) (*U, error) {
	ctx = db.Writer(ctx)
	if !db.InTransaction(ctx) {
		user, err := h.Provider.Find(ctx, subject)
		if err == nil && (user == nil || (*user).AuthIdentifier() != subject) {
			return nil, sql.ErrNoRows
		}
		return user, err
	}
	locked, err := model.Query[U]().LockForUpdate().Find(ctx, subject)
	if db.IsNotFound(err) {
		return nil, sql.ErrNoRows
	}
	if err != nil {
		return nil, err
	}
	candidate, err := h.Provider.Find(ctx, subject)
	if err != nil {
		return nil, err
	}
	if candidate == nil || locked.AuthIdentifier() != subject || !h.same(locked, *candidate) {
		return nil, sql.ErrNoRows
	}
	return &locked, nil
}

func (h HostUsers[U]) same(a, b U) bool {
	return a.AuthIdentifier() == b.AuthIdentifier() && a.AuthPassword() == b.AuthPassword() && h.profile(a) == h.profile(b)
}

func (h HostUsers[U]) load(ctx context.Context, id int64, accept func(U) bool) (models.User, error) {
	var zero models.User
	query := model.Query[models.User]()
	if db.InTransaction(ctx) {
		query = query.LockForUpdate()
	}
	state, err := query.Find(db.Writer(ctx), id)
	if db.IsNotFound(err) {
		return zero, sql.ErrNoRows
	}
	if err != nil {
		return zero, err
	}
	if state.ProviderKey == nil {
		return zero, sql.ErrNoRows
	}
	subject, err := h.linkedSubject(*state.ProviderKey)
	if err != nil {
		return zero, err
	}
	user, err := h.host(h.directory().context(ctx), subject)
	if err != nil {
		return zero, err
	}
	if accept != nil && !accept(*user) {
		return zero, sql.ErrNoRows
	}
	profile := h.profile(*user)
	state.Name = profile.Name
	state.Email, state.Username = &profile.Email, &profile.Username
	state.Password = []byte((*user).AuthPassword())
	state.Verified = nil
	if v, ok := any(*user).(auth.MustVerifyEmail); ok {
		state.ProviderVerified = v.HasVerifiedEmail()
	}
	return state, nil
}

func (h HostUsers[U]) FindByID(ctx context.Context, id int64) (models.User, error) {
	return h.load(ctx, id, nil)
}

func (h HostUsers[U]) lookup(ctx context.Context, value string, find func(context.Context, string) (*U, error), column string) (models.User, error) {
	ctx = db.Writer(ctx)
	candidate, err := find(db.Writer(h.directory().context(ctx)), value)
	if err != nil {
		return models.User{}, err
	}
	if candidate == nil || !spelledAsStored(*candidate, column, value) {
		return models.User{}, sql.ErrNoRows
	}
	id, err := h.link(ctx, (*candidate).AuthIdentifier())
	if err != nil {
		return models.User{}, err
	}
	return h.load(ctx, id, func(locked U) bool {
		return h.same(locked, *candidate) && spelledAsStored(locked, column, value)
	})
}

func (h HostUsers[U]) FindByIdentifier(ctx context.Context, _ string, value string) (models.User, error) {
	return h.lookup(ctx, value, h.Provider.FindForLogin, "")
}
func (h HostUsers[U]) FindForReset(ctx context.Context, email string) (models.User, error) {
	return h.lookup(ctx, email, h.Provider.FindByEmail, "")
}

func (h HostUsers[U]) UpdatePassword(ctx context.Context, state *models.User, hash string) error {
	subject, err := h.Subject(ctx, state.ID)
	if err != nil {
		return err
	}
	ctx = h.directory().context(ctx)
	user, err := h.host(ctx, subject)
	if err != nil {
		return err
	}
	if (*user).AuthPassword() != string(state.Password) {
		return errors.New("host password changed")
	}
	if err = h.Provider.UpdatePassword(ctx, user, hash); err != nil {
		return err
	}
	if (*user).AuthPassword() != hash {
		return errors.New("host provider did not update password")
	}
	state.Password = []byte(hash)
	return nil
}

func (h HostUsers[U]) createHost(ctx context.Context, prepared models.User, fields map[string]any) (int64, error) {
	if h.New == nil {
		return 0, errors.New("host registration requires HostUsers.New")
	}
	local := ctx
	ctx = h.directory().context(ctx)
	user, err := h.New(ctx, prepared, fields)
	if err != nil {
		return 0, err
	}
	if err = model.Create(ctx, &user); err != nil {
		return 0, err
	}
	// Resolve the inserted account through the same provider used at login.
	// An incorrect AuthIdentifier must never bind registration to another row.
	stored, err := h.host(ctx, user.AuthIdentifier())
	if err != nil {
		return 0, err
	}
	if !h.same(user, *stored) || user.AuthPassword() != string(prepared.Password) {
		return 0, errors.New("host registration must preserve the new account and its password hash")
	}
	return h.insert(local, user.AuthIdentifier())
}

func (h HostUsers[U]) deleteHost(ctx context.Context, subject string) error {
	ctx = h.directory().context(ctx)
	user, err := h.host(ctx, subject)
	if err != nil {
		return err
	}
	return model.Delete(ctx, user)
}

func (h HostUsers[U]) verifyHost(ctx context.Context, subject, email string) error {
	ctx = h.directory().context(ctx)
	user, err := h.host(ctx, subject)
	if err != nil {
		return err
	}
	if h.profile(*user).Email != email {
		return errors.New("host email changed")
	}
	verifier, ok := h.Provider.(auth.EmailVerifier[U])
	if !ok {
		return errors.New("host provider must implement auth.EmailVerifier")
	}
	return verifier.MarkEmailAsVerified(ctx, user)
}

// Maintenance checks model existence directly. A login provider can hide an
// ineligible account without it having been deleted.
func (h HostUsers[U]) existingHostSubjects(ctx context.Context, ids []string) ([]string, error) {
	rows, err := model.Query[U]().LockForUpdate().FindMany(h.directory().context(ctx), ids)
	if err != nil {
		return nil, err
	}
	found := make([]string, 0, len(rows))
	for _, row := range rows {
		found = append(found, row.AuthIdentifier())
	}
	return found, nil
}

func (h HostUsers[U]) linkedSubject(key string) (string, error) {
	subject, ok := strings.CutPrefix(key, h.Namespace+":")
	if !ok || !safeSubject.MatchString(subject) {
		return "", sql.ErrNoRows
	}
	return subject, nil
}

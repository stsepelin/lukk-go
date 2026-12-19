package lukk

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"reflect"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/auth"
	"go.laravel.com/model"
)

// The database can equate two spellings with distinct throttle keys. Treat
// these matches as unknown users before reserving counters or checking hashes.
// Custom authenticators and providers own any aliases they resolve.
func (q *request) loginUser(ctx context.Context) (models.User, error) {
	field, value := q.cfg.Identifier, q.identifier()
	var column string
	if q.cfg.Hooks.AuthenticateUsing == nil && q.cfg.Hooks.AuthenticateCredentials == nil {
		switch users := q.cfg.Users.(type) {
		case DatabaseUsers, *DatabaseUsers, SubjectUsers, *SubjectUsers:
			column = databaseLoginColumn(field)
		case LaravelUsers:
			column = modelLoginColumn(users.Provider)
		case *LaravelUsers:
			column = modelLoginColumn(users.Provider)
		case hostAccounts:
			return users.findHostLogin(ctx, &q.cfg, value)
		}
	}
	user, err := q.cfg.Users.FindByIdentifier(ctx, field, value)
	if err == nil && !spelledAsStored(user, column, value) {
		return models.User{}, sql.ErrNoRows
	}
	return user, err
}

func (q *request) loginAccount() (*account, error) {
	user, err := q.loginUser(q.tx.ctx)
	if err != nil {
		return nil, err
	}
	return accountFromUser(q.tx, user)
}

// Match the exact Laravel provider. An embedding provider can override the
// login lookup and deliberately accept a different spelling.
func modelLoginColumn[U auth.Authenticatable](provider auth.Users[U]) string {
	switch p := provider.(type) {
	case auth.ModelUsers[U]:
		return cmp.Or(p.Username, "email")
	case *auth.ModelUsers[U]:
		return cmp.Or(p.Username, "email")
	}
	return ""
}

func (h HostUsers[U]) findHostLogin(ctx context.Context, cfg *Config, value string) (models.User, error) {
	switch cfg.Users.(type) {
	case HostUsers[U], *HostUsers[U]:
		return h.lookup(ctx, value, h.Provider.FindForLogin, modelLoginColumn(h.Provider))
	}
	return cfg.Users.FindByIdentifier(ctx, cfg.Identifier, value)
}

func spelledAsStored(user any, column, typed string) bool {
	if column == "" {
		return true
	}
	// Read the actual model column, including db tags and embedded fields.
	// Profile can omit this field or format it for display.
	stored, err := model.RouteKey(user, column)
	if err != nil {
		return true
	}
	v := reflect.Indirect(reflect.ValueOf(stored))
	if !v.IsValid() {
		return true
	}
	if text, ok := stored.(fmt.Stringer); ok {
		return foldIdentifier(text.String()) == foldIdentifier(typed)
	}
	switch v.Kind() {
	case reflect.String, reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return foldIdentifier(fmt.Sprint(v.Interface())) == foldIdentifier(typed)
	}
	// An opaque cast has no textual spelling to compare.
	return true
}

// A custom wire field is an alias for the local username column.
func databaseLoginColumn(field string) string {
	if field == "email" {
		return "email"
	}
	return "username"
}

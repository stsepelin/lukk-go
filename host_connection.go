package lukk

import (
	"context"

	"go.laravel.com/db"
)

// hostSource also serves as a private context key. The default Laravel
// connection in a Lukk action must continue to point at its security state.
type hostSource struct {
	name string
	pool *db.DB
}

func (h HostUsers[U]) directory() hostSource {
	return hostSource{h.Connection, h.Database}
}

func (d hostSource) context(ctx context.Context) context.Context {
	if d == (hostSource{}) {
		return ctx
	}
	if db.InTransaction(ctx) {
		if tx, ok := ctx.Value(d).(*db.DB); ok {
			return tx.Context(ctx)
		}
	}
	if d.pool != nil {
		return d.pool.Within(ctx).Context(ctx)
	}
	return db.Connection(ctx, d.name)
}

// A failed insertion must roll back both the native model and the local
// link before probing for a duplicate. PostgreSQL also needs a savepoint
// on the connection that actually executed the failed statement.
func (tx *repository) savepoint(run func(context.Context) error) error {
	return db.Transaction(tx.ctx, func(local context.Context) error {
		if tx.directory == nil {
			return run(local)
		}
		return db.Transaction(tx.directory.Context(local), func(remote context.Context) error {
			return run(context.WithValue(local, tx.source, db.From(remote)))
		})
	})
}

package lukk

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/stsepelin/lukk-go/database/migrations"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/mail"
	"go.laravel.com/routing"
	"go.laravel.com/schedule"
	"go.laravel.com/web"
)

// Package installs the default guard and any additional session-only guards.
// Guards can share a provider or use separate account stores. Keep their
// audiences and browser cookies separate.
type Package struct {
	Default           Config
	Guards            []Config
	DisableScheduling bool
}
type Guards struct {
	primary string
	names   []string
	servers map[string]*Server
}

var _ laravel.Package = Package{}

func (p Package) Register(app *laravel.Registrar) error {
	// Package prefixes are absolute. Keep them independent of APIPrefix,
	// but apply the API stack once the host has finished configuring it.
	var stack *laravel.Middleware
	app.Middleware(func(m *laravel.Middleware) { stack = m })
	g := &Guards{servers: map[string]*Server{}}
	seen := map[string]bool{}
	cookies := map[string]bool{}
	stores := map[[2]string]hostStore{}
	for i, c := range append([]Config{p.Default}, p.Guards...) {
		if i > 0 {
			if err := c.inheritGuard(p.Default); err != nil {
				return err
			}
		}
		c.OTPIssuer = cmp.Or(c.OTPIssuer, app.Config().App.Name, "Laravel")
		c.RPName = cmp.Or(c.RPName, app.Config().App.Name, "Laravel")
		if c.PasswordCost == 0 {
			c.PasswordCost = app.Config().Hashing.Rounds
		}
		if c.Notify == nil {
			c.Notify = sendMail
		}
		s, err := configure(c)
		if err != nil {
			return fmt.Errorf("lukk guard %q: %w", c.Guard, err)
		}
		if len(p.Guards) > 0 {
			s.passkeyGuard = s.cfg.Guard
		}
		if name := c.Connection; name != "" {
			if _, exists := app.Config().Database.Connections[name]; !exists {
				return fmt.Errorf("unknown guard connection %q", name)
			}
		}
		if name := c.ResetConnection; name != "" {
			if _, exists := app.Config().Database.Connections[name]; !exists {
				return fmt.Errorf("unknown reset connection %q", name)
			}
		}
		if host, ok := s.cfg.Users.(hostAccounts); ok {
			owner := host.hostStore()
			key := [2]string{s.cfg.Connection, owner.namespace}
			if name := owner.directory.name; name != "" {
				if _, exists := app.Config().Database.Connections[name]; !exists {
					return fmt.Errorf("unknown host connection %q", name)
				}
			}
			if previous, exists := stores[key]; exists && previous != owner {
				return fmt.Errorf("host namespace %q is already assigned to another account store", owner.namespace)
			}
			stores[key] = owner
		}
		s.extra = i > 0
		s.registry = g
		if i == 0 {
			g.primary = s.cfg.Guard
		}
		if g.servers[s.cfg.Guard] != nil {
			return errors.New("duplicate guard")
		}
		if !s.cfg.DisableRoutes {
			for _, name := range g.names {
				other := g.servers[name].cfg
				if !other.DisableRoutes && other.Path == s.cfg.Path && (other.Domain == "" || s.cfg.Domain == "" || strings.EqualFold(other.Domain, s.cfg.Domain)) {
					return fmt.Errorf("guards %q and %q have overlapping routes at %q", name, s.cfg.Guard, s.cfg.Path)
				}
			}
		}
		for _, a := range s.audiences() {
			if seen[a] {
				return errors.New("guards must have distinct audiences")
			}
			seen[a] = true
		}
		if c.CookieMode {
			if cookies[s.cfg.CookieName] {
				return errors.New("duplicate refresh cookie")
			}
			cookies[s.cfg.CookieName] = true
		}
		g.names = append(g.names, s.cfg.Guard)
		g.servers[s.cfg.Guard] = s
		app.Bare(func(r *routing.Router, _ *config.Config) {
			s.Routes(r.Prefix("/" + s.cfg.Path).Middleware(stack.API...))
		})
	}
	app.Services(g)
	app.Migrations(migrations.All()...)
	app.Commands(&secretCommand{}, &keyCommand{}, &releaseCommand{}, &pruneCommand{})
	if !p.DisableScheduling {
		app.Schedule(func(_ context.Context, s *schedule.Schedule) { s.Command("lukk:prune").Daily() })
	}
	return nil
}

func sendMail(ctx context.Context, email, kind, link string) error {
	subject := "Verify your email"
	if kind == "reset" {
		subject = "Reset your password"
	}
	return mail.To(mail.Addr(email)).Send(ctx, mail.Message{Subject: subject, Text: subject + "\n\n" + link})
}

func (s *Server) bound(ctx context.Context) *Server {
	if s.db != nil {
		return s
	}
	bound := *s
	if s.cfg.Connection != "" {
		ctx = db.Connection(ctx, s.cfg.Connection)
	}
	bound.db = db.From(ctx)
	return &bound
}

// GuardNames returns installed guards in declaration order, default first.
func GuardNames(ctx context.Context) []string {
	return slices.Clone(laravel.ServicesOf[*Guards](ctx).names)
}

// DefaultGuard returns the installed primary guard regardless of the
// selection on a request or a derived context.
func DefaultGuard(ctx context.Context) string {
	return laravel.ServicesOf[*Guards](ctx).primary
}

// IsMultiGuard reports whether this application installed additional guards.
func IsMultiGuard(ctx context.Context) bool {
	return len(laravel.ServicesOf[*Guards](ctx).names) > 1
}

// GuardName identifies the server's authentication realm.
func (s *Server) GuardName() string { return s.cfg.Guard }

// UsernameField returns the request field used to identify a login.
func (s *Server) UsernameField() string { return s.cfg.Identifier }

// UsesAbilities includes guards configured with an abilities resolver.
func (s *Server) UsesAbilities() bool { return s.cfg.Abilities }

// EnforcesTwoFactor reports whether an enrolled account must answer a challenge.
// Enrollment management is controlled separately by Config.TwoFactor.
func (s *Server) EnforcesTwoFactor() bool { return !s.cfg.DisableTwoFactor }

// Scope the selection to this application, including when a test process
// hosts more than one Laravel application. Never cache a request connection.
type guardKey struct{ registry *Guards }

// From resolves the active guard, falling back to the application default.
func From(ctx context.Context) *Server {
	g := laravel.ServicesOf[*Guards](ctx)
	if s, ok := ctx.Value(guardKey{g}).(*Server); ok {
		return s.bound(ctx)
	}
	return g.servers[g.primary].bound(ctx)
}

func (g *Guards) lookup(name string) (*Server, error) {
	if name == "" {
		name = g.primary
	}
	s := g.servers[name]
	if s == nil {
		return nil, errors.New("unknown Lukk guard")
	}
	return s, nil
}

// Guard resolves a specific guard without changing the context. An empty
// name always selects the application default.
func Guard(ctx context.Context, name string) (*Server, error) {
	s, err := laravel.ServicesOf[*Guards](ctx).lookup(name)
	if err != nil {
		return nil, err
	}
	return s.bound(ctx), nil
}

// WithGuard selects the guard used by From and Authenticate on a derived
// context. An empty name restores the default. The parent stays unchanged.
func WithGuard(ctx context.Context, name string) (context.Context, error) {
	g := laravel.ServicesOf[*Guards](ctx)
	s, err := g.lookup(name)
	if err != nil {
		return nil, err
	}
	return context.WithValue(ctx, guardKey{g}, s), nil
}

var _ auth.MustVerifyEmail = Principal{}

func (p Principal) HasVerifiedEmail() bool       { return p.Verified }
func (p Principal) EmailForVerification() string { return p.Email }
func (p Principal) AuthIdentifier() string {
	if p.Subject != "" {
		return p.Subject
	}
	return strconv.FormatInt(p.ID, 10)
}
func (Principal) AuthPassword() string      { return "" }
func (Principal) AuthRememberToken() string { return "" }

// Authenticate is a stateless request guard for auth.Via(lukk.Authenticate).
func Authenticate(r *web.Request) (*Principal, error) { return From(r).Authenticate(r) }
func (s *Server) Authenticate(r *web.Request) (*Principal, error) {
	p, err := s.bound(r).ClaimSession(r, bearer(r))
	if err == nil && p != nil {
		eventUser := *p
		eventUser.verifiedClaims = nil
		eventUser.Abilities = slices.Clone(p.Abilities)
		s.dispatchAuth(r, auth.UserAuthenticated[Principal]{User: eventUser})
	}
	return p, err
}

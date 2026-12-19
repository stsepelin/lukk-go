package lukk

import (
	"context"
	"database/sql"
	"errors"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/auth"
	"go.laravel.com/str"
	"go.laravel.com/web"
)

type TokenPair struct {
	AccessToken    string `json:"access_token"`
	RefreshToken   string `json:"refresh_token,omitempty"`
	TokenType      string `json:"token_type"`
	ExpiresIn      int64  `json:"expires_in"`
	RefreshExpires int64  `json:"-"`
}

// StartSession is for trusted application code after authenticating the
// subject. A nil grant derives on every mint. An empty slice pins no access.
func (s *Server) StartSession(ctx context.Context, userID int64, grant []string) (TokenPair, error) {
	return s.StartSessionWith(ctx, userID, SessionOptions{Abilities: grant})
}

// SessionOptions is trusted application input. Methods and pinned abilities
// persist across rotations. Claims apply to the first token only.
type SessionOptions struct {
	Abilities, Methods []string
	Claims             map[string]any
}

func (s *Server) StartSessionWith(ctx context.Context, userID int64, opts SessionOptions) (TokenPair, error) {
	return s.startSession(ctx, userID, "", opts)
}

// StartSessionForSubject starts a session for an authenticated public subject.
func (s *Server) StartSessionForSubject(ctx context.Context, subject string, opts SessionOptions) (TokenPair, error) {
	id, err := s.resolveSubject(s.db.Writer().Context(ctx), subject)
	if err != nil {
		return TokenPair{}, err
	}
	return s.startSession(ctx, id, subject, opts)
}

func (s *Server) startSession(ctx context.Context, userID int64, subject string, opts SessionOptions) (TokenPair, error) {
	var zero TokenPair
	amr, ok := methodsForStorage(opts.Methods)
	if !ok {
		return zero, errors.New("invalid authentication methods")
	}
	mint, err := s.resolveMint(s.db.Writer().Context(ctx), userID, str.UUID(), opts.Abilities != nil)
	if err != nil {
		return zero, err
	}
	if subject != "" && mint.Subject != subject {
		return zero, sql.ErrNoRows
	}
	mint.merge(opts.Claims)
	tx, err := s.begin(ctx)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	a, err := byID(tx, userID)
	if err != nil {
		return zero, err
	}
	q := request{Server: s, tx: tx, now: s.now().Unix(), a: a, mint: mint}
	pair, err := q.start(amr, opts.Abilities)
	if err != nil {
		return zero, err
	}
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	q.flush(ctx)
	return pair, nil
}

func (q *request) start(amr string, grant []string) (TokenPair, error) {
	f := &family{GuardName: q.cfg.Guard, Created: q.now, Expires: q.now + q.cfg.RefreshTTL, UserID: q.a.id, AMR: amr}
	if q.mint != nil {
		f.ID = q.mint.FamilyID
	} else {
		f.ID = str.UUID()
	}
	if grant != nil {
		pinned, err := scope(grant)
		if err != nil {
			return TokenPair{}, err
		}
		f.Scope = &pinned
	}
	record := *f
	if f.Scope != nil {
		// Keep the intended grant independent of a custom store's copy.
		record.Scope = new(*f.Scope)
	}
	if err := q.cfg.RefreshTokens.CreateFamily(q.tx.ctx, record); err != nil {
		return TokenPair{}, err
	}
	if f.Scope != nil {
		// Losing even an empty pin would derive the user's full grant on refresh.
		stored, err := q.cfg.RefreshTokens.FindFamilyForUpdate(q.tx.ctx, f.GuardName, f.ID)
		if err != nil {
			return TokenPair{}, err
		}
		if stored.ID != f.ID || stored.UserID != f.UserID || stored.GuardName != f.GuardName || !matchesGrant(stored.Scope, true, *f.Scope) {
			return TokenPair{}, errors.New("lukk: refresh token repository did not persist the pinned grant")
		}
	}
	pair, err := q.issue(f)
	if err == nil {
		p := q.identity()
		p.FamilyID = f.ID
		q.frameworkEvents = append(q.frameworkEvents, auth.LoggedIn[Principal]{User: p}, auth.UserAuthenticated[Principal]{User: p})
	}
	return pair, err
}

func (q *request) issue(f *family) (TokenPair, error) {
	var err error
	if q.mint == nil {
		q.mint, err = q.resolveMint(q.tx.ctx, q.a.id, f.ID, f.Scope != nil)
	}
	if err != nil {
		return TokenPair{}, err
	}
	if q.mint.Subject != q.a.subject || q.mint.UserID != q.a.id || q.mint.FamilyID != f.ID {
		return TokenPair{}, errors.New("session changed during issuance")
	}
	access, err := q.sign(q.tx.ctx, q.a, f, q.now, q.mint)
	if err != nil {
		return TokenPair{}, err
	}
	token, err := q.issuer.NewRefreshSecret()
	if err != nil {
		return TokenPair{}, err
	}
	if !refreshFormat.MatchString(token) {
		return TokenPair{}, errors.New("invalid refresh secret format")
	}
	err = q.cfg.RefreshTokens.Persist(q.tx.ctx, models.RefreshToken{Digest: q.refreshDigest(token), Family: f.ID, Created: new(q.now)})
	if err != nil {
		return TokenPair{}, err
	}
	if err = q.recordIssuance(f); err != nil {
		return TokenPair{}, err
	}
	return TokenPair{access, token, "Bearer", q.cfg.AccessTTL, f.Expires}, nil
}

func (q *request) claim(f *family) (bool, error) {
	if claimExpired(f.Created, q.now, q.cfg.ClaimSeconds, f.Claimed != nil, f.Scope != nil) {
		q.record(Event{Kind: SessionUnclaimed, FamilyID: f.ID})
		err := q.revokeFamily(f.ID)
		return false, err
	}
	if f.Claimed != nil || f.Scope != nil {
		return true, nil
	}
	err := q.cfg.RefreshTokens.Claim(q.tx.ctx, q.cfg.Guard, f.ID, q.now)
	return true, err
}

func (q *request) cookieToken() string {
	if q.cfg.CookieMode && q.proof {
		if c, err := q.r.Request.Cookie(q.cfg.CookieName); err == nil {
			return c.Value
		}
	}
	return ""
}

func refresh(q *request) (*web.Response, error) {
	pair, _, err := q.rotate(q.refreshHash())
	if err != nil {
		return nil, err
	}
	if pair == nil {
		return message(401, "The refresh token is invalid or has expired."), nil
	}
	return q.loginResponse(LoginResult{Pair: pair}, nil)
}

func endSessions(q *request) (*web.Response, error) {
	if q.cfg.CookieMode {
		q.refreshCookie = q.cookie("", 1)
	}
	return revokeSessionResponse(q, false)
}

func endOthers(q *request) (*web.Response, error) {
	return revokeSessionResponse(q, true)
}

func revokeSessionResponse(q *request, keepCurrent bool) (*web.Response, error) {
	refusal, err := q.revokeFromSession(keepCurrent)
	if refusal != nil {
		return refusal.response(), err
	}
	return web.NoContent(), err
}

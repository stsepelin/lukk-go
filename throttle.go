package lukk

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.laravel.com/str"
	"go.laravel.com/web"
	"golang.org/x/text/unicode/norm"
)

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

func callerAddress(ip string, prefix int) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		if ip == "" {
			return "unknown"
		}
		return ip
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	if nat64.Contains(addr) {
		b := addr.As16()
		return netip.AddrFrom4([4]byte(b[12:])).String()
	}
	return netip.PrefixFrom(addr, max(32, prefix)).Masked().String()
}

// RateLimitKey resolves the caller identity used by the guard's HTTP
// throttles. An empty hook result falls back to the normalized client IP.
func (s *Server) RateLimitKey(r *web.Request) string {
	if fn := s.cfg.Hooks.RateLimitKeyUsing; fn != nil {
		if key := fn(r); key != "" {
			return key
		}
	}
	return callerAddress(r.IP(), s.cfg.IPv6Prefix)
}

func (q *request) ip() string {
	if q.caller == "" {
		q.caller = q.RateLimitKey(q.r)
	}
	return q.caller
}

// Lookup still uses the original identifier. Collapse collation-equivalent
// spellings only for abuse counters, never to select a different account.
func foldIdentifier(id string) string {
	// Lowercase before compatibility decomposition. A modifier capital
	// letter must retain its case when transliterated, just as in PHP.
	visible := strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Mn, unicode.Me) {
			return -1
		}
		return unicode.ToLower(r)
	}, id))
	var out strings.Builder
	for _, r := range visible {
		switch r {
		case utf8.RuneError:
			out.WriteByte('?')
		case '㈱':
			// Parenthesized ideograph stock expands to a word and separator.
			out.WriteString("(Zhu) ")
		case 'ः':
			// Devanagari visarga is spacing, unlike a nonspacing accent.
			out.WriteByte('H')
		default:
			if utf8.RuneLen(r) == 1 {
				out.WriteByte(byte(r))
				continue
			}
			// Keep unknown scripts distinct. str.ASCII by itself drops
			// unknown runes and would collapse unrelated accounts.
			for _, letter := range norm.NFKD.String(string(r)) {
				if unicode.Is(unicode.Mn, letter) {
					continue
				}
				if latin := str.ASCII(string(letter)); latin != "" {
					out.WriteString(latin)
				} else {
					out.WriteRune(letter)
				}
			}
		}
	}
	if out.Len() > 190 {
		return "sha256:" + emailHash(out.String())
	}
	return out.String()
}

func validIdentifier(id string) bool {
	return utf8.RuneCountInString(id) <= 255 && identifierCharacters(id)
}
func identifierCharacters(id string) bool {
	if !utf8.ValidString(id) {
		return false
	}
	for _, r := range id {
		switch r {
		case '\u200c', '\u200d', '\u20e3':
			continue
		}
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Me) || r == '\u034f' || unicode.IsSpace(r) && r != ' ' {
			return false
		}
	}
	return true
}
func (q *request) throttle(op string) (*web.Response, error) {
	switch op {
	case "claim":
		return q.limit("claim:"+q.claims.Subject, 30)
	case "refresh":
		return q.limit("refresh:"+q.ip(), 30)
	case "passkeys", "passkey-login":
		return q.limit("passkeys:"+q.ip(), 30)
	case "enroll":
		return q.limit("otp:"+q.ip(), 5)
	case "passkey-confirm", "export":
		return q.limitUserAndIP("confirm", 5)
	}
	return nil, nil
}
func (q *request) limitUserAndIP(name string, n int) (*web.Response, error) {
	refusal, err := q.userLimit(name, n)
	if refusal != nil {
		return refusal.response(), err
	}
	return nil, err
}

func (q *request) userLimit(name string, n int) (*AuthError, error) {
	for _, key := range []string{name + ":ip:" + q.ip(), name + ":user:" + q.claims.Subject} {
		until, err := q.reserveLimit(q.tx, key, n, 1)
		if err != nil {
			return nil, err
		}
		if until != 0 {
			return q.rateError(key, until), nil
		}
	}
	return nil, nil
}

func (q *request) limit(key string, n int) (*web.Response, error) {
	if q.tx != nil {
		return q.checkLimit(q.tx, key, n, 1)
	}
	tx, err := q.begin(q.r)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	res, err := q.checkLimit(tx, key, n, 1)
	if err != nil {
		return nil, err
	}
	return res, tx.Commit()
}
func (q *request) loginKeys() []string {
	id := foldIdentifier(q.identifier())
	keys := []string{"login:" + q.ip() + ":" + id}
	if id != "" {
		keys = append(keys, "account:"+id)
	}
	return keys
}

// Failures count against both limits. A successful login clears only the
// caller's limit. It must not refresh another address's guessing budget.
func (q *request) loginBudget(correct bool) (*AuthError, error) {
	keys := q.loginKeys()
	for i, key := range keys {
		until, err := q.reserveLimit(q.tx, key, []int{5, 20}[i], 0)
		if err != nil {
			return nil, err
		}
		if until > 0 {
			return q.rateError(key, until), nil
		}
	}
	if correct {
		_, err := q.tx.Exec("DELETE FROM lukk_limits WHERE bucket=?", q.bucket(keys[0]))
		return nil, err
	}
	for _, key := range keys {
		if err := q.charge(key, 1); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

func (q *request) rate(key string, n int) (int64, int64) {
	name, _, _ := strings.Cut(key, ":")
	limits := q.cfg.Limits
	limit, ok := limits[name]
	if !ok {
		switch name {
		case "claim", "logout":
			limit = limits["refresh"]
		case "otp-account":
			// The account and caller budgets share the two-factor policy.
			// Preserve the older explicit "otp" override for both.
			if limit, ok = limits["otp"]; !ok {
				limit = limits["two_factor"]
			}
		case "email":
			limit = limits["email_verification"]
		case "register":
			limit = limits["registration"]
		case "otp":
			limit = limits["two_factor"]
		}
	}
	if limit.Attempts > 0 {
		n = limit.Attempts
	}
	decay := limit.DecaySeconds
	if decay == 0 && (name == "ip" || name == "account") {
		decay = limits["login"].DecaySeconds
	}
	if decay == 0 {
		decay = 60
	}
	return int64(n) * int64(q.cfg.RateMultiplier), decay
}

// A zero increment checks and locks the bucket before a conditional charge.
// Both branches serialize concurrent requests on the same row.
func (q *request) checkLimit(tx *repository, key string, n, increment int) (*web.Response, error) {
	until, err := q.reserveLimit(tx, key, n, increment)
	if err != nil || until == 0 {
		return nil, err
	}
	return q.tooMany(key, until), nil
}

func (q *request) reserveLimit(tx *repository, key string, n, increment int) (int64, error) {
	ceiling, decay := q.rate(key, n)
	hash := q.bucket(key)
	query := "INSERT INTO lukk_limits VALUES(?,?,?) ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN lukk_limits.expires<=? THEN excluded.attempts ELSE lukk_limits.attempts+excluded.attempts END, expires=CASE WHEN lukk_limits.expires<=? THEN excluded.expires ELSE lukk_limits.expires END"
	args := []any{hash, increment, q.now + decay, q.now, q.now}
	if tx.mysql() {
		query = "INSERT INTO lukk_limits VALUES(?,?,?) ON DUPLICATE KEY UPDATE attempts=IF(expires<=?,?,attempts+?), expires=IF(expires<=?,?,expires)"
		args = []any{hash, increment, q.now + decay, q.now, increment, increment, q.now, q.now + decay}
	}
	if _, err := tx.Exec(query, args...); err != nil {
		return 0, err
	}
	var attempts, until int64
	if err := tx.QueryRow("SELECT attempts,expires FROM lukk_limits WHERE bucket=?", hash).Scan(&attempts, &until); err != nil {
		return 0, err
	}
	if attempts-int64(increment) >= ceiling {
		return until, nil
	}
	return 0, nil
}

func (q *request) tooMany(key string, until int64) *web.Response {
	return q.rateError(key, until).response()
}

func (q *request) rateError(key string, until int64) *AuthError {
	seconds := max(1, until-q.now)
	res := &AuthError{Status: 429, Message: "Too Many Attempts.", RetryAfter: time.Duration(seconds) * time.Second}
	field := ""
	switch name, _, _ := strings.Cut(key, ":"); name {
	case "login", "account":
		field = q.cfg.Identifier
	case "otp-account":
		field = "code"
	}
	if field != "" {
		res.Message = "Too many login attempts. Please try again in " + strconv.FormatInt(seconds, 10) + " seconds."
		res.Fields = fieldErrors{field: res.Message}
	}
	return res
}

// Avoid hashing or calling an external provider once a limit is exhausted.
// The locked check in loginBudget is authoritative for concurrent requests.
func (q *request) checkLoginBudget(ctx context.Context) error {
	for i, key := range q.loginKeys() {
		ceiling, _ := q.rate(key, []int{5, 20}[i])
		var until int64
		err := q.row(ctx, "SELECT expires FROM lukk_limits WHERE bucket=? AND attempts>=? AND expires>?", q.bucket(key), ceiling, q.now).Scan(&until)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		return q.rateError(key, until)
	}
	return nil
}

// A successful check may leave an empty bucket. Only the first failure
// starts the decay window, even if a successful request created the row.
func (q *request) charge(key string, n int) error {
	_, decay := q.rate(key, 1)
	_, err := q.tx.Exec("UPDATE lukk_limits SET expires=CASE WHEN attempts=0 THEN ? ELSE expires END, attempts=attempts+? WHERE bucket=?", q.now+decay, n, q.bucket(key))
	return err
}

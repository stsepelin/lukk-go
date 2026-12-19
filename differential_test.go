//go:build integration

package lukk

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"github.com/pquerna/otp/totp"
	"github.com/stsepelin/lukk-go/models"
	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"
	"golang.org/x/crypto/bcrypt"
)

// Both backends read the same scenarios. Each resolves references to its own
// credentials. The PHP trace contains only public fields and stable values.
type contractStep struct {
	ResetNumber                                                             int // One-based delivery index. A plain reset uses the first link.
	Omit                                                                    []string
	Verify                                                                  string
	Method, Path, Save, Access, Proof, Refresh, Challenge, Recovery, Cookie string
	Advance                                                                 int64
	OTP, Reset, ReplacePassword, LegacyPassword                             bool
	Body, External                                                          object
}
type contractResult struct {
	Name           string
	Step, Code     int
	Fields, Errors []string
	Values         object
	Retry          bool
}

func contractJSON(t *testing.T, value any) any {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var result any
	if err = json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestPHPBehavior(t *testing.T) {
	var scenarios map[string][]contractStep
	input, err := os.ReadFile("testdata/scenarios.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(input, &scenarios); err != nil {
		t.Fatal(err)
	}
	reference, err := os.Open("testdata/php-responses.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer reference.Close()
	expected := map[string][]contractResult{}
	lines := bufio.NewScanner(reference)
	for lines.Scan() {
		var response contractResult
		if err := json.Unmarshal(lines.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if response.Step != len(expected[response.Name]) || response.Code >= 500 {
			t.Fatalf("invalid reference for %s step %d", response.Name, response.Step)
		}
		expected[response.Name] = append(expected[response.Name], response)
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	if len(scenarios) == 0 || len(scenarios) != len(expected) {
		t.Fatal("missing or stale reference scenarios")
	}
	for name, steps := range scenarios {
		t.Run(name, func(t *testing.T) {
			if len(expected[name]) != len(steps) || len(steps) == 0 {
				t.Fatal("stale reference")
			}
			rehash := name == "rehashDefault" || name == "rehashDisabled"
			var resetTokens []string
			f := setup(t, func(c *Config) {
				c.CookieMode = strings.HasPrefix(name, "cookie")
				if name == "cookieCustom" {
					c.CookieName = "session"
				}
				if rehash {
					c.PasswordCost = 5
					if name == "rehashDisabled" {
						c.RehashOnLogin = new(false)
					}
				}
				if name == "cookieLocal" {
					c.CookieSecure = new(false)
				}
				if name == "customLoginResponse" {
					c.Responses.Login = func(_ *web.Request, p TokenPair) *web.Response {
						return web.JSON(object{"custom": true, "at": p.AccessToken})
					}
				}
				if name == "customCredentials" {
					c.Hooks.AuthenticateCredentials = func(_ context.Context, in LoginCredentials) (int64, error) {
						if in.Fields["ticket"] == "approved" {
							return 1, nil
						}
						return 0, nil
					}
				}
				if name == "applicationPasswordPolicy" {
					c.PasswordPolicy = rule.Password.Min(10).MixedCase().Numbers()
				}
				if name == "customPasswordPolicy" {
					c.Hooks.RegistrationRules = func(_ context.Context, in RegistrationInput) (map[string]any, error) {
						var fields validation.Errors
						password, _ := in.Fields["password"].(string)
						if in.Fields["password_confirmation"] != password {
							fields.Add("password", fieldMessage("password", "confirmation does not match"))
						}
						if utf8.RuneCountInString(password) < 8 {
							fields.Add("password", fieldMessage("password", "must be at least 8 characters"))
						}
						if len(fields) != 0 {
							return nil, ValidationError(fields)
						}
						return in.Fields, nil
					}
				}
				if name == "customRegistration" {
					c.Hooks.RegistrationRules = func(_ context.Context, in RegistrationInput) (map[string]any, error) {
						var fields validation.Errors
						if in.Fields["invite"] != "approved" {
							fields.Add("invite", "The invite field is required.")
						}
						if email, _ := in.Fields["email"].(string); !validEmail(email) {
							fields.Add("email", "The email field is required.")
						}
						if _, ok := in.Fields["password"].(string); !ok {
							fields.Add("password", "The password field must be a string.")
						}
						if utf8.RuneCountInString(in.NormalizedPassword) < 8 {
							fields.Add("password", "The password field must be at least 8 characters.")
						}
						if len(fields) != 0 {
							return nil, ValidationError(fields)
						}
						return object{"invite": in.Fields["invite"], "email": in.Fields["email"], "password": in.Fields["password"]}, nil
					}
					c.Hooks.RegisterUsing = func(ctx context.Context, u *models.User, _ object) error {
						u.Name = "Invited"
						return model.Create(ctx, u)
					}
				}
				if strings.HasPrefix(name, "coIssuer") {
					c.ClaimSeconds = 600
				}
				if name == "claimTTL" || name == "claimFloor" {
					c.ClaimSeconds = 10
				}
				if name == "claimFloor" {
					c.AccessTTL = 30
				}
				if strings.HasPrefix(name, "lockout") {
					c.LockoutAttempts = 3
					c.ReleaseAfter = 60
				}
				c.ZeroMFAMaxAge = name == "mfaZero"
				if name == "mfaAge" {
					c.MFAMaxAge = 60
				}
				c.RegisterOnly = name == "registerOnly"
				c.BlockUnverified = name == "blocked" || name == "verifiedLogin"
				c.EmailVerification, c.PasswordReset, c.TwoFactor = true, true, true
				c.URLKey, c.AuthURL, c.ResetURL = secret(), c.Issuer+"/auth", c.Issuer+"/reset"
				c.RPID, c.Origins = "localhost", []string{"https://localhost"}
				c.LoginTimebox, c.ResetTimebox = time.Millisecond, time.Millisecond
				c.Notify = func(_ context.Context, _, kind, link string) error {
					if kind == "reset" {
						parsed, err := url.Parse(link)
						if err != nil {
							return err
						}
						resetTokens = append(resetTokens, parsed.Query().Get("token"))
					}
					return nil
				}
			})
			cookies := map[string]*http.Cookie{}
			saved := map[string]object{}
			resolve := func(ref, field string) string {
				if ref == "" {
					return ""
				}
				s, ok := saved[ref][field].(string)
				if !ok || s == "" {
					t.Fatalf("missing %s.%s", ref, field)
				}
				return s
			}
			timed := slices.ContainsFunc(steps, func(step contractStep) bool { return step.Advance != 0 })
			for i, step := range steps {
				f.nowAt = f.nowAt.Add(time.Duration(step.Advance) * time.Second)
				if step.Method == "" {
					step.Method = "POST"
				}
				if step.Body == nil {
					step.Body = object{}
				}
				if step.Refresh != "" {
					step.Body["refresh_token"] = resolve(step.Refresh, "refresh_token")
				}
				if step.Reset || step.ResetNumber != 0 {
					n := step.ResetNumber
					if n == 0 {
						n = 1
					}
					if n < 1 || n > len(resetTokens) || resetTokens[n-1] == "" {
						t.Fatalf("missing reset delivery %d", n)
					}
					step.Body["token"] = resetTokens[n-1]
				}
				if step.OTP {
					uri, err := url.Parse(resolve("enrollment", "otpauth_uri"))
					if err != nil {
						t.Fatal("invalid enrollment link")
					}
					code, err := totp.GenerateCode(uri.Query().Get("secret"), f.nowAt)
					if err != nil {
						t.Fatal("could not generate code")
					}
					step.Body["code"] = code
				}
				if step.Challenge != "" {
					step.Body["challenge_token"] = resolve(step.Challenge, "challenge_token")
					codes, ok := saved[step.Recovery]["recovery_codes"].([]any)
					if !ok || len(codes) == 0 {
						t.Fatal("missing recovery codes")
					}
					step.Body["recovery_code"] = codes[0]
				}
				if step.LegacyPassword {
					legacy := bcryptForLogin(t, "password", 4)
					if _, err := f.db.ExecContext(t.Context(), "UPDATE lukk_users SET password=? WHERE id=1", []byte(legacy)); err != nil {
						t.Fatal(err)
					}
				}
				if step.ReplacePassword {
					hash, err := f.hasher().Make("changed1")
					if err != nil {
						t.Fatal(err)
					}
					if _, err = f.db.ExecContext(t.Context(), "UPDATE lukk_users SET password=? WHERE id=1", []byte(hash)); err != nil {
						t.Fatal(err)
					}
				}
				if step.Cookie != "" && cookies[step.Cookie] == nil {
					t.Fatalf("missing cookie %s", step.Cookie)
				}
				access := resolve(step.Access, "access_token")
				if step.External != nil {
					now := f.nowAt.Unix()
					c := jwt.MapClaims{"sub": "1", "iss": f.cfg.Issuer, "aud": f.cfg.Audience, "iat": now, "nbf": now, "exp": now + 600}
					maps.Copy(c, step.External)
					for _, name := range step.Omit {
						delete(c, name)
					}
					token := jwt.NewWithClaims(f.method, c)
					token.Header["typ"] = "at+jwt"
					raw, err := token.SignedString(f.cfg.SigningKey)
					if err != nil {
						t.Fatal(err)
					}
					access = raw
				}
				path := "/auth/" + step.Path
				if step.Path == "user" {
					path = "/user"
				}
				if step.Verify != "" {
					sub, email := "1", "user@example.com"
					if step.Verify == "wrongUser" {
						sub = "99"
					}
					if step.Verify == "wrongHash" {
						email = "other@example.com"
					}
					end := f.nowAt.Add(time.Hour)
					if step.Verify == "expired" {
						end = f.nowAt.Add(-time.Second)
					}
					link, err := f.links.TemporarySignedURLUntil(fmt.Sprintf("/auth/email/verify/%s/%x", sub, sha1.Sum([]byte(email))), end, nil)
					if err != nil {
						t.Fatal(err)
					}
					path = strings.TrimPrefix(link, f.cfg.Issuer)
					if step.Verify == "tamper" {
						path += "&unexpected=1"
					}
				}
				r := f.sendWithCookie(step.Method, path, step.Body, access, resolve(step.Proof, "confirmation_token"), cookies[step.Cookie])
				var payload object
				if r.Code != 204 {
					if err := json.NewDecoder(bytes.NewReader(r.Body.Bytes())).Decode(&payload); err != nil {
						t.Fatalf("%d %s: %d invalid JSON", i, step.Path, r.Code)
					}
				}
				if step.Path == "jwks" {
					if r.Header().Get("Cache-Control") != "max-age=3600, public" || r.Header().Get("Content-Type") != "application/jwk-set+json" {
						t.Errorf("%d: wrong public key response headers", i)
					}
				} else if r.Code >= 200 && r.Code < 300 && step.Path != "user" && (r.Code != 204 || step.Path == "account") {
					if r.Header().Get("Cache-Control") != "no-store, private" || r.Header().Get("Pragma") != "no-cache" {
						t.Errorf("%d %s: missing no-store response headers", i, step.Path)
					}
				}
				if step.Save != "" {
					saved[step.Save] = payload
				}
				got := contractResult{name, i, r.Code, []string{}, []string{}, object{}, r.Header().Get("Retry-After") != ""}
				if rehash {
					user, err := f.cfg.Users.FindByID(f.db.Context(t.Context()), 1)
					if err != nil {
						t.Fatal(err)
					}
					cost, err := bcrypt.Cost(user.Password)
					if err != nil {
						t.Fatal(err)
					}
					got.Values["bcrypt_cost"] = float64(cost)
				}
				if header := r.Header().Get("WWW-Authenticate"); header != "" {
					got.Values["challenge"] = header
				}
				if sent := r.Result().Cookies(); len(sent) > 1 {
					t.Fatal("unexpected cookie count")
				} else if len(sent) == 1 {
					c := sent[0]
					if c.SameSite != http.SameSiteStrictMode {
						t.Fatal("expected SameSite=Strict")
					}
					got.Values["cookie"] = []any{c.Name, c.Secure, c.HttpOnly, c.Path, c.Domain, "strict", c.MaxAge < 0}
					if step.Save != "" {
						cookies[step.Save] = c
					}
				}
				for k, v := range payload {
					got.Fields = append(got.Fields, k)
					switch k {
					case "message", "errors", "status", "two_factor", "reason", "expires_in", "token_type", "registered", "requires_verification", "remaining", "total":
						got.Values[k] = v
					case "data":
						// The host can add profile fields to the base Laravel user resource.
						data := v.(object)
						for _, field := range []string{"name", "username", "email"} {
							delete(data, field)
						}
						got.Values[k] = data
					case "account", "options", "password_reset", "sessions":
						if v == nil {
							continue
						}
						if k == "sessions" {
							sessions, ok := v.([]any)
							if !ok || len(sessions) == 0 {
								t.Fatal("expected exported session")
							}
							v = sessions[0]
						}
						entry, ok := v.(object)
						if !ok {
							t.Fatalf("expected object for %s", k)
						}
						var keys []any
						for _, key := range slices.Sorted(maps.Keys(entry)) {
							keys = append(keys, key)
						}
						got.Values[k] = keys
					}
				}
				if token, ok := payload["access_token"].(string); ok {
					parts := strings.Split(token, ".")
					if len(parts) != 3 {
						t.Fatal("invalid access token")
					}
					raw, err := base64.RawURLEncoding.DecodeString(parts[1])
					var c object
					if err != nil || json.Unmarshal(raw, &c) != nil {
						t.Fatal("invalid access claims")
					}
					_, subString := c["sub"].(string)
					_, audString := c["aud"].(string)
					got.Values["access_claims"] = contractJSON(t, object{"keys": slices.Sorted(maps.Keys(c)), "amr": c["amr"], "lifetime": c["exp"].(float64) - c["iat"].(float64), "subject_string": subString, "audience_string": audString})
				}
				if sessions, ok := payload["sessions"].([]any); ok {
					details, locks := []any{}, []any{}
					for _, row := range sessions {
						e := row.(object)
						details = append(details, object{"amr": e["amr"], "authenticated": e["authenticated_at"] != nil, "rotated": e["last_rotated_at"] != nil, "revoked": e["revoked_at"] != nil})
					}
					for _, row := range payload["lockouts"].([]any) {
						e := row.(object)
						locks = append(locks, object{"purpose": e["purpose"], "attempts": e["attempts"], "locked": e["locked_at"] != nil})
					}
					got.Values["session_details"], got.Values["locks"] = details, locks
					factor := payload["two_factor"].(object)
					factor["confirmed_at"] = factor["confirmed_at"] != nil
				}
				if got.Retry && timed {
					got.Values["retry_seconds"] = r.Header().Get("Retry-After")
				}
				fields, _ := payload["errors"].(object)
				for k := range fields {
					got.Errors = append(got.Errors, k)
				}
				slices.Sort(got.Fields)
				slices.Sort(got.Errors)
				want := expected[name][i]
				for _, key := range []string{"session_details", "locks"} {
					for _, v := range []object{got.Values, want.Values} {
						if rows, ok := v[key].([]any); ok {
							slices.SortFunc(rows, func(a, b any) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
						}
					}
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("%s %s\n Go  %v\n PHP %v", step.Method, step.Path, got, want)
				}
			}
		})
	}
}

// TestPHPGuardPolicy compares the installed package against the PHP testbench.
// Both apps log in, rotate the session and then exhaust the admin login budget.
func TestPHPGuardPolicy(t *testing.T) {
	file, err := os.Open("testdata/php-guards.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reference := map[string]object{}
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		var row struct {
			Name   string
			Policy object
		}
		if err := json.Unmarshal(lines.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		if reference[row.Name] != nil {
			t.Fatal("duplicate guard fixture", row.Name)
		}
		reference[row.Name] = row.Policy
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	if len(reference) != 3 {
		t.Fatal("stale PHP guard fixture")
	}
	for _, name := range []string{"inherited", "overridden", "zero"} {
		t.Run(name, func(t *testing.T) {
			base := testConfig()
			base.AccessTTL, base.RefreshTTL, base.ClaimSeconds = 123, 3600, 300
			base.Grace, base.Leeway, base.ForkThreshold = 11, 9, 6
			base.MFAMaxAge, base.ConfirmationTTL, base.ConfirmationHeader = 600, 100, "X-Verify"
			base.ChallengeTTL, base.OTPWindow = 90, 1
			base.TwoFactor, base.EncryptionKey = true, []byte(secret()[:32])
			base.Limits = map[string]RateLimit{"two_factor": {Attempts: 2}, "login": {Attempts: 3, DecaySeconds: 19}, "ip": {Attempts: 100}}
			base.LockoutAttempts, base.ReleaseAfter, base.Abilities = 8, 65, true
			admin := Config{Guard: "admin", Audience: "admin", Path: "admin/auth"}
			admin.Hooks.RateLimitKeyUsing = func(r *web.Request) string { return r.Header.Get("X-Test-Caller") }
			switch name {
			case "overridden":
				admin.AccessTTL, admin.ConfirmationTTL, admin.LockoutAttempts = 420, 27, 5
				admin.Limits = map[string]RateLimit{"login": {Attempts: 2}}
			case "zero":
				admin.NoClaimDeadline, admin.NoGrace, admin.NoLeeway, admin.ZeroMFAMaxAge = true, true, true, true
				admin.ExactOTP, admin.NoLockoutRelease, admin.DisableAbilities = true, true, true
			}
			cfg := laraveltest.Config()
			cfg.Database.URL = "sqlite::memory:"
			client := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: base, Guards: []Config{admin}}}}, laraveltest.RefreshDatabase)
			client.PostJSON("/auth/register", creds()).AssertOK()
			s, err := Guard(client.Context(), "admin")
			if err != nil {
				t.Fatal(err)
			}
			login := client.PostJSON("/admin/auth/login", creds()).AssertOK().JSON[TokenPair]()
			refresh := client.PostJSON("/admin/auth/refresh", object{"refresh_token": login.RefreshToken}).AssertOK().JSON[TokenPair]()
			router := routing.New()
			s.Routes(router.Prefix("/" + s.cfg.Path))
			var routes []string
			for _, route := range router.Routes() {
				for _, method := range route.Methods {
					if method != "HEAD" {
						routes = append(routes, method+" "+route.URI)
					}
				}
			}
			slices.Sort(routes)
			ctx := client.Context()
			main := From(ctx)
			enrollment, err := main.EnableTwoFactor(ctx, "1")
			if err != nil {
				t.Fatal(err)
			}
			uri, err := url.Parse(enrollment.URI)
			if err != nil {
				t.Fatal(err)
			}
			code, err := totp.GenerateCode(uri.Query().Get("secret"), main.now())
			if err != nil {
				t.Fatal(err)
			}
			if err := main.ConfirmTwoFactor(ctx, "1", "enrollment", code); err != nil {
				t.Fatal(err)
			}
			pending := client.PostJSON("/admin/auth/login", creds()).AssertOK().JSON[object]()
			var factors []int
			for _, caller := range []string{"caller-0", "caller-1", "caller-2"} {
				out := client.WithHeader("X-Test-Caller", caller).PostJSON("/admin/auth/two-factor-challenge", object{"challenge_token": pending["challenge_token"], "code": "invalid"})
				factors = append(factors, out.Status)
			}
			wrong := creds()
			wrong["password"] = "wrong"
			var statuses []int
			for range 4 {
				statuses = append(statuses, client.PostJSON("/admin/auth/login", wrong).Status)
			}
			c := s.cfg
			got := object{
				"login": login.ExpiresIn, "refresh": refresh.ExpiresIn,
				"refresh_ttl": c.RefreshTTL, "claim": c.ClaimSeconds,
				"grace": c.Grace, "leeway": c.Leeway, "fork": c.ForkThreshold,
				"mfa": c.MFAMaxAge, "confirm": c.ConfirmationTTL, "header": c.ConfirmationHeader,
				"challenge": c.ChallengeTTL, "window": c.OTPWindow, "attempts": c.Limits["login"].Attempts,
				"decay": c.Limits["login"].DecaySeconds, "lockout": c.LockoutAttempts, "release": c.ReleaseAfter,
				"abilities": s.UsesAbilities(), "failures": statuses,
				"factor_failures": factors, "routes": routes,
			}
			if len(got) != len(reference[name]) {
				t.Fatal("guard settings differ from reference")
			}
			for k, v := range got {
				raw, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				want, err := json.Marshal(reference[name][k])
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(raw, want) {
					t.Errorf("%s: Go %s, PHP %s", k, raw, want)
				}
			}
		})
	}
}

//go:build integration && conformance

package lukk

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// Re-run the sequence leading to each observed redemption, using fresh
// session/ceremony IDs. The PHP racing cache re-enters pull while the
// first call still owns the value. Run those callers concurrently here.
func replayChallengeCase(t *testing.T, op string, raw json.RawMessage) any {
	t.Helper()
	f := setup(t, keyConfig)
	ctx := t.Context()
	if op == "pkNonce" {
		options, err := f.StartPasskeyLogin(ctx, "client")
		if err != nil {
			t.Fatal(err)
		}
		encoded := options.Options.Challenge.String()
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
		return []any{len(encoded), len(decoded), err == nil}
	}
	type step struct {
		Operation, Payload string
		Time               int64
		ID, Readers        int
	}
	steps := probeRead[[]step](t, raw)
	access, _ := f.register(t)
	session := f.verify(access)
	ids := map[int]string{-1: "", 0: "unknown"}
	var answers []any
	for _, s := range steps {
		f.nowAt = time.Unix(s.Time, 0)
		run := func() (string, error) {
			var payload []byte
			q := request{Server: f.Server}
			var err error
			if strings.HasSuffix(s.Operation, "User") {
				q.claims = session
				err = q.withAccount(ctx, 1, "", func() error {
					if s.Operation == "putForUser" {
						return q.storeRegistration([]byte(s.Payload))
					}
					c, pullErr := q.pullRegistration()
					payload = c.payload
					return pullErr
				})
			} else {
				err = q.withTransaction(ctx, func() error {
					if s.Operation == "putForCeremony" {
						id, putErr := putChallenge(q.tx, "passkey", nil, nil, q.now, q.passkeyLifetime(), []byte(s.Payload))
						ids[s.ID] = id
						return putErr
					}
					c, pullErr := getChallenge(q.tx, "passkey", ids[s.ID], q.now, true)
					payload = c.payload
					return pullErr
				})
			}
			return string(payload), err
		}
		if s.Readers == 0 {
			if _, err := run(); err != nil {
				t.Fatal(err)
			}
			continue
		}
		type result struct {
			value string
			err   error
		}
		results := make(chan result, s.Readers)
		start := make(chan struct{})
		for range s.Readers {
			go func() {
				<-start
				value, err := run()
				results <- result{value, err}
			}()
		}
		close(start)
		var successes []string
		answers = make([]any, 0, s.Readers)
		for range s.Readers {
			r := <-results
			switch {
			case errors.Is(r.err, sql.ErrNoRows):
				answers = append(answers, nil)
			case r.err != nil:
				t.Fatal(r.err)
			default:
				successes = append(successes, r.value)
			}
		}
		slices.Sort(successes)
		for _, value := range successes {
			answers = append(answers, value)
		}
	}
	return answers
}

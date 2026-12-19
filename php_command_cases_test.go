//go:build integration && conformance

package lukk

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"go.laravel.com/console"
)

func replayCommandCase(t *testing.T, op string, raw json.RawMessage) any {
	t.Helper()
	args := probeRead[[]json.RawMessage](t, raw)
	var out bytes.Buffer
	c := console.New(nil, &out, io.Discard)
	if op == "cliRelease" {
		purpose, subject := probeRead[string](t, args[0]), probeRead[string](t, args[1])
		f := setup(t, nil)
		err := RunCommand(t.Context(), f.Server, []string{"lukk:release", "--purpose=" + purpose, subject}, c)
		if err == nil {
			t.Fatal("unexpected release")
		}
		return []any{1, err.Error()}
	}
	if op == "cliPrune" {
		mode := probeRead[string](t, args[0])
		f := setup(t, nil)
		ctx := f.db.Context(t.Context())
		server := f.Server
		if mode == "missing" || mode == "other" {
			if _, err := f.db.ExecContext(ctx, "DROP TABLE lukk_tokens"); err != nil {
				t.Fatal(err)
			}
			if mode == "other" {
				other := setup(t, nil)
				other.register(t)
				other.nowAt = other.nowAt.Add(365 * 24 * time.Hour)
				server = other.Server
			}
		} else if mode != "empty" {
			t.Fatal("unknown prune fixture")
		}
		if err := RunCommand(ctx, server, []string{"lukk:prune"}, c); err != nil {
			t.Fatal(err)
		}
		return []any{0, strings.Split(strings.TrimSpace(out.String()), "\n")}
	}
	if op == "cliKeygen" {
		algo, kid := probeRead[string](t, args[0]), probeRead[string](t, args[1])
		err := RunCommand(t.Context(), nil, []string{"lukk:keygen", "--algorithm=" + algo, "--kid=" + kid}, c)
		if err != nil {
			return []any{1}
		}
		private := regexp.MustCompile("(?s)-----BEGIN PRIVATE KEY-----.*?-----END PRIVATE KEY-----")
		public := regexp.MustCompile("(?s)-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----")
		if !private.Match(out.Bytes()) || !public.Match(out.Bytes()) {
			t.Fatal("missing key block")
		}
		text := public.ReplaceAllString(private.ReplaceAllString(out.String(), "<PRIVATE>"), "<PUBLIC>")
		if strings.Contains(text, "-----") || regexp.MustCompile(`[A-Za-z0-9+/]{40}`).MatchString(text) {
			t.Fatal("could not isolate key generation instructions")
		}
		if kid == "" {
			text = regexp.MustCompile(`\bk[0-9a-f]{8}\b`).ReplaceAllString(text, "<id>")
		}
		return []any{0, text}
	}
	// Chdir is restored when this subtest ends. The application environment
	// and both real worktrees stay untouched even on a failed assertion.
	var result []any
	t.Run("secret", func(t *testing.T) {
		t.Chdir(t.TempDir())
		before := probeRead[*string](t, args[3])
		if before != nil {
			if err := os.WriteFile(".env", []byte(*before), 0600); err != nil {
				t.Fatal(err)
			}
		}
		command := []string{"lukk:secret", "--guard=" + probeRead[string](t, args[0])}
		if probeRead[bool](t, args[1]) {
			command = append(command, "--force")
		}
		show := probeRead[bool](t, args[2])
		if show {
			command = append(command, "--show")
		}
		c.Input = strings.NewReader("no\n")
		status := 0
		if err := RunCommand(t.Context(), nil, command, c); err != nil {
			status = 1
		}
		if show && !regexp.MustCompile("^[0-9a-f]{64}\\n$").Match(out.Bytes()) {
			t.Fatal("unexpected --show output")
		}
		var file any
		data, err := os.ReadFile(".env")
		if err == nil {
			file = regexp.MustCompile(`(?m)^(LUKK_[A-Z_]*SECRET=)[0-9a-f]{64}$`).ReplaceAllString(string(data), "${1}GENERATED")
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		result = []any{status, file}
	})
	return result
}

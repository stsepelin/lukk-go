package lukk

import (
	"bytes"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"go.laravel.com/console"
)

func TestKeyCommands(t *testing.T) {
	var buf bytes.Buffer
	c := console.New(nil, &buf, io.Discard)
	for _, algorithm := range []string{"ES256", "ES384", "RS256"} {
		buf.Reset()
		if err := RunCommand(t.Context(), nil, []string{"lukk:keygen", "--kid=next", "--algorithm=" + algorithm}, c); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), "LUKK_ACTIVE_KID=next") {
			t.Fatal("missing kid")
		}
		var err error
		if algorithm == "RS256" {
			_, err = jwt.ParseRSAPrivateKeyFromPEM(buf.Bytes())
		} else {
			_, err = jwt.ParseECPrivateKeyFromPEM(buf.Bytes())
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{}, {"other"}, {"lukk:secret", "more"}, {"lukk:keygen", "--kid=a\nb"}, {"lukk:keygen", "--algorithm=HS256"}, {"lukk:prune"}, {"lukk:release"}} {
		if err := RunCommand(t.Context(), nil, args, c); err == nil {
			t.Fatalf("invalid command %v", args)
		}
	}
	buf.Reset()
	if err := RunCommand(t.Context(), nil, []string{"lukk:secret", "--show"}, c); err != nil || len(strings.TrimSpace(buf.String())) != 64 {
		t.Fatal("secret generation failed", err)
	}
}
func TestGuardSecretWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte("APP_NAME=example\nLUKK_SECRET=original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := secretCommand{}
	if err := cmd.write(t.Context(), console.New(nil, io.Discard, io.Discard), path, "new"); err == nil {
		t.Fatal("overwrote a secret")
	}
	cmd.force = true
	if err := cmd.write(t.Context(), console.New(nil, io.Discard, io.Discard), path, "new"); err != nil {
		t.Fatal(err)
	}
	cmd.guard = "some-staff"
	if err := cmd.write(t.Context(), console.New(nil, io.Discard, io.Discard), path, "separate"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "APP_NAME=example\nLUKK_SECRET=new\n\nLUKK_SOME_STAFF_SECRET=separate\n" {
		t.Fatal("incorrect environment update", err)
	}
	cmd.guard = "staff.*"
	if err = cmd.write(t.Context(), console.New(nil, io.Discard, io.Discard), path, "no"); err == nil {
		t.Fatal("accepted invalid guard")
	}
}

func TestForceSecretAlias(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile(".env", []byte("LUKK_SECRET=original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c := console.New(nil, io.Discard, io.Discard)
	if err := RunCommand(t.Context(), nil, []string{"lukk:secret", "-f"}, c); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(".env")
	if err != nil || len(strings.TrimPrefix(strings.TrimSpace(string(data)), "LUKK_SECRET=")) != 64 {
		t.Fatal("secret was not replaced", err)
	}
}

func TestSecretCommandEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name, before, answer string
		success              bool
	}{
		{"missing file", "", "", false},
		{"append", "APP_NAME=Lukk", "", true},
		{"trailing newlines", "APP_NAME=Lukk\n\n\n", "", true},
		{"false placeholder", "APP_NAME=Lukk\n\nLUKK_SECRET=false\n", "", true},
		{"declined", "APP_NAME=Lukk\n\nLUKK_SECRET=original\n", "no\n", false},
		{"accepted", "APP_NAME=Lukk\n\nLUKK_SECRET=original\n", "yes\n", true},
		{"duplicate", "LUKK_SECRET=one\nLUKK_SECRET=two\n", "yes\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			if tc.before != "" {
				if err := os.WriteFile(".env", []byte(tc.before), 0600); err != nil {
					t.Fatal(err)
				}
			}
			var out bytes.Buffer
			c := console.New(nil, &out, io.Discard)
			if tc.answer != "" {
				c.Input = strings.NewReader(tc.answer)
			}
			err := RunCommand(t.Context(), nil, []string{"lukk:secret"}, c)
			data, readErr := os.ReadFile(".env")
			if !tc.success {
				if err == nil || string(data) != tc.before {
					t.Fatal("unexpected overwrite or success")
				}
				if tc.before == "" && (!os.IsNotExist(readErr) || !strings.Contains(err.Error(), "No .env file found.")) {
					t.Fatal("missing file not reported", err)
				}
				return
			}
			if err != nil || readErr != nil || !regexp.MustCompile("^APP_NAME=Lukk\n\nLUKK_SECRET=[0-9a-f]{64}\n$").Match(data) || strings.TrimSpace(out.String()) != "Lukk signing secret set successfully." {
				t.Fatal("unexpected environment file or output", err, readErr)
			}
		})
	}
}

func TestKeygenCommandOutput(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, algo, kid, want string }{
		{"default", "", "", "RS256"},
		{"p384", "es384", "next", "ES384"},
		{"lowercase", " es256 ", " 123 ", "ES256"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"lukk:keygen"}
			if tc.algo != "" {
				args = append(args, "--algorithm="+tc.algo, "--kid="+tc.kid)
			}
			var out bytes.Buffer
			if err := RunCommand(t.Context(), nil, args, console.New(nil, &out, io.Discard)); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "-----END PRIVATE KEY-----\n\n-----BEGIN PUBLIC KEY-----") || !strings.Contains(out.String(), "-----END PUBLIC KEY-----\n\n") {
				t.Fatal("expected a blank line after each PEM block")
			}
			key, rest := pem.Decode(out.Bytes())
			pub, settings := pem.Decode(rest)
			if key == nil || pub == nil || key.Type != "PRIVATE KEY" || pub.Type != "PUBLIC KEY" {
				t.Fatal("missing PEMs")
			}
			public, err := x509.ParsePKIXPublicKey(pub.Bytes)
			if err != nil {
				t.Fatal("invalid public key")
			}
			if tc.want == "RS256" {
				private, err := jwt.ParseRSAPrivateKeyFromPEM(out.Bytes())
				if err != nil || private.N.BitLen() != 3072 || !private.PublicKey.Equal(public) {
					t.Fatal("expected a matching RSA-3072 key pair")
				}
			} else {
				private, err := jwt.ParseECPrivateKeyFromPEM(out.Bytes())
				if err != nil || private.Curve != map[string]elliptic.Curve{"ES256": elliptic.P256(), "ES384": elliptic.P384()}[tc.want] || !private.PublicKey.Equal(public) {
					t.Fatal("expected a matching EC key pair")
				}
			}
			kid := strings.TrimSpace(tc.kid)
			if kid == "" {
				kid = "k[0-9a-f]{8}"
			}
			env := "LUKK_ALGORITHM=" + tc.want + "\nLUKK_ACTIVE_KID=" + kid + "\nLUKK_PRIVATE_KEY=@/path/to/private\\.pem   # or paste the PEM inline\nLUKK_PUBLIC_KEY=@/path/to/public\\.pem\n$"
			if !regexp.MustCompile(env).Match(settings) {
				t.Fatal("missing environment instructions after keys")
			}
		})
	}
}

type promptInput func([]byte) (int, error)

func (read promptInput) Read(p []byte) (int, error) { return read(p) }

func TestSecretPreservesEditsDuringConfirmation(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte("LUKK_SECRET=original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	const edited = "LUKK_SECRET=original\nAPP_NAME=edited\n"
	c := console.New(nil, io.Discard, io.Discard)
	answer := strings.NewReader("yes\n")
	c.Input = promptInput(func(p []byte) (int, error) {
		if err := os.WriteFile(path, []byte(edited), 0600); err != nil {
			return 0, err
		}
		return answer.Read(p)
	})
	err := (&secretCommand{}).write(t.Context(), c, path, "new")
	if err == nil || !strings.Contains(err.Error(), "environment file changed") {
		t.Fatal("missing concurrent edit warning", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != edited {
		t.Fatal("lost edits made during confirmation", err)
	}
}

func TestMaintenanceCommandHelpAndBadFlags(t *testing.T) {
	t.Parallel()
	for _, cmd := range []interface {
		Name() string
		Description() string
	}{&secretCommand{}, &keyCommand{}, &pruneCommand{}, &releaseCommand{}} {
		t.Run(cmd.Name(), func(t *testing.T) {
			if strings.TrimSpace(cmd.Description()) == "" {
				t.Fatal("command missing help")
			}
			c := console.New(nil, io.Discard, io.Discard)
			if err := RunCommand(t.Context(), nil, []string{cmd.Name(), "--unknown"}, c); err == nil || !strings.Contains(err.Error(), "unknown") {
				t.Fatal("unknown flag was not reported", err)
			}
		})
	}
	err := RunCommand(t.Context(), nil, []string{"lukk:keygen", "extra"}, console.New(nil, io.Discard, io.Discard))
	if err == nil || !strings.Contains(err.Error(), "unexpected key arguments") {
		t.Fatal("accepted a positional key argument", err)
	}
}

func TestGenerateKeys(t *testing.T) {
	t.Parallel()
	pair, err := GenerateKeys("es256", "next")
	if err != nil || !strings.HasPrefix(pair, "LUKK_ALGORITHM=ES256\nLUKK_ACTIVE_KID=next\n-----BEGIN PRIVATE KEY-----") {
		t.Fatal("expected environment settings before private key", err)
	}
	private, err := jwt.ParseECPrivateKeyFromPEM([]byte(pair))
	if err != nil {
		t.Fatal(err)
	}
	_, remaining := pem.Decode([]byte(pair))
	public, err := jwt.ParseECPublicKeyFromPEM(remaining)
	if err != nil || !private.PublicKey.Equal(public) {
		t.Fatal("missing or mismatched public key", err)
	}
}

func TestGenerateKeysRejectsInvalidInput(t *testing.T) {
	t.Parallel()
	if pair, err := GenerateKeys("ES256", "bad\nname"); err == nil || pair != "" {
		t.Fatal("invalid kid accepted")
	}
	key, err := generateSigningKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	if pair, err := encodeKeyPair("not a private key", key.Public()); err == nil || pair != "" {
		t.Fatal("invalid private key accepted")
	}
	if pair, err := encodeKeyPair(key, "not a public key"); err == nil || pair != "" {
		t.Fatal("partial key pair returned")
	}
}

func TestSecretFileErrors(t *testing.T) {
	t.Parallel()
	t.Run("directory", func(t *testing.T) {
		path := t.TempDir()
		err := (&secretCommand{}).write(t.Context(), console.New(nil, io.Discard, io.Discard), path, "new")
		if err == nil {
			t.Fatal("accepted a directory as the environment file")
		}
	})
	for _, test := range []struct {
		name         string
		duringPrompt func(path string) error
		wantErr      error
	}{
		{"input failed", func(string) error { return io.ErrUnexpectedEOF }, io.ErrUnexpectedEOF},
		{"directory moved", func(path string) error { return os.Rename(filepath.Dir(path), filepath.Dir(path)+"-moved") }, os.ErrNotExist},
		{"file moved", func(path string) error { return os.Rename(path, path+".old") }, os.ErrNotExist},
	} {
		t.Run(test.name, func(t *testing.T) {
			app := filepath.Join(t.TempDir(), "app")
			if err := os.Mkdir(app, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(app, ".env")
			if err := os.WriteFile(path, []byte("LUKK_SECRET=original\n"), 0600); err != nil {
				t.Fatal(err)
			}
			c := console.New(nil, io.Discard, io.Discard)
			c.Input = promptInput(func(p []byte) (int, error) {
				if err := test.duringPrompt(path); err != nil {
					return 0, err
				}
				return copy(p, "yes\n"), nil
			})
			err := (&secretCommand{}).write(t.Context(), c, path, "new")
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("got %v, want %v", err, test.wantErr)
			}
			if temps, err := filepath.Glob(filepath.Join(app, ".lukk-env-*")); err != nil || len(temps) > 0 {
				t.Fatal("temporary file left behind", temps, err)
			}
		})
	}
}

func TestSecretWriteFailurePreservesOriginal(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	original := []byte("LUKK_SECRET=original\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	temp, err := os.CreateTemp(dir, ".lukk-env-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := temp.Close(); err != nil {
		t.Fatal(err)
	}
	if err := commitSecret(temp, path, original, "new"); !errors.Is(err, os.ErrClosed) {
		t.Fatal("missing write failure", err)
	}
	if _, err := os.Stat(temp.Name()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("staged file not removed", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, original) {
		t.Fatal("lost original after failed write", err)
	}
}

func TestSecretShowAndGuardIsolation(t *testing.T) {
	t.Chdir(t.TempDir())
	original := "LUKK_AXB_SECRET=keep-me\n"
	if err := os.WriteFile(".env", []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	c := console.New(nil, &out, io.Discard)
	if err := RunCommand(t.Context(), nil, []string{"lukk:secret", "--show"}, c); err != nil || !regexp.MustCompile("^[0-9a-f]{64}\\n$").Match(out.Bytes()) {
		t.Fatal("show must emit just the secret", err)
	}
	for _, guard := range []string{"a.b", "a b", "a+"} {
		t.Run(guard, func(t *testing.T) {
			err := RunCommand(t.Context(), nil, []string{"lukk:secret", "--force", "--guard=" + guard}, c)
			if err == nil || !strings.Contains(err.Error(), "guard name") {
				t.Fatal("accepted invalid guard", err)
			}
		})
	}
	if content, err := os.ReadFile(".env"); err != nil || string(content) != original {
		t.Fatal("changed environment unexpectedly", err)
	}
}

func TestReleaseMissingArguments(t *testing.T) {
	for _, args := range [][]string{{"lukk:release"}, {"lukk:release", "user"}} {
		err := RunCommand(t.Context(), nil, args, console.New(nil, io.Discard, io.Discard))
		if err == nil || err.Error() != "expected a subject and configured guard" {
			t.Fatal(args, err)
		}
	}
}

//go:build integration && conformance

package lukk

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os/exec"
	"testing"
)

// Use Laravel's real URL generator in both directions. Never log the
// signing key, the signed query or the response from the PHP process.
func TestPHPVerificationLink(t *testing.T) {
	var link string
	f := setup(t, func(c *Config) {
		c.AuthURL, c.URLKey, c.EmailVerification = c.Issuer+"/auth", secret(), true
		c.Notify = func(_ context.Context, _, _, value string) error { link = value; return nil }
	})
	f.register(t)
	u, err := url.Parse(link)
	if err != nil || u.Query().Get("expires") == "" {
		t.Fatal("missing verification link")
	}
	input, err := json.Marshal(object{"key": f.cfg.URLKey, "url": link, "expires": u.Query().Get("expires")})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "php", "-d", "display_errors=stderr", "testdata/php-verification.php")
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal("PHP verification failed", err)
	}
	var response struct {
		URL      string
		Verified bool
	}
	if err = json.Unmarshal(out, &response); err != nil || !response.Verified {
		t.Fatal("PHP did not validate the Go signature")
	}
	phpLink, err := url.Parse(response.URL)
	if err != nil || f.VerifyEmail(t.Context(), "client", phpLink) != nil {
		t.Fatal("Go rejected a PHP verification link")
	}
	if response.URL != link {
		t.Fatal("different signing inputs for the same address")
	}
}

//go:build integration

package lukk

import (
	"context"
	"net/url"
	"strings"
	"testing"
)

func TestVerificationActions(t *testing.T) {
	var links []string
	ctx := t.Context()
	f := setup(t, func(c *Config) {
		c.Users = SubjectUsers{Generate: func() string { return "public-id" }}
		c.EmailVerification = true
		c.AuthURL, c.URLKey = c.Issuer+"/auth", secret()
		c.Notify = func(_ context.Context, _, _, link string) error { links = append(links, link); return nil }
	})
	a, _ := f.register(t)
	requireRefusal(t, f.SendEmailVerification(ctx, "client", "invalid"), 401, "")
	if err := f.SendEmailVerification(ctx, "client", a); err != nil || len(links) != 2 {
		t.Fatal("resend", err)
	}
	link, err := url.Parse(links[1])
	if err != nil {
		t.Fatal(err)
	}
	tampered := *link
	tampered.Path = strings.Replace(link.Path, "public-id", "1", 1)
	requireRefusal(t, f.VerifyEmail(ctx, "client", &tampered), 403, "")
	requireRefusal(t, f.VerifyEmail(ctx, "client", nil), 403, "")
	for range 2 {
		if err = f.VerifyEmail(ctx, "client", link); err != nil {
			t.Fatal(err)
		}
	}
	if err = f.SendEmailVerification(ctx, "client", a); err != nil || len(links) != 2 {
		t.Fatal("resent after verification", err)
	}
	p, err := f.ClaimSession(ctx, a)
	if err != nil || p == nil || !p.HasVerifiedEmail() {
		t.Fatal("unverified subject", err)
	}
}

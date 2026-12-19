//go:build integration

package main

import (
	"io"
	"mime/quotedprintable"
	"net"
	"net/http/httptest"
	"net/mail"
	"net/textproto"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

// This loopback sink accepts a single delivery, without forwarding it.
func mailSink(t *testing.T) <-chan string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	// A notifier that returns success without dialing must fail the delivery check.
	if err := l.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(l.Addr().String())
	t.Setenv("MAIL_HOST", host)
	t.Setenv("MAIL_PORT", port)
	received := make(chan string, 1)
	go func() {
		defer close(received)
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		c := textproto.NewConn(conn)
		c.PrintfLine("220 localhost")
		for {
			line, err := c.ReadLine()
			if err != nil {
				return
			}
			command, _, _ := strings.Cut(line, " ")
			switch command {
			case "EHLO", "HELO", "MAIL", "RCPT":
				c.PrintfLine("250 OK")
			case "DATA":
				c.PrintfLine("354 send message")
				body, err := c.ReadDotBytes()
				if err != nil {
					return
				}
				received <- string(body)
				c.PrintfLine("250 accepted")
			case "QUIT":
				c.PrintfLine("221 bye")
				return
			default:
				c.PrintfLine("502 unsupported")
			}
		}
	}()
	return received
}

func TestStandaloneNotifications(t *testing.T) {
	t.Setenv("LUKK_ALGORITHM", "HS256")
	t.Setenv("LUKK_FEAT_EMAIL_VERIFICATION", "true")
	t.Setenv("LUKK_VERIFY_EXPIRE", "15")
	t.Setenv("LUKK_FEAT_PASSWORD_RESET", "true")
	t.Setenv("LUKK_RESET_REVOKE_SESSIONS", "false")
	t.Setenv("LUKK_RESET_REVOKE_PASSKEYS", "true")
	t.Setenv("LUKK_RESET_URL", "https://app.example/reset")
	t.Setenv("LUKK_URL_KEY", strings.Repeat("x", 32))
	t.Setenv("MAIL_FROM_ADDRESS", "test@example.com")
	t.Setenv("MAIL_USERNAME", "")
	t.Setenv("MAIL_PASSWORD", "")
	t.Setenv("MAIL_HOST", "127.0.0.1")
	t.Setenv("MAIL_PORT", "2525")
	for name, value := range map[string]string{"MAIL_HOST": "", "MAIL_PORT": "-1", "MAIL_FROM_ADDRESS": "bad\r\n", "MAIL_PASSWORD": "unpaired", "LUKK_VERIFY_EXPIRE": "-1"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			if _, err := configuration(); err == nil {
				t.Fatal("invalid setting accepted")
			}
		})
	}
	for kind, subject := range map[string]string{"verify": "Verify your email", "reset": "Reset your password"} {
		received := mailSink(t)
		c, err := configuration()
		if err != nil || c.Notify == nil || !c.PasswordReset || !c.EmailVerification || !c.RevokePasskeysOnReset || !c.PreserveSessionsOnReset || c.VerificationTTL != 900 {
			t.Fatal("invalid notification settings", err)
		}
		link := "https://app.example/" + kind
		if err = c.Notify(t.Context(), "user@example.com", kind, link); err != nil {
			t.Fatal(err)
		}
		msg := <-received
		for _, value := range []string{"From: test@example.com", "To: user@example.com", subject, link} {
			if !strings.Contains(msg, value) {
				t.Errorf("missing %s", value)
			}
		}
	}
	received := mailSink(t)
	t.Setenv("MAIL_USERNAME", "user")
	t.Setenv("MAIL_PASSWORD", "test")
	c, err := configuration()
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Notify(t.Context(), "user@example.com", "reset", "https://test.example"); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatal("plaintext authentication was not refused")
	}
	if msg := <-received; msg != "" {
		t.Fatal("message delivered without TLS")
	}
}

func TestVerificationLinkFromStandaloneMail(t *testing.T) {
	received := mailSink(t)
	for name, value := range map[string]string{
		"LUKK_FEAT_EMAIL_VERIFICATION": "true", "LUKK_FEAT_REGISTRATION": "true", "LUKK_VERIFY_BLOCK_LOGIN": "true",
		"LUKK_URL_KEY": strings.Repeat("a", 32), "LUKK_SECRET": strings.Repeat("b", 32), "LUKK_ALGORITHM": "HS256", "LUKK_ISSUER": "https://example.test", "LUKK_AUTH_URL": "https://example.test/auth",
		"MAIL_USERNAME": "", "MAIL_PASSWORD": "", "MAIL_FROM_ADDRESS": "test@example.com",
	} {
		t.Setenv(name, value)
	}
	cfg, err := configuration()
	if err != nil {
		t.Fatal(err)
	}
	cfg.PasswordCost = 4
	pool, err := lukk.Connect("sqlite::memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err = lukk.MigrateDatabase(t.Context(), pool); err != nil {
		t.Fatal(err)
	}
	server, err := lukk.NewWithDatabase(pool, cfg)
	if err != nil {
		t.Fatal(err)
	}
	router := routing.New()
	server.Routes(router.Prefix("/auth"))
	handler, err := router.Handler()
	if err != nil {
		t.Fatal(err)
	}
	app := &web.Kernel{Handler: handler}
	call := func(method, path string, status int) {
		t.Helper()
		var body io.Reader
		if method == "POST" {
			body = strings.NewReader(`{"name":"User","email":"user@example.com","password":"a longer test password","password_confirmation":"a longer test password"}`)
		}
		request := httptest.NewRequest(method, path, body)
		request.Header.Set("Accept", "application/json")
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		app.ServeHTTP(response, request)
		if response.Code != status {
			t.Fatalf("expected %d, received %d", status, response.Code)
		}
	}
	call("POST", "/auth/register", 201)
	var raw string
	select {
	case raw = <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("no verification mail")
	}
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal("invalid message")
	}
	data, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
	if err != nil {
		t.Fatal("invalid body")
	}
	lines := strings.Fields(string(data))
	if len(lines) == 0 {
		t.Fatal("empty mail")
	}
	link, err := url.Parse(lines[len(lines)-1])
	if err != nil || link.Host != "example.test" || link.Query().Get("signature") == "" {
		t.Fatal("invalid verification destination")
	}
	call("GET", link.RequestURI(), 204)
	call("POST", "/auth/login", 200)
}

func TestMinimumVerificationExpiry(t *testing.T) {
	t.Setenv("LUKK_VERIFY_EXPIRE", "1")
	t.Setenv("MAIL_HOST", "127.0.0.1")
	t.Setenv("MAIL_PORT", "2525")
	t.Setenv("MAIL_USERNAME", "")
	t.Setenv("MAIL_PASSWORD", "")
	t.Setenv("MAIL_FROM_ADDRESS", "test@example.com")
	c := lukk.Config{EmailVerification: true}
	if err := configureNotifications(&c); err != nil || c.VerificationTTL != 60 {
		t.Fatal(c.VerificationTTL, err)
	}
	if validMailbox("User <test@example.com>") {
		t.Fatal("accepted a display name in the envelope address")
	}
}

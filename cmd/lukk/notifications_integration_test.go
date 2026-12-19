//go:build integration

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"

	"time"
)

// A pipe makes partial SMTP writes deterministic. Report a loopback peer
// just as a local, unauthenticated development sink would.
type localSMTPConn struct{ net.Conn }

func (localSMTPConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

func TestSMTPRefusals(t *testing.T) {
	t.Parallel()
	const recipient = "test@example.test"
	cert := httptest.NewTLSServer(http.NotFoundHandler())
	defer cert.Close()
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate())
	secure := &tls.Config{ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12, RootCAs: roots}
	for _, stage := range []string{"deadline", "cancel", "greeting", "STARTTLS", "AUTH", "MAIL", "RCPT", "DATA", "write", "accept"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			sender := smtpSender{from: "sender@example.test", host: "127.0.0.1"}
			if stage == "AUTH" {
				sender.username, sender.password = "fixture", "dummy"
			}
			if stage == "deadline" {
				client.Close()
				if err := sender.deliver(ctx, client, recipient, nil, secure); !errors.Is(err, io.ErrClosedPipe) {
					t.Fatal("closed connection", err)
				}
				return
			}
			stop := make(chan struct{})
			go func() {
				defer close(stop)
				defer server.Close()
				server.SetDeadline(time.Now().Add(5 * time.Second))
				if stage == "cancel" {
					cancel()
					if _, err := server.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
						t.Error("cancellation did not close the client", err)
					}
					return
				}
				c := textproto.NewConn(server)
				reply := func(line string) {
					if err := c.PrintfLine("%s", line); err != nil {
						t.Error("server reply failed", err)
					}
				}
				command := func(expected string) bool {
					line, err := c.ReadLine()
					verb, _, _ := strings.Cut(line, " ")
					if err != nil || verb != expected {
						t.Errorf("expected %s, got %q (%v)", expected, verb, err)
						return false
					}
					return true
				}
				if stage == "greeting" {
					reply("554 rejected")
					return
				}
				reply("220 local")
				if !command("EHLO") {
					return
				}
				if stage == "STARTTLS" || stage == "AUTH" {
					reply("250-local")
					reply("250 STARTTLS")
					if !command("STARTTLS") {
						return
					}
					if stage == "STARTTLS" {
						reply("454 rejected")
						return
					}
					reply("220 begin TLS")
					c = textproto.NewConn(tls.Server(server, &tls.Config{Certificates: cert.TLS.Certificates, MinVersion: tls.VersionTLS12}))
					if !command("EHLO") {
						return
					}
					reply("250-local")
					reply("250 AUTH PLAIN")
					if !command("AUTH") {
						return
					}
					reply("535 rejected")
					if !command("*") {
						return
					}
					reply("501 cancelled")
					if command("QUIT") {
						reply("221 bye")
					}
					return
				}
				reply("250 local")
				for _, verb := range []string{"MAIL", "RCPT", "DATA"} {
					if !command(verb) {
						return
					}
					if stage == verb {
						reply("550 rejected")
						return
					}
					if verb != "DATA" {
						reply("250 ok")
					}
				}
				reply("354 continue")
				if stage == "write" {
					return
				}
				if _, err := c.ReadDotBytes(); err != nil {
					t.Error("reading message", err)
					return
				}
				reply("554 rejected")
			}()
			err := sender.deliver(ctx, localSMTPConn{client}, recipient, []byte(strings.Repeat("x", 8192)), secure)
			client.Close()
			<-stop
			if err == nil || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Fatal("expected a prompt SMTP failure", err)
			}
			if stage != "write" && stage != "cancel" && !strings.Contains(err.Error(), "rejected") {
				t.Fatal("lost SMTP refusal", err)
			}
		})
	}
}

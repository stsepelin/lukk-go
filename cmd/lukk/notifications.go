package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/stsepelin/lukk-go"
	laravelmail "go.laravel.com/mail"
	"go.laravel.com/str"
)

type smtpSender struct {
	host, address, from, username, password string
}

func configureNotifications(c *lukk.Config) error {
	if !c.EmailVerification && !c.PasswordReset {
		return nil
	}
	if c.EmailVerification {
		c.AuthURL = env("LUKK_AUTH_URL", strings.TrimRight(c.Issuer, "/")+"/"+strings.Trim(c.Path, "/"))
		c.URLKey = os.Getenv("LUKK_URL_KEY")
		c.VerifiedURL = os.Getenv("LUKK_VERIFY_URL")
		minutes, err := strconv.ParseInt(env("LUKK_VERIFY_EXPIRE", "60"), 10, 32)
		if err != nil || minutes < 1 {
			return errors.New("invalid LUKK_VERIFY_EXPIRE")
		}
		c.VerificationTTL = minutes * 60
	}
	c.ResetURL = os.Getenv("LUKK_RESET_URL")
	sender := smtpSender{host: os.Getenv("MAIL_HOST"), from: os.Getenv("MAIL_FROM_ADDRESS"), username: os.Getenv("MAIL_USERNAME"), password: os.Getenv("MAIL_PASSWORD")}
	port, err := strconv.ParseUint(env("MAIL_PORT", "587"), 10, 16)
	if sender.host == "" || err != nil || port == 0 {
		return errors.New("configure MAIL_HOST and a valid MAIL_PORT for notifications")
	}
	sender.address = net.JoinHostPort(sender.host, strconv.FormatUint(port, 10))
	if !validMailbox(sender.from) {
		return errors.New("invalid MAIL_FROM_ADDRESS")
	}
	if (sender.username == "") != (sender.password == "") {
		return errors.New("set both MAIL_USERNAME and MAIL_PASSWORD or neither")
	}
	c.Notify = sender.notify
	return nil
}

func validMailbox(address string) bool {
	parsed, err := mail.ParseAddress(address)
	return err == nil && parsed.Address == address && !strings.ContainsAny(address, "\r\n")
}

func (s smtpSender) notify(ctx context.Context, email, kind, link string) error {
	if !validMailbox(email) {
		return errors.New("invalid notification recipient")
	}
	subject := "Verify your email"
	switch kind {
	case "verify":
	case "reset":
		subject = "Reset your password"
	default:
		return errors.New("unknown notification type")
	}
	message := laravelmail.Email{ID: str.UUID(), From: laravelmail.Addr(s.from), To: []laravelmail.Address{laravelmail.Addr(email)}, Subject: subject, Text: subject + "\n\n" + link}
	return s.send(ctx, email, &message)
}

func (s smtpSender) send(ctx context.Context, email string, message *laravelmail.Email) error {
	data, err := message.MIME(ctx)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.address)
	if err != nil {
		return err
	}
	defer conn.Close()
	return s.deliver(ctx, conn, email, data, &tls.Config{ServerName: s.host, MinVersion: tls.VersionTLS12})
}

// Permit plaintext only for an unauthenticated loopback development sink.
// Check the connected peer, not the configured host name.
func (s smtpSender) deliver(ctx context.Context, conn net.Conn, email string, data []byte, secure *tls.Config) error {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	client, err := smtp.NewClient(conn, s.host)
	if err != nil {
		return err
	}
	defer client.Close()
	if ok, _ := client.Extension("STARTTLS"); ok {
		if err = client.StartTLS(secure); err != nil {
			return err
		}
	} else if peer, ok := conn.RemoteAddr().(*net.TCPAddr); s.username != "" || !ok || !peer.IP.IsLoopback() {
		return errors.New("SMTP server must support STARTTLS")
	}
	if s.username != "" {
		if err = client.Auth(smtp.PlainAuth("", s.username, s.password, s.host)); err != nil {
			return err
		}
	}
	if err = client.Mail(s.from); err != nil {
		return err
	}
	if err = client.Rcpt(email); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err = w.Write(data); err != nil {
		return err
	}
	if err = w.Close(); err != nil {
		return err
	}
	return client.Quit()
}

package main

import (
	laravelmail "go.laravel.com/mail"
	"strings"
	"testing"
	"testing/fstest"
)

func TestNotificationErrors(t *testing.T) {
	t.Parallel()
	sender := smtpSender{address: "invalid", from: "test@example.test"}
	for _, tc := range []struct{ name, email, kind, reason string }{
		{"bad recipient", "a@example.test\r\nBcc: other@example.test", "verify", "recipient"},
		{"bad type", "a@example.test", "unknown", "type"},
		{"bad server", "a@example.test", "reset", "missing port"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := sender.notify(t.Context(), tc.email, tc.kind, "https://app.example"); err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatal("unexpected refusal", err)
			}
		})
	}
	missing := laravelmail.AttachFS(fstest.MapFS{}, "absent")
	msg := laravelmail.Email{Attachments: []laravelmail.Attachment{missing}}
	if err := sender.send(t.Context(), "a@example.test", &msg); err == nil || !strings.Contains(err.Error(), "absent") {
		t.Fatal("message rendering should fail before dialing", err)
	}
}

package models

import (
	"slices"
	"testing"
)

func TestPasskeyTransportsStorage(t *testing.T) {
	t.Parallel()
	var transports PasskeyTransports
	if value, err := transports.Value(); err != nil || value != nil {
		t.Fatal("unknown transports should be SQL NULL", err)
	}
	for _, tc := range []struct {
		name  string
		input any
		value string
		want  PasskeyTransports
	}{
		{"text", "[]", "[]", PasskeyTransports{}},
		{"bytes", []byte(`["usb","nfc"]`), `["usb","nfc"]`, PasskeyTransports{"usb", "nfc"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got PasskeyTransports
			if err := got.Scan(tc.input); err != nil || !slices.Equal(got, tc.want) {
				t.Fatal(got, err)
			}
			if value, err := got.Value(); err != nil || value != tc.value {
				t.Fatal(value, err)
			}
			if err := got.Scan(nil); err != nil || got != nil {
				t.Fatal("SQL NULL must reset the field", err)
			}
		})
	}
	if transports.Scan(42) == nil || transports.Scan("[invalid") == nil {
		t.Fatal("accepted unusable transport metadata")
	}
}

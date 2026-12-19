package lukk

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// phpJSONPrefix applies PHP's default slash and Unicode escaping. Keep
// at least one excess byte so callers can distinguish an exact fit.
func phpJSONPrefix[T string | []string](value T, limit int) string {
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(value) // A string or a string slice always encodes to a bytes.Buffer.
	var out strings.Builder
	for _, r := range strings.TrimSuffix(raw.String(), "\n") {
		switch {
		case r == '/':
			out.WriteString("\\/")
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&out, "\\u%04x\\u%04x", hi, lo)
		case r >= utf8.RuneSelf:
			fmt.Fprintf(&out, "\\u%04x", r)
		default:
			out.WriteRune(r)
		}
		if out.Len() > limit {
			break
		}
	}
	return out.String()
}

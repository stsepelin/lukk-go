// Package settings parses untyped Laravel configuration values.
package settings

import (
	"strconv"
	"strings"
)

// Integer reads a numeric PHP setting, truncating fractional seconds.
// Missing and non-numeric inputs use the documented fallback.
func Integer(raw string, fallback int64) int64 {
	raw = strings.TrimSpace(raw)
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return n
	}
	n, err := strconv.ParseFloat(raw, 64)
	if err != nil || strings.Trim(raw, "0123456789+-.eE") != "" {
		return fallback
	}
	return int64(n)
}

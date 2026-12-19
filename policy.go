// Package lukk implements the Lukk first-party authentication protocol for Laravel Go.
package lukk

import (
	"bytes"
	"database/sql"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Only a live, consumed token outside the grace window is evidence of reuse.
// A sibling issued inside the window never moves the original rotation time.
func rotationFailure(now, expires int64, rotated *int64, revoked bool, grace int64) string {
	switch {
	case revoked:
		return "revoked"
	case expires < now:
		return "expired"
	case rotated != nil && now-*rotated > grace:
		return "reuse"
	default:
		return ""
	}
}

// Can matches Lukk's case-sensitive scope tokens, including namespace grants.
func Can(grants []string, required string) bool {
	if required == "" {
		return false
	}
	for _, g := range grants {
		if g == "*" || g == required || strings.HasSuffix(g, ".*") && strings.HasPrefix(required, strings.TrimSuffix(g, "*")) {
			return true
		}
	}
	return false
}

// Include only the offending name in errors. Bound the encoded length
// and escape line breaks before the message can reach an application log.
func describeAbility(name string) string {
	if !utf8.ValidString(name) {
		return ""
	}
	const limit = 120
	encoded := phpJSONPrefix(name[:min(len(name), limit)], limit)
	if len(encoded) > limit {
		return fmt.Sprintf(`%s…" (truncated)`, encoded[:limit])
	}
	return encoded
}

func scope(grants []string) (string, error) {
	var result []string
	for _, g := range grants {
		if g == "" {
			continue
		}
		if strings.ContainsAny(g, `"\`) || strings.IndexFunc(g, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
			return "", fmt.Errorf("lukk ability %s is not a valid scope token (RFC 6749 §3.3): it may not contain a space, a double quote, a backslash, a control character or a non-ASCII byte. The scope claim is space-delimited, so a space would split one ability into several.", describeAbility(g))
		}
		if strings.ContainsRune(g, ',') {
			return "", fmt.Errorf("lukk ability %s may not contain a comma: the ability middleware uses it to separate a list (`lukk.ability:a,b`), so such a name could never be required by a route and would widen any gate that tried.", describeAbility(g))
		}
		if len(g) > 128 {
			return "", fmt.Errorf("lukk ability %s is %d bytes, over the 128-byte limit.", describeAbility(g), len(g))
		}
		if !slices.Contains(result, g) {
			result = append(result, g)
		}
	}
	s := strings.Join(result, " ")
	if len(s) > 2048 {
		return "", fmt.Errorf("lukk granted %d abilities totalling %d bytes, over the 2048-byte scope limit. The claim rides in an Authorization header, so an oversized grant makes every request fail at the proxy. Abilities are meant to be coarse — collapse a family with a wildcard (`orders.*`) rather than enumerating it.", len(result), len(s))
	}
	return s, nil
}

// A derived grant can change at every mint. A pinned-empty grant still
// requires the pin bit and must never become an unrestricted derived grant.
func matchesGrant(pinned *string, tokenPinned bool, tokenScope string) bool {
	if pinned == nil {
		return !tokenPinned
	}
	return tokenPinned && *pinned == tokenScope
}

func claimExpired(created, now, window int64, claimed, pinned bool) bool {
	return !claimed && !pinned && window > 0 && now-created > window
}

// PHP stores whole seconds and releases only once the deadline is past.
func lockoutActive(at *int64, now time.Time, releaseAfter int64) bool {
	return at != nil && (releaseAfter == 0 || !now.After(time.Unix(*at+releaseAfter, 0)))
}

// Both identity and hash must match after acquiring the row lock. A
// successful application authenticator identifies the user directly.
func loginMatches(id, authenticatedID, checkedID int64, checked, current []byte) bool {
	if authenticatedID > 0 {
		return authenticatedID == id
	}
	return checkedID == id && len(checked) > 0 && bytes.Equal(checked, current)
}

func numericSubject(subject string) (int64, error) {
	id, err := strconv.ParseInt(subject, 10, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != subject {
		return 0, sql.ErrNoRows
	}
	return id, nil
}

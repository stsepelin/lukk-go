package lukk

import "strings"

// Built-in account and session grants. Erasure requires its own grant.
const (
	AbilityAccount       = "lukk.account"
	AbilitySessions      = "lukk.sessions"
	AbilityAccountDelete = "lukk.account.delete"
)

// Abilities is the grant on a single authenticated token. Treat it as read-only.
type Abilities []string

// AbilitiesFromScope reads a verified scope claim. Only a literal space
// separates grants. A tab or newline must never create a second permission.
func AbilitiesFromScope(value string) Abilities {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ' ' })
}

// Scope validates a grant for issuance and returns its canonical wire value.
func (a Abilities) Scope() (string, error) { return scope(a) }

func (a Abilities) Can(ability string) bool { return Can(a, ability) }

// CanAny and CanAll both refuse an empty requirement.
func (a Abilities) CanAny(required ...string) bool {
	for _, name := range required {
		if a.Can(name) {
			return true
		}
	}
	return false
}

func (a Abilities) CanAll(required ...string) bool {
	for _, name := range required {
		if !a.Can(name) {
			return false
		}
	}
	return len(required) > 0
}

func (p Principal) grantClaims() *AccessClaims {
	if p.verifiedClaims != nil {
		return p.verifiedClaims
	}
	return p.assumedClaims
}

// A handler may edit the public profile and grant. Only the authenticated
// identity can use the original bearer scope.
func (p Principal) matchesIdentity() bool {
	return p.server != nil && p.Guard == p.server.GuardName() && p.ID == p.verifiedID && p.AuthIdentifier() == p.grantClaims().Subject
}

func (p Principal) grant() Abilities {
	if p.grantClaims() == nil {
		return p.Abilities
	}
	if !p.matchesIdentity() {
		return nil
	}
	return AbilitiesFromScope(p.grantClaims().Scope)
}

func (p Principal) Can(ability string) bool        { return p.grant().Can(ability) }
func (p Principal) CanAny(required ...string) bool { return p.grant().CanAny(required...) }
func (p Principal) CanAll(required ...string) bool { return p.grant().CanAll(required...) }

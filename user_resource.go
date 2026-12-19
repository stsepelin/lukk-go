package lukk

// UserResource contains the base user fields read by lukk-js. Embed it in
// a host response to add profile fields without exposing the full principal.
// Nil abilities are omitted. An empty slice means the token grants nothing.
type UserResource struct {
	ID            any       `json:"id"`
	EmailVerified *bool     `json:"email_verified"`
	Abilities     Abilities `json:"abilities,omitzero"`
	TokenPinned   *bool     `json:"token_pinned,omitempty"`
}

// Resource projects only this account's request grant. Preserve the
// distinction between a missing claim and an explicitly empty grant.
func (p Principal) Resource() UserResource {
	result := UserResource{ID: p.publicID()}
	if p.server == nil || p.server.verifiesEmail() {
		result.EmailVerified = new(p.Verified)
	}
	c := p.grantClaims()
	if c == nil || !p.matchesIdentity() {
		return result
	}
	if p.server.UsesAbilities() || c.hasPin || c.Pinned || c.hasScope || c.Scope != "" {
		result.Abilities = AbilitiesFromScope(c.Scope)
		result.TokenPinned = new(c.hasPin || c.Pinned)
	}
	return result
}

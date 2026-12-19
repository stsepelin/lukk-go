package lukk

import (
	"slices"
	"testing"
)

func TestAbilities(t *testing.T) {
	t.Parallel()
	p := Principal{Abilities: AbilitiesFromScope(" orders.*  0 read  read ")}
	if !p.CanAny("write", "orders.ship") || !p.CanAll("read", "orders.ship", "0") || p.CanAll("read", "write") || p.Can("orders") {
		t.Fatal("ability matching differs between the token and the route")
	}
	if p.CanAny() || p.CanAll() || p.Can("") || p.CanAny("unknown") {
		t.Fatal("empty or absent requirements were accepted")
	}
	if got, err := p.Abilities.Scope(); err != nil || got != "orders.* 0 read" {
		t.Fatal(got, err)
	}
	for _, input := range []string{"read\tadmin", "read\nadmin", "read\u00a0admin"} {
		granted := AbilitiesFromScope(input)
		if !slices.Equal(granted, []string{input}) || granted.Can("admin") {
			t.Fatal("a non-space character split a scope token")
		}
		if _, err := granted.Scope(); err == nil {
			t.Fatal("invalid grant accepted for issuance")
		}
	}
}

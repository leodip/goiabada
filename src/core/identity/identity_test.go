package identity

import "testing"

func TestIdentifierPolicy(t *testing.T) {
	for _, c := range []struct {
		policy                        Policy
		emailOnly, usernameOnly, both bool
	}{
		{Resolve("", ""), true, false, true},
		{Resolve(Username, Required), false, false, true},
		{Resolve(Username, Optional), false, true, true},
		{Resolve(Username, None), false, true, false},
		{Resolve(Mixed, Optional), true, true, true},
	} {
		p := c.policy
		if !p.Valid() || p.Accepts("", "") || p.Accepts("a@example.org", "") != c.emailOnly ||
			p.Accepts("", "Ana") != c.usernameOnly || p.Accepts("a@example.org", "Ana") != c.both {
			t.Errorf("unexpected sign-in requirements for %+v", p)
		}
	}
	for _, p := range []Policy{{Email, Optional}, {Mixed, None}, {Mixed, Required}, {"unknown", Required}} {
		if p.Valid() {
			t.Errorf("accepted %+v", p)
		}
	}
}

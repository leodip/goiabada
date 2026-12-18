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

func TestPolicyLabel(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		policy               Policy
		email, username, sub string
		want                 string
	}{
		{"email mode prefers email", Resolve(Email, Required), "a@example.org", "Ana", "sub-1", "a@example.org"},
		{"email mode falls back to username", Resolve(Email, Required), "", "Ana", "sub-1", "Ana"},
		{"email mode falls back to subject", Resolve(Email, Required), "", "", "sub-1", "sub-1"},
		{"username mode prefers username", Resolve(Username, Optional), "a@example.org", "Ana", "sub-1", "Ana"},
		{"username mode falls back to email", Resolve(Username, Optional), "a@example.org", "", "sub-1", "a@example.org"},
		{"mixed mode prefers username", Resolve(Mixed, Optional), "a@example.org", "Ana", "sub-1", "Ana"},
		{"mixed mode falls back to email", Resolve(Mixed, Optional), "a@example.org", "", "sub-1", "a@example.org"},
		{"mixed mode falls back to subject", Resolve(Mixed, Optional), "", "", "sub-1", "sub-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.policy.Label(tc.email, tc.username, tc.sub); got != tc.want {
				t.Errorf("Label(%q, %q, %q) = %q, want %q", tc.email, tc.username, tc.sub, got, tc.want)
			}
		})
	}
}

// Package identity defines the sign-in identifier vocabulary shared by setup and both servers.
package identity

import (
	"regexp"
	"strings"
)

const (
	Email    = "email"
	Username = "username"
	Mixed    = "email_or_username"
	Required = "required"
	Optional = "optional"
	None     = "none"
)

var usernameShape = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{1,23}$`)

// ValidUsername checks the display spelling before case mapping. For this ASCII
// subset of RFC 8265 §3.3 the comparison key is simply the lowercase spelling.
func ValidUsername(name string) bool { return usernameShape.MatchString(name) }

// Policy carries the effective choices. The defaults also support older API responses.
type Policy struct {
	Mode       string
	Collection string
}

func Resolve(mode, collection string) Policy {
	if mode == "" {
		mode = Email
	}
	if collection == "" {
		collection = Optional
		if mode == Email {
			collection = Required
		}
	}
	return Policy{mode, collection}
}

func (p Policy) Valid() bool {
	switch p.Mode {
	case Email:
		return p.Collection == Required
	case Username:
		return p.Collection == Required || p.Collection == Optional || p.Collection == None
	case Mixed:
		return p.Collection == Optional
	}
	return false
}

func (p Policy) Accepts(email, username string) bool {
	if !p.Valid() || (p.Collection == Required && email == "") || (p.Collection == None && email != "") {
		return false
	}
	if p.Mode == Username {
		return username != ""
	}
	return email != "" || username != ""
}

func (p Policy) UsesUsername(input string) bool {
	return p.Mode == Username || (p.Mode == Mixed && !strings.Contains(input, "@"))
}

// Label is for display only. It can fall back to the permanent subject for a disabled account.
func (p Policy) Label(email, username, subject string) string {
	if p.Mode == Email {
		return first(email, username, subject)
	}
	return first(username, email, subject)
}

func first(a, b, c string) string {
	if a != "" {
		return a
	}
	if b != "" {
		return b
	}
	return c
}

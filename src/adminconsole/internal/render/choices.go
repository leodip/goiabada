package render

import (
	"strings"
	"unicode"

	"github.com/leodip/goiabada/core/api"
)

// choiceDescriptionMax is the longest description a choice in a list carries whole. A longer one is
// cut, since one long description would widen the whole list, and the field shows the chosen
// entry's description whole beneath it.
const choiceDescriptionMax = 50

// flattenLineBreaks replaces each run of CR/LF line breaks (together with any immediately
// surrounding spaces or tabs) with a single space so compact option labels stay on one logical
// line while underlying option descriptions remain unchanged (#1202 decision 8).
func flattenLineBreaks(s string) string {
	if !strings.ContainsAny(s, "\r\n") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		j := i
		for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
			j++
		}
		if j < len(s) && (s[j] == '\r' || s[j] == '\n') {
			for j < len(s) && (s[j] == '\r' || s[j] == '\n' || s[j] == ' ' || s[j] == '\t') {
				j++
			}
			b.WriteByte(' ')
			i = j
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// Shorten answers text with line breaks flattened to spaces and cut to at most limit characters,
// an ellipsis standing for what was cut. The script that builds a list of permissions shortens the
// same way, in permission-list.js.
func Shorten(text string, limit int) string {
	runes := []rune(flattenLineBreaks(strings.TrimSpace(text)))
	if len(runes) <= limit {
		return string(runes)
	}
	return strings.TrimRightFunc(string(runes[:limit-1]), unicode.IsSpace) + "…"
}

// Choice is an entry as a list to choose one from shows it: its identifier, with its description
// shortened beside it in the label, and whole for the field to show once it is chosen.
type Choice struct {
	ID          int64
	Identifier  string
	Label       string
	Description string
}

func choiceOf(id int64, identifier, description string) Choice {
	label := identifier
	description = strings.TrimSpace(description)
	if description != "" {
		label += " – " + Shorten(description, choiceDescriptionMax)
	}
	return Choice{ID: id, Identifier: identifier, Label: label, Description: description}
}

// ResourceChoices maps resources to the choices a list shows, in their order.
func ResourceChoices(resources []api.ResourceResponse) []Choice {
	choices := make([]Choice, 0, len(resources))
	for _, r := range resources {
		choices = append(choices, choiceOf(r.ID, r.ResourceIdentifier, r.Description))
	}
	return choices
}

// LookupResourceChoices maps names-only resource lookup entries to the choices a list shows, in
// their order (#1127 decision 14).
func LookupResourceChoices(resources []api.LookupResourceResponse) []Choice {
	choices := make([]Choice, 0, len(resources))
	for _, r := range resources {
		choices = append(choices, choiceOf(r.ID, r.ResourceIdentifier, r.Description))
	}
	return choices
}

// GroupChoices maps groups to the choices a list shows, in their order.
func GroupChoices(groups []api.GroupResponse) []Choice {
	choices := make([]Choice, 0, len(groups))
	for _, g := range groups {
		choices = append(choices, choiceOf(g.ID, g.GroupIdentifier, g.Description))
	}
	return choices
}

// LookupGroupChoices maps names-only group lookup entries to the choices a list shows, in their
// order (#1120 decisions 8 and 12).
func LookupGroupChoices(groups []api.LookupGroupResponse) []Choice {
	choices := make([]Choice, 0, len(groups))
	for _, g := range groups {
		choices = append(choices, choiceOf(g.ID, g.GroupIdentifier, g.Description))
	}
	return choices
}

// PermissionChoices maps one resource's permissions to the choices a list shows, in their order,
// each named by its permission identifier alone.
func PermissionChoices(permissions []api.ResourcePermissionResponse) []Choice {
	choices := make([]Choice, 0, len(permissions))
	for _, p := range permissions {
		choices = append(choices, choiceOf(p.ID, p.PermissionIdentifier, p.Description))
	}
	return choices
}

// RoleChoices maps roles to the choices a list shows, in their order.
func RoleChoices(roles []api.RoleResponse) []Choice {
	choices := make([]Choice, 0, len(roles))
	for _, r := range roles {
		choices = append(choices, choiceOf(r.ID, r.RoleIdentifier, r.Description))
	}
	return choices
}

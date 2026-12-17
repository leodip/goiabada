package render

import (
	"slices"
	"strings"

	"github.com/leodip/goiabada/core/abilities"
)

// AdminMenuMainPaths lists the main-section admin menu entries in menu order.
var AdminMenuMainPaths = []string{
	"/admin/clients",
	"/admin/resources",
	"/admin/groups",
	"/admin/roles",
	"/admin/users",
	"/admin/legal-documents",
	"/admin/settings/audit-log-viewer",
}

// AdminMenuSettingsPaths lists the Settings-section admin menu entries in menu order.
var AdminMenuSettingsPaths = []string{
	"/admin/settings/general",
	"/admin/settings/sign-in-methods",
	"/admin/settings/remember-browser",
	"/admin/settings/branding",
	"/admin/settings/sessions",
	"/admin/settings/tokens",
	"/admin/settings/keys",
	"/admin/settings/email",
	"/admin/settings/turnstile",
	"/admin/settings/audit-logs",
}

// AdminMenuPaths lists every admin menu entry in menu order, main section first and Settings
// second. GET /admin redirects to the first path here that the caller can open.
var AdminMenuPaths = append(slices.Clone(AdminMenuMainPaths), AdminMenuSettingsPaths...)

// AdminMenu reports which admin sidebar entries and sections open for the current session.
type AdminMenu struct {
	HasMain     bool
	HasSettings bool

	Clients        bool
	Resources      bool
	Groups         bool
	Roles          bool
	Users          bool
	LegalDocuments bool
	AuditLogViewer bool

	SettingsGeneral         bool
	SettingsSignInMethods   bool
	SettingsRememberBrowser bool
	SettingsBranding        bool
	SettingsSessions        bool
	SettingsTokens          bool
	SettingsKeys            bool
	SettingsEmail           bool
	SettingsTurnstile       bool
	SettingsAuditLogs       bool
}

// PageAccess maps admin GET page paths to the abilities declared on their routes, so the admin
// menu, the Administration link, and the /admin landing redirect all follow the route declarations.
type PageAccess struct {
	pageNeeds map[string][]abilities.Ability
}

// NewPageAccess builds a PageAccess from a path-to-abilities map. A nil map starts empty and can
// be populated during route registration with Register.
func NewPageAccess(pageNeeds map[string][]abilities.Ability) *PageAccess {
	p := &PageAccess{
		pageNeeds: make(map[string][]abilities.Ability, len(pageNeeds)),
	}
	for path, needs := range pageNeeds {
		p.Register(path, needs)
	}
	return p
}

// Register records the abilities required to open the admin GET route at path.
func (p *PageAccess) Register(path string, needs []abilities.Ability) {
	if p == nil {
		return
	}
	if p.pageNeeds == nil {
		p.pageNeeds = make(map[string][]abilities.Ability)
	}
	p.pageNeeds[path] = slices.Clone(needs)
}

// CanOpen reports whether held satisfies the declared abilities for path. An unregistered path or
// one with no declared abilities never opens.
func (p *PageAccess) CanOpen(path string, held abilities.Set) bool {
	if p == nil {
		return false
	}
	needs, ok := p.pageNeeds[path]
	if !ok || len(needs) == 0 {
		return false
	}
	return held.HasAll(needs...)
}

// CanOpenPath reports whether held satisfies the declared abilities for the admin GET route
// matching concrete path (including parameterized patterns such as /admin/users/{userId}/details).
// Exact literal routes take precedence over parameterized patterns.
func (p *PageAccess) CanOpenPath(path string, held abilities.Set) bool {
	if p == nil || !held.Has(abilities.ReferenceRead) {
		return false
	}
	if len(path) > 1 && strings.HasSuffix(path, "/") {
		path = strings.TrimSuffix(path, "/")
	}
	if needs, ok := p.pageNeeds[path]; ok {
		return len(needs) > 0 && held.HasAll(needs...)
	}
	if !strings.HasPrefix(path, "/") {
		return false
	}
	pathSegs := strings.Split(path[1:], "/")
	bestLiterals := -1
	var bestNeeds []abilities.Ability
	for pattern, needs := range p.pageNeeds {
		if !strings.Contains(pattern, "{") || !strings.HasPrefix(pattern, "/") {
			continue
		}
		patSegs := strings.Split(pattern[1:], "/")
		if len(patSegs) != len(pathSegs) {
			continue
		}
		matched := true
		literals := 0
		for i, seg := range patSegs {
			if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
				if pathSegs[i] == "" {
					matched = false
					break
				}
				continue
			}
			if seg != pathSegs[i] {
				matched = false
				break
			}
			literals++
		}
		if matched && literals > bestLiterals {
			bestLiterals = literals
			bestNeeds = needs
		}
	}
	return bestLiterals >= 0 && len(bestNeeds) > 0 && held.HasAll(bestNeeds...)
}

// LandingPath returns the first menu page in AdminMenuPaths that held can open.
func (p *PageAccess) LandingPath(held abilities.Set) (string, bool) {
	if p == nil {
		return "", false
	}
	for _, path := range AdminMenuPaths {
		if p.CanOpen(path, held) {
			return path, true
		}
	}
	return "", false
}

// CanOpenAdmin reports whether held can open at least one admin menu page.
func (p *PageAccess) CanOpenAdmin(held abilities.Set) bool {
	_, ok := p.LandingPath(held)
	return ok
}

// MenuFor returns the admin sidebar visibility for held.
func (p *PageAccess) MenuFor(held abilities.Set) AdminMenu {
	if p == nil {
		return AdminMenu{}
	}
	m := AdminMenu{
		Clients:                 p.CanOpen("/admin/clients", held),
		Resources:               p.CanOpen("/admin/resources", held),
		Groups:                  p.CanOpen("/admin/groups", held),
		Roles:                   p.CanOpen("/admin/roles", held),
		Users:                   p.CanOpen("/admin/users", held),
		LegalDocuments:          p.CanOpen("/admin/legal-documents", held),
		AuditLogViewer:          p.CanOpen("/admin/settings/audit-log-viewer", held),
		SettingsGeneral:         p.CanOpen("/admin/settings/general", held),
		SettingsSignInMethods:   p.CanOpen("/admin/settings/sign-in-methods", held),
		SettingsRememberBrowser: p.CanOpen("/admin/settings/remember-browser", held),
		SettingsBranding:        p.CanOpen("/admin/settings/branding", held),
		SettingsSessions:        p.CanOpen("/admin/settings/sessions", held),
		SettingsTokens:          p.CanOpen("/admin/settings/tokens", held),
		SettingsKeys:            p.CanOpen("/admin/settings/keys", held),
		SettingsEmail:           p.CanOpen("/admin/settings/email", held),
		SettingsTurnstile:       p.CanOpen("/admin/settings/turnstile", held),
		SettingsAuditLogs:       p.CanOpen("/admin/settings/audit-logs", held),
	}
	m.HasMain = m.Clients || m.Resources || m.Groups || m.Roles || m.Users || m.LegalDocuments || m.AuditLogViewer
	m.HasSettings = m.SettingsGeneral || m.SettingsSignInMethods || m.SettingsRememberBrowser || m.SettingsBranding || m.SettingsSessions || m.SettingsTokens ||
		m.SettingsKeys || m.SettingsEmail || m.SettingsTurnstile || m.SettingsAuditLogs
	return m
}

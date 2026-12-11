package render

import (
	"slices"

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

	SettingsGeneral   bool
	SettingsBranding  bool
	SettingsSessions  bool
	SettingsTokens    bool
	SettingsKeys      bool
	SettingsEmail     bool
	SettingsTurnstile bool
	SettingsAuditLogs bool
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
		Clients:           p.CanOpen("/admin/clients", held),
		Resources:         p.CanOpen("/admin/resources", held),
		Groups:            p.CanOpen("/admin/groups", held),
		Roles:             p.CanOpen("/admin/roles", held),
		Users:             p.CanOpen("/admin/users", held),
		LegalDocuments:    p.CanOpen("/admin/legal-documents", held),
		AuditLogViewer:    p.CanOpen("/admin/settings/audit-log-viewer", held),
		SettingsGeneral:   p.CanOpen("/admin/settings/general", held),
		SettingsBranding:  p.CanOpen("/admin/settings/branding", held),
		SettingsSessions:  p.CanOpen("/admin/settings/sessions", held),
		SettingsTokens:    p.CanOpen("/admin/settings/tokens", held),
		SettingsKeys:      p.CanOpen("/admin/settings/keys", held),
		SettingsEmail:     p.CanOpen("/admin/settings/email", held),
		SettingsTurnstile: p.CanOpen("/admin/settings/turnstile", held),
		SettingsAuditLogs: p.CanOpen("/admin/settings/audit-logs", held),
	}
	m.HasMain = m.Clients || m.Resources || m.Groups || m.Roles || m.Users || m.LegalDocuments || m.AuditLogViewer
	m.HasSettings = m.SettingsGeneral || m.SettingsBranding || m.SettingsSessions || m.SettingsTokens ||
		m.SettingsKeys || m.SettingsEmail || m.SettingsTurnstile || m.SettingsAuditLogs
	return m
}

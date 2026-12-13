package api

import "time"

// RememberedBrowserResponse is one active remembered browser returned by the Account and Admin
// list endpoints (#1170 decision 6). It carries only the six safe fields: an opaque management
// handle for forgetting one browser, approximate browser and OS labels, creation instant,
// nullable last-use instant, and effective expiry instant. No numeric primary key, generation
// counter, session link, raw user agent, secret, or digest is exposed.
type RememberedBrowserResponse struct {
	ManagementID string     `json:"managementId"`
	BrowserName  string     `json:"browserName"`
	BrowserOS    string     `json:"browserOS"`
	CreatedAt    time.Time  `json:"createdAt"`
	LastUsedAt   *time.Time `json:"lastUsedAt"`
	ExpiresAt    time.Time  `json:"expiresAt"`
}

// GetRememberedBrowsersResponse is the answer to GET /api/v1/account/remembered-browsers and
// GET /api/v1/admin/users/{id}/remembered-browsers (#1170 decisions 2 and 6).
// RememberedBrowsers is required and non-nullable: an empty list marshals as [] rather than null.
type GetRememberedBrowsersResponse struct {
	RememberedBrowsers []RememberedBrowserResponse `json:"rememberedBrowsers"`
}

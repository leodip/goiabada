package apimapping

import (
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/core/api"
)

// ToRememberedBrowserResponse maps one active remembered-browser projection to the wire DTO
// shared by the Account and Admin APIs (#1170 decision 6). Timestamps are normalized to UTC and
// LastUsedAt is copied so callers cannot alias the source pointer.
func ToRememberedBrowserResponse(entry rememberedbrowser.ActiveEntry) api.RememberedBrowserResponse {
	resp := api.RememberedBrowserResponse{
		ManagementID: entry.ManagementID,
		BrowserName:  entry.BrowserName,
		BrowserOS:    entry.BrowserOS,
		CreatedAt:    entry.CreatedAt.UTC(),
		ExpiresAt:    entry.ExpiresAt.UTC(),
	}
	if entry.LastUsedAt != nil {
		lastUsed := entry.LastUsedAt.UTC()
		resp.LastUsedAt = &lastUsed
	}
	return resp
}

// ToRememberedBrowserResponses maps active remembered-browser projections into a non-nil slice so
// an empty list always marshals as [] rather than null (#1170 decision 6).
func ToRememberedBrowserResponses(entries []rememberedbrowser.ActiveEntry) []api.RememberedBrowserResponse {
	responses := make([]api.RememberedBrowserResponse, len(entries))
	for i, entry := range entries {
		responses[i] = ToRememberedBrowserResponse(entry)
	}
	return responses
}

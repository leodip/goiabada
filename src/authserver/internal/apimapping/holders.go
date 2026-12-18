package apimapping

import (
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
)

func boolPtr(v bool) *bool {
	return &v
}

// ToHolderResponse converts one persistence holder to its wire representation, carrying only
// the identity and status fields applicable to its kind (#1121).
func ToHolderResponse(h record.Holder) api.HolderResponse {
	resp := api.HolderResponse{
		Kind:   string(h.Kind),
		ID:     h.ID,
		Routes: ToPermissionRouteResponses(h.Routes),
	}
	switch h.Kind {
	case record.HolderKindUser:
		resp.Subject = h.Subject
		resp.Email = h.Email
		resp.Username = h.Username
		resp.GivenName = h.GivenName
		resp.MiddleName = h.MiddleName
		resp.FamilyName = h.FamilyName
		resp.Enabled = boolPtr(h.Enabled)
	case record.HolderKindGroup:
		resp.GroupIdentifier = h.GroupIdentifier
		resp.Description = h.Description
	case record.HolderKindClient:
		resp.ClientIdentifier = h.ClientIdentifier
		resp.Description = h.Description
		resp.Enabled = boolPtr(h.Enabled)
		resp.IsPublic = boolPtr(h.IsPublic)
		resp.ClientCredentialsEnabled = boolPtr(h.ClientCredentialsEnabled)
	}
	return resp
}

// ToHolderResponses converts paged holders to their wire representation, always returning a
// non-nil slice so empty pages serialize as [] (#1121).
func ToHolderResponses(holders []record.Holder) []api.HolderResponse {
	result := make([]api.HolderResponse, len(holders))
	for i, h := range holders {
		result[i] = ToHolderResponse(h)
	}
	return result
}

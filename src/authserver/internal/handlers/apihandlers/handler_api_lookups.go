package apihandlers

import (
	"cmp"
	"context"
	"database/sql"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

type lookupResourcesDatabase interface {
	GetAllResources(ctx context.Context, tx *sql.Tx) ([]record.Resource, error)
}

type lookupResourcePermissionsDatabase interface {
	GetPermissionsByResourceID(ctx context.Context, tx *sql.Tx, resourceID int64) ([]record.Permission, error)
}

type lookupClientsDatabase interface {
	GetAllClients(ctx context.Context, tx *sql.Tx) ([]record.Client, error)
}

type lookupBrandsDatabase interface {
	GetAllBrands(ctx context.Context, tx *sql.Tx) ([]record.Brand, error)
	GetDefaultBrand(ctx context.Context, tx *sql.Tx) (*record.Brand, error)
}

type lookupGroupsDatabase interface {
	GetAllGroups(ctx context.Context, tx *sql.Tx) ([]record.Group, error)
}

// HandleLookupResourcesGet - GET /api/v1/admin/lookups/resources
func HandleLookupResourcesGet(database lookupResourcesDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		resources, err := database.GetAllResources(r.Context(), nil)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting all resources"))
			return
		}

		items := apimapping.ToLookupResourceResponses(resources)
		slices.SortFunc(items, func(a, b api.LookupResourceResponse) int {
			return strings.Compare(a.ResourceIdentifier, b.ResourceIdentifier)
		})

		writeJSON(w, r, http.StatusOK, api.GetLookupResourcesResponse{Resources: items})
	}
}

// HandleLookupResourcePermissionsGet - GET /api/v1/admin/lookups/resources/{id}/permissions
func HandleLookupResourcePermissionsGet(database lookupResourcePermissionsDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		resourceIDStr := r.PathValue("id")
		if len(resourceIDStr) == 0 {
			writeJSONError(w, "Resource ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		resourceID, err := strconv.ParseInt(resourceIDStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid resource ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		permissions, err := database.GetPermissionsByResourceID(r.Context(), nil, resourceID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting permissions"), "resource_id", resourceID)
			return
		}

		items := apimapping.ToLookupPermissionResponses(permissions)
		slices.SortFunc(items, func(a, b api.LookupPermissionResponse) int {
			return strings.Compare(a.PermissionIdentifier, b.PermissionIdentifier)
		})

		writeJSON(w, r, http.StatusOK, api.GetLookupPermissionsResponse{Permissions: items})
	}
}

// HandleLookupClientsGet - GET /api/v1/admin/lookups/clients
func HandleLookupClientsGet(database lookupClientsDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clients, err := database.GetAllClients(r.Context(), nil)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting all clients"))
			return
		}

		items := apimapping.ToLookupClientResponses(clients)
		slices.SortFunc(items, func(a, b api.LookupClientResponse) int {
			return strings.Compare(a.ClientIdentifier, b.ClientIdentifier)
		})

		writeJSON(w, r, http.StatusOK, api.GetLookupClientsResponse{Clients: items})
	}
}

// HandleLookupBrandsGet - GET /api/v1/admin/lookups/brands
func HandleLookupBrandsGet(database lookupBrandsDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		brands, err := database.GetAllBrands(r.Context(), nil)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting all brands"))
			return
		}

		defaultBrand, err := database.GetDefaultBrand(r.Context(), nil)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting the default brand"))
			return
		}

		var defaultID int64
		if defaultBrand != nil {
			defaultID = defaultBrand.ID
		}

		items := apimapping.ToLookupBrandResponses(brands, defaultID)
		slices.SortFunc(items, func(a, b api.LookupBrandResponse) int {
			return strings.Compare(a.Name, b.Name)
		})

		writeJSON(w, r, http.StatusOK, api.GetLookupBrandsResponse{Brands: items})
	}
}

// HandleLookupGroupsGet - GET /api/v1/admin/lookups/groups
func HandleLookupGroupsGet(database lookupGroupsDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		groups, err := database.GetAllGroups(r.Context(), nil)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting all groups"))
			return
		}

		items := apimapping.ToLookupGroupResponses(groups)
		slices.SortFunc(items, func(a, b api.LookupGroupResponse) int {
			if c := strings.Compare(a.GroupIdentifier, b.GroupIdentifier); c != 0 {
				return c
			}
			return cmp.Compare(a.ID, b.ID)
		})

		writeJSON(w, r, http.StatusOK, api.GetLookupGroupsResponse{Groups: items})
	}
}

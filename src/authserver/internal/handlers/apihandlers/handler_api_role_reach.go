package apihandlers

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"net/http"
	"slices"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

// roleReachDatabase is what the role reach endpoint needs: the role, its full reach set, the
// users and clients on the requested page, and what the administrative policy reads to mark each
// as an administrator.
type roleReachDatabase interface {
	userTargetPolicyDatabase
	clientTargetPolicyDatabase
	GetRoleByID(ctx context.Context, tx *sql.Tx, roleID int64) (*record.Role, error)
	GetRoleReach(ctx context.Context, tx *sql.Tx, roleID int64) (record.RoleReach, error)
	GetUsersByIDs(ctx context.Context, tx *sql.Tx, userIDs []int64) (map[int64]record.User, error)
	GetClientsByIDs(ctx context.Context, tx *sql.Tx, clientIDs []int64) ([]record.Client, error)
}

func sortedUniqueInt64(ids []int64) []int64 {
	if len(ids) == 0 {
		return nil
	}
	out := slices.Clone(ids)
	slices.Sort(out)
	return slices.Compact(out)
}

// roleReachFingerprint computes the opaque SHA-256 hex digest of a role's full reach: deduplicated,
// ascending user ids and client ids, each tagged with its kind and newline-delimited so a user id
// and a client id with the same number never collide (#1116 decision 18).
func roleReachFingerprint(reach record.RoleReach) string {
	users := sortedUniqueInt64(reach.UserIDs)
	clients := sortedUniqueInt64(reach.ClientIDs)

	h := sha256.New()
	var buf [32]byte
	for _, id := range users {
		line := append(buf[:0], 'u', ':')
		line = strconv.AppendInt(line, id, 10)
		line = append(line, '\n')
		_, _ = h.Write(line)
	}
	_, _ = h.Write([]byte("--\n"))
	for _, id := range clients {
		line := append(buf[:0], 'c', ':')
		line = strconv.AppendInt(line, id, 10)
		line = append(line, '\n')
		_, _ = h.Write(line)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func slicePage[T any](items []T, page, size int) []T {
	if page < 1 || size < 1 || len(items) == 0 {
		return nil
	}
	if page-1 > (len(items)-1)/size {
		return nil
	}
	start := (page - 1) * size
	remaining := len(items) - start
	end := len(items)
	if size < remaining {
		end = start + size
	}
	return items[start:end]
}

const maxRoleReachAttempts = 3

func HandleRoleReachGet(database roleReachDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Role ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid role ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		role, err := database.GetRoleByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role by ID for reach"), "role_id", id)
			return
		}
		if role == nil {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		page := 1
		size := 10
		if v := r.URL.Query().Get("page"); v != "" {
			if p, parseErr := strconv.Atoi(v); parseErr == nil && p > 0 {
				page = p
			}
		}
		if v := r.URL.Query().Get("size"); v != "" {
			if s, parseErr := strconv.Atoi(v); parseErr == nil && s > 0 && s <= 200 {
				size = s
			}
		}

		for attempt := 0; attempt < maxRoleReachAttempts; attempt++ {
			reach, reachErr := database.GetRoleReach(r.Context(), nil, role.ID)
			if reachErr != nil {
				writeInternalServerError(w, r, errs.Wrap(reachErr, "database error reading role reach"), "role_id", role.ID)
				return
			}

			userIDs := sortedUniqueInt64(reach.UserIDs)
			clientIDs := sortedUniqueInt64(reach.ClientIDs)
			pageUserIDs := slicePage(userIDs, page, size)
			pageClientIDs := slicePage(clientIDs, page, size)

			var usersByID map[int64]record.User
			if len(pageUserIDs) > 0 {
				var usersErr error
				usersByID, usersErr = database.GetUsersByIDs(r.Context(), nil, pageUserIDs)
				if usersErr != nil {
					writeInternalServerError(w, r, errs.Wrap(usersErr, "database error getting users for role reach"), "role_id", role.ID)
					return
				}
				stale := false
				for _, userID := range pageUserIDs {
					if _, ok := usersByID[userID]; !ok {
						stale = true
						break
					}
				}
				if stale {
					continue
				}
			}

			var clientsByID map[int64]record.Client
			if len(pageClientIDs) > 0 {
				clientRecords, clientsErr := database.GetClientsByIDs(r.Context(), nil, pageClientIDs)
				if clientsErr != nil {
					writeInternalServerError(w, r, errs.Wrap(clientsErr, "database error getting clients for role reach"), "role_id", role.ID)
					return
				}
				clientsByID = make(map[int64]record.Client, len(clientRecords))
				for _, client := range clientRecords {
					clientsByID[client.ID] = client
				}
				stale := false
				for _, clientID := range pageClientIDs {
					if _, ok := clientsByID[clientID]; !ok {
						stale = true
						break
					}
				}
				if stale {
					continue
				}
			}

			usersResp := make([]api.RoleReachUserResponse, 0, len(pageUserIDs))
			for _, userID := range pageUserIDs {
				user := usersByID[userID]
				isAdmin, adminErr := userIsAdministrator(r.Context(), database, nil, user.ID)
				if adminErr != nil {
					writeInternalServerError(w, r, adminErr, "role_id", role.ID, "user_id", user.ID)
					return
				}
				usersResp = append(usersResp, api.RoleReachUserResponse{
					UserResponse:    *apimapping.ToUserResponse(&user),
					IsAdministrator: isAdmin,
				})
			}

			clientsResp := make([]api.RoleReachClientResponse, 0, len(pageClientIDs))
			for _, clientID := range pageClientIDs {
				client := clientsByID[clientID]
				isAdmin, adminErr := clientIsAdministrator(r.Context(), database, nil, &client)
				if adminErr != nil {
					writeInternalServerError(w, r, adminErr, "role_id", role.ID, "client_id", client.ID)
					return
				}
				clientsResp = append(clientsResp, api.RoleReachClientResponse{
					ClientResponse:  *apimapping.ToClientResponse(r.Context(), &client),
					IsAdministrator: isAdmin,
				})
			}

			fingerprint := roleReachFingerprint(record.RoleReach{
				UserIDs:   userIDs,
				ClientIDs: clientIDs,
			})
			writeJSON(w, r, http.StatusOK, api.GetRoleReachResponse{
				Users:       usersResp,
				UserTotal:   len(userIDs),
				Clients:     clientsResp,
				ClientTotal: len(clientIDs),
				Page:        page,
				Size:        size,
				Fingerprint: fingerprint,
			})
			return
		}

		writeInternalServerError(w, r, errs.New("role reach changed while reading page"), "role_id", role.ID)
	}
}

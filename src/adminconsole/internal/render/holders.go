package render

import (
	"net/http"
	"net/url"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/core/api"
)

// HoldersPageSize is the per-part page size for Everyone with this role and Everyone with permission.
const HoldersPageSize = 10

// HolderRow is one user, group or client row in a holders table, with plain boolean status flags
// for templates (#1121).
type HolderRow struct {
	Subject              string
	Kind                 string
	ID                   int64
	Email                string
	Username             string
	GivenName            string
	MiddleName           string
	FamilyName           string
	GroupIdentifier      string
	ClientIdentifier     string
	Description          string
	Disabled             bool
	IsPublic             bool
	ClientCredentialsOff bool
	Routes               []api.PermissionRouteResponse
}

// HolderPartView is one rendered part (users and groups, or clients) of a holders view (#1121).
type HolderPartView struct {
	Holders []HolderRow
	Total   int
	Page    int
	Size    int
}

// HoldersPageState holds the capability flags, parsed pages, loaded parts, paginators and
// explicit pager base links for a two-part holders view (#1121).
type HoldersPageState struct {
	CanReadUsersAndGroups bool
	CanReadClients        bool
	UsersPage             int
	ClientsPage           int
	UsersAndGroups        *HolderPartView
	Clients               *HolderPartView
	UsersPaginator        *pagination.Paginator
	ClientsPaginator      *pagination.Paginator
	UsersPaginatorLink    string
	ClientsPaginatorLink  string
}

func toHolderPartView(part *api.HolderPartResponse) *HolderPartView {
	if part == nil {
		return nil
	}
	rows := make([]HolderRow, len(part.Holders))
	for i, h := range part.Holders {
		row := HolderRow{
			Kind:    h.Kind,
			ID:      h.ID,
			Subject: h.Subject, Email: h.Email,
			Username:         h.Username,
			GivenName:        h.GivenName,
			MiddleName:       h.MiddleName,
			FamilyName:       h.FamilyName,
			GroupIdentifier:  h.GroupIdentifier,
			ClientIdentifier: h.ClientIdentifier,
			Description:      h.Description,
			Routes:           h.Routes,
		}
		switch h.Kind {
		case api.HolderKindUser:
			row.Disabled = h.Enabled != nil && !*h.Enabled
		case api.HolderKindClient:
			row.Disabled = h.Enabled != nil && !*h.Enabled
			row.IsPublic = h.IsPublic != nil && *h.IsPublic
			row.ClientCredentialsOff = !row.IsPublic && h.ClientCredentialsEnabled != nil && !*h.ClientCredentialsEnabled
		}
		rows[i] = row
	}
	return &HolderPartView{
		Holders: rows,
		Total:   part.Total,
		Page:    part.Page,
		Size:    part.Size,
	}
}

func withExplicitQueryParam(baseURL, key string, value int) string {
	u, err := url.Parse(baseURL)
	if err != nil {
		return baseURL
	}
	q := u.Query()
	q.Set(key, strconv.Itoa(value))
	u.RawQuery = q.Encode()
	return u.String()
}

// BuildHoldersPageState turns a loaded GetHoldersResponse and caller part capabilities into the
// template state, always carrying the other pager's page explicitly even when it is 1 (#1121).
func BuildHoldersPageState(
	canUsersAndGroups bool,
	canClients bool,
	baseURL string,
	usersPage int,
	clientsPage int,
	resp *api.GetHoldersResponse,
) HoldersPageState {
	if usersPage < 1 {
		usersPage = 1
	}
	if clientsPage < 1 {
		clientsPage = 1
	}

	state := HoldersPageState{
		CanReadUsersAndGroups: canUsersAndGroups,
		CanReadClients:        canClients,
		UsersPage:             usersPage,
		ClientsPage:           clientsPage,
		UsersPaginatorLink:    withExplicitQueryParam(baseURL, "clientsPage", clientsPage),
		ClientsPaginatorLink:  withExplicitQueryParam(baseURL, "page", usersPage),
	}

	if resp != nil {
		if canUsersAndGroups && resp.UsersAndGroups != nil {
			state.UsersAndGroups = toHolderPartView(resp.UsersAndGroups)
			state.UsersPaginator = pagination.New(resp.UsersAndGroups.Total, HoldersPageSize, usersPage, 5)
		}
		if canClients && resp.Clients != nil {
			state.Clients = toHolderPartView(resp.Clients)
			state.ClientsPaginator = pagination.New(resp.Clients.Total, HoldersPageSize, clientsPage, 5)
		}
	}

	return state
}

// LoadHoldersPage parses page and clientsPage independently (each defaulting to 1 when missing or
// invalid), calls fetch with both explicit pages, clamps each readable part independently, and
// reloads once with both explicit pages if either clamped (#1121).
func LoadHoldersPage(
	r *http.Request,
	canUsersAndGroups bool,
	canClients bool,
	baseURL string,
	fetch func(page, clientsPage, size int) (*api.GetHoldersResponse, error),
) (HoldersPageState, error) {
	usersPage := pagination.ParsePage(r.URL.Query().Get("page"))
	clientsPage := pagination.ParsePage(r.URL.Query().Get("clientsPage"))

	resp, err := fetch(usersPage, clientsPage, HoldersPageSize)
	if err != nil {
		return HoldersPageState{}, err
	}

	clampedUsers := usersPage
	if canUsersAndGroups && resp != nil && resp.UsersAndGroups != nil {
		clampedUsers = pagination.ClampPage(resp.UsersAndGroups.Total, HoldersPageSize, usersPage)
	}
	clampedClients := clientsPage
	if canClients && resp != nil && resp.Clients != nil {
		clampedClients = pagination.ClampPage(resp.Clients.Total, HoldersPageSize, clientsPage)
	}
	if clampedUsers != usersPage || clampedClients != clientsPage {
		usersPage = clampedUsers
		clientsPage = clampedClients
		resp, err = fetch(usersPage, clientsPage, HoldersPageSize)
		if err != nil {
			return HoldersPageState{}, err
		}
	}

	return BuildHoldersPageState(canUsersAndGroups, canClients, baseURL, usersPage, clientsPage, resp), nil
}

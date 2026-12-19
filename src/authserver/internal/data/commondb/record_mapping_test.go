package commondb

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"math/bits"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The record mapping, held to the records' tags on all four engines (#644 decision 3).
//
// Each record's read column list, scan function, whole-row INSERT and whole-row UPDATE are written
// out by hand, per engine. The `db` and `fieldtag` tags on the record stay the column contract,
// and this is what holds the hand-written SQL to them: through the scripted driver, with a
// distinct value per column, every read must land each column in the field tagged with its name,
// and every whole-row write must take each written value from the field tagged with its column.
// The INSERT writes every tagged column but the primary key; the UPDATE every tagged column but
// the primary key and the dont-update ones, whose absence from its text is the whole of their
// protection.
//
// WHY HERE AS WELL AS THE DATA TIER. Two same-typed columns swapped in a scan, or a dont-update
// column written back by an UPDATE whose data test does not happen to read it back, pass every
// data test. This reads which column each value went to, on each engine's own text, in seconds
// and without a database.
//
// The statements are read off what reached the driver, not off the Go values that hold them, so
// a method that builds its statement from the wrong list is caught as surely as a wrong list.

// mappingCase is one record's reads and whole-row writes, driven through the shared
// implementation's own methods.
type mappingCase struct {
	name  string
	table string
	// record is the record's struct type, whose tags are the contract.
	record reflect.Type
	// reads each run one read answering whole records and return the first, as a pointer.
	reads map[string]func(ctx context.Context, d *Database) (any, error)
	// readsWithout are reads that leave the named columns out on purpose, such as an asset read
	// without its bytes: each must select every other tagged column, must not select those, and
	// must leave their fields at the zero value.
	readsWithout map[string]partialRead
	// insert and update run the record's whole-row writes on a pointer to the record. update is
	// nil for a record that has no whole-row UPDATE, which is then not checked.
	insert func(ctx context.Context, d *Database, rec any) error
	update func(ctx context.Context, d *Database, rec any) error
	// upsert runs in place of insert for a record whose one write is an insert that, when the row
	// its key names is already there, replaces that row instead (#818 decision 7). Its insert
	// writes what insert must, and its replace what update must, each from the field tagged with
	// the column; upsertKey is the key the replace is decided on, on the engines that name it.
	upsert    func(ctx context.Context, d *Database, rec any) error
	upsertKey []string
	// insertLiterals are columns no field carries that every insert must still write, each as
	// exactly the literal given: a NOT NULL column with no default that a previous release reads
	// and this one does not, such as settings.ui_theme (#810 decision 2). A read or an update
	// naming one is refused as for any column no field is tagged with.
	insertLiterals map[string]string
	// insertExtraColumns are columns no field carries that insert must write from a separate
	// bound parameter rather than a struct field, such as remembered_browsers.secret_hash, which
	// stays off the safe read projection record.RememberedBrowser so no read can select or return
	// a digest (#1169 decision 7). A read or an update naming one is refused as for any column no
	// field is tagged with.
	insertExtraColumns map[string]driver.Value
}

// partialRead is a read that leaves the columns omits names out of what it selects.
type partialRead struct {
	read  func(ctx context.Context, d *Database) (any, error)
	omits []string
}

var allDialects = []data.Dialect{data.SQLite, data.MySQL, data.Postgres, data.MSSQL}

// firstOf answers the first record of a read returning a list, or an error naming an empty one.
func firstOf[T any](list []T, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("the read answered no record")
	}
	return &list[0], nil
}

// permissionRenameMapping has no writes in the data layer: rows are written by upgrade migrations
// and read back by the liveness check, startup logger and Admin API.
func permissionRenameMapping() mappingCase {
	return mappingCase{
		name:   "permission rename",
		table:  "permission_renames",
		record: reflect.TypeOf(record.PermissionRename{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetAllPermissionRenames": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetAllPermissionRenames(ctx, nil))
			},
			"GetPermissionRenamesByOldIdentifiers": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetPermissionRenamesByOldIdentifiers(ctx, nil, []string{distinctString("old_permission_identifier")}))
			},
		},
	}
}

func permissionMapping() mappingCase {
	return mappingCase{
		name:   "permission",
		table:  "permissions",
		record: reflect.TypeOf(record.Permission{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetPermissionByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetPermissionByID(ctx, nil, 1)
			},
			"GetPermissionsByResourceID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetPermissionsByResourceID(ctx, nil, 1))
			},
			"GetPermissionsByIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetPermissionsByIDs(ctx, nil, []int64{1, 2}))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreatePermission(ctx, nil, rec.(*record.Permission))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdatePermission(ctx, nil, rec.(*record.Permission))
		},
	}
}

func resourceMapping() mappingCase {
	return mappingCase{
		name:   "resource",
		table:  "resources",
		record: reflect.TypeOf(record.Resource{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetResourceByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetResourceByID(ctx, nil, 1)
			},
			"GetResourceByIDForUpdate": func(ctx context.Context, d *Database) (any, error) {
				tx, err := d.BeginTransaction(ctx)
				if err != nil {
					return nil, err
				}
				defer func() { _ = d.RollbackTransaction(ctx, tx) }()
				return d.GetResourceByIDForUpdate(ctx, tx, 1)
			},
			"GetResourceByResourceIdentifier": func(ctx context.Context, d *Database) (any, error) {
				// The distinct value the row carries, so the exact-match check keeps it.
				return d.GetResourceByResourceIdentifier(ctx, nil, distinctString("resource_identifier"))
			},
			"GetResourcesByIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetResourcesByIDs(ctx, nil, []int64{1, 2}))
			},
			"GetAllResources": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetAllResources(ctx, nil))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateResource(ctx, nil, rec.(*record.Resource))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateResource(ctx, nil, rec.(*record.Resource))
		},
	}
}

func clientMapping() mappingCase {
	return mappingCase{
		name:   "client",
		table:  "clients",
		record: reflect.TypeOf(record.Client{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetClientByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetClientByID(ctx, nil, 1)
			},
			"GetClientByIDForUpdate": func(ctx context.Context, d *Database) (any, error) {
				tx, err := d.BeginTransaction(ctx)
				if err != nil {
					return nil, err
				}
				defer func() { _ = tx.Rollback() }()
				return d.GetClientByIDForUpdate(ctx, tx, 1)
			},
			"GetClientByIDForShare": func(ctx context.Context, d *Database) (any, error) {
				tx, err := d.BeginTransaction(ctx)
				if err != nil {
					return nil, err
				}
				defer func() { _ = tx.Rollback() }()
				return d.GetClientByIDForShare(ctx, tx, 1)
			},
			"GetClientByIDForPolicyShare": func(ctx context.Context, d *Database) (any, error) {
				tx, err := d.BeginTransaction(ctx)
				if err != nil {
					return nil, err
				}
				defer func() { _ = tx.Rollback() }()
				return d.GetClientByIDForPolicyShare(ctx, tx, 1)
			},
			"GetClientByClientIdentifier": func(ctx context.Context, d *Database) (any, error) {
				// The distinct value the row carries, so the exact-match check keeps it.
				return d.GetClientByClientIdentifier(ctx, nil, distinctString("client_identifier"))
			},
			"GetClientsByIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetClientsByIDs(ctx, nil, []int64{1, 2}))
			},
			"GetAllClients": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetAllClients(ctx, nil))
			},
			"GetRoleClientsPaginated": func(ctx context.Context, d *Database) (any, error) {
				clients, _, err := d.GetRoleClientsPaginated(ctx, nil, 1, 2, 10)
				return firstOf(clients, err)
			},
			"GetGroupClientMembersPaginated": func(ctx context.Context, d *Database) (any, error) {
				clients, _, err := d.GetGroupClientMembersPaginated(ctx, nil, 1, 2, 10)
				return firstOf(clients, err)
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateClient(ctx, nil, rec.(*record.Client))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateClient(ctx, nil, rec.(*record.Client))
		},
	}
}

// adminConsoleSecretRotationMapping has no whole-row update: a rotation row is created, updated
// atomically via RecordAdminConsoleSecretRotationUsage, and deleted when completed or cancelled.
func adminConsoleSecretRotationMapping() mappingCase {
	return mappingCase{
		name:   "admin console secret rotation",
		table:  "admin_console_secret_rotations",
		record: reflect.TypeOf(record.AdminConsoleSecretRotation{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetAdminConsoleSecretRotationByClientID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetAdminConsoleSecretRotationByClientID(ctx, nil, 1)
			},
			"GetAdminConsoleSecretRotationByClientIDForUpdate": func(ctx context.Context, d *Database) (any, error) {
				tx, err := d.BeginTransaction(ctx)
				if err != nil {
					return nil, err
				}
				defer func() { _ = d.RollbackTransaction(ctx, tx) }()
				return d.GetAdminConsoleSecretRotationByClientIDForUpdate(ctx, tx, 1)
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateAdminConsoleSecretRotation(ctx, nil, rec.(*record.AdminConsoleSecretRotation))
		},
	}
}

func clientLogoMapping() mappingCase {
	return mappingCase{
		name:   "client logo",
		table:  "client_logos",
		record: reflect.TypeOf(record.ClientLogo{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetClientLogoByClientID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetClientLogoByClientID(ctx, nil, 1)
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateClientLogo(ctx, nil, rec.(*record.ClientLogo))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateClientLogo(ctx, nil, rec.(*record.ClientLogo))
		},
	}
}

func clientPermissionMapping() mappingCase {
	return mappingCase{
		name:   "client permission",
		table:  "clients_permissions",
		record: reflect.TypeOf(record.ClientPermission{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetClientPermissionByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetClientPermissionByID(ctx, nil, 1)
			},
			"GetClientPermissionByClientIDAndPermissionID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetClientPermissionByClientIDAndPermissionID(ctx, nil, 1, 2)
			},
			"GetClientPermissionsByClientID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetClientPermissionsByClientID(ctx, nil, 1))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateClientPermission(ctx, nil, rec.(*record.ClientPermission))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateClientPermission(ctx, nil, rec.(*record.ClientPermission))
		},
	}
}

// clientIntrospectionResourceMapping has no update: a link is created and deleted, never rewritten.
func clientIntrospectionResourceMapping() mappingCase {
	return mappingCase{
		name:   "client introspection resource",
		table:  "clients_introspection_resources",
		record: reflect.TypeOf(record.ClientIntrospectionResource{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetClientIntrospectionResourcesByClientID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetClientIntrospectionResourcesByClientID(ctx, nil, 1))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateClientIntrospectionResource(ctx, nil, rec.(*record.ClientIntrospectionResource))
		},
	}
}

// redirectURIMapping has no update: a redirect URI is created and deleted, never rewritten.
func redirectURIMapping() mappingCase {
	return mappingCase{
		name:   "redirect URI",
		table:  "redirect_uris",
		record: reflect.TypeOf(record.RedirectURI{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetRedirectURIByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetRedirectURIByID(ctx, nil, 1)
			},
			"GetRedirectURIsByClientID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetRedirectURIsByClientID(ctx, nil, 1))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateRedirectURI(ctx, nil, rec.(*record.RedirectURI))
		},
	}
}

// postLogoutRedirectURIMapping has no update: a sign-out redirect URI is created and deleted, never
// rewritten.
func postLogoutRedirectURIMapping() mappingCase {
	return mappingCase{
		name:   "post-logout redirect URI",
		table:  "post_logout_redirect_uris",
		record: reflect.TypeOf(record.PostLogoutRedirectURI{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetPostLogoutRedirectURIsByClientID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetPostLogoutRedirectURIsByClientID(ctx, nil, 1))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreatePostLogoutRedirectURI(ctx, nil, rec.(*record.PostLogoutRedirectURI))
		},
	}
}

// accountReturnURIMapping has no update: an Account return URI is created and deleted, never
// rewritten (#1275).
func accountReturnURIMapping() mappingCase {
	return mappingCase{
		name:   "account return URI",
		table:  "client_account_return_uris",
		record: reflect.TypeOf(record.AccountReturnURI{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetAccountReturnURIsByClientID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetAccountReturnURIsByClientID(ctx, nil, 1))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateAccountReturnURI(ctx, nil, rec.(*record.AccountReturnURI))
		},
	}
}

// legalDocumentMapping holds the document's whole-row writes, kind and applies_to_all_apps left
// out of the UPDATE: a document's kind is fixed at creation (#622 decision 2), and its Applies to
// has its own writer.
func legalDocumentMapping() mappingCase {
	return mappingCase{
		name:   "legal document",
		table:  "legal_documents",
		record: reflect.TypeOf(record.LegalDocument{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetLegalDocumentByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetLegalDocumentByID(ctx, nil, 1)
			},
			"GetLegalDocumentByShortName": func(ctx context.Context, d *Database) (any, error) {
				// The distinct value the row carries, so the exact-match check keeps it.
				return d.GetLegalDocumentByShortName(ctx, nil, distinctString("short_name"))
			},
			"GetAllLegalDocuments": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetAllLegalDocuments(ctx, nil))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateLegalDocument(ctx, nil, rec.(*record.LegalDocument))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateLegalDocument(ctx, nil, rec.(*record.LegalDocument))
		},
	}
}

// legalDocumentVersionMapping has no update: a published version is never rewritten (#622
// decision 1). Only GetLegalDocumentVersion reads the Markdown; the list reads leave it out
// (#747 decisions 2 and 3).
func legalDocumentVersionMapping() mappingCase {
	return mappingCase{
		name:   "legal document version",
		table:  "legal_document_versions",
		record: reflect.TypeOf(record.LegalDocumentVersion{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetLegalDocumentVersion": func(ctx context.Context, d *Database) (any, error) {
				return d.GetLegalDocumentVersion(ctx, nil, 1, 1)
			},
		},
		readsWithout: map[string]partialRead{
			"GetLegalDocumentVersionsByLegalDocumentID": {
				read: func(ctx context.Context, d *Database) (any, error) {
					return firstOf(d.GetLegalDocumentVersionsByLegalDocumentID(ctx, nil, 1))
				},
				omits: []string{"markdown"},
			},
			"GetCurrentLegalDocumentVersionsByLegalDocumentIDs": {
				read: func(ctx context.Context, d *Database) (any, error) {
					return firstOf(d.GetCurrentLegalDocumentVersionsByLegalDocumentIDs(ctx, nil, []int64{1, 2}))
				},
				omits: []string{"markdown"},
			},
			"GetLegalDocumentVersionsByIDs": {
				read: func(ctx context.Context, d *Database) (any, error) {
					return firstOf(d.GetLegalDocumentVersionsByIDs(ctx, nil, []int64{1, 2}))
				},
				omits: []string{"markdown"},
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateLegalDocumentVersion(ctx, nil, rec.(*record.LegalDocumentVersion))
		},
	}
}

// legalDocumentClientMapping has no update: a document's app is created and deleted, never
// rewritten.
func legalDocumentClientMapping() mappingCase {
	return mappingCase{
		name:   "legal document client",
		table:  "legal_documents_clients",
		record: reflect.TypeOf(record.LegalDocumentClient{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetLegalDocumentClientsByLegalDocumentID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetLegalDocumentClientsByLegalDocumentID(ctx, nil, 1))
			},
			"GetLegalDocumentClientsByLegalDocumentIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetLegalDocumentClientsByLegalDocumentIDs(ctx, nil, []int64{1, 2}))
			},
			"GetLegalDocumentClientsByClientID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetLegalDocumentClientsByClientID(ctx, nil, 1))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateLegalDocumentClient(ctx, nil, rec.(*record.LegalDocumentClient))
		},
	}
}

// legalDocumentAcceptanceMapping has no update: an acceptance is written once and never
// rewritten.
func legalDocumentAcceptanceMapping() mappingCase {
	return mappingCase{
		name:   "legal document acceptance",
		table:  "legal_document_acceptances",
		record: reflect.TypeOf(record.LegalDocumentAcceptance{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetLegalDocumentAcceptancesByUserID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetLegalDocumentAcceptancesByUserID(ctx, nil, 1))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateLegalDocumentAcceptance(ctx, nil, rec.(*record.LegalDocumentAcceptance))
		},
	}
}

// webOriginMapping has no update: a web origin is created and deleted, never rewritten.
func webOriginMapping() mappingCase {
	return mappingCase{
		name:   "web origin",
		table:  "web_origins",
		record: reflect.TypeOf(record.WebOrigin{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetWebOriginByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetWebOriginByID(ctx, nil, 1)
			},
			"GetWebOriginsByClientID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetWebOriginsByClientID(ctx, nil, 1))
			},
			"GetAllWebOrigins": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetAllWebOrigins(ctx, nil))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateWebOrigin(ctx, nil, rec.(*record.WebOrigin))
		},
	}
}

func groupMapping() mappingCase {
	return mappingCase{
		name:   "group",
		table:  "groups",
		record: reflect.TypeOf(record.Group{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetGroupByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetGroupByID(ctx, nil, 1)
			},
			"GetGroupsByIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetGroupsByIDs(ctx, nil, []int64{1, 2}))
			},
			"GetGroupByGroupIdentifier": func(ctx context.Context, d *Database) (any, error) {
				// The distinct value the row carries, so the exact-match check keeps it.
				return d.GetGroupByGroupIdentifier(ctx, nil, distinctString("group_identifier"))
			},
			"GetAllGroups": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetAllGroups(ctx, nil))
			},
			"GetAllGroupsPaginated": func(ctx context.Context, d *Database) (any, error) {
				groups, _, err := d.GetAllGroupsPaginated(ctx, nil, 2, 10)
				return firstOf(groups, err)
			},
			"GetRoleGroupsPaginated": func(ctx context.Context, d *Database) (any, error) {
				groups, _, err := d.GetRoleGroupsPaginated(ctx, nil, 1, 2, 10)
				return firstOf(groups, err)
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateGroup(ctx, nil, rec.(*record.Group))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateGroup(ctx, nil, rec.(*record.Group))
		},
	}
}

func groupAttributeMapping() mappingCase {
	return mappingCase{
		name:   "group attribute",
		table:  "group_attributes",
		record: reflect.TypeOf(record.GroupAttribute{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetGroupAttributeByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetGroupAttributeByID(ctx, nil, 1)
			},
			"GetGroupAttributesByGroupIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetGroupAttributesByGroupIDs(ctx, nil, []int64{1, 2}))
			},
			"GetGroupAttributesByGroupID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetGroupAttributesByGroupID(ctx, nil, 1))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateGroupAttribute(ctx, nil, rec.(*record.GroupAttribute))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateGroupAttribute(ctx, nil, rec.(*record.GroupAttribute))
		},
	}
}

func groupPermissionMapping() mappingCase {
	return mappingCase{
		name:   "group permission",
		table:  "groups_permissions",
		record: reflect.TypeOf(record.GroupPermission{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetGroupPermissionByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetGroupPermissionByID(ctx, nil, 1)
			},
			"GetGroupPermissionByGroupIDAndPermissionID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetGroupPermissionByGroupIDAndPermissionID(ctx, nil, 1, 2)
			},
			"GetGroupPermissionsByGroupID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetGroupPermissionsByGroupID(ctx, nil, 1))
			},
			"GetGroupPermissionsByGroupIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetGroupPermissionsByGroupIDs(ctx, nil, []int64{1, 2}))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateGroupPermission(ctx, nil, rec.(*record.GroupPermission))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateGroupPermission(ctx, nil, rec.(*record.GroupPermission))
		},
	}
}

func userGroupMapping() mappingCase {
	return mappingCase{
		name:   "user group",
		table:  "users_groups",
		record: reflect.TypeOf(record.UserGroup{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetUserGroupByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetUserGroupByID(ctx, nil, 1)
			},
			"GetUserGroupByUserIDAndGroupID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetUserGroupByUserIDAndGroupID(ctx, nil, 1, 2)
			},
			"GetUserGroupsByUserID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetUserGroupsByUserID(ctx, nil, 1))
			},
			"GetUserGroupsByUserIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetUserGroupsByUserIDs(ctx, nil, []int64{1, 2}))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateUserGroup(ctx, nil, rec.(*record.UserGroup))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateUserGroup(ctx, nil, rec.(*record.UserGroup))
		},
	}
}

// clientGroupMapping has no update: a client's group membership is created and deleted, never
// rewritten.
func clientGroupMapping() mappingCase {
	return mappingCase{
		name:   "client group",
		table:  "clients_groups",
		record: reflect.TypeOf(record.ClientGroup{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetClientGroupByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetClientGroupByID(ctx, nil, 1)
			},
			"GetClientGroupByClientIDAndGroupID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetClientGroupByClientIDAndGroupID(ctx, nil, 1, 2)
			},
			"GetClientGroupsByClientID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetClientGroupsByClientID(ctx, nil, 1))
			},
			"GetClientGroupsByClientIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetClientGroupsByClientIDs(ctx, nil, []int64{1, 2}))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateClientGroup(ctx, nil, rec.(*record.ClientGroup))
		},
	}
}

// newUserDefaultRoleMapping has no update: a new-user default role link is created and deleted,
// never rewritten.
func newUserDefaultRoleMapping() mappingCase {
	return mappingCase{
		name:   "new user default role",
		table:  "new_user_default_roles",
		record: reflect.TypeOf(record.NewUserDefaultRole{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetNewUserDefaultRolesBySettingsID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetNewUserDefaultRolesBySettingsID(ctx, nil, 1))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateNewUserDefaultRole(ctx, nil, rec.(*record.NewUserDefaultRole))
		},
	}
}

// newUserDefaultGroupMapping has no update: a new-user default group link is created and deleted,
// never rewritten.
func newUserDefaultGroupMapping() mappingCase {
	return mappingCase{
		name:   "new user default group",
		table:  "new_user_default_groups",
		record: reflect.TypeOf(record.NewUserDefaultGroup{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetNewUserDefaultGroupsBySettingsID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetNewUserDefaultGroupsBySettingsID(ctx, nil, 1))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateNewUserDefaultGroup(ctx, nil, rec.(*record.NewUserDefaultGroup))
		},
	}
}

// anyOf answers one record of a read returning a map, or an error naming an empty one.
func anyOf[K comparable, T any](m map[K]T, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	for _, v := range m {
		return &v, nil
	}
	return nil, fmt.Errorf("the read answered no record")
}

// userMapping covers every read answering whole users, the group members' page and the permission
// holders' page among them, which join users_groups and users_permissions and so select each column
// qualified by its table.
func userMapping() mappingCase {
	return mappingCase{
		name:   "user",
		table:  "users",
		record: reflect.TypeOf(record.User{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetUserByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetUserByID(ctx, nil, 1)
			},
			"GetUserByIDForUpdate": func(ctx context.Context, d *Database) (any, error) {
				tx, err := d.BeginTransaction(ctx)
				if err != nil {
					return nil, err
				}
				defer func() { _ = tx.Rollback() }()
				return d.GetUserByIDForUpdate(ctx, tx, 1)
			},
			"GetUsersByIDs": func(ctx context.Context, d *Database) (any, error) {
				return anyOf(d.GetUsersByIDs(ctx, nil, []int64{1, 2}))
			},
			"GetUserByUsername": func(ctx context.Context, d *Database) (any, error) {
				return d.GetUserByUsername(ctx, nil, distinctString("username"))
			},
			"GetUserBySubject": func(ctx context.Context, d *Database) (any, error) {
				// The distinct value the row carries, so the exact-match check keeps it.
				return d.GetUserBySubject(ctx, nil, distinctString("subject"))
			},
			"GetUserByEmail": func(ctx context.Context, d *Database) (any, error) {
				// The distinct value the row carries, so the exact-match check keeps it.
				return d.GetUserByEmail(ctx, nil, distinctString("email"))
			},
			"GetUserByForgotPasswordCodeHash": func(ctx context.Context, d *Database) (any, error) {
				return d.GetUserByForgotPasswordCodeHash(ctx, nil, distinctString("forgot_password_code_hash"))
			},
			"SearchUsersPaginated": func(ctx context.Context, d *Database) (any, error) {
				users, _, err := d.SearchUsersPaginated(ctx, nil, "", 2, 10)
				return firstOf(users, err)
			},
			"SearchUsersPaginated with a term": func(ctx context.Context, d *Database) (any, error) {
				users, _, err := d.SearchUsersPaginated(ctx, nil, "ali_ce%", 2, 10)
				return firstOf(users, err)
			},
			"GetGroupMembersPaginated": func(ctx context.Context, d *Database) (any, error) {
				users, _, err := d.GetGroupMembersPaginated(ctx, nil, 1, 2, 10)
				return firstOf(users, err)
			},
			"GetUsersByPermissionIDPaginated": func(ctx context.Context, d *Database) (any, error) {
				users, _, err := d.GetUsersByPermissionIDPaginated(ctx, nil, 1, 2, 10)
				return firstOf(users, err)
			},
			"GetRoleUsersPaginated": func(ctx context.Context, d *Database) (any, error) {
				users, _, err := d.GetRoleUsersPaginated(ctx, nil, 1, 2, 10)
				return firstOf(users, err)
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateUser(ctx, nil, rec.(*record.User))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateUser(ctx, nil, rec.(*record.User))
		},
	}
}

func userAttributeMapping() mappingCase {
	return mappingCase{
		name:   "user attribute",
		table:  "user_attributes",
		record: reflect.TypeOf(record.UserAttribute{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetUserAttributeByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetUserAttributeByID(ctx, nil, 1)
			},
			"GetUserAttributesByUserID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetUserAttributesByUserID(ctx, nil, 1))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateUserAttribute(ctx, nil, rec.(*record.UserAttribute))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateUserAttribute(ctx, nil, rec.(*record.UserAttribute))
		},
	}
}

func userPermissionMapping() mappingCase {
	return mappingCase{
		name:   "user permission",
		table:  "users_permissions",
		record: reflect.TypeOf(record.UserPermission{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetUserPermissionByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetUserPermissionByID(ctx, nil, 1)
			},
			"GetUserPermissionByUserIDAndPermissionID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetUserPermissionByUserIDAndPermissionID(ctx, nil, 1, 2)
			},
			"GetUserPermissionsByUserID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetUserPermissionsByUserID(ctx, nil, 1))
			},
			"GetUserPermissionsByUserIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetUserPermissionsByUserIDs(ctx, nil, []int64{1, 2}))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateUserPermission(ctx, nil, rec.(*record.UserPermission))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateUserPermission(ctx, nil, rec.(*record.UserPermission))
		},
	}
}

func userProfilePictureMapping() mappingCase {
	return mappingCase{
		name:   "user profile picture",
		table:  "user_profile_pictures",
		record: reflect.TypeOf(record.UserProfilePicture{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetUserProfilePictureByUserID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetUserProfilePictureByUserID(ctx, nil, 1)
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateUserProfilePicture(ctx, nil, rec.(*record.UserProfilePicture))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateUserProfilePicture(ctx, nil, rec.(*record.UserProfilePicture))
		},
	}
}

// firstPointerOf answers the first record of a read returning a list of pointers.
func firstPointerOf[T any](list []*T, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("the read answered no record")
	}
	return list[0], nil
}

// codeMapping's whole-row UPDATE leaves created_at, revoked and auth_state_generation alone, the
// three dont-update columns.
func codeMapping() mappingCase {
	return mappingCase{
		name:   "code",
		table:  "codes",
		record: reflect.TypeOf(record.Code{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetCodeByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetCodeByID(ctx, nil, 1)
			},
			"GetCodeByCodeHash": func(ctx context.Context, d *Database) (any, error) {
				return d.GetCodeByCodeHash(ctx, nil, distinctString("code_hash"), false)
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateCode(ctx, nil, rec.(*record.Code))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateCode(ctx, nil, rec.(*record.Code))
		},
	}
}

// refreshTokenMapping covers every read answering whole refresh tokens, the joins with codes and
// the two-branch unions among them, which select each column qualified by its table.
func refreshTokenMapping() mappingCase {
	return mappingCase{
		name:   "refresh token",
		table:  "refresh_tokens",
		record: reflect.TypeOf(record.RefreshToken{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetRefreshTokenByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetRefreshTokenByID(ctx, nil, 1)
			},
			"GetRefreshTokenByJTI": func(ctx context.Context, d *Database) (any, error) {
				return d.GetRefreshTokenByJTI(ctx, nil, distinctString("refresh_token_jti"))
			},
			"GetRefreshTokensByCodeID": func(ctx context.Context, d *Database) (any, error) {
				return firstPointerOf(d.GetRefreshTokensByCodeID(ctx, nil, 1))
			},
			"GetRefreshTokensBySessionIdentifier": func(ctx context.Context, d *Database) (any, error) {
				return firstPointerOf(d.GetRefreshTokensBySessionIdentifier(ctx, nil, distinctString("session_identifier")))
			},
			"GetSessionBoundRefreshTokensBySessionIdentifierAndClientID": func(ctx context.Context, d *Database) (any, error) {
				return firstPointerOf(d.GetSessionBoundRefreshTokensBySessionIdentifierAndClientID(ctx, nil,
					distinctString("session_identifier"), 2))
			},
			"GetRefreshTokensByUserID": func(ctx context.Context, d *Database) (any, error) {
				return firstPointerOf(d.GetRefreshTokensByUserID(ctx, nil, 1))
			},
			"GetPasswordGrantRefreshTokensByUserID": func(ctx context.Context, d *Database) (any, error) {
				return firstPointerOf(d.GetPasswordGrantRefreshTokensByUserID(ctx, nil, 1))
			},
			"GetRefreshTokensByUserIDAndClientID": func(ctx context.Context, d *Database) (any, error) {
				return firstPointerOf(d.GetRefreshTokensByUserIDAndClientID(ctx, nil, 1, 2))
			},
			"GetRefreshTokensByClientID": func(ctx context.Context, d *Database) (any, error) {
				return firstPointerOf(d.GetRefreshTokensByClientID(ctx, nil, 1))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateRefreshToken(ctx, nil, rec.(*record.RefreshToken))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateRefreshToken(ctx, nil, rec.(*record.RefreshToken))
		},
	}
}

// parkedRequestMapping has no update: a parked request is created and claimed, never rewritten.
func parkedRequestMapping() mappingCase {
	return mappingCase{
		name:   "parked request",
		table:  "parked_requests",
		record: reflect.TypeOf(record.ParkedRequest{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetParkedRequestByEndpointAndHandleHash": func(ctx context.Context, d *Database) (any, error) {
				// The distinct values the row carries, so the exact-match check keeps it.
				return d.GetParkedRequestByEndpointAndHandleHash(ctx, nil, distinctString("endpoint"),
					distinctString("handle_hash"), time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateParkedRequest(ctx, nil, rec.(*record.ParkedRequest))
		},
	}
}

// rememberedBrowserMapping holds the safe remembered_browsers read projection to its ten tagged
// fields (omitting secret_hash from every read) while verifying CreateRememberedBrowser writes
// every tagged non-pk column plus secret_hash from the private digest parameter (#1169 decisions 3
// and 7). There is no whole-row UPDATE.
func rememberedBrowserMapping() mappingCase {
	const testDigestHex = "a8ae6e6ee929abea3afcfc5258c8ccd6f85273e0d4626d26c7279f3250f77c8e"
	secretHash, ok := record.ParseRememberedBrowserSecretHash(testDigestHex)
	if !ok {
		panic("invalid test remembered-browser secret hash")
	}
	return mappingCase{
		name:   "remembered browser",
		table:  "remembered_browsers",
		record: reflect.TypeOf(record.RememberedBrowser{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetRememberedBrowserByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetRememberedBrowserByID(ctx, nil, 1)
			},
			"GetRememberedBrowserByManagementID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetRememberedBrowserByManagementID(ctx, nil, distinctManagementID("management_id"))
			},
			"GetRememberedBrowserBySecretHash": func(ctx context.Context, d *Database) (any, error) {
				return d.GetRememberedBrowserBySecretHash(ctx, nil, secretHash)
			},
			"GetRememberedBrowserBySecretHashForUpdate": func(ctx context.Context, d *Database) (any, error) {
				tx, err := d.BeginTransaction(ctx)
				if err != nil {
					return nil, err
				}
				defer func() { _ = tx.Rollback() }()
				return d.GetRememberedBrowserBySecretHashForUpdate(ctx, tx, secretHash)
			},
			"GetRememberedBrowsersByUserID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetRememberedBrowsersByUserID(ctx, nil, 1))
			},
			"GetRememberedBrowsersByUserIDForUpdate": func(ctx context.Context, d *Database) (any, error) {
				tx, err := d.BeginTransaction(ctx)
				if err != nil {
					return nil, err
				}
				defer func() { _ = tx.Rollback() }()
				return firstOf(d.GetRememberedBrowsersByUserIDForUpdate(ctx, tx, 1))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateRememberedBrowser(ctx, nil, rec.(*record.RememberedBrowser), secretHash)
		},
		insertExtraColumns: map[string]driver.Value{
			"secret_hash": testDigestHex,
		},
	}
}

// userSessionMapping covers every read answering whole sessions, the page of a client's sessions
// among them, which joins user_session_clients and so selects each column qualified by its table.
// Its whole-row UPDATE leaves created_at, auth_state_generation, otp_config_generation,
// remembered_browser_management_id and user_id alone, the five dont-update columns.
func userSessionMapping() mappingCase {
	return mappingCase{
		name:   "user session",
		table:  "user_sessions",
		record: reflect.TypeOf(record.UserSession{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetUserSessionByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetUserSessionByID(ctx, nil, 1)
			},
			"GetUserSessionBySessionIdentifier": func(ctx context.Context, d *Database) (any, error) {
				return d.GetUserSessionBySessionIdentifier(ctx, nil, distinctString("session_identifier"))
			},
			"GetUserSessionsByClientIDPaginated": func(ctx context.Context, d *Database) (any, error) {
				sessions, _, err := d.GetUserSessionsByClientIDPaginated(ctx, nil, 1, 2, 10)
				return firstOf(sessions, err)
			},
			"GetUserSessionsByUserID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetUserSessionsByUserID(ctx, nil, 1))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateUserSession(ctx, nil, rec.(*record.UserSession))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateUserSession(ctx, nil, rec.(*record.UserSession))
		},
	}
}

// userSessionClientMapping's whole-row UPDATE leaves created_at, user_session_id and client_id
// alone, the three dont-update columns.
func userSessionClientMapping() mappingCase {
	return mappingCase{
		name:   "user session client",
		table:  "user_session_clients",
		record: reflect.TypeOf(record.UserSessionClient{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetUserSessionClientByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetUserSessionClientByID(ctx, nil, 1)
			},
			"GetUserSessionClientsByUserSessionID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetUserSessionClientsByUserSessionID(ctx, nil, 1))
			},
			"GetUserSessionClientsByUserSessionIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetUserSessionClientsByUserSessionIDs(ctx, nil, []int64{1, 2}))
			},
			"GetUserSessionsClientByIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetUserSessionsClientByIDs(ctx, nil, []int64{1, 2}))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateUserSessionClient(ctx, nil, rec.(*record.UserSessionClient))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateUserSessionClient(ctx, nil, rec.(*record.UserSessionClient))
		},
	}
}

// browserSessionMapping has no update: a browser session's contents and deadlines are written by
// narrow statements keyed on its owner and identifier hash, never as a whole row.
func browserSessionMapping() mappingCase {
	return mappingCase{
		name:   "browser session",
		table:  "browser_sessions",
		record: reflect.TypeOf(record.BrowserSession{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetBrowserSessionByOwnerAndSessionIDHash": func(ctx context.Context, d *Database) (any, error) {
				return d.GetBrowserSessionByOwnerAndSessionIDHash(ctx, nil, distinctString("owner"),
					distinctString("session_id_hash"), time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateBrowserSession(ctx, nil, rec.(*record.BrowserSession))
		},
	}
}

func userConsentMapping() mappingCase {
	return mappingCase{
		name:   "user consent",
		table:  "user_consents",
		record: reflect.TypeOf(record.UserConsent{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetUserConsentByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetUserConsentByID(ctx, nil, 1)
			},
			"GetConsentByUserIDAndClientID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetConsentByUserIDAndClientID(ctx, nil, 1, 2)
			},
			"GetConsentByUserIDAndClientIDForUpdate": func(ctx context.Context, d *Database) (any, error) {
				tx, err := d.BeginTransaction(ctx)
				if err != nil {
					return nil, err
				}
				defer func() { _ = tx.Rollback() }()
				return d.GetConsentByUserIDAndClientIDForUpdate(ctx, tx, 1, 2)
			},
			"GetConsentsByUserID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetConsentsByUserID(ctx, nil, 1))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateUserConsent(ctx, nil, rec.(*record.UserConsent))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateUserConsent(ctx, nil, rec.(*record.UserConsent))
		},
	}
}

// settingsMapping's whole-row UPDATE leaves created_at, aes_encryption_key, last_cleanup_at and
// default_brand_id alone, the four dont-update columns. CreateInitialSettings, which names the
// row's id, is held to the tags by
// TestRecordMapping_TheInitialSettingsInsertWritesEveryColumnAtTheInitialID.
func settingsMapping() mappingCase {
	return mappingCase{
		name:   "settings",
		table:  "settings",
		record: reflect.TypeOf(record.Settings{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetSettingsByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetSettingsByID(ctx, nil, 1)
			},
			"GetSettingsByIDForShare": func(ctx context.Context, d *Database) (any, error) {
				tx, err := d.BeginTransaction(ctx)
				if err != nil {
					return nil, err
				}
				defer func() { _ = tx.Rollback() }()
				return d.GetSettingsByIDForShare(ctx, tx, 1)
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateSettings(ctx, nil, rec.(*record.Settings))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateSettings(ctx, nil, rec.(*record.Settings))
		},
		insertLiterals: map[string]string{"ui_theme": "''"},
	}
}

// keyPairMapping's type and algorithm columns are tagged withquote, so every statement quotes them
// in the engine's own way.
func keyPairMapping() mappingCase {
	return mappingCase{
		name:   "key pair",
		table:  "key_pairs",
		record: reflect.TypeOf(record.KeyPair{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetKeyPairByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetKeyPairByID(ctx, nil, 1)
			},
			"GetAllSigningKeys": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetAllSigningKeys(ctx, nil))
			},
			"GetCurrentSigningKey": func(ctx context.Context, d *Database) (any, error) {
				return d.GetCurrentSigningKey(ctx, nil)
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateKeyPair(ctx, nil, rec.(*record.KeyPair))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateKeyPair(ctx, nil, rec.(*record.KeyPair))
		},
	}
}

// auditLogMapping has no update: an audit log is written once and never rewritten. Its page is
// read with each combination of filters, since each is its own statement.
func auditLogMapping() mappingCase {
	page := func(filter record.AuditLogFilter) func(ctx context.Context, d *Database) (any, error) {
		return func(ctx context.Context, d *Database) (any, error) {
			logs, _, err := d.GetAuditLogsPaginated(ctx, nil, 2, 10, filter)
			return firstOf(logs, err)
		}
	}
	// The distinct values the row carries, so the request-id guard keeps it. The user filter has
	// no guard after the scan, so any id reads the row the driver answers.
	event, request, user := distinctString("audit_event"), distinctString("request_id"), int64(41)
	return mappingCase{
		name:   "audit log",
		table:  "audit_logs",
		record: reflect.TypeOf(record.AuditLog{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetAuditLogsPaginated":                      page(record.AuditLogFilter{}),
			"GetAuditLogsPaginated by event":             page(record.AuditLogFilter{AuditEvent: event}),
			"GetAuditLogsPaginated by request id":        page(record.AuditLogFilter{RequestID: request}),
			"GetAuditLogsPaginated by user":              page(record.AuditLogFilter{UserID: user}),
			"GetAuditLogsPaginated by event and request": page(record.AuditLogFilter{AuditEvent: event, RequestID: request}),
			"GetAuditLogsPaginated by event and user":    page(record.AuditLogFilter{AuditEvent: event, UserID: user}),
			"GetAuditLogsPaginated by request and user":  page(record.AuditLogFilter{RequestID: request, UserID: user}),
			"GetAuditLogsPaginated by all three":         page(record.AuditLogFilter{AuditEvent: event, RequestID: request, UserID: user}),
			"GetAuditLogsByUserID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetAuditLogsByUserID(ctx, nil, user))
			},
		},
		// CreateAuditLog stamps created_at from the clock whatever the record held; the value
		// written is checked against the record as it returned, which carries the stamp.
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateAuditLog(ctx, nil, rec.(*record.AuditLog))
		},
	}
}

func preRegistrationMapping() mappingCase {
	return mappingCase{
		name:   "pre-registration",
		table:  "pre_registrations",
		record: reflect.TypeOf(record.PreRegistration{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetPreRegistrationByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetPreRegistrationByID(ctx, nil, 1)
			},
			"GetPreRegistrationByVerificationCodeHash": func(ctx context.Context, d *Database) (any, error) {
				return d.GetPreRegistrationByVerificationCodeHash(ctx, nil, distinctString("verification_code_hash"))
			},
			"GetPreRegistrationByEmail": func(ctx context.Context, d *Database) (any, error) {
				return d.GetPreRegistrationByEmail(ctx, nil, distinctString("email"))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreatePreRegistration(ctx, nil, rec.(*record.PreRegistration))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdatePreRegistration(ctx, nil, rec.(*record.PreRegistration))
		},
	}
}

// brandMapping's whole-row UPDATE leaves created_at alone, its one dont-update column.
func brandMapping() mappingCase {
	return mappingCase{
		name:   "brand",
		table:  "brands",
		record: reflect.TypeOf(record.Brand{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetBrandByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetBrandByID(ctx, nil, 1)
			},
			"GetBrandByIDForUpdate": func(ctx context.Context, d *Database) (any, error) {
				tx, err := d.BeginTransaction(ctx)
				if err != nil {
					return nil, err
				}
				defer func() { _ = d.RollbackTransaction(ctx, tx) }()
				return d.GetBrandByIDForUpdate(ctx, tx, 1)
			},
			"GetAllBrands": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetAllBrands(ctx, nil))
			},
			"GetDefaultBrand": func(ctx context.Context, d *Database) (any, error) {
				return d.GetDefaultBrand(ctx, nil)
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateBrand(ctx, nil, rec.(*record.Brand))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateBrand(ctx, nil, rec.(*record.Brand))
		},
	}
}

// brandAssetMapping has no update: an asset never changes after the upload. Its list read leaves
// the bytes out (#813 decision 2).
func brandAssetMapping() mappingCase {
	return mappingCase{
		name:   "brand asset",
		table:  "brand_assets",
		record: reflect.TypeOf(record.BrandAsset{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetBrandAssetByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetBrandAssetByID(ctx, nil, 1)
			},
		},
		readsWithout: map[string]partialRead{
			"GetBrandAssetsByIDs": {
				read: func(ctx context.Context, d *Database) (any, error) {
					return firstOf(d.GetBrandAssetsByIDs(ctx, nil, []int64{1, 2}))
				},
				omits: []string{"content"},
			},
		},
		// CreateBrandAsset stamps created_at from the clock whatever the record held; the value
		// written is checked against the record as it returned, which carries the stamp.
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateBrandAsset(ctx, nil, rec.(*record.BrandAsset))
		},
	}
}

// emailTemplateMapping's one write is SaveEmailTemplate, which inserts the edit or replaces the
// row its email and language already have (#818 decision 7): the replace leaves created_at and the
// key alone, its dont-update columns.
func emailTemplateMapping() mappingCase {
	return mappingCase{
		name:   "email template",
		table:  "email_templates",
		record: reflect.TypeOf(record.EmailTemplate{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetEmailTemplate": func(ctx context.Context, d *Database) (any, error) {
				// The distinct values the row carries, so the exact-match check keeps it.
				return d.GetEmailTemplate(ctx, nil, distinctString("email_template"), distinctString("language"))
			},
			"GetAllEmailTemplates": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetAllEmailTemplates(ctx, nil))
			},
		},
		upsert: func(ctx context.Context, d *Database, rec any) error {
			return d.SaveEmailTemplate(ctx, nil, rec.(*record.EmailTemplate))
		},
		upsertKey: []string{"email_template", "language"},
	}
}

func roleMapping() mappingCase {
	return mappingCase{
		name:   "role",
		table:  "roles",
		record: reflect.TypeOf(record.Role{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetRoleByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetRoleByID(ctx, nil, 1)
			},
			"GetRolesByIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetRolesByIDs(ctx, nil, []int64{1, 2}))
			},
			"GetRoleByRoleIdentifier": func(ctx context.Context, d *Database) (any, error) {
				return d.GetRoleByRoleIdentifier(ctx, nil, distinctString("role_identifier"))
			},
			"GetAllRoles": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetAllRoles(ctx, nil))
			},
			"GetRolesByPermissionIDPaginated": func(ctx context.Context, d *Database) (any, error) {
				roles, _, err := d.GetRolesByPermissionIDPaginated(ctx, nil, 1, 2, 10)
				return firstOf(roles, err)
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateRole(ctx, nil, rec.(*record.Role))
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			return d.UpdateRole(ctx, nil, rec.(*record.Role))
		},
	}
}

// rolePermissionMapping has no update: a role's permission link is created and deleted, never rewritten.
func rolePermissionMapping() mappingCase {
	return mappingCase{
		name:   "role permission",
		table:  "roles_permissions",
		record: reflect.TypeOf(record.RolePermission{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetRolePermissionByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetRolePermissionByID(ctx, nil, 1)
			},
			"GetRolePermissionByRoleIDAndPermissionID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetRolePermissionByRoleIDAndPermissionID(ctx, nil, 1, 2)
			},
			"GetRolePermissionsByRoleID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetRolePermissionsByRoleID(ctx, nil, 1))
			},
			"GetRolePermissionsByRoleIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetRolePermissionsByRoleIDs(ctx, nil, []int64{1, 2}))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateRolePermission(ctx, nil, rec.(*record.RolePermission))
		},
	}
}

// userRoleMapping has no update: a user's role assignment is created and deleted, never rewritten.
func userRoleMapping() mappingCase {
	return mappingCase{
		name:   "user role",
		table:  "users_roles",
		record: reflect.TypeOf(record.UserRole{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetUserRoleByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetUserRoleByID(ctx, nil, 1)
			},
			"GetUserRoleByUserIDAndRoleID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetUserRoleByUserIDAndRoleID(ctx, nil, 1, 2)
			},
			"GetUserRolesByUserID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetUserRolesByUserID(ctx, nil, 1))
			},
			"GetUserRolesByUserIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetUserRolesByUserIDs(ctx, nil, []int64{1, 2}))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateUserRole(ctx, nil, rec.(*record.UserRole))
		},
	}
}

// clientRoleMapping has no update: a client's role assignment is created and deleted, never rewritten.
func clientRoleMapping() mappingCase {
	return mappingCase{
		name:   "client role",
		table:  "clients_roles",
		record: reflect.TypeOf(record.ClientRole{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetClientRoleByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetClientRoleByID(ctx, nil, 1)
			},
			"GetClientRoleByClientIDAndRoleID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetClientRoleByClientIDAndRoleID(ctx, nil, 1, 2)
			},
			"GetClientRolesByClientID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetClientRolesByClientID(ctx, nil, 1))
			},
			"GetClientRolesByClientIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetClientRolesByClientIDs(ctx, nil, []int64{1, 2}))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateClientRole(ctx, nil, rec.(*record.ClientRole))
		},
	}
}

// groupRoleMapping has no update: a group's role assignment is created and deleted, never rewritten.
func groupRoleMapping() mappingCase {
	return mappingCase{
		name:   "group role",
		table:  "groups_roles",
		record: reflect.TypeOf(record.GroupRole{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetGroupRoleByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetGroupRoleByID(ctx, nil, 1)
			},
			"GetGroupRoleByGroupIDAndRoleID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetGroupRoleByGroupIDAndRoleID(ctx, nil, 1, 2)
			},
			"GetGroupRolesByGroupID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetGroupRolesByGroupID(ctx, nil, 1))
			},
			"GetGroupRolesByGroupIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetGroupRolesByGroupIDs(ctx, nil, []int64{1, 2}))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateGroupRole(ctx, nil, rec.(*record.GroupRole))
		},
	}
}

// roleVisibleClientMapping has no update: a role's visible-client link is created and deleted, never rewritten.
func roleVisibleClientMapping() mappingCase {
	return mappingCase{
		name:   "role visible client",
		table:  "roles_visible_clients",
		record: reflect.TypeOf(record.RoleVisibleClient{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"GetRoleVisibleClientByID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetRoleVisibleClientByID(ctx, nil, 1)
			},
			"GetRoleVisibleClientByRoleIDAndClientID": func(ctx context.Context, d *Database) (any, error) {
				return d.GetRoleVisibleClientByRoleIDAndClientID(ctx, nil, 1, 2)
			},
			"GetRoleVisibleClientsByRoleID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetRoleVisibleClientsByRoleID(ctx, nil, 1))
			},
			"GetRoleVisibleClientsByRoleIDs": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetRoleVisibleClientsByRoleIDs(ctx, nil, []int64{1, 2}))
			},
			"GetRoleVisibleClientsByClientID": func(ctx context.Context, d *Database) (any, error) {
				return firstOf(d.GetRoleVisibleClientsByClientID(ctx, nil, 1))
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			return d.CreateRoleVisibleClient(ctx, nil, rec.(*record.RoleVisibleClient))
		},
	}
}

// TestRecordMapping_EveryRecordMatchesItsTagsOnEveryEngine holds each record written per engine
// to its tags. A record joins this list in the slice that writes its SQL per engine.
func TestRecordMapping_EveryRecordMatchesItsTagsOnEveryEngine(t *testing.T) {
	for _, c := range []mappingCase{
		permissionMapping(), permissionRenameMapping(), resourceMapping(),
		clientMapping(), clientLogoMapping(), clientPermissionMapping(), clientIntrospectionResourceMapping(),
		redirectURIMapping(), postLogoutRedirectURIMapping(), accountReturnURIMapping(), webOriginMapping(),
		legalDocumentMapping(), legalDocumentVersionMapping(), legalDocumentClientMapping(),
		legalDocumentAcceptanceMapping(),
		groupMapping(), groupAttributeMapping(), groupPermissionMapping(), userGroupMapping(), clientGroupMapping(),
		roleMapping(), rolePermissionMapping(), userRoleMapping(), clientRoleMapping(), groupRoleMapping(), roleVisibleClientMapping(),
		newUserDefaultRoleMapping(), newUserDefaultGroupMapping(),
		userMapping(), userAttributeMapping(), userPermissionMapping(), userProfilePictureMapping(),
		codeMapping(), refreshTokenMapping(), parkedRequestMapping(), adminConsoleSecretRotationMapping(),
		rememberedBrowserMapping(),
		userSessionMapping(), userSessionClientMapping(), browserSessionMapping(), userConsentMapping(),
		settingsMapping(), keyPairMapping(), auditLogMapping(), preRegistrationMapping(),
		brandMapping(), brandAssetMapping(), emailTemplateMapping(),
	} {
		for _, dialect := range allDialects {
			t.Run(c.name+"/"+string(dialect), func(t *testing.T) {
				t.Parallel()
				problems := checkMapping(t, dialect, c)
				assert.Empty(t, problems, "\n%s", strings.Join(problems, "\n"))
			})
		}
	}
}

// TestRecordMapping_TheInitialSettingsInsertWritesEveryColumnAtTheInitialID holds the one INSERT
// that names its row's id to the settings tags on every engine: it writes every tagged column, the
// primary key included, each from its field, and the id it writes is initialSettingsID, the one
// every reader asks for (#424 decision 14). It runs as a plain statement on every engine, since the
// id is the caller's and there is none to answer.
func TestRecordMapping_TheInitialSettingsInsertWritesEveryColumnAtTheInitialID(t *testing.T) {
	c := settingsMapping()
	fields := taggedFields(c.record)
	byColumn := map[string]taggedField{}
	for _, f := range fields {
		byColumn[f.column] = f
	}

	for _, dialect := range allDialects {
		t.Run(string(dialect), func(t *testing.T) {
			var problems []string
			for pass := 0; pass < passesFor(c.record); pass++ {
				problems = append(problems, checkInitialSettingsInsert(t, dialect, c, fields, byColumn, pass)...)
			}
			assert.Empty(t, problems, "\n%s", strings.Join(problems, "\n"))
		})
	}
}

func checkInitialSettingsInsert(t *testing.T, dialect data.Dialect, c mappingCase, fields []taggedField,
	byColumn map[string]taggedField, pass int) []string {
	t.Helper()
	where := fmt.Sprintf("%s initial insert", dialect)
	rec, problems := filledRecord(c, fields, pass)

	script := &scriptedDriver{}
	d := scriptedDBFor(t, script, dialect)
	_, err := inTx(context.Background(), d, func(tx *sql.Tx) (any, error) {
		return nil, d.CreateInitialSettings(context.Background(), tx, rec.Interface().(*record.Settings))
	})
	if err != nil {
		return append(problems, fmt.Sprintf("%s: %v", where, err))
	}
	if len(script.statements) != 1 || len(script.execArgs) != 1 || script.queryCount != 0 {
		return append(problems, fmt.Sprintf("%s: %d statements reached the engine, want 1 run as a statement", where, len(script.statements)))
	}
	query, args := script.statements[0], script.execArgs[0]

	m := insertShape.FindStringSubmatch(query)
	if m == nil {
		return append(problems, fmt.Sprintf("%s: the statement is not an INSERT this test reads: %q", where, query))
	}
	if table := parseIdentifier(m[1]).name; table != c.table {
		problems = append(problems, fmt.Sprintf("%s: inserts into %s, want %s", where, table, c.table))
	}
	if m[3] != "" || m[5] != "" {
		problems = append(problems, fmt.Sprintf("%s: the statement asks for an id it names itself: %q", where, query))
	}

	columns := strings.Split(m[2], ",")
	values := strings.Split(m[4], ",")
	if len(columns) != len(values) {
		return append(problems, fmt.Sprintf("%s: %d columns and %d values", where, len(columns), len(values)))
	}
	reader := &placeholderReader{dialect: dialect}
	written := map[string]bool{}
	for i, entry := range columns {
		col := parseIdentifier(entry)
		if written[col.name] {
			problems = append(problems, fmt.Sprintf("%s: writes %s twice", where, col.name))
		}
		written[col.name] = true
		if literalProblems, isLiteral := checkInsertLiteral(where, c, col, values[i]); isLiteral {
			problems = append(problems, literalProblems...)
			continue
		}
		argIndex, err := reader.read(values[i])
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", where, err))
			continue
		}
		problems = append(problems, checkWrittenColumn(where, dialect, rec, byColumn, col, argIndex, args)...)
		if col.name == "id" && argIndex < len(args) && !sameValue(args[argIndex], int64(initialSettingsID)) {
			problems = append(problems, fmt.Sprintf("%s: writes id %v, want %d", where, args[argIndex], initialSettingsID))
		}
	}
	for _, f := range fields {
		if !written[f.column] {
			problems = append(problems, fmt.Sprintf("%s: does not write %s", where, f.column))
		}
	}
	return append(problems, unwrittenLiterals(where, c, written)...)
}

// checkInsertLiteral holds a written column that is one of c's insert literals to its literal,
// and answers whether it is one.
func checkInsertLiteral(where string, c mappingCase, col identifier, value string) ([]string, bool) {
	literal, ok := c.insertLiterals[col.name]
	if !ok {
		return nil, false
	}
	if value = strings.TrimSpace(value); value != literal {
		return []string{fmt.Sprintf("%s: column %s is written %s, want the literal %s", where, col.name, value, literal)}, true
	}
	return nil, true
}

// unwrittenLiterals names each of c's insert literals an insert left out.
func unwrittenLiterals(where string, c mappingCase, written map[string]bool) []string {
	var problems []string
	for column := range c.insertLiterals {
		if !written[column] {
			problems = append(problems, fmt.Sprintf("%s: does not write %s", where, column))
		}
	}
	return problems
}

func checkInsertExtraColumn(where string, c mappingCase, col identifier, argIndex int, args []driver.Value) ([]string, bool) {
	want, ok := c.insertExtraColumns[col.name]
	if !ok {
		return nil, false
	}
	if argIndex >= len(args) {
		return []string{fmt.Sprintf("%s: column %s binds argument %d of %d", where, col.name, argIndex+1, len(args))}, true
	}
	if !sameValue(args[argIndex], want) {
		return []string{fmt.Sprintf("%s: column %s is written %v, want %v", where, col.name, args[argIndex], want)}, true
	}
	return nil, true
}

func unwrittenExtraColumns(where string, c mappingCase, written map[string]bool) []string {
	var problems []string
	for column := range c.insertExtraColumns {
		if !written[column] {
			problems = append(problems, fmt.Sprintf("%s: does not write %s", where, column))
		}
	}
	return problems
}

func distinctManagementID(column string) string {
	switch column {
	case "management_id":
		return "0123456789abcdef0123456789abcdef"
	case "remembered_browser_management_id":
		return "fedcba9876543210fedcba9876543210"
	default:
		return "abcdef0123456789abcdef0123456789"
	}
}

// taggedField is one column of the contract: a field with a `db` tag other than "-".
type taggedField struct {
	column     string
	index      int
	pk         bool
	dontUpdate bool
	withQuote  bool
}

func taggedFields(rt reflect.Type) []taggedField {
	var fields []taggedField
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		column := f.Tag.Get("db")
		if column == "" || column == "-" {
			continue
		}
		tf := taggedField{column: column, index: i}
		for _, tag := range strings.Split(f.Tag.Get("fieldtag"), ",") {
			switch strings.TrimSpace(tag) {
			case "pk":
				tf.pk = true
			case "dont-update":
				tf.dontUpdate = true
			}
		}
		for _, opt := range strings.Split(f.Tag.Get("fieldopt"), ",") {
			if strings.TrimSpace(opt) == "withquote" {
				tf.withQuote = true
			}
		}
		fields = append(fields, tf)
	}
	return fields
}

// distinctString is the value a string column carries in this test: its own name, so no two
// columns of a record carry the same one.
func distinctString(column string) string {
	// The comparison key is derived from the display value at the write boundary.
	switch column {
	case "username":
		return "ExampleUser"
	case "username_key":
		return "exampleuser"
	}
	return "value of " + column
}

// passesFor is how many passes checkMapping makes over a record: two per bit of the largest field
// code, so that any two bool fields hold different values in at least one pass and every bool
// field holds both values in some pass. A bool has two values, so one pass cannot tell a swapped
// pair of bool columns apart; a record carries many of them (#644).
func passesFor(rt reflect.Type) int {
	return 2 * bits.Len(uint(rt.NumField()))
}

// boolFor is the value bool field i holds in pass: bit (pass mod the bit count) of i, inverted in
// the second half of the passes. Two fields' indexes differ in some bit, and the inversion gives
// every field both values.
func boolFor(rt reflect.Type, i int, pass int) bool {
	n := bits.Len(uint(rt.NumField()))
	bit := i>>(pass%n)&1 == 1
	if pass >= n {
		return !bit
	}
	return bit
}

// distinctValue is the value field i of the record carries in this test's pass, as the driver
// hands it over and as the field holds it once scanned. Distinct per field for every type but
// bool, which has two values and is told apart across passes (boolFor); a type it does not know
// is reported rather than guessed, so the record that brings one extends this.
func distinctValue(rt reflect.Type, i int, column string, pass int) (driver.Value, reflect.Value, error) {
	ft := rt.Field(i).Type
	at := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC).Add(time.Duration(i) * time.Hour)
	n := int64(1000 + i)
	b := boolFor(rt, i, pass)
	var dv driver.Value
	var gv any
	switch ft {
	case reflect.TypeOf(int64(0)):
		dv, gv = n, n
	case reflect.TypeOf(int(0)):
		dv, gv = n, int(n)
	case reflect.TypeOf(""):
		if column == "management_id" {
			id := distinctManagementID(column)
			dv, gv = id, id
		} else {
			dv, gv = distinctString(column), distinctString(column)
		}
	case reflect.TypeOf(false):
		dv, gv = b, b
	case reflect.TypeOf((*bool)(nil)):
		dv, gv = b, &b
	case reflect.TypeOf(time.Time{}):
		dv, gv = at, at
	case reflect.TypeOf([]byte(nil)):
		dv, gv = []byte(distinctString(column)), []byte(distinctString(column))
	case reflect.TypeOf(sql.NullTime{}):
		dv, gv = at, sql.NullTime{Time: at, Valid: true}
	case reflect.TypeOf(sql.NullString{}):
		if column == "remembered_browser_management_id" {
			id := distinctManagementID(column)
			dv, gv = id, sql.NullString{String: id, Valid: true}
		} else {
			dv, gv = distinctString(column), sql.NullString{String: distinctString(column), Valid: true}
		}
	case reflect.TypeOf(sql.NullInt64{}):
		dv, gv = n, sql.NullInt64{Int64: n, Valid: true}
	case reflect.TypeOf(sql.NullInt32{}):
		dv, gv = n, sql.NullInt32{Int32: int32(n), Valid: true}
	case reflect.TypeOf(sql.NullBool{}):
		dv, gv = b, sql.NullBool{Bool: b, Valid: true}
	case reflect.TypeOf(record.BrandFooterLinks(nil)):
		// Stored as its JSON text, read back as the list it holds.
		label := distinctString(column)
		dv = `[{"url":"https://example.com/` + column + `","label":"` + label + `","labels":{"de":"` + label + `"}}]`
		gv = record.BrandFooterLinks{{URL: "https://example.com/" + column, Label: label,
			Labels: map[string]string{"de": label}}}
	case reflect.TypeOf((*record.BrandPalette)(nil)):
		// Stored as its JSON text, the mode then each mode's 23 colors by token name in sorted
		// order, read back as the palette it holds.
		dv, gv = mappingPaletteText(), mappingPalette()
	default:
		// A named string type, such as record.ACRLevel, is stored and scanned as its string, and a
		// named int type, such as record.PasswordPolicy, as its number.
		if ft.Kind() == reflect.String {
			return distinctString(column), reflect.ValueOf(distinctString(column)).Convert(ft), nil
		}
		if ft.Kind() == reflect.Int {
			return n, reflect.ValueOf(int(n)).Convert(ft), nil
		}
		return nil, reflect.Value{}, fmt.Errorf("no distinct value is written for a %s field (column %s)", ft, column)
	}
	return dv, reflect.ValueOf(gv), nil
}

// identifier is one column or table name as a statement spells it.
type identifier struct {
	name  string
	quote string
}

func parseIdentifier(s string) identifier {
	s = strings.TrimSpace(s)
	for _, q := range []string{"`", `"`} {
		if len(s) >= 2 && strings.HasPrefix(s, q) && strings.HasSuffix(s, q) {
			return identifier{name: s[1 : len(s)-1], quote: q}
		}
	}
	return identifier{name: s}
}

// parseColumn reads one entry of a select list, which may be qualified by its table.
func parseColumn(s string, table string) identifier {
	s = strings.TrimSpace(s)
	for _, prefix := range []string{table + ".", `"` + table + `".`, "`" + table + "`."} {
		s = strings.TrimPrefix(s, prefix)
	}
	return parseIdentifier(s)
}

// quoteProblems holds an identifier to the engine's quoting: MySQL quotes with backticks and the
// other three with double quotes, and a column tagged withquote is a reserved word somewhere and
// must be quoted on every engine.
func quoteProblems(dialect data.Dialect, id identifier, field taggedField, where string) []string {
	want := `"`
	if dialect == data.MySQL {
		want = "`"
	}
	var problems []string
	if id.quote != "" && id.quote != want {
		problems = append(problems, fmt.Sprintf("%s: column %s is quoted with %s, which %s does not quote with", where, id.name, id.quote, dialect))
	}
	if field.withQuote && id.quote == "" {
		problems = append(problems, fmt.Sprintf("%s: column %s is tagged withquote and is not quoted", where, id.name))
	}
	return problems
}

var (
	selectList    = regexp.MustCompile(`(?s)^SELECT (.+?) FROM (\S+)`)
	insertShape   = regexp.MustCompile(`(?s)^INSERT INTO (\S+) \((.+?)\)( OUTPUT INSERTED\.id)? VALUES \((.+?)\)( RETURNING id)?$`)
	updateShape   = regexp.MustCompile(`(?s)^UPDATE (\S+) SET (.+) WHERE (.+)$`)
	numberedParam = regexp.MustCompile(`^(\$|@p)([1-9][0-9]*)$`)
)

// placeholderIndexes reads a run of placeholders in the dialect's style and answers the argument
// each one binds, counting the `?`s before it on the two engines that do not number theirs.
type placeholderReader struct {
	dialect data.Dialect
	next    int
}

func (p *placeholderReader) read(s string) (int, error) {
	s = strings.TrimSpace(s)
	switch p.dialect {
	case data.SQLite, data.MySQL:
		if s != "?" {
			return 0, fmt.Errorf("placeholder %q is not %s's ?", s, p.dialect)
		}
		p.next++
		return p.next - 1, nil
	}
	m := numberedParam.FindStringSubmatch(s)
	want := "$"
	if p.dialect == data.MSSQL {
		want = "@p"
	}
	if m == nil || m[1] != want {
		return 0, fmt.Errorf("placeholder %q is not %s's %sN", s, p.dialect, want)
	}
	n, _ := strconv.Atoi(m[2])
	return n - 1, nil
}

// driverValueOf is a field's value as database/sql hands it to the driver.
func driverValueOf(v reflect.Value) (driver.Value, error) {
	if valuer, ok := v.Interface().(driver.Valuer); ok {
		return valuer.Value()
	}
	return driver.DefaultParameterConverter.ConvertValue(v.Interface())
}

func sameValue(a, b any) bool {
	if at, ok := a.(time.Time); ok {
		bt, ok := b.(time.Time)
		return ok && at.Equal(bt)
	}
	return reflect.DeepEqual(a, b)
}

// checkMapping runs every read and both whole-row writes of c on dialect's text, and answers what
// does not match the tags, one line per problem.
func checkMapping(t *testing.T, dialect data.Dialect, c mappingCase) []string {
	t.Helper()
	fields := taggedFields(c.record)
	byColumn := map[string]taggedField{}
	for _, f := range fields {
		byColumn[f.column] = f
	}

	var problems []string
	seen := map[string]bool{}
	for pass := 0; pass < passesFor(c.record); pass++ {
		var found []string
		for name, read := range c.reads {
			found = append(found, checkRead(t, dialect, c, fields, byColumn, name, read, nil, pass)...)
		}
		for name, partial := range c.readsWithout {
			omitted := map[string]bool{}
			for _, column := range partial.omits {
				omitted[column] = true
			}
			found = append(found, checkRead(t, dialect, c, fields, byColumn, name, partial.read, omitted, pass)...)
		}
		if c.upsert != nil {
			found = append(found, checkUpsert(t, dialect, c, fields, byColumn, pass)...)
		} else if c.insert != nil {
			found = append(found, checkInsert(t, dialect, c, fields, byColumn, pass)...)
		}
		if c.update != nil {
			found = append(found, checkUpdate(t, dialect, c, fields, byColumn, pass)...)
		}
		// A problem that does not depend on the pass is reported once.
		for _, problem := range found {
			if !seen[problem] {
				seen[problem] = true
				problems = append(problems, problem)
			}
		}
	}
	return problems
}

func checkRead(t *testing.T, dialect data.Dialect, c mappingCase, fields []taggedField,
	byColumn map[string]taggedField, name string, read func(context.Context, *Database) (any, error),
	omitted map[string]bool, pass int) []string {
	t.Helper()
	where := fmt.Sprintf("%s %s", dialect, name)
	var problems []string

	script := &scriptedDriver{}
	script.answer = func(query string, _ []driver.Value) *scriptedRows {
		query = unparenthesizedUnion(query)
		problems = append(problems, unionProblems(where, query)...)
		m := selectList.FindStringSubmatch(query)
		if m == nil {
			problems = append(problems, fmt.Sprintf("%s: the statement is not a SELECT this test reads: %q", where, query))
			return &scriptedRows{}
		}
		// A paged read counts the rows beside the page, which selects no field of the record.
		if strings.EqualFold(strings.TrimSpace(m[1]), "count(*)") {
			return &scriptedRows{cols: []string{"count"}, values: [][]driver.Value{{int64(1)}}}
		}
		selected := map[string]bool{}
		row := &scriptedRows{values: [][]driver.Value{{}}}
		for _, entry := range strings.Split(m[1], ",") {
			id := parseColumn(entry, c.table)
			field, known := byColumn[id.name]
			if !known {
				problems = append(problems, fmt.Sprintf("%s: selects %s, which no field is tagged with", where, id.name))
				row.cols = append(row.cols, id.name)
				row.values[0] = append(row.values[0], nil)
				continue
			}
			if selected[id.name] {
				problems = append(problems, fmt.Sprintf("%s: selects %s twice", where, id.name))
			}
			if omitted[id.name] {
				problems = append(problems, fmt.Sprintf("%s: selects %s, which it leaves out", where, id.name))
			}
			selected[id.name] = true
			problems = append(problems, quoteProblems(dialect, id, field, where)...)
			dv, _, err := distinctValue(c.record, field.index, field.column, pass)
			if err != nil {
				problems = append(problems, where+": "+err.Error())
			}
			row.cols = append(row.cols, id.name)
			row.values[0] = append(row.values[0], dv)
		}
		for _, f := range fields {
			if !selected[f.column] && !omitted[f.column] {
				problems = append(problems, fmt.Sprintf("%s: does not select %s", where, f.column))
			}
		}
		return row
	}

	got, err := read(context.Background(), scriptedDBFor(t, script, dialect))
	if err != nil {
		return append(problems, fmt.Sprintf("%s: %v", where, err))
	}
	if got == nil || reflect.ValueOf(got).IsNil() {
		return append(problems, fmt.Sprintf("%s: answered no record", where))
	}
	rv := reflect.ValueOf(got).Elem()
	for _, f := range fields {
		if omitted[f.column] {
			if have := rv.Field(f.index); !have.IsZero() {
				problems = append(problems, fmt.Sprintf("%s: field %s holds %v, want the zero value of a column it leaves out",
					where, c.record.Field(f.index).Name, have.Interface()))
			}
			continue
		}
		_, want, err := distinctValue(c.record, f.index, f.column, pass)
		if err != nil {
			continue
		}
		if have := rv.Field(f.index).Interface(); !reflect.DeepEqual(have, want.Interface()) {
			problems = append(problems, fmt.Sprintf("%s: field %s holds %v, want %v, the value of column %s",
				where, c.record.Field(f.index).Name, have, want.Interface(), f.column))
		}
	}
	return problems
}

// unparenthesizedUnion is a UNION ALL of parenthesized branches, as MySQL's locking read of one
// spells it, "(SELECT ... FOR UPDATE) UNION ALL (SELECT ... FOR UPDATE)", with each branch's
// parentheses and locking clause taken off, so its select lists are read as any union's are. Any
// other statement is answered as it is.
func unparenthesizedUnion(query string) string {
	if !strings.HasPrefix(query, "(SELECT ") || !strings.HasSuffix(query, ")") {
		return query
	}
	branches := strings.Split(query[1:len(query)-1], ") UNION ALL (")
	for i := range branches {
		branches[i] = strings.TrimSuffix(branches[i], " FOR UPDATE")
	}
	return strings.Join(branches, " UNION ALL ")
}

// unionProblems holds every branch of a UNION ALL to selecting the list its first branch selects,
// from the same table. The scripted row follows the first branch's list, so a later branch naming
// the same columns in another order would land its values in the wrong fields unseen.
func unionProblems(where string, query string) []string {
	branches := strings.Split(query, " UNION ALL ")
	first := selectList.FindStringSubmatch(branches[0])
	var problems []string
	for i, branch := range branches[1:] {
		m := selectList.FindStringSubmatch(branch)
		switch {
		case m == nil:
			problems = append(problems, fmt.Sprintf("%s: branch %d of the union is not a SELECT this test reads: %q", where, i+2, branch))
		case first == nil || m[1] != first[1] || m[2] != first[2]:
			problems = append(problems, fmt.Sprintf("%s: branch %d of the union selects another list than the first", where, i+2))
		}
	}
	return problems
}

// filledRecord is a new record whose every tagged field holds its distinct value.
func filledRecord(c mappingCase, fields []taggedField, pass int) (reflect.Value, []string) {
	rec := reflect.New(c.record)
	var problems []string
	for _, f := range fields {
		_, gv, err := distinctValue(c.record, f.index, f.column, pass)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		rec.Elem().Field(f.index).Set(gv)
	}
	return rec, problems
}

// checkWrittenColumn holds one written column to the field tagged with it: the value bound to its
// placeholder must be the field's value as it stood when the write returned.
func checkWrittenColumn(where string, dialect data.Dialect, rec reflect.Value, byColumn map[string]taggedField,
	col identifier, argIndex int, args []driver.Value) []string {
	field, known := byColumn[col.name]
	if !known {
		return []string{fmt.Sprintf("%s: writes %s, which no field is tagged with", where, col.name)}
	}
	problems := quoteProblems(dialect, col, field, where)
	if argIndex >= len(args) {
		return append(problems, fmt.Sprintf("%s: column %s binds argument %d of %d", where, col.name, argIndex+1, len(args)))
	}
	want, err := driverValueOf(rec.Elem().Field(field.index))
	if err != nil {
		return append(problems, fmt.Sprintf("%s: %v", where, err))
	}
	if !sameValue(args[argIndex], want) {
		problems = append(problems, fmt.Sprintf("%s: column %s is written %v, want %v, the value of the field tagged with it",
			where, col.name, args[argIndex], want))
	}
	return problems
}

// newID is the id the scripted engine reports for every insert.
const newID = 4242

func checkInsert(t *testing.T, dialect data.Dialect, c mappingCase, fields []taggedField,
	byColumn map[string]taggedField, pass int) []string {
	t.Helper()
	where := fmt.Sprintf("%s insert", dialect)
	rec, problems := filledRecord(c, fields, pass)

	script := &scriptedDriver{execs: []*scriptedExec{{rowsAffected: 1, lastInsertID: newID}}}
	script.answer = func(string, []driver.Value) *scriptedRows {
		return &scriptedRows{cols: []string{"id"}, values: [][]driver.Value{{int64(newID)}}}
	}
	if err := c.insert(context.Background(), scriptedDBFor(t, script, dialect), rec.Interface()); err != nil {
		return append(problems, fmt.Sprintf("%s: %v", where, err))
	}
	if len(script.statements) != 1 {
		return append(problems, fmt.Sprintf("%s: %d statements reached the engine, want 1", where, len(script.statements)))
	}
	query := script.statements[0]

	// Where the new id comes back is the engine's own grammar: a row on PostgreSQL and SQL Server,
	// whose drivers refuse LastInsertId, and LastInsertId on SQLite and MySQL.
	args := script.execArgs
	switch dialect {
	case data.Postgres, data.MSSQL:
		args = script.queryArgs
		if script.queryCount != 1 {
			problems = append(problems, fmt.Sprintf("%s: the insert did not run as a query answering its id", where))
		}
	default:
		if script.execCount != 1 {
			problems = append(problems, fmt.Sprintf("%s: the insert did not run as a statement", where))
		}
	}
	if len(args) != 1 {
		return append(problems, fmt.Sprintf("%s: no arguments were recorded", where))
	}

	m := insertShape.FindStringSubmatch(query)
	if m == nil {
		return append(problems, fmt.Sprintf("%s: the statement is not an INSERT this test reads: %q", where, query))
	}
	if table := parseIdentifier(m[1]).name; table != c.table {
		problems = append(problems, fmt.Sprintf("%s: inserts into %s, want %s", where, table, c.table))
	}
	output, returning := m[3] != "", m[5] != ""
	if output != (dialect == data.MSSQL) || returning != (dialect == data.Postgres) {
		problems = append(problems, fmt.Sprintf("%s: the statement does not answer the new id in %s's own grammar: %q", where, dialect, query))
	}

	columns := strings.Split(m[2], ",")
	values := strings.Split(m[4], ",")
	if len(columns) != len(values) {
		return append(problems, fmt.Sprintf("%s: %d columns and %d values", where, len(columns), len(values)))
	}
	reader := &placeholderReader{dialect: dialect}
	written := map[string]bool{}
	for i, entry := range columns {
		col := parseIdentifier(entry)
		if written[col.name] {
			problems = append(problems, fmt.Sprintf("%s: writes %s twice", where, col.name))
		}
		written[col.name] = true
		if literalProblems, isLiteral := checkInsertLiteral(where, c, col, values[i]); isLiteral {
			problems = append(problems, literalProblems...)
			continue
		}
		argIndex, err := reader.read(values[i])
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", where, err))
			continue
		}
		if extraProblems, isExtra := checkInsertExtraColumn(where, c, col, argIndex, args[0]); isExtra {
			problems = append(problems, extraProblems...)
			continue
		}
		problems = append(problems, checkWrittenColumn(where, dialect, rec, byColumn, col, argIndex, args[0])...)
	}
	for _, f := range fields {
		switch {
		case f.pk && written[f.column]:
			problems = append(problems, fmt.Sprintf("%s: writes the primary key %s", where, f.column))
		case !f.pk && !written[f.column]:
			problems = append(problems, fmt.Sprintf("%s: does not write %s", where, f.column))
		}
	}
	problems = append(problems, unwrittenLiterals(where, c, written)...)
	problems = append(problems, unwrittenExtraColumns(where, c, written)...)

	if id := rec.Elem().FieldByName("ID"); !id.IsValid() || id.Int() != newID {
		problems = append(problems, fmt.Sprintf("%s: the record's ID is not the id the engine answered, %d", where, newID))
	}
	return problems
}

// The shapes of an insert that replaces the row its key already names, one per grammar: SQLite and
// PostgreSQL's ON CONFLICT, MySQL's ON DUPLICATE KEY UPDATE, which binds each replaced value again
// and keeps the replaced row's id as the one the driver reports, and SQL Server's MERGE, which binds
// each value once, into a source row its insert and its replace both read.
var (
	onConflictShape = regexp.MustCompile(`(?s)^INSERT INTO (\S+) \((.+?)\) VALUES \((.+?)\) ` +
		`ON CONFLICT \((.+?)\) DO UPDATE SET (.+) RETURNING id$`)
	onDuplicateKeyShape = regexp.MustCompile(`(?s)^INSERT INTO (\S+) \((.+?)\) VALUES \((.+?)\) ` +
		`ON DUPLICATE KEY UPDATE id = LAST_INSERT_ID\(id\), (.+)$`)
	mergeShape = regexp.MustCompile(`(?s)^MERGE INTO (\S+) WITH \(HOLDLOCK\) AS target ` +
		`USING \(VALUES \((.+?)\)\) AS source \((.+?)\) ON (.+?) ` +
		`WHEN MATCHED THEN UPDATE SET (.+?) WHEN NOT MATCHED THEN INSERT \((.+?)\) VALUES \((.+?)\) ` +
		`OUTPUT INSERTED\.id;$`)
)

// checkUpsert holds an insert-or-replace to the tags as checkInsert and checkUpdate hold their
// statements: its insert writes every tagged column but the primary key, each from its field; its
// replace writes every column the whole-row UPDATE would, each from the value the insert was given
// for that same column, and no dont-update one; it decides on the record's key; and the record's
// ID is the id the engine answered.
func checkUpsert(t *testing.T, dialect data.Dialect, c mappingCase, fields []taggedField,
	byColumn map[string]taggedField, pass int) []string {
	t.Helper()
	where := fmt.Sprintf("%s upsert", dialect)
	rec, problems := filledRecord(c, fields, pass)

	script := &scriptedDriver{execs: []*scriptedExec{{rowsAffected: 1, lastInsertID: newID}}}
	script.answer = func(string, []driver.Value) *scriptedRows {
		return &scriptedRows{cols: []string{"id"}, values: [][]driver.Value{{int64(newID)}}}
	}
	if err := c.upsert(context.Background(), scriptedDBFor(t, script, dialect), rec.Interface()); err != nil {
		return append(problems, fmt.Sprintf("%s: %v", where, err))
	}
	if len(script.statements) != 1 {
		return append(problems, fmt.Sprintf("%s: %d statements reached the engine, want 1", where, len(script.statements)))
	}
	query := script.statements[0]

	// The id comes back as a row from RETURNING or OUTPUT, and on MySQL as the driver's last
	// insert id.
	args := script.queryArgs
	if dialect == data.MySQL {
		args = script.execArgs
		if script.execCount != 1 {
			problems = append(problems, fmt.Sprintf("%s: the upsert did not run as a statement", where))
		}
	} else if script.queryCount != 1 {
		problems = append(problems, fmt.Sprintf("%s: the upsert did not run as a query answering its id", where))
	}
	if len(args) != 1 {
		return append(problems, fmt.Sprintf("%s: no arguments were recorded", where))
	}

	// What each grammar names: the table, the inserted columns and the values bound to them, the
	// key, and the replace's assignments. replaced reads one assignment's right-hand side and
	// answers the column whose incoming value it is, or the field's value it binds.
	var table, key string
	var insertColumns, insertValues, assignments []string
	reader := &placeholderReader{dialect: dialect}
	var replaced func(col identifier, rhs string) []string
	incoming := func(what string, prefix string) func(identifier, string) []string {
		return func(col identifier, rhs string) []string {
			rhs = strings.TrimSpace(rhs)
			if len(rhs) <= len(prefix) || !strings.EqualFold(rhs[:len(prefix)], prefix) {
				return []string{fmt.Sprintf("%s: %s takes %s from %q, not from %s<column>", where, what, col.name, rhs, prefix)}
			}
			if from := parseIdentifier(rhs[len(prefix):]); from.name != col.name {
				return []string{fmt.Sprintf("%s: %s takes %s from the value given for %s", where, what, col.name, from.name)}
			}
			return nil
		}
	}
	switch dialect {
	case data.SQLite, data.Postgres:
		m := onConflictShape.FindStringSubmatch(query)
		if m == nil {
			return append(problems, fmt.Sprintf("%s: the statement is not an INSERT ... ON CONFLICT this test reads: %q", where, query))
		}
		table, key = m[1], m[4]
		insertColumns, insertValues, assignments = strings.Split(m[2], ","), strings.Split(m[3], ","), strings.Split(m[5], ",")
		replaced = incoming("the replace", "excluded.")
	case data.MySQL:
		m := onDuplicateKeyShape.FindStringSubmatch(query)
		if m == nil {
			return append(problems, fmt.Sprintf("%s: the statement is not an INSERT ... ON DUPLICATE KEY UPDATE this test reads: %q", where, query))
		}
		table = m[1]
		insertColumns, insertValues, assignments = strings.Split(m[2], ","), strings.Split(m[3], ","), strings.Split(m[4], ",")
		// The replace binds its values after the insert's, so the reader goes on counting.
		replaced = func(col identifier, rhs string) []string {
			argIndex, err := reader.read(rhs)
			if err != nil {
				return []string{fmt.Sprintf("%s: %v", where, err)}
			}
			return checkWrittenColumn(where+" replace", dialect, rec, byColumn, col, argIndex, args[0])
		}
	case data.MSSQL:
		m := mergeShape.FindStringSubmatch(query)
		if m == nil {
			return append(problems, fmt.Sprintf("%s: the statement is not a MERGE this test reads: %q", where, query))
		}
		table = m[1]
		// The values bind to the source row's columns, and the insert writes each column from the
		// source's own.
		insertColumns, insertValues, assignments = strings.Split(m[3], ","), strings.Split(m[2], ","), strings.Split(m[5], ",")
		replaced = incoming("the replace", "source.")
		into, from := strings.Split(m[6], ","), strings.Split(m[7], ",")
		if len(into) != len(from) {
			problems = append(problems, fmt.Sprintf("%s: the MERGE's insert has %d columns and %d values", where, len(into), len(from)))
		} else {
			inserted := map[string]bool{}
			check := incoming("the MERGE's insert", "source.")
			for i := range into {
				col := parseIdentifier(into[i])
				inserted[col.name] = true
				problems = append(problems, check(col, from[i])...)
			}
			for _, entry := range insertColumns {
				if col := parseIdentifier(entry); !inserted[col.name] {
					problems = append(problems, fmt.Sprintf("%s: the MERGE's insert does not write %s", where, col.name))
				}
			}
		}
		var conditions []string
		for _, condition := range strings.Split(m[4], " AND ") {
			sides := strings.SplitN(condition, "=", 2)
			if len(sides) != 2 {
				problems = append(problems, fmt.Sprintf("%s: the MERGE's condition %q is not an equality", where, condition))
				continue
			}
			col := parseIdentifier(strings.TrimPrefix(strings.TrimSpace(sides[0]), "target."))
			problems = append(problems, incoming("the MERGE's condition", "source.")(col, sides[1])...)
			conditions = append(conditions, col.name)
		}
		key = strings.Join(conditions, ", ")
	}

	if name := parseIdentifier(table).name; name != c.table {
		problems = append(problems, fmt.Sprintf("%s: writes %s, want %s", where, name, c.table))
	}
	if dialect != data.MySQL {
		var named []string
		for _, entry := range strings.Split(key, ",") {
			named = append(named, parseIdentifier(entry).name)
		}
		if !slices.Equal(named, c.upsertKey) {
			problems = append(problems, fmt.Sprintf("%s: replaces the row %v names, want %v", where, named, c.upsertKey))
		}
	}

	// The insert: every tagged column but the primary key, each from its field.
	if len(insertColumns) != len(insertValues) {
		return append(problems, fmt.Sprintf("%s: %d columns and %d values", where, len(insertColumns), len(insertValues)))
	}
	written := map[string]bool{}
	for i, entry := range insertColumns {
		col := parseIdentifier(entry)
		if written[col.name] {
			problems = append(problems, fmt.Sprintf("%s: writes %s twice", where, col.name))
		}
		written[col.name] = true
		argIndex, err := reader.read(insertValues[i])
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", where, err))
			continue
		}
		problems = append(problems, checkWrittenColumn(where, dialect, rec, byColumn, col, argIndex, args[0])...)
	}
	for _, f := range fields {
		switch {
		case f.pk && written[f.column]:
			problems = append(problems, fmt.Sprintf("%s: writes the primary key %s", where, f.column))
		case !f.pk && !written[f.column]:
			problems = append(problems, fmt.Sprintf("%s: does not write %s", where, f.column))
		}
	}

	// The replace: what the whole-row UPDATE would write, each from its own incoming value.
	assigned := map[string]bool{}
	for _, assignment := range assignments {
		parts := strings.SplitN(assignment, "=", 2)
		if len(parts) != 2 {
			problems = append(problems, fmt.Sprintf("%s: %q is not an assignment", where, assignment))
			continue
		}
		col := parseIdentifier(parts[0])
		if assigned[col.name] {
			problems = append(problems, fmt.Sprintf("%s: the replace writes %s twice", where, col.name))
		}
		assigned[col.name] = true
		field, known := byColumn[col.name]
		if !known {
			problems = append(problems, fmt.Sprintf("%s: the replace writes %s, which no field is tagged with", where, col.name))
			continue
		}
		problems = append(problems, quoteProblems(dialect, col, field, where)...)
		problems = append(problems, replaced(col, parts[1])...)
	}
	for _, f := range fields {
		switch {
		case f.pk && assigned[f.column]:
			problems = append(problems, fmt.Sprintf("%s: the replace writes the primary key %s", where, f.column))
		case f.dontUpdate && assigned[f.column]:
			problems = append(problems, fmt.Sprintf("%s: the replace writes %s, which is tagged dont-update", where, f.column))
		case !f.pk && !f.dontUpdate && !assigned[f.column]:
			problems = append(problems, fmt.Sprintf("%s: the replace does not write %s", where, f.column))
		}
	}

	if id := rec.Elem().FieldByName("ID"); !id.IsValid() || id.Int() != newID {
		problems = append(problems, fmt.Sprintf("%s: the record's ID is not the id the engine answered, %d", where, newID))
	}
	return problems
}

func checkUpdate(t *testing.T, dialect data.Dialect, c mappingCase, fields []taggedField,
	byColumn map[string]taggedField, pass int) []string {
	t.Helper()
	where := fmt.Sprintf("%s update", dialect)
	rec, problems := filledRecord(c, fields, pass)

	script := &scriptedDriver{}
	if err := c.update(context.Background(), scriptedDBFor(t, script, dialect), rec.Interface()); err != nil {
		return append(problems, fmt.Sprintf("%s: %v", where, err))
	}
	if len(script.statements) != 1 || len(script.execArgs) != 1 {
		return append(problems, fmt.Sprintf("%s: %d statements reached the engine, want 1", where, len(script.statements)))
	}
	query, args := script.statements[0], script.execArgs[0]

	m := updateShape.FindStringSubmatch(query)
	if m == nil {
		return append(problems, fmt.Sprintf("%s: the statement is not an UPDATE this test reads: %q", where, query))
	}
	if table := parseIdentifier(m[1]).name; table != c.table {
		problems = append(problems, fmt.Sprintf("%s: updates %s, want %s", where, table, c.table))
	}

	reader := &placeholderReader{dialect: dialect}
	written := map[string]bool{}
	for _, assignment := range strings.Split(m[2], ",") {
		parts := strings.SplitN(assignment, "=", 2)
		if len(parts) != 2 {
			problems = append(problems, fmt.Sprintf("%s: %q is not an assignment", where, assignment))
			continue
		}
		col := parseIdentifier(parts[0])
		if written[col.name] {
			problems = append(problems, fmt.Sprintf("%s: writes %s twice", where, col.name))
		}
		written[col.name] = true
		argIndex, err := reader.read(parts[1])
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", where, err))
			continue
		}
		problems = append(problems, checkWrittenColumn(where, dialect, rec, byColumn, col, argIndex, args)...)
	}
	for _, f := range fields {
		switch {
		case f.pk && written[f.column]:
			problems = append(problems, fmt.Sprintf("%s: writes the primary key %s", where, f.column))
		case f.dontUpdate && written[f.column]:
			problems = append(problems, fmt.Sprintf("%s: writes %s, which is tagged dont-update", where, f.column))
		case !f.pk && !f.dontUpdate && !written[f.column]:
			problems = append(problems, fmt.Sprintf("%s: does not write %s", where, f.column))
		}
	}

	// The row addressed is the record's own: WHERE id = <its ID>.
	condition := strings.SplitN(m[3], "=", 2)
	if len(condition) != 2 || parseIdentifier(condition[0]).name != "id" {
		return append(problems, fmt.Sprintf("%s: the row is not addressed by id alone: %q", where, m[3]))
	}
	argIndex, err := reader.read(condition[1])
	if err != nil {
		return append(problems, fmt.Sprintf("%s: %v", where, err))
	}
	return append(problems, checkWrittenColumn(where+" WHERE", dialect, rec, byColumn,
		identifier{name: "id"}, argIndex, args)...)
}

// The checker's own cases, over a made-up record whose hand-written SQL is right on every
// engine, and then wrong in each of the ways decision 3 names. Without these the test above would
// pass on a checker that had stopped reading anything.

type widget struct {
	ID        int64        `db:"id" fieldtag:"pk"`
	CreatedAt sql.NullTime `db:"created_at" fieldtag:"dont-update"`
	Name      string       `db:"name"`
	Label     string       `db:"label"`
	Key       string       `db:"key" fieldopt:"withquote"`
	Enabled   bool         `db:"enabled"`
	Visible   bool         `db:"visible"`
	Parent    record.Group `db:"-"`
}

// widgetSQL is a widget's hand-written SQL; each case below breaks one piece of it.
type widgetSQL struct {
	columns columnList
	scan    func(rowScanner, *widget) error
	insert  statement
	update  statement
}

func rightWidgetSQL() widgetSQL {
	return widgetSQL{
		columns: columnList{
			sqlite:   `id, created_at, name, label, "key", enabled, visible`,
			mysql:    "id, created_at, name, label, `key`, enabled, visible",
			postgres: `id, created_at, name, label, "key", enabled, visible`,
			mssql:    `id, created_at, name, label, "key", enabled, visible`,
		},
		scan: func(r rowScanner, w *widget) error {
			return r.Scan(&w.ID, &w.CreatedAt, &w.Name, &w.Label, &w.Key, &w.Enabled, &w.Visible)
		},
		insert: statement{
			sqlite:   `INSERT INTO widgets (created_at, name, label, "key", enabled, visible) VALUES (?, ?, ?, ?, ?, ?)`,
			mysql:    "INSERT INTO widgets (created_at, name, label, `key`, enabled, visible) VALUES (?, ?, ?, ?, ?, ?)",
			postgres: `INSERT INTO widgets (created_at, name, label, "key", enabled, visible) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
			mssql:    `INSERT INTO widgets (created_at, name, label, "key", enabled, visible) OUTPUT INSERTED.id VALUES (@p1, @p2, @p3, @p4, @p5, @p6)`,
		},
		update: statement{
			sqlite:   `UPDATE widgets SET name = ?, label = ?, "key" = ?, enabled = ?, visible = ? WHERE id = ?`,
			mysql:    "UPDATE widgets SET name = ?, label = ?, `key` = ?, enabled = ?, visible = ? WHERE id = ?",
			postgres: `UPDATE widgets SET name = $1, label = $2, "key" = $3, enabled = $4, visible = $5 WHERE id = $6`,
			mssql:    `UPDATE widgets SET name = @p1, label = @p2, "key" = @p3, enabled = @p4, visible = @p5 WHERE id = @p6`,
		},
	}
}

func widgetMapping(w widgetSQL) mappingCase {
	return mappingCase{
		name:   "widget",
		table:  "widgets",
		record: reflect.TypeOf(widget{}),
		reads: map[string]func(ctx context.Context, d *Database) (any, error){
			"read": func(ctx context.Context, d *Database) (any, error) {
				rows, err := d.QuerySQL(ctx, nil, "SELECT "+w.columns.text(d.Dialect)+" FROM widgets WHERE id = 1")
				if err != nil {
					return nil, err
				}
				defer func() { _ = rows.Close() }()
				var got widget
				if !rows.Next() {
					return nil, rows.Err()
				}
				return &got, w.scan(rows, &got)
			},
		},
		insert: func(ctx context.Context, d *Database, rec any) error {
			v := rec.(*widget)
			id, err := d.insert(ctx, nil, w.insert, "widget", v.CreatedAt, v.Name, v.Label, v.Key, v.Enabled, v.Visible)
			v.ID = id
			return err
		},
		update: func(ctx context.Context, d *Database, rec any) error {
			v := rec.(*widget)
			_, err := d.ExecSQL(ctx, nil, w.update.text(d.Dialect), v.Name, v.Label, v.Key, v.Enabled, v.Visible, v.ID)
			return err
		},
	}
}

func TestRecordMapping_TheCheckerPassesRightSQLOnEveryEngine(t *testing.T) {
	for _, dialect := range allDialects {
		t.Run(string(dialect), func(t *testing.T) {
			problems := checkMapping(t, dialect, widgetMapping(rightWidgetSQL()))
			assert.Empty(t, problems, "\n%s", strings.Join(problems, "\n"))
		})
	}
}

func TestRecordMapping_TheCheckerRefusesAColumnMissingFromTheList(t *testing.T) {
	w := rightWidgetSQL()
	w.columns.postgres = `id, created_at, name, "key", enabled, visible`
	w.scan = func(r rowScanner, v *widget) error {
		return r.Scan(&v.ID, &v.CreatedAt, &v.Name, &v.Key, &v.Enabled, &v.Visible)
	}

	problems := checkMapping(t, data.Postgres, widgetMapping(w))
	require.NotEmpty(t, problems)
	assert.Contains(t, strings.Join(problems, "\n"), "postgres read: does not select label")
}

func TestRecordMapping_TheCheckerRefusesAFieldScannedOutOfOrder(t *testing.T) {
	w := rightWidgetSQL()
	w.scan = func(r rowScanner, v *widget) error {
		return r.Scan(&v.ID, &v.CreatedAt, &v.Label, &v.Name, &v.Key, &v.Enabled, &v.Visible)
	}

	problems := checkMapping(t, data.MySQL, widgetMapping(w))
	require.NotEmpty(t, problems)
	joined := strings.Join(problems, "\n")
	assert.Contains(t, joined, "field Name holds value of label")
	assert.Contains(t, joined, "field Label holds value of name")
}

func TestRecordMapping_TheCheckerRefusesAnUpdateWritingADontUpdateColumn(t *testing.T) {
	w := rightWidgetSQL()
	w.update.mssql = `UPDATE widgets SET created_at = @p1, name = @p2, label = @p3, "key" = @p4, enabled = @p5, visible = @p6 WHERE id = @p7`
	broken := widgetMapping(w)
	broken.update = func(ctx context.Context, d *Database, rec any) error {
		v := rec.(*widget)
		_, err := d.ExecSQL(ctx, nil, w.update.text(d.Dialect), v.CreatedAt, v.Name, v.Label, v.Key, v.Enabled, v.Visible, v.ID)
		return err
	}

	problems := checkMapping(t, data.MSSQL, broken)
	require.NotEmpty(t, problems)
	assert.Contains(t, strings.Join(problems, "\n"), "mssql update: writes created_at, which is tagged dont-update")
}

func TestRecordMapping_TheCheckerRefusesAWrittenValueFromAnotherField(t *testing.T) {
	broken := widgetMapping(rightWidgetSQL())
	broken.insert = func(ctx context.Context, d *Database, rec any) error {
		v := rec.(*widget)
		id, err := d.insert(ctx, nil, rightWidgetSQL().insert, "widget", v.CreatedAt, v.Label, v.Name, v.Key, v.Enabled, v.Visible)
		v.ID = id
		return err
	}

	problems := checkMapping(t, data.SQLite, broken)
	require.NotEmpty(t, problems)
	assert.Contains(t, strings.Join(problems, "\n"), "sqlite insert: column name is written value of label")
}

func TestRecordMapping_TheCheckerRefusesTheOtherEnginesQuote(t *testing.T) {
	w := rightWidgetSQL()
	w.columns.mysql = `id, created_at, name, label, "key", enabled, visible`

	problems := checkMapping(t, data.MySQL, widgetMapping(w))
	assert.Contains(t, strings.Join(problems, "\n"), `mysql read: column key is quoted with ", which mysql does not quote with`)
}

func TestRecordMapping_TheCheckerRefusesAnInsertNotAnsweringItsIDInTheEnginesGrammar(t *testing.T) {
	w := rightWidgetSQL()
	w.insert.postgres = `INSERT INTO widgets (created_at, name, label, "key", enabled, visible) VALUES ($1, $2, $3, $4, $5, $6)`

	problems := checkMapping(t, data.Postgres, widgetMapping(w))
	assert.Contains(t, strings.Join(problems, "\n"), "postgres insert: the statement does not answer the new id in postgres's own grammar")
}

func TestRecordMapping_TheCheckerRefusesTwoBoolColumnsScannedSwapped(t *testing.T) {
	w := rightWidgetSQL()
	w.scan = func(r rowScanner, v *widget) error {
		return r.Scan(&v.ID, &v.CreatedAt, &v.Name, &v.Label, &v.Key, &v.Visible, &v.Enabled)
	}

	problems := checkMapping(t, data.Postgres, widgetMapping(w))
	require.NotEmpty(t, problems)
	joined := strings.Join(problems, "\n")
	assert.Contains(t, joined, "field Enabled holds")
	assert.Contains(t, joined, "field Visible holds")
}

func TestRecordMapping_TheCheckerRefusesTwoBoolValuesWrittenSwapped(t *testing.T) {
	broken := widgetMapping(rightWidgetSQL())
	broken.update = func(ctx context.Context, d *Database, rec any) error {
		v := rec.(*widget)
		_, err := d.ExecSQL(ctx, nil, rightWidgetSQL().update.text(d.Dialect), v.Name, v.Label, v.Key, v.Visible, v.Enabled, v.ID)
		return err
	}

	problems := checkMapping(t, data.SQLite, broken)
	require.NotEmpty(t, problems)
	joined := strings.Join(problems, "\n")
	assert.Contains(t, joined, "sqlite update: column enabled is written")
	assert.Contains(t, joined, "sqlite update: column visible is written")
}

func TestRecordMapping_TheCheckerRefusesAUnionBranchSelectingAnotherList(t *testing.T) {
	w := rightWidgetSQL()
	broken := widgetMapping(w)
	broken.reads = map[string]func(ctx context.Context, d *Database) (any, error){
		"read": func(ctx context.Context, d *Database) (any, error) {
			rows, err := d.QuerySQL(ctx, nil, "SELECT "+w.columns.text(d.Dialect)+" FROM widgets WHERE id = 1 UNION ALL "+
				`SELECT id, created_at, label, name, "key", enabled, visible FROM widgets WHERE id = 2`)
			if err != nil {
				return nil, err
			}
			defer func() { _ = rows.Close() }()
			var got widget
			if !rows.Next() {
				return nil, rows.Err()
			}
			return &got, w.scan(rows, &got)
		},
	}

	problems := checkMapping(t, data.Postgres, broken)
	assert.Contains(t, strings.Join(problems, "\n"), "postgres read: branch 2 of the union selects another list than the first")
}

// legacyWidgetInsert is rightWidgetSQL's insert also writing legacy, a column no field carries,
// as the literal given, the way the settings inserts write ui_theme (#810 decision 2).
func legacyWidgetInsert(literal string) statement {
	return statement{
		sqlite:   `INSERT INTO widgets (created_at, name, legacy, label, "key", enabled, visible) VALUES (?, ?, ` + literal + `, ?, ?, ?, ?)`,
		mysql:    "INSERT INTO widgets (created_at, name, legacy, label, `key`, enabled, visible) VALUES (?, ?, " + literal + ", ?, ?, ?, ?)",
		postgres: `INSERT INTO widgets (created_at, name, legacy, label, "key", enabled, visible) VALUES ($1, $2, ` + literal + `, $3, $4, $5, $6) RETURNING id`,
		mssql:    `INSERT INTO widgets (created_at, name, legacy, label, "key", enabled, visible) OUTPUT INSERTED.id VALUES (@p1, @p2, ` + literal + `, @p3, @p4, @p5, @p6)`,
	}
}

func legacyWidgetMapping(insert statement) mappingCase {
	w := rightWidgetSQL()
	w.insert = insert
	c := widgetMapping(w)
	c.insertLiterals = map[string]string{"legacy": "''"}
	return c
}

func TestRecordMapping_TheCheckerPassesAnInsertLiteralOnEveryEngine(t *testing.T) {
	for _, dialect := range allDialects {
		t.Run(string(dialect), func(t *testing.T) {
			problems := checkMapping(t, dialect, legacyWidgetMapping(legacyWidgetInsert("''")))
			assert.Empty(t, problems, "\n%s", strings.Join(problems, "\n"))
		})
	}
}

func TestRecordMapping_TheCheckerRefusesAnInsertLiteralOtherThanDeclared(t *testing.T) {
	problems := checkMapping(t, data.MySQL, legacyWidgetMapping(legacyWidgetInsert("'dark'")))
	assert.Contains(t, strings.Join(problems, "\n"), "mysql insert: column legacy is written 'dark', want the literal ''")
}

func TestRecordMapping_TheCheckerRefusesAnInsertLeavingOutALiteral(t *testing.T) {
	problems := checkMapping(t, data.MSSQL, legacyWidgetMapping(rightWidgetSQL().insert))
	assert.Contains(t, strings.Join(problems, "\n"), "mssql insert: does not write legacy")
}

// mappingTokens are the 23 color tokens in sorted order, the order a JSON object's keys are
// written in.
var mappingTokens = []string{
	"brand", "brand-soft", "brand-strong", "canvas", "caution-ink", "caution-soft",
	"danger", "danger-ink", "danger-soft", "danger-strong", "focus", "ink", "ink-muted",
	"line", "line-strong", "note-ink", "note-soft", "on-brand", "on-danger",
	"positive-ink", "positive-soft", "subtle", "surface",
}

// mappingColor is a distinct color for each token and mode: the light mode's in the #1000xx range,
// the dark mode's in the #2000xx one.
func mappingColor(mode, i int) string {
	return fmt.Sprintf("#%d000%02d", mode, i)
}

func mappingPalette() *record.BrandPalette {
	light, dark := map[string]string{}, map[string]string{}
	for i, token := range mappingTokens {
		light[token] = mappingColor(1, i)
		dark[token] = mappingColor(2, i)
	}
	return &record.BrandPalette{Mode: record.BrandPaletteModeAdvanced, Light: light, Dark: dark}
}

func mappingPaletteText() string {
	mode := func(m int) string {
		var members []string
		for i, token := range mappingTokens {
			members = append(members, `"`+token+`":"`+mappingColor(m, i)+`"`)
		}
		return "{" + strings.Join(members, ",") + "}"
	}
	return `{"mode":"advanced","light":` + mode(1) + `,"dark":` + mode(2) + `}`
}

// The upsert checker's own cases, over the widget keyed by its name: right on every engine, and
// then wrong in each way a replace can go wrong unseen by a data test that saves once.

func rightWidgetUpsert() statement {
	return statement{
		sqlite: `INSERT INTO widgets (created_at, name, label, "key", enabled, visible) VALUES (?, ?, ?, ?, ?, ?) ` +
			`ON CONFLICT (name) DO UPDATE SET name = excluded.name, label = excluded.label, "key" = excluded."key", ` +
			`enabled = excluded.enabled, visible = excluded.visible RETURNING id`,
		mysql: "INSERT INTO widgets (created_at, name, label, `key`, enabled, visible) VALUES (?, ?, ?, ?, ?, ?) " +
			"ON DUPLICATE KEY UPDATE id = LAST_INSERT_ID(id), name = ?, label = ?, `key` = ?, enabled = ?, visible = ?",
		postgres: `INSERT INTO widgets (created_at, name, label, "key", enabled, visible) VALUES ($1, $2, $3, $4, $5, $6) ` +
			`ON CONFLICT (name) DO UPDATE SET name = excluded.name, label = excluded.label, "key" = excluded."key", ` +
			`enabled = excluded.enabled, visible = excluded.visible RETURNING id`,
		mssql: `MERGE INTO widgets WITH (HOLDLOCK) AS target USING (VALUES (@p1, @p2, @p3, @p4, @p5, @p6)) ` +
			`AS source (created_at, name, label, "key", enabled, visible) ON target.name = source.name ` +
			`WHEN MATCHED THEN UPDATE SET name = source.name, label = source.label, "key" = source."key", ` +
			`enabled = source.enabled, visible = source.visible ` +
			`WHEN NOT MATCHED THEN INSERT (created_at, name, label, "key", enabled, visible) ` +
			`VALUES (source.created_at, source.name, source.label, source."key", source.enabled, source.visible) ` +
			`OUTPUT INSERTED.id;`,
	}
}

// widgetUpsertMapping is the widget written by the upsert, whose MySQL version binds the replaced
// values after the inserted ones, in the order mysqlReplace gives them.
func widgetUpsertMapping(upsert statement, mysqlReplace func(*widget) []any) mappingCase {
	c := widgetMapping(rightWidgetSQL())
	c.insert, c.update = nil, nil
	c.upsertKey = []string{"name"}
	c.upsert = func(ctx context.Context, d *Database, rec any) error {
		v := rec.(*widget)
		args := []any{v.CreatedAt, v.Name, v.Label, v.Key, v.Enabled, v.Visible}
		var id int64
		var err error
		if d.Dialect == data.MySQL {
			args = append(args, mysqlReplace(v)...)
			id, err = d.insertReadingLastInsertID(ctx, nil, upsert.text(d.Dialect), "widget", args)
		} else {
			id, err = d.insertReadingReturnedID(ctx, nil, upsert.text(d.Dialect), "widget", args)
		}
		v.ID = id
		return err
	}
	return c
}

func rightMySQLReplace(v *widget) []any {
	return []any{v.Name, v.Label, v.Key, v.Enabled, v.Visible}
}

func TestRecordMapping_TheUpsertCheckerPassesRightSQLOnEveryEngine(t *testing.T) {
	for _, dialect := range allDialects {
		t.Run(string(dialect), func(t *testing.T) {
			problems := checkMapping(t, dialect, widgetUpsertMapping(rightWidgetUpsert(), rightMySQLReplace))
			assert.Empty(t, problems, "\n%s", strings.Join(problems, "\n"))
		})
	}
}

func TestRecordMapping_TheUpsertCheckerRefusesAReplaceWritingADontUpdateColumn(t *testing.T) {
	upsert := rightWidgetUpsert()
	upsert.sqlite = strings.Replace(upsert.sqlite, "DO UPDATE SET ", "DO UPDATE SET created_at = excluded.created_at, ", 1)

	problems := checkMapping(t, data.SQLite, widgetUpsertMapping(upsert, rightMySQLReplace))
	assert.Contains(t, strings.Join(problems, "\n"), "sqlite upsert: the replace writes created_at, which is tagged dont-update")
}

func TestRecordMapping_TheUpsertCheckerRefusesAReplaceFromAnotherColumnsValue(t *testing.T) {
	upsert := rightWidgetUpsert()
	upsert.postgres = strings.Replace(upsert.postgres, "label = excluded.label", "label = excluded.name", 1)

	problems := checkMapping(t, data.Postgres, widgetUpsertMapping(upsert, rightMySQLReplace))
	assert.Contains(t, strings.Join(problems, "\n"), "postgres upsert: the replace takes label from the value given for name")
}

func TestRecordMapping_TheUpsertCheckerRefusesAReplaceBindingAnotherField(t *testing.T) {
	swapped := func(v *widget) []any { return []any{v.Label, v.Name, v.Key, v.Enabled, v.Visible} }

	problems := checkMapping(t, data.MySQL, widgetUpsertMapping(rightWidgetUpsert(), swapped))
	joined := strings.Join(problems, "\n")
	assert.Contains(t, joined, "mysql upsert replace: column name is written value of label")
	assert.Contains(t, joined, "mysql upsert replace: column label is written value of name")
}

func TestRecordMapping_TheUpsertCheckerRefusesAMergeInsertingAnotherSourceColumn(t *testing.T) {
	upsert := rightWidgetUpsert()
	upsert.mssql = strings.Replace(upsert.mssql, "VALUES (source.created_at, source.name, source.label",
		"VALUES (source.created_at, source.label, source.label", 1)

	problems := checkMapping(t, data.MSSQL, widgetUpsertMapping(upsert, rightMySQLReplace))
	assert.Contains(t, strings.Join(problems, "\n"), "mssql upsert: the MERGE's insert takes name from the value given for label")
}

func TestRecordMapping_TheUpsertCheckerRefusesAnotherKey(t *testing.T) {
	upsert := rightWidgetUpsert()
	upsert.mssql = strings.Replace(upsert.mssql, "ON target.name = source.name", "ON target.label = source.label", 1)

	problems := checkMapping(t, data.MSSQL, widgetUpsertMapping(upsert, rightMySQLReplace))
	assert.Contains(t, strings.Join(problems, "\n"), "mssql upsert: replaces the row [label] names, want [name]")
}

func TestRecordMapping_TheUpsertCheckerRefusesAReplaceLeavingAColumnOut(t *testing.T) {
	upsert := rightWidgetUpsert()
	upsert.sqlite = strings.Replace(upsert.sqlite, ", visible = excluded.visible", "", 1)

	problems := checkMapping(t, data.SQLite, widgetUpsertMapping(upsert, rightMySQLReplace))
	assert.Contains(t, strings.Join(problems, "\n"), "sqlite upsert: the replace does not write visible")
}

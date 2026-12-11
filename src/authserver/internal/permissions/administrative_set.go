package permissions

import (
	"context"
	"database/sql"
	"strings"

	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
)

// IsAdministrativeScope reports whether scope is one of the administrative permissions on the
// authserver resource (defined by builtin.AdministrativePermissionIdentifiers), spelled
// resource:permission as a request and a token carry it, such as authserver:manage. It compares
// exactly: one scope, no surrounding space, no other case.
func IsAdministrativeScope(scope string) bool {
	if !IsResourceScope(scope) {
		return false
	}
	resourceIdentifier, permissionIdentifier, _ := strings.Cut(scope, ":")
	return builtin.IsAdministrativePermission(resourceIdentifier, permissionIdentifier)
}

// AdministrativePermissions resolves builtin.AdministrativePermissionIdentifiers to rows: the
// permissions on the authserver resource whose identifiers it names, each id mapped to its
// identifier as resource:permission, authserver:manage, the form an
// administrative_permission_changed record names it in. Read on tx, or outside any transaction when
// tx is nil. A missing authserver resource is an error, since the seed writes it and nothing
// deletes it.
func AdministrativePermissions(ctx context.Context, database ScopeResolverDatabase, tx *sql.Tx) (map[int64]string, error) {
	resource, err := database.GetResourceByResourceIdentifier(ctx, tx, builtin.AuthServerResourceIdentifier)
	if err != nil {
		return nil, errs.Wrap(err, "unable to read the authserver resource for the administrative set")
	}
	if resource == nil {
		return nil, errs.New("the authserver resource does not exist")
	}
	permissions, err := database.GetPermissionsByResourceID(ctx, tx, resource.ID)
	if err != nil {
		return nil, errs.Wrap(err, "unable to read the authserver permissions for the administrative set")
	}
	administrative := make(map[int64]string, len(builtin.AdministrativePermissionIdentifiers()))
	for _, permission := range permissions {
		if builtin.IsAdministrativePermission(resource.ResourceIdentifier, permission.PermissionIdentifier) {
			administrative[permission.ID] = resource.ResourceIdentifier + ":" + permission.PermissionIdentifier
		}
	}
	return administrative, nil
}

package record

// HolderKind identifies the kind of entity holding a role or permission (#1121).
type HolderKind string

const (
	HolderKindUser   HolderKind = "user"
	HolderKindGroup  HolderKind = "group"
	HolderKindClient HolderKind = "client"
)

// Holder is one distinct user, group or client holding a role or permission, together with its
// display identity, applicable status flags, and every distinct route through which it is held
// (#1121).
type Holder struct {
	Subject                  string
	Kind                     HolderKind
	ID                       int64
	Email                    string
	Username                 string
	GivenName                string
	MiddleName               string
	FamilyName               string
	GroupIdentifier          string
	ClientIdentifier         string
	Description              string
	Enabled                  bool
	IsPublic                 bool
	ClientCredentialsEnabled bool
	Routes                   []PermissionRoute
}

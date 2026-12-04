package record

// RefreshTokenFamilyLiveness is what the access-token liveness check reads for a grant in one
// query (#676 decision 1, #968 decision 1): whether the rotation family still stands for a live
// grant (no revocation record and at least one unrevoked member), and, when Live is true, whether
// the grant was issued by the password flow (IsROPC, whose refresh tokens name no authorization
// code) rather than the authorization code flow. When Live is false, IsROPC is false. A projection
// rather than a table, like LiveGrant: nothing writes it back.
type RefreshTokenFamilyLiveness struct {
	Live   bool
	IsROPC bool
}

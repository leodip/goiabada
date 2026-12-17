package handlers

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/record"
)

// The two session lifetimes the ceremony handlers read from the request's settings and pass to
// HasValidUserSession, idle first. Distinct, so a stub pinning both fails a call site that
// swapped them (#433 decision 9). The per-user session cap beside them is distinct from both too,
// for the create arm, which passes the settings to StartNewUserSession (#564 decision 5).
const (
	testIdleTimeoutInSeconds   = 1800
	testMaxLifetimeInSeconds   = 43200
	testMaxUserSessionsPerUser = 17
)

// testSessionSettings is the settings carrying the three values above, with testResponseIssuer as
// the issuer every authorization response carries, as the create arm hands them to
// StartNewUserSession.
var testSessionSettings = &record.Settings{
	Issuer:                          testResponseIssuer,
	UserSessionIdleTimeoutInSeconds: testIdleTimeoutInSeconds,
	UserSessionMaxLifetimeInSeconds: testMaxLifetimeInSeconds,
	MaxUserSessionsPerUser:          testMaxUserSessionsPerUser,
	SignInMethodsLevel1:             `["pwd"]`,
	SignInMethodsLevel2:             `["otp"]`,
}

// withSessionSettings puts a copy of testSessionSettings on the request, where middleware.Settings
// puts them in production.
func withSessionSettings(r *http.Request) *http.Request {
	settings := *testSessionSettings
	return withSettings(r, &settings)
}

package main

import (
	"github.com/leodip/goiabada/core/clientsecret"
	"github.com/leodip/goiabada/core/errs"
)

// validateConfiguredClientSecret applies the shared client secret rule to the
// secret a deployment configured for the admin console's own client. The
// console has verified the secret against the auth server since #542; this
// catches a secret the rule refuses before the console listens, rather than
// leaving a weak one in place until a rotation (#952).
func validateConfiguredClientSecret(secret string) error {
	if err := clientsecret.ValidateSecret(secret); err != nil {
		return errs.Wrap(err, "GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET cannot be the admin console's client secret")
	}
	return nil
}

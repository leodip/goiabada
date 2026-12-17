package render

import (
	"context"

	"github.com/leodip/goiabada/core/i18n"
)

// SignInMethodName returns the translated method name, or the raw ID for an unknown method.
func SignInMethodName(ctx context.Context, methodID string) (string, bool) {
	switch methodID {
	case "pwd":
		return i18n.T(ctx, "adminconsole.admin_settings.sign_in_methods.method.pwd"), false
	case "otp":
		return i18n.T(ctx, "adminconsole.admin_settings.sign_in_methods.method.otp"), false
	case "recovery_code":
		return i18n.T(ctx, "adminconsole.admin_settings.sign_in_methods.method.recovery_code"), false
	default:
		return methodID, true
	}
}

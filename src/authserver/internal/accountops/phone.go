package accountops

import (
	"context"
	"database/sql"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/phonecountries"
)

// PhoneDatabase is the narrow database port for updating the caller's phone.
type PhoneDatabase interface {
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	SetUserPhone(ctx context.Context, tx *sql.Tx, user *record.User) error
}

// UpdatePhoneInput holds the plain values for updating an account's phone.
type UpdatePhoneInput struct {
	Subject              string
	PhoneCountryUniqueID string
	PhoneNumber          string
}

// UpdatePhone validates and persists the caller's phone columns, always
// resetting PhoneNumberVerified to false on change.
func UpdatePhone(
	ctx context.Context,
	database PhoneDatabase,
	phoneValidator PhoneValidator,
	auditLogger AuditLogger,
	in UpdatePhoneInput,
) (*record.User, error) {
	user, err := database.GetUserBySubject(ctx, nil, in.Subject)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}

	input := &accountvalidation.ValidatePhoneInput{
		PhoneCountryUniqueID: in.PhoneCountryUniqueID,
		PhoneNumber:          strings.TrimSpace(in.PhoneNumber),
	}
	if err := phoneValidator.ValidatePhone(input); err != nil {
		return nil, err
	}

	var callingCode string
	if len(input.PhoneCountryUniqueID) > 0 {
		pc, found := phonecountries.ByUniqueID(input.PhoneCountryUniqueID)
		if !found {
			return nil, &CodedError{
				Code:    "VALIDATION_ERROR",
				Message: i18n.NewLocalizedError(i18n.ErrCodePhoneCountryInvalid, nil),
			}
		}
		callingCode = pc.CallingCode
	}

	if strings.TrimSpace(input.PhoneNumber) == "" {
		user.PhoneNumberCountryUniqueID = ""
		user.PhoneNumberCountryCallingCode = ""
		user.PhoneNumber = ""
		user.PhoneNumberVerified = false
	} else {
		user.PhoneNumberCountryUniqueID = input.PhoneCountryUniqueID
		user.PhoneNumberCountryCallingCode = callingCode
		user.PhoneNumber = input.PhoneNumber
		user.PhoneNumberVerified = false
	}

	if err := database.SetUserPhone(ctx, nil, user); err != nil {
		return nil, err
	}

	auditLogger.Log(ctx, audit.EventUpdatedOwnPhone, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": in.Subject,
	})

	return user, nil
}

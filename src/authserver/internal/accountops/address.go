package accountops

import (
	"context"
	"database/sql"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
)

// AddressDatabase is the narrow database port for updating the caller's
// address.
type AddressDatabase interface {
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	SetUserAddress(ctx context.Context, tx *sql.Tx, user *record.User) error
}

// UpdateAddressInput holds the plain values for updating an account's address.
type UpdateAddressInput struct {
	Subject           string
	AddressLine1      string
	AddressLine2      string
	AddressLocality   string
	AddressRegion     string
	AddressPostalCode string
	AddressCountry    string
}

// UpdateAddress validates and persists the caller's address columns.
func UpdateAddress(
	ctx context.Context,
	database AddressDatabase,
	addressValidator AddressValidator,
	auditLogger AuditLogger,
	in UpdateAddressInput,
) (*record.User, error) {
	user, err := database.GetUserBySubject(ctx, nil, in.Subject)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}

	input := &accountvalidation.ValidateAddressInput{
		AddressLine1:      strings.TrimSpace(in.AddressLine1),
		AddressLine2:      strings.TrimSpace(in.AddressLine2),
		AddressLocality:   strings.TrimSpace(in.AddressLocality),
		AddressRegion:     strings.TrimSpace(in.AddressRegion),
		AddressPostalCode: strings.TrimSpace(in.AddressPostalCode),
		AddressCountry:    strings.TrimSpace(in.AddressCountry),
	}
	if err := addressValidator.ValidateAddress(input); err != nil {
		return nil, err
	}

	user.AddressLine1 = input.AddressLine1
	user.AddressLine2 = input.AddressLine2
	user.AddressLocality = input.AddressLocality
	user.AddressRegion = input.AddressRegion
	user.AddressPostalCode = input.AddressPostalCode
	user.AddressCountry = input.AddressCountry

	if err := database.SetUserAddress(ctx, nil, user); err != nil {
		return nil, err
	}

	auditLogger.Log(ctx, audit.EventUpdatedOwnAddress, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": in.Subject,
	})

	return user, nil
}

package accountops

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
)

// ProfileReader is the narrow database port for reading the caller's profile.
type ProfileReader interface {
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
}

// ProfileWriter is the narrow database port for updating the caller's profile.
type ProfileWriter interface {
	ProfileReader
	IdentifierLocks
	SetUserProfile(ctx context.Context, tx *sql.Tx, user *record.User, withPageLanguage bool) error
}

// UpdateProfileInput holds the plain values for updating an account's profile.
type UpdateProfileInput struct {
	Subject             string
	Username            string
	GivenName           string
	MiddleName          string
	FamilyName          string
	Nickname            string
	Website             string
	Gender              string
	DateOfBirth         string
	ZoneInfoCountryName string
	ZoneInfo            string
	Locale              string
	PageLanguage        *string
}

// GetProfile loads the account identified by subject.
func GetProfile(ctx context.Context, database ProfileReader, subject string) (*record.User, error) {
	user, err := database.GetUserBySubject(ctx, nil, subject)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}
	return user, nil
}

// UpdateProfile validates and persists the caller's profile columns under
// identifier locks, refusing username edits when username sign-in is enabled.
func UpdateProfile(
	ctx context.Context,
	database ProfileWriter,
	profileValidator ProfileValidator,
	auditLogger AuditLogger,
	in UpdateProfileInput,
) (*record.User, error) {
	user, err := database.GetUserBySubject(ctx, nil, in.Subject)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}

	validationInput := &accountvalidation.ValidateProfileInput{
		Username:            strings.TrimSpace(in.Username),
		GivenName:           accountvalidation.NormalizeName(in.GivenName),
		MiddleName:          accountvalidation.NormalizeName(in.MiddleName),
		FamilyName:          accountvalidation.NormalizeName(in.FamilyName),
		Nickname:            strings.TrimSpace(in.Nickname),
		Website:             strings.TrimSpace(in.Website),
		Gender:              in.Gender,
		DateOfBirth:         strings.TrimSpace(in.DateOfBirth),
		ZoneInfoCountryName: in.ZoneInfoCountryName,
		ZoneInfo:            in.ZoneInfo,
		Locale:              in.Locale,
		PageLanguage:        in.PageLanguage,
		Subject:             user.Subject,
	}
	if validationErr := profileValidator.ValidateProfile(ctx, validationInput); validationErr != nil {
		return nil, validationErr
	}

	user.Username = validationInput.Username
	user.GivenName = validationInput.GivenName
	user.MiddleName = validationInput.MiddleName
	user.FamilyName = validationInput.FamilyName
	user.Nickname = validationInput.Nickname
	user.Website = validationInput.Website

	if len(validationInput.Gender) > 0 {
		if g, ok := accountvalidation.ParseGender(validationInput.Gender); ok {
			user.Gender = g.String()
		}
	} else {
		user.Gender = ""
	}

	if len(validationInput.DateOfBirth) > 0 {
		if parsed, parseErr := time.Parse("2006-01-02", validationInput.DateOfBirth); parseErr == nil {
			user.BirthDate = sql.NullTime{Time: parsed, Valid: true}
		}
	} else {
		user.BirthDate = sql.NullTime{Valid: false}
	}

	user.ZoneInfoCountryName = validationInput.ZoneInfoCountryName
	user.ZoneInfo = validationInput.ZoneInfo
	user.Locale = validationInput.Locale
	if validationInput.PageLanguage != nil {
		user.PageLanguage = *validationInput.PageLanguage
	}

	err = withLockedIdentifiers(ctx, database, user.ID, func(tx *sql.Tx, locked *record.User, s *record.Settings) error {
		if s.Identity().Mode != identity.Email && locked.Username != validationInput.Username {
			return i18n.NewLocalizedError(i18n.ErrCodeUsernameChangeRequiresPassword, nil)
		}
		return database.SetUserProfile(ctx, tx, user, validationInput.PageLanguage != nil)
	})
	if errors.Is(err, data.ErrUniqueViolation) {
		return nil, ErrUsernameTaken
	}
	if err != nil {
		return nil, err
	}

	auditLogger.Log(ctx, audit.EventUpdatedOwnProfile, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": in.Subject,
	})

	return user, nil
}

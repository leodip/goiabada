package accountops

import (
	"context"
	"database/sql"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/imageupload"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// ProfilePictureDatabase is the narrow database port for self-service profile
// picture operations.
type ProfilePictureDatabase interface {
	CreateUserProfilePicture(ctx context.Context, tx *sql.Tx, profilePicture *record.UserProfilePicture) error
	DeleteUserProfilePicture(ctx context.Context, tx *sql.Tx, userID int64) error
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	GetUserProfilePictureByUserID(ctx context.Context, tx *sql.Tx, userID int64) (*record.UserProfilePicture, error)
	UpdateUserProfilePicture(ctx context.Context, tx *sql.Tx, profilePicture *record.UserProfilePicture) error
	UserHasProfilePicture(ctx context.Context, tx *sql.Tx, userID int64) (bool, error)
}

// ProfilePictureInfo is the read result for GetProfilePicture.
type ProfilePictureInfo struct {
	HasPicture bool
	PictureURL string
}

// UploadProfilePictureInput holds the plain image bytes and settings for
// uploading a self-service profile picture.
type UploadProfilePictureInput struct {
	Subject        string
	PictureData    []byte
	BaseURL        string
	MaxUploadBytes int64
}

// GetProfilePicture reports whether the caller has a profile picture and its
// public URL.
func GetProfilePicture(ctx context.Context, database ProfilePictureDatabase, subject string, baseURL string) (ProfilePictureInfo, error) {
	user, err := database.GetUserBySubject(ctx, nil, subject)
	if err != nil {
		return ProfilePictureInfo{}, err
	}
	if user == nil {
		return ProfilePictureInfo{}, ErrUserNotFound
	}

	hasPicture, err := database.UserHasProfilePicture(ctx, nil, user.ID)
	if err != nil {
		return ProfilePictureInfo{}, err
	}

	info := ProfilePictureInfo{HasPicture: hasPicture}
	if hasPicture {
		info.PictureURL = baseURL + "/userinfo/picture/" + user.Subject
	}
	return info, nil
}

// UploadProfilePicture validates and stores pictureData for the caller, and
// returns the public picture URL. If user is nil, it loads the user by Subject.
func UploadProfilePicture(
	ctx context.Context,
	database ProfilePictureDatabase,
	auditLogger AuditLogger,
	user *record.User,
	in UploadProfilePictureInput,
) (string, error) {
	if user == nil {
		var err error
		user, err = database.GetUserBySubject(ctx, nil, in.Subject)
		if err != nil {
			return "", err
		}
		if user == nil {
			return "", ErrUserNotFound
		}
	}

	rules := imageupload.ProfilePicture(in.MaxUploadBytes)
	result, err := imageupload.Validate(in.PictureData, rules)
	if err != nil {
		return "", err
	}

	existingPicture, err := database.GetUserProfilePictureByUserID(ctx, nil, user.ID)
	if err != nil {
		return "", err
	}

	if existingPicture != nil {
		existingPicture.Picture = in.PictureData
		existingPicture.ContentType = result.ContentType
		err = database.UpdateUserProfilePicture(ctx, nil, existingPicture)
	} else {
		profilePicture := &record.UserProfilePicture{
			UserID:      user.ID,
			Picture:     in.PictureData,
			ContentType: result.ContentType,
		}
		err = database.CreateUserProfilePicture(ctx, nil, profilePicture)
	}
	if err != nil {
		return "", err
	}

	auditLogger.Log(ctx, audit.EventUpdatedOwnProfilePicture, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": in.Subject,
	})

	return in.BaseURL + "/userinfo/picture/" + user.Subject, nil
}

// DeleteProfilePicture deletes the caller's stored profile picture and audits
// the removal.
func DeleteProfilePicture(
	ctx context.Context,
	database ProfilePictureDatabase,
	auditLogger AuditLogger,
	subject string,
) error {
	user, err := database.GetUserBySubject(ctx, nil, subject)
	if err != nil {
		return errs.Wrap(err, "failed to get user")
	}
	if user == nil {
		return ErrUserNotFound
	}

	if err := database.DeleteUserProfilePicture(ctx, nil, user.ID); err != nil {
		return err
	}

	auditLogger.Log(ctx, audit.EventDeletedOwnProfilePicture, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": subject,
	})
	return nil
}

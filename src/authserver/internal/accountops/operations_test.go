package accountops

import (
	"bytes"
	"database/sql"
	"image"
	"image/color"
	"image/png"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/recoverycode"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func testPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 16, 16))
	img.Set(0, 0, color.RGBA{R: 10, G: 20, B: 30, A: 255})
	var buf bytes.Buffer
	require.NoError(t, png.Encode(&buf, img))
	return buf.Bytes()
}

func TestProfilePhoneAddressAndPictureOperations(t *testing.T) {
	ctx := t.Context()

	t.Run("UpdateProfile refuses username change under lock when username sign-in is enabled", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		user := &record.User{ID: 7, Subject: "sub-7", Username: "oldname", Email: "u@example.com"}
		settings := &record.Settings{
			ID:               1,
			SignInIdentifier: identity.Mixed,
			EmailCollection:  identity.Optional,
		}
		db.EXPECT().GetUserBySubject(ctx, (*sql.Tx)(nil), "sub-7").Return(user, nil).Times(2)
		db.EXPECT().GetUserByUsername(ctx, (*sql.Tx)(nil), "newname").Return(nil, nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(&record.User{ID: 7, Username: "oldname"}, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).Return(settings, nil).Once()

		auditor := &fakeAuditLogger{}
		_, err := UpdateProfile(ctx, db, accountvalidation.NewProfileValidator(db), auditor, UpdateProfileInput{
			Subject:  "sub-7",
			Username: "newname",
		})
		var localized *i18n.LocalizedError
		require.ErrorAs(t, err, &localized)
		assert.Equal(t, i18n.ErrCodeUsernameChangeRequiresPassword, localized.Code)
		assert.Empty(t, auditor.events)
	})

	t.Run("UpdatePhone resets PhoneNumberVerified and audits", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		user := &record.User{ID: 8, Subject: "sub-8", PhoneNumberVerified: true}
		db.EXPECT().GetUserBySubject(ctx, (*sql.Tx)(nil), "sub-8").Return(user, nil).Once()
		db.EXPECT().SetUserPhone(ctx, (*sql.Tx)(nil), mock.MatchedBy(func(u *record.User) bool {
			return u.ID == 8 && u.PhoneNumber == "5551234" && !u.PhoneNumberVerified && u.PhoneNumberCountryCallingCode == "+1"
		})).Return(nil).Once()

		auditor := &fakeAuditLogger{}
		updated, err := UpdatePhone(ctx, db, accountvalidation.NewPhoneValidator(), auditor, UpdatePhoneInput{
			Subject:              "sub-8",
			PhoneCountryUniqueID: "USA_0",
			PhoneNumber:          " 5551234 ",
		})
		require.NoError(t, err)
		assert.False(t, updated.PhoneNumberVerified)
		require.Len(t, auditor.events, 1)
		assert.Equal(t, audit.EventUpdatedOwnPhone, auditor.events[0].event)
	})

	t.Run("UpdateAddress saves trimmed fields and audits", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		user := &record.User{ID: 9, Subject: "sub-9"}
		db.EXPECT().GetUserBySubject(ctx, (*sql.Tx)(nil), "sub-9").Return(user, nil).Once()
		db.EXPECT().SetUserAddress(ctx, (*sql.Tx)(nil), mock.MatchedBy(func(u *record.User) bool {
			return u.AddressLine1 == "123 Main" && u.AddressCountry == "US"
		})).Return(nil).Once()

		auditor := &fakeAuditLogger{}
		_, err := UpdateAddress(ctx, db, accountvalidation.NewAddressValidator(), auditor, UpdateAddressInput{
			Subject:        "sub-9",
			AddressLine1:   " 123 Main ",
			AddressCountry: " US ",
		})
		require.NoError(t, err)
		require.Len(t, auditor.events, 1)
		assert.Equal(t, audit.EventUpdatedOwnAddress, auditor.events[0].event)
	})

	t.Run("ProfilePicture upload, read, and delete", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		user := &record.User{ID: 10, Subject: "sub-10"}
		pngBytes := testPNG(t)

		db.EXPECT().GetUserProfilePictureByUserID(ctx, (*sql.Tx)(nil), int64(10)).Return(nil, nil).Once()
		db.EXPECT().CreateUserProfilePicture(ctx, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
		auditor := &fakeAuditLogger{}
		url, err := UploadProfilePicture(ctx, db, auditor, user, UploadProfilePictureInput{
			Subject:        "sub-10",
			PictureData:    pngBytes,
			BaseURL:        "https://auth.example.com",
			MaxUploadBytes: 1024 * 1024,
		})
		require.NoError(t, err)
		assert.Equal(t, "https://auth.example.com/userinfo/picture/sub-10", url)
		require.Len(t, auditor.events, 1)
		assert.Equal(t, audit.EventUpdatedOwnProfilePicture, auditor.events[0].event)

		db.EXPECT().GetUserBySubject(ctx, (*sql.Tx)(nil), "sub-10").Return(user, nil).Once()
		db.EXPECT().UserHasProfilePicture(ctx, (*sql.Tx)(nil), int64(10)).Return(true, nil).Once()
		info, err := GetProfilePicture(ctx, db, "sub-10", "https://auth.example.com")
		require.NoError(t, err)
		assert.True(t, info.HasPicture)
		assert.Equal(t, url, info.PictureURL)

		db.EXPECT().GetUserBySubject(ctx, (*sql.Tx)(nil), "sub-10").Return(user, nil).Once()
		db.EXPECT().DeleteUserProfilePicture(ctx, (*sql.Tx)(nil), int64(10)).Return(nil).Once()
		require.NoError(t, DeleteProfilePicture(ctx, db, auditor, "sub-10"))
		require.Len(t, auditor.events, 2)
		assert.Equal(t, audit.EventDeletedOwnProfilePicture, auditor.events[1].event)
	})
}

func TestEmailAndIdentifierOperations(t *testing.T) {
	ctx := t.Context()
	cipher := newTestDataCipher(t)
	settings := &record.Settings{
		ID:               1,
		SMTPEnabled:      true,
		SignInIdentifier: identity.Mixed,
		EmailCollection:  identity.Optional,
	}

	t.Run("RequestEmailChange stores sealed pending email under lock, mails, and audits", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		user := &record.User{ID: 11, Subject: "sub-11", Email: "old@example.com", EmailVerified: true, PasswordHash: "hash-1"}

		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(11)).Return(user, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).Return(settings, nil).Once()
		db.On("TryStorePendingEmailChange", ctx, tx, int64(11),
			"old@example.com", true, "hash-1", sql.NullString{}, []byte(nil),
			"new@example.com", mock.Anything, mock.Anything).
			Return(true, time.Now().UTC(), nil).Once()

		auditor := &fakeAuditLogger{}
		sender := &fakeEmailSender{}
		updated, err := RequestEmailChange(ctx, db, accountvalidation.NewEmailValidator(db), &fakeEmailRenderer{}, sender, auditor, cipher, RequestEmailChangeInput{
			Subject:  "sub-11",
			Email:    "NEW@example.com",
			Settings: settings,
			User:     user,
		})
		require.NoError(t, err)
		assert.Equal(t, "new@example.com", updated.PendingEmail.String)
		require.Len(t, sender.sent, 1)
		assert.Equal(t, "new@example.com", sender.sent[0].To)
		require.Len(t, auditor.events, 2)
		assert.Equal(t, audit.EventRequestedOwnEmailChange, auditor.events[0].event)
		assert.Equal(t, audit.EventSentEmailVerificationMessage, auditor.events[1].event)
	})

	t.Run("VerifyEmail confirms pending email and queues EmailAddressChanged notice to prior address", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		code := "ABCD1234"
		encrypted, err := cipher.Encrypt(SealPendingEmailVerificationCode(code, "new@example.com"))
		require.NoError(t, err)
		now := time.Now().UTC()
		user := &record.User{
			ID:                             12,
			Subject:                        "sub-12",
			Email:                          "old@example.com",
			EmailVerified:                  true,
			PendingEmail:                   sql.NullString{String: "new@example.com", Valid: true},
			EmailVerificationCodeEncrypted: encrypted,
			EmailVerificationCodeIssuedAt:  sql.NullTime{Time: now, Valid: true},
		}

		db.EXPECT().GetUserBySubject(ctx, (*sql.Tx)(nil), "sub-12").Return(user, nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(12)).Return(user, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).Return(settings, nil).Once()
		db.EXPECT().TryConfirmPendingEmailChange(ctx, tx, int64(12), "old@example.com", true, "new@example.com", encrypted).
			Return(true, now, nil).Once()

		auditor := &fakeAuditLogger{}
		notifier := &fakeAccountNotifier{}
		failures := &fakeFailureRecorder{}
		updated, err := VerifyEmail(ctx, db, auditor, failures, cipher, notifier, VerifyEmailInput{
			Subject:          "sub-12",
			VerificationCode: code,
			Settings:         settings,
		})
		require.NoError(t, err)
		assert.Equal(t, "new@example.com", updated.Email)
		assert.True(t, updated.EmailVerified)
		assert.Zero(t, failures.count)
		require.Len(t, notifier.sent, 1)
		assert.Equal(t, accountnotice.EmailAddressChanged, notifier.sent[0].notice)
		assert.Equal(t, "old@example.com", notifier.sent[0].to.Email)
		require.Len(t, auditor.events, 2)
		assert.Equal(t, audit.EventUpdatedOwnEmail, auditor.events[0].event)
		assert.Equal(t, audit.EventVerifiedEmail, auditor.events[1].event)
	})

	t.Run("CancelPendingEmailChange clears active pending email and audits", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		now := time.Now().UTC()
		user := &record.User{
			ID:                             13,
			Subject:                        "sub-13",
			Email:                          "cur@example.com",
			PendingEmail:                   sql.NullString{String: "next@example.com", Valid: true},
			EmailVerificationCodeEncrypted: []byte("enc"),
			EmailVerificationCodeIssuedAt:  sql.NullTime{Time: now, Valid: true},
		}
		db.EXPECT().GetUserBySubject(ctx, (*sql.Tx)(nil), "sub-13").Return(user, nil).Once()
		db.On("TryCancelPendingEmailChange", ctx, (*sql.Tx)(nil), int64(13), "cur@example.com", "next@example.com", []byte("enc"), mock.Anything).
			Return(true, now, nil).Once()

		auditor := &fakeAuditLogger{}
		updated, err := CancelPendingEmailChange(ctx, db, auditor, "sub-13")
		require.NoError(t, err)
		assert.False(t, updated.PendingEmail.Valid)
		require.Len(t, auditor.events, 1)
		assert.Equal(t, audit.EventCancelledOwnEmailChange, auditor.events[0].event)
	})

	t.Run("SendEmailVerification returns cooldown without DB write", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		user := &record.User{
			ID:                            14,
			Subject:                       "sub-14",
			Email:                         "cur@example.com",
			EmailVerified:                 false,
			EmailVerificationCodeIssuedAt: sql.NullTime{Time: time.Now().UTC(), Valid: true},
		}
		db.EXPECT().GetUserBySubject(ctx, (*sql.Tx)(nil), "sub-14").Return(user, nil).Once()

		res, err := SendEmailVerification(ctx, db, &fakeEmailRenderer{}, &fakeEmailSender{}, &fakeAuditLogger{}, cipher, SendEmailVerificationInput{
			Subject:  "sub-14",
			Settings: settings,
		})
		require.NoError(t, err)
		assert.True(t, res.TooManyRequests)
		assert.Positive(t, res.WaitInSeconds)
	})

	t.Run("RemoveEmail and ChangeUsername enforce locks, notices, and stale snapshot refusal", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		user := &record.User{ID: 15, Subject: "sub-15", Enabled: true, Email: "a@example.com", EmailVerified: true, Username: "alice", PasswordHash: "h1"}

		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(15)).Return(&record.User{ID: 15, Enabled: true, Email: "a@example.com", Username: "alice", PasswordHash: "changed"}, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).Return(settings, nil).Once()

		_, err := RemoveEmail(ctx, db, &fakeAuditLogger{}, &fakeAccountNotifier{}, RemoveEmailInput{Subject: "sub-15", User: user})
		require.ErrorIs(t, err, ErrConcurrentUpdate)

		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(15)).Return(user, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).Return(settings, nil).Once()
		db.EXPECT().SetUserProfile(ctx, tx, mock.MatchedBy(func(u *record.User) bool { return u.Username == "alice2" }), false).Return(data.ErrUniqueViolation).Once()

		_, err = ChangeUsername(ctx, db, &fakeAuditLogger{}, &fakeAccountNotifier{}, ChangeUsernameInput{Subject: "sub-15", Username: "alice2", User: user})
		require.ErrorIs(t, err, ErrUsernameTaken)
	})
}

func TestPasswordOTPAndRecoveryCodeOperations(t *testing.T) {
	ctx := t.Context()
	cipher := newTestDataCipher(t)

	t.Run("ChangePassword revokes other sessions, preserves exceptSid, logs, sends logout tokens and notice", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		user := &record.User{ID: 20, Subject: "sub-20", Email: "u@example.com", EmailVerified: true}
		settings := &record.Settings{
			ID:                              1,
			Issuer:                          "https://auth.example.com",
			AppName:                         "Goiabada",
			PasswordPolicy:                  record.PasswordPolicyLow,
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 7200,
		}

		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(20)).Return(user, nil).Once()
		db.EXPECT().SetUserPasswordHash(ctx, tx, int64(20), mock.Anything).Return(nil).Once()
		db.EXPECT().IncrementUserAuthStateGeneration(ctx, tx, int64(20)).Return(int64(2), nil).Once()
		db.EXPECT().DeleteRememberedBrowsersByUserID(ctx, tx, int64(20)).Return(int64(1), nil).Once()
		db.EXPECT().GetUserSessionsByUserID(ctx, tx, int64(20)).Return(nil, nil).Once()
		db.EXPECT().GetRefreshTokensByUserID(ctx, tx, int64(20)).Return(nil, nil).Once()
		db.EXPECT().GetRefreshTokensBySessionIdentifier(ctx, tx, "sid-keep").Return(nil, nil).Once()
		db.EXPECT().PromoteRefreshTokenGenerations(ctx, tx, []int64{}, int64(2)).Return(nil).Once()

		auditor := &fakeAuditLogger{}
		notifier := &fakeAccountNotifier{}
		logouts := &fakeLogoutSender{}
		_, err := ChangePassword(ctx, db, accountvalidation.NewPasswordValidator(), auditor, notifier, logouts, ChangePasswordInput{
			Subject:         "sub-20",
			NewPassword:     "ValidPass123!",
			ExceptSessionID: "sid-keep",
			Settings:        settings,
			User:            user,
		})
		require.NoError(t, err)
		assert.Equal(t, 1, logouts.calls)
		assert.Equal(t, "https://auth.example.com", logouts.issuer)
		assert.Empty(t, logouts.deliveries)
		require.Len(t, notifier.sent, 1)
		assert.Equal(t, accountnotice.PasswordChanged, notifier.sent[0].notice)
		require.GreaterOrEqual(t, len(auditor.events), 2)
		assert.Equal(t, audit.EventChangedPassword, auditor.events[0].event)
	})

	t.Run("GetOTPEnrollment mints and installs seed, EnableOTP establishes and emits notices", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		settings := &record.Settings{ID: 1, AppName: "Goiabada"}
		user := &record.User{ID: 21, Subject: "sub-21", Email: "otp@example.com", EmailVerified: true}
		keyURL := "otpauth://totp/Goiabada:otp@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Goiabada"

		db.EXPECT().GetUserBySubject(ctx, (*sql.Tx)(nil), "sub-21").Return(user, nil).Once()
		db.On("TryInstallPendingOTPEnrollment", ctx, (*sql.Tx)(nil), int64(21), mock.Anything, mock.Anything, mock.Anything).
			Return(true, nil).Once()

		enroll, err := GetOTPEnrollment(ctx, db, &fakeOTPGenerator{keyURL: keyURL}, cipher, GetOTPEnrollmentInput{
			Subject:  "sub-21",
			Settings: settings,
		})
		require.NoError(t, err)
		assert.Equal(t, "JBSWY3DPEHPK3PXP", enroll.SecretKey)
		assert.NotEmpty(t, enroll.Base64Image)

		// EnableOTP with valid TOTP code against the sealed pending seed.
		encKeyURL, err := cipher.Encrypt(keyURL)
		require.NoError(t, err)
		now := time.Now().UTC()
		userWithPending := &record.User{
			ID:                           21,
			Subject:                      "sub-21",
			Email:                        "otp@example.com",
			EmailVerified:                true,
			OTPEnrollmentSecretEncrypted: encKeyURL,
			OTPEnrollmentIssuedAt:        sql.NullTime{Time: now, Valid: true},
		}
		code := otptest.Code(t, "JBSWY3DPEHPK3PXP", now)
		tx := &sql.Tx{}
		db.On("TryConsumeUserOTPStep", ctx, (*sql.Tx)(nil), int64(21), mock.Anything).Return(true, nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("TryEstablishUserOTP", ctx, tx, int64(21), int64(0), mock.Anything).Return(true, nil).Once()
		db.EXPECT().IncrementUserLevel2Generation(ctx, tx, int64(21)).Return(int64(1), nil).Once()
		db.EXPECT().ClearPendingOTPEnrollment(ctx, tx, int64(21)).Return(nil).Once()
		db.EXPECT().ClearUserOTPConsecutiveFailures(ctx, tx, int64(21)).Return(nil).Once()
		db.On("ReplaceUserRecoveryCodes", ctx, tx, int64(21), mock.Anything).Return(nil).Once()
		db.EXPECT().ClearUserRecoveryCodeConsecutiveFailures(ctx, tx, int64(21)).Return(nil).Once()
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(21)).Return(userWithPending, nil).Once()
		db.EXPECT().GetPasswordGrantRefreshTokensByUserID(ctx, tx, int64(21)).Return(nil, nil).Once()
		db.EXPECT().GetUserByID(ctx, (*sql.Tx)(nil), int64(21)).Return(&record.User{ID: 21, OTPEnabled: true}, nil).Once()

		auditor := &fakeAuditLogger{}
		notifier := &fakeAccountNotifier{}
		res, err := EnableOTP(ctx, db, auditor, cipher, notifier, EnableOTPInput{
			Subject: "sub-21",
			OTPCode: code,
			User:    userWithPending,
		})
		require.NoError(t, err)
		assert.True(t, res.User.OTPEnabled)
		assert.Len(t, res.RecoveryCodes, recoverycode.RecoveryCodeSetSize)
		require.Len(t, notifier.sent, 2)
		assert.Equal(t, accountnotice.RecoveryCodesCreated, notifier.sent[0].notice)
		assert.Equal(t, accountnotice.OTPEnabled, notifier.sent[1].notice)
	})

	t.Run("GetRecoveryCodesStatus, CreateOrReplaceRecoveryCodes, and DeleteRecoveryCodes", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		user := &record.User{ID: 22, Subject: "sub-22", Email: "rc@example.com", EmailVerified: true, OTPEnabled: true, PasswordHash: "h"}

		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(22)).Return(user, nil).Once()
		db.EXPECT().CountUserRecoveryCodes(ctx, tx, int64(22)).Return(10, nil).Once()
		db.EXPECT().CountUnusedUserRecoveryCodes(ctx, tx, int64(22)).Return(8, nil).Once()
		status, err := GetRecoveryCodesStatus(ctx, db, 22)
		require.NoError(t, err)
		assert.Equal(t, RecoveryCodesStatus{Eligible: true, Total: 10, Remaining: 8}, status)

		// Password changed race maps to ErrPasswordReplaced.
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(22)).Return(&record.User{ID: 22, OTPEnabled: true, PasswordHash: "other"}, nil).Once()
		_, err = CreateOrReplaceRecoveryCodes(ctx, db, &fakeAuditLogger{}, &fakeAccountNotifier{}, CreateOrReplaceRecoveryCodesInput{Subject: "sub-22", User: user})
		require.ErrorIs(t, err, ErrPasswordReplaced)

		// Delete succeeds and queues RecoveryCodesRemoved.
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(22)).Return(user, nil).Once()
		db.EXPECT().DeleteUserRecoveryCodes(ctx, tx, int64(22)).Return(true, nil).Once()
		db.EXPECT().ClearUserRecoveryCodeConsecutiveFailures(ctx, tx, int64(22)).Return(nil).Once()
		auditor := &fakeAuditLogger{}
		notifier := &fakeAccountNotifier{}
		require.NoError(t, DeleteRecoveryCodes(ctx, db, auditor, notifier, DeleteRecoveryCodesInput{Subject: "sub-22", User: user}))
		require.Len(t, notifier.sent, 1)
		assert.Equal(t, accountnotice.RecoveryCodesRemoved, notifier.sent[0].notice)
		require.Len(t, auditor.events, 1)
		assert.Equal(t, audit.EventRecoveryCodesDeleted, auditor.events[0].event)
	})
}

func TestSessionsRememberedBrowsersConnectedClientsConsentsLegalAndExport(t *testing.T) {
	ctx := t.Context()

	t.Run("EndSession checks ownership before session liveness", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetUserSessionByID(ctx, (*sql.Tx)(nil), int64(99)).Return(&record.UserSession{ID: 99, UserID: 2}, nil).Once()
		db.EXPECT().GetUserBySubject(ctx, (*sql.Tx)(nil), "sub-1").Return(&record.User{ID: 1, Subject: "sub-1"}, nil).Once()

		err := EndSession(ctx, db, &fakeAuditLogger{}, &fakeLogoutSender{}, EndSessionInput{
			Subject:   "sub-1",
			SessionID: 99,
			Settings:  &record.Settings{UserSessionIdleTimeoutInSeconds: 1, UserSessionMaxLifetimeInSeconds: 1},
		})
		require.ErrorIs(t, err, ErrForbidden)
	})

	t.Run("ForgetRememberedBrowser (non-token browser-card path) locks and audits", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		owner := &record.User{ID: 30, Subject: "sub-30"}
		settings := &record.Settings{ID: 1}
		mgmtID := "0123456789abcdef0123456789abcdef"

		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().AcquireManagePermissionRowForShare(ctx, tx).Return(int64(1), nil).Once()
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(30)).Return(owner, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).Return(settings, nil).Once()
		db.EXPECT().DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx, int64(30), mgmtID).Return(true, nil).Once()

		auditor := &fakeAuditLogger{}
		err := ForgetRememberedBrowser(ctx, db, auditor, ForgetRememberedBrowserInput{
			Subject:      "sub-30",
			OwnerID:      30,
			SettingsID:   1,
			ManagementID: mgmtID,
		})
		require.NoError(t, err)
		require.Len(t, auditor.events, 1)
		assert.Equal(t, audit.EventRememberedBrowserForgotten, auditor.events[0].event)
		assert.Equal(t, audit.RememberedBrowserReasonForgotten, auditor.events[0].details["reason"])
	})

	t.Run("ForgetAllRememberedBrowsers locks, deletes, and audits forgotten_all only when affected_count > 0", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			affectedCount int64
			wantAudited   bool
		}{
			{name: "deletes rows and audits", affectedCount: 3, wantAudited: true},
			{name: "zero affected rows emits no audit", affectedCount: 0, wantAudited: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				db := datamocks.NewDatabase(t)
				tx := &sql.Tx{}
				owner := &record.User{ID: 30, Subject: "sub-30"}
				settings := &record.Settings{ID: 1}

				datamocks.ExpectRunInTransaction(db, tx)
				db.EXPECT().AcquireManagePermissionRowForShare(ctx, tx).Return(int64(1), nil).Once()
				db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(30)).Return(owner, nil).Once()
				db.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).Return(settings, nil).Once()
				db.EXPECT().DeleteRememberedBrowsersByUserID(ctx, tx, int64(30)).Return(tc.affectedCount, nil).Once()

				auditor := &fakeAuditLogger{}
				err := ForgetAllRememberedBrowsers(ctx, db, auditor, ForgetAllRememberedBrowsersInput{
					Subject:    "sub-30",
					OwnerID:    30,
					SettingsID: 1,
				})
				require.NoError(t, err)
				if !tc.wantAudited {
					assert.Empty(t, auditor.events)
					return
				}
				require.Len(t, auditor.events, 1)
				assert.Equal(t, audit.EventRememberedBrowserForgotten, auditor.events[0].event)
				assert.Equal(t, audit.RememberedBrowserReasonForgottenAll, auditor.events[0].details["reason"])
				assert.Equal(t, tc.affectedCount, auditor.events[0].details["affected_count"])
			})
		}
	})

	t.Run("non-token ForgetRememberedBrowser and ForgetAllRememberedBrowsers reject missing or mismatched locked owner", func(t *testing.T) {
		mgmtID := "0123456789abcdef0123456789abcdef"
		ops := []struct {
			name string
			run  func(db *datamocks.Database, auditor *fakeAuditLogger) error
		}{
			{
				name: "ForgetRememberedBrowser",
				run: func(db *datamocks.Database, auditor *fakeAuditLogger) error {
					return ForgetRememberedBrowser(ctx, db, auditor, ForgetRememberedBrowserInput{
						Subject:      "sub-30",
						OwnerID:      30,
						SettingsID:   1,
						ManagementID: mgmtID,
					})
				},
			},
			{
				name: "ForgetAllRememberedBrowsers",
				run: func(db *datamocks.Database, auditor *fakeAuditLogger) error {
					return ForgetAllRememberedBrowsers(ctx, db, auditor, ForgetAllRememberedBrowsersInput{
						Subject:    "sub-30",
						OwnerID:    30,
						SettingsID: 1,
					})
				},
			},
		}
		cases := []struct {
			name        string
			lockedOwner *record.User
			wantErrIs   error
		}{
			{name: "locked owner nil returns ErrAccountGone", lockedOwner: nil, wantErrIs: ErrAccountGone},
			{name: "locked owner subject mismatch", lockedOwner: &record.User{ID: 30, Subject: "sub-other"}},
			{name: "locked owner ID mismatch", lockedOwner: &record.User{ID: 999, Subject: "sub-30"}},
		}

		for _, op := range ops {
			for _, tc := range cases {
				t.Run(op.name+"/"+tc.name, func(t *testing.T) {
					db := datamocks.NewDatabase(t)
					tx := &sql.Tx{}
					datamocks.ExpectRunInTransaction(db, tx)
					db.EXPECT().AcquireManagePermissionRowForShare(ctx, tx).Return(int64(1), nil).Once()
					db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(30)).Return(tc.lockedOwner, nil).Once()
					db.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).Return(&record.Settings{ID: 1}, nil).Once()

					auditor := &fakeAuditLogger{}
					err := op.run(db, auditor)
					if tc.wantErrIs != nil {
						require.ErrorIs(t, err, tc.wantErrIs)
					} else {
						require.Error(t, err)
					}
					db.AssertNotCalled(t, "DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
					db.AssertNotCalled(t, "DeleteRememberedBrowsersByUserID", mock.Anything, mock.Anything, mock.Anything)
					assert.Empty(t, auditor.events)
				})
			}
		}
	})

	t.Run("ForgetAllRememberedBrowsersWithToken refuses expired token under lock without deleting", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		owner := &record.User{ID: 31, Subject: "sub-31"}
		settings := &record.Settings{ID: 1}
		now := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)
		expiredToken := oauth.JWTToken{Claims: map[string]any{
			"sub":       "sub-31",
			"auth_time": float64(now.Add(-time.Hour).Unix()),
			"exp":       float64(now.Add(-time.Second).Unix()),
			"scope":     manageAccountScope,
		}}

		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().AcquireManagePermissionRowForShare(ctx, tx).Return(int64(1), nil).Once()
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(31)).Return(owner, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).Return(settings, nil).Once()

		err := ForgetAllRememberedBrowsersWithToken(ctx, db, &fakeAuditLogger{}, ForgetAllRememberedBrowsersWithTokenInput{
			Subject:    "sub-31",
			OwnerID:    31,
			SettingsID: 1,
			Token:      expiredToken,
			Now:        func() time.Time { return now },
		})
		var invalidErr *TokenInvalidError
		require.ErrorAs(t, err, &invalidErr)
	})

	t.Run("DisconnectConnectedClient returns ErrNothingHeldWithClient when nothing changed", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		user := &record.User{ID: 32, Subject: "sub-32"}
		client := &record.Client{ID: 5, ClientIdentifier: "app"}
		settings := &record.Settings{Issuer: "https://auth.example.com", UserSessionIdleTimeoutInSeconds: 3600, UserSessionMaxLifetimeInSeconds: 7200}

		db.EXPECT().GetUserBySubject(ctx, (*sql.Tx)(nil), "sub-32").Return(user, nil).Once()
		db.EXPECT().GetClientByID(ctx, (*sql.Tx)(nil), int64(5)).Return(client, nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetClientsByIDs(ctx, tx, []int64{5}).Return([]record.Client{*client}, nil).Once()
		db.EXPECT().GetConsentByUserIDAndClientIDForUpdate(ctx, tx, int64(32), int64(5)).Return(nil, nil).Once()
		db.EXPECT().RevokeUnusedCodesByUserIDAndClientID(ctx, tx, int64(32), int64(5)).Return(int64(0), nil).Once()
		db.EXPECT().GetRefreshTokensByUserIDAndClientID(ctx, tx, int64(32), int64(5)).Return(nil, nil).Once()

		err := DisconnectConnectedClient(ctx, db, &fakeAuditLogger{}, &fakeLogoutSender{}, DisconnectConnectedClientInput{
			Subject:  "sub-32",
			ClientID: 5,
			Settings: settings,
		})
		require.ErrorIs(t, err, ErrNothingHeldWithClient)
	})

	t.Run("DeleteConsent checks ownership and returns ErrForbidden for another user", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetUserBySubject(ctx, (*sql.Tx)(nil), "sub-33").Return(&record.User{ID: 33, Subject: "sub-33"}, nil).Once()
		db.EXPECT().GetUserConsentByID(ctx, (*sql.Tx)(nil), int64(7)).Return(&record.UserConsent{ID: 7, UserID: 99, ClientID: 5}, nil).Once()

		err := DeleteConsent(ctx, db, &fakeAuditLogger{}, &fakeLogoutSender{}, DeleteConsentInput{
			Subject:   "sub-33",
			ConsentID: 7,
			Settings:  &record.Settings{},
		})
		require.ErrorIs(t, err, ErrForbidden)
	})

	t.Run("ListLegalDocumentAcceptances and RecordAccountExportAudit", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetUserBySubject(ctx, (*sql.Tx)(nil), "sub-34").Return(&record.User{ID: 34, Subject: "sub-34"}, nil).Once()
		db.EXPECT().GetLegalDocumentAcceptancesByUserID(ctx, (*sql.Tx)(nil), int64(34)).Return(nil, nil).Once()

		userID, acceptances, err := ListLegalDocumentAcceptances(ctx, db, "sub-34", "https://auth.example.com")
		require.NoError(t, err)
		assert.Equal(t, int64(34), userID)
		assert.Empty(t, acceptances)

		auditor := &fakeAuditLogger{}
		RecordAccountExportAudit(ctx, auditor, 34, "sub-34")
		require.Len(t, auditor.events, 1)
		assert.Equal(t, audit.EventExportedOwnUserData, auditor.events[0].event)
	})
}

func TestDeleteAccountAndRecoveryCodeLockoutRerun(t *testing.T) {
	ctx := t.Context()

	t.Run("CheckAccountDeletionEnabled refuses when setting is off", func(t *testing.T) {
		err := CheckAccountDeletionEnabled(&record.Settings{AccountDeletionEnabled: false})
		require.ErrorIs(t, err, ErrAccountDeletionDisabled)
		require.NoError(t, CheckAccountDeletionEnabled(&record.Settings{AccountDeletionEnabled: true}))
	})

	t.Run("CheckSoleAdministrator", func(t *testing.T) {
		cases := []struct {
			name        string
			user        *record.User
			holdsManage bool
			holders     int
			wantSole    bool
			wantCounted bool
		}{
			{
				name:        "enabled admin with 1 holder returns true",
				user:        &record.User{ID: 50, Enabled: true},
				holdsManage: true,
				holders:     1,
				wantSole:    true,
				wantCounted: true,
			},
			{
				name:        "enabled admin with 2 holders returns false",
				user:        &record.User{ID: 50, Enabled: true},
				holdsManage: true,
				holders:     2,
				wantSole:    false,
				wantCounted: true,
			},
			{
				name:        "non-admin returns false without counting holders",
				user:        &record.User{ID: 50, Enabled: true},
				holdsManage: false,
				wantSole:    false,
				wantCounted: false,
			},
			{
				name:        "disabled admin returns false without counting holders",
				user:        &record.User{ID: 50, Enabled: false},
				holdsManage: true,
				wantSole:    false,
				wantCounted: false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				db := datamocks.NewDatabase(t)
				tx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(db, tx)
				db.EXPECT().AcquireManagePermissionRow(ctx, tx).Return(int64(1), nil).Once()
				if tc.holdsManage {
					db.EXPECT().GetUserPermissionByUserIDAndPermissionID(ctx, tx, tc.user.ID, int64(1)).
						Return(&record.UserPermission{UserID: tc.user.ID, PermissionID: 1}, nil).Once()
				} else {
					db.EXPECT().GetUserPermissionByUserIDAndPermissionID(ctx, tx, tc.user.ID, int64(1)).Return(nil, nil).Once()
					db.EXPECT().GetUserRolesByUserID(ctx, tx, tc.user.ID).Return(nil, nil).Once()
					db.EXPECT().GetUserGroupsByUserID(ctx, tx, tc.user.ID).Return(nil, nil).Once()
				}
				if tc.wantCounted {
					db.EXPECT().CountEnabledUsersHoldingPermission(ctx, tx, int64(1)).Return(tc.holders, nil).Once()
				}

				sole, err := CheckSoleAdministrator(ctx, db, tc.user)
				require.NoError(t, err)
				assert.Equal(t, tc.wantSole, sole)
				if !tc.wantCounted {
					db.AssertNotCalled(t, "CountEnabledUsersHoldingPermission", mock.Anything, mock.Anything, mock.Anything)
				}
			})
		}
	})

	t.Run("DeleteAccount purges remembered browsers, collects logout deliveries, deletes user, audits, and notifies", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		user := &record.User{
			ID:            41,
			Subject:       "sub-41",
			Enabled:       true,
			Email:         "bye@example.com",
			EmailVerified: true,
			PasswordHash:  "hash-41",
		}
		settings := &record.Settings{
			ID:                              1,
			AccountDeletionEnabled:          true,
			Issuer:                          "https://auth.example.com",
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 7200,
		}

		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().AcquireManagePermissionRow(ctx, tx).Return(int64(1), nil).Once()
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(41)).Return(user, nil).Once()
		db.EXPECT().GetUserPermissionByUserIDAndPermissionID(ctx, tx, int64(41), int64(1)).Return(nil, nil).Once()
		db.EXPECT().GetUserRolesByUserID(ctx, tx, int64(41)).Return(nil, nil).Once()
		db.EXPECT().GetUserGroupsByUserID(ctx, tx, int64(41)).Return(nil, nil).Once()
		db.EXPECT().DeleteRememberedBrowsersByUserID(ctx, tx, int64(41)).Return(int64(2), nil).Once()
		db.EXPECT().GetUserSessionsByUserID(ctx, tx, int64(41)).Return(nil, nil).Once()
		db.On("GetUsableRefreshTokenClientIDsByUserID", ctx, tx, int64(41), mock.Anything).Return(nil, nil).Once()
		db.EXPECT().DeleteUser(ctx, tx, int64(41)).Return(nil).Once()

		auditor := &fakeAuditLogger{}
		notifier := &fakeAccountNotifier{}
		logouts := &fakeLogoutSender{}

		err := DeleteAccount(ctx, db, auditor, notifier, logouts, DeleteAccountInput{
			Subject:  "sub-41",
			Settings: settings,
			User:     user,
		})
		require.NoError(t, err)
		assert.Equal(t, 1, logouts.calls)
		require.Len(t, notifier.sent, 1)
		assert.Equal(t, accountnotice.AccountDeleted, notifier.sent[0].notice)
		assert.Equal(t, "bye@example.com", notifier.sent[0].to.Email)
		require.Len(t, auditor.events, 2)
		assert.Equal(t, audit.EventDeletedOwnAccount, auditor.events[0].event)
		assert.Equal(t, audit.EventRememberedBrowserForgotten, auditor.events[1].event)
		assert.Equal(t, int64(2), auditor.events[1].details["affected_count"])
	})

	t.Run("DeleteAccount deletes Level-2 user after card ceremony without inline code", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		user := &record.User{
			ID:                  42,
			Subject:             "sub-42",
			Enabled:             true,
			Email:               "otp-bye@example.com",
			EmailVerified:       true,
			PasswordHash:        "hash-42",
			OTPEnabled:          true,
			AuthStateGeneration: 3,
			Level2Generation:    2,
		}
		settings := &record.Settings{
			ID:                              1,
			AccountDeletionEnabled:          true,
			Issuer:                          "https://auth.example.com",
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 7200,
		}

		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().AcquireManagePermissionRow(ctx, tx).Return(int64(1), nil).Once()
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(42)).Return(user, nil).Once()
		db.EXPECT().GetUserPermissionByUserIDAndPermissionID(ctx, tx, int64(42), int64(1)).Return(nil, nil).Once()
		db.EXPECT().GetUserRolesByUserID(ctx, tx, int64(42)).Return(nil, nil).Once()
		db.EXPECT().GetUserGroupsByUserID(ctx, tx, int64(42)).Return(nil, nil).Once()
		db.EXPECT().DeleteRememberedBrowsersByUserID(ctx, tx, int64(42)).Return(int64(0), nil).Once()
		db.EXPECT().GetUserSessionsByUserID(ctx, tx, int64(42)).Return(nil, nil).Once()
		db.On("GetUsableRefreshTokenClientIDsByUserID", ctx, tx, int64(42), mock.Anything).Return(nil, nil).Once()
		db.EXPECT().DeleteUser(ctx, tx, int64(42)).Return(nil).Once()

		auditor := &fakeAuditLogger{}
		notifier := &fakeAccountNotifier{}
		logouts := &fakeLogoutSender{}

		err := DeleteAccount(ctx, db, auditor, notifier, logouts, DeleteAccountInput{
			Subject:  "sub-42",
			Settings: settings,
			User:     user,
		})
		require.NoError(t, err)
		assert.Equal(t, 1, logouts.calls)
		require.Len(t, notifier.sent, 1)
		assert.Equal(t, accountnotice.AccountDeleted, notifier.sent[0].notice)
	})

	t.Run("DeleteAccount still enforces generation and second-factor changes under lock", func(t *testing.T) {
		settings := &record.Settings{ID: 1, AccountDeletionEnabled: true}
		base := func() *record.User {
			return &record.User{
				ID:                  43,
				Subject:             "sub-43",
				Enabled:             true,
				PasswordHash:        "hash-43",
				OTPEnabled:          true,
				AuthStateGeneration: 5,
				Level2Generation:    7,
			}
		}

		for name, tc := range map[string]struct {
			mutate func(locked *record.User)
			want   error
		}{
			"password replaced":   {func(u *record.User) { u.PasswordHash = "hash-new" }, ErrPasswordReplaced},
			"auth state changed":  {func(u *record.User) { u.AuthStateGeneration = 6 }, ErrConcurrentUpdate},
			"level2 gen replaced": {func(u *record.User) { u.Level2Generation = 8 }, ErrAuthenticatorReplaced},
		} {
			t.Run(name, func(t *testing.T) {
				db := datamocks.NewDatabase(t)
				tx := &sql.Tx{}
				edge := base()
				locked := base()
				tc.mutate(locked)
				datamocks.ExpectRunInTransaction(db, tx)
				db.EXPECT().AcquireManagePermissionRow(ctx, tx).Return(int64(1), nil).Once()
				db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(43)).Return(locked, nil).Once()

				err := DeleteAccount(ctx, db, &fakeAuditLogger{}, &fakeAccountNotifier{}, &fakeLogoutSender{}, DeleteAccountInput{
					Subject:  "sub-43",
					Settings: settings,
					User:     edge,
				})
				require.ErrorIs(t, err, tc.want)
			})
		}
	})
}

func TestSnapshotOperations_RejectNilUser(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := datamocks.NewDatabase(t)
	settings := &record.Settings{
		SMTPEnabled:            true,
		AccountDeletionEnabled: true,
	}
	cipher := newTestDataCipher(t)
	emailValidator := accountvalidation.NewEmailValidator(db)

	_, err := RequestEmailChange(ctx, db, emailValidator, &fakeEmailRenderer{}, &fakeEmailSender{}, &fakeAuditLogger{}, cipher, RequestEmailChangeInput{
		Subject:  "sub-nil",
		Email:    "new@example.com",
		Settings: settings,
	})
	require.ErrorContains(t, err, "user snapshot is required")

	_, err = RemoveEmail(ctx, db, &fakeAuditLogger{}, &fakeAccountNotifier{}, RemoveEmailInput{Subject: "sub-nil"})
	require.ErrorContains(t, err, "user snapshot is required")

	_, err = ChangeUsername(ctx, db, &fakeAuditLogger{}, &fakeAccountNotifier{}, ChangeUsernameInput{Subject: "sub-nil", Username: "alice"})
	require.ErrorContains(t, err, "user snapshot is required")

	_, err = EnableOTP(ctx, db, &fakeAuditLogger{}, cipher, &fakeAccountNotifier{}, EnableOTPInput{Subject: "sub-nil", OTPCode: "123456"})
	require.ErrorContains(t, err, "user snapshot is required")

	_, err = DisableOTP(ctx, db, &fakeAuditLogger{}, &fakeAccountNotifier{}, DisableOTPInput{Subject: "sub-nil"})
	require.ErrorContains(t, err, "user snapshot is required")

	_, err = CreateOrReplaceRecoveryCodes(ctx, db, &fakeAuditLogger{}, &fakeAccountNotifier{}, CreateOrReplaceRecoveryCodesInput{Subject: "sub-nil"})
	require.ErrorContains(t, err, "user snapshot is required")

	err = DeleteRecoveryCodes(ctx, db, &fakeAuditLogger{}, &fakeAccountNotifier{}, DeleteRecoveryCodesInput{Subject: "sub-nil"})
	require.ErrorContains(t, err, "user snapshot is required")

	err = DeleteAccount(ctx, db, &fakeAuditLogger{}, &fakeAccountNotifier{}, &fakeLogoutSender{}, DeleteAccountInput{
		Subject:  "sub-nil",
		Settings: settings,
	})
	require.ErrorContains(t, err, "user snapshot is required")

	other := &record.User{ID: 99, Subject: "sub-other"}

	_, err = RequestEmailChange(ctx, db, emailValidator, &fakeEmailRenderer{}, &fakeEmailSender{}, &fakeAuditLogger{}, cipher, RequestEmailChangeInput{
		Subject:  "sub-caller",
		Email:    "new@example.com",
		Settings: settings,
		User:     other,
	})
	require.ErrorContains(t, err, "does not match subject")

	_, err = RemoveEmail(ctx, db, &fakeAuditLogger{}, &fakeAccountNotifier{}, RemoveEmailInput{Subject: "sub-caller", User: other})
	require.ErrorContains(t, err, "does not match subject")

	_, err = ChangeUsername(ctx, db, &fakeAuditLogger{}, &fakeAccountNotifier{}, ChangeUsernameInput{Subject: "sub-caller", Username: "alice", User: other})
	require.ErrorContains(t, err, "does not match subject")

	_, err = EnableOTP(ctx, db, &fakeAuditLogger{}, cipher, &fakeAccountNotifier{}, EnableOTPInput{Subject: "sub-caller", OTPCode: "123456", User: other})
	require.ErrorContains(t, err, "does not match subject")

	_, err = DisableOTP(ctx, db, &fakeAuditLogger{}, &fakeAccountNotifier{}, DisableOTPInput{Subject: "sub-caller", User: other})
	require.ErrorContains(t, err, "does not match subject")

	_, err = CreateOrReplaceRecoveryCodes(ctx, db, &fakeAuditLogger{}, &fakeAccountNotifier{}, CreateOrReplaceRecoveryCodesInput{Subject: "sub-caller", User: other})
	require.ErrorContains(t, err, "does not match subject")

	err = DeleteRecoveryCodes(ctx, db, &fakeAuditLogger{}, &fakeAccountNotifier{}, DeleteRecoveryCodesInput{Subject: "sub-caller", User: other})
	require.ErrorContains(t, err, "does not match subject")

	err = DeleteAccount(ctx, db, &fakeAuditLogger{}, &fakeAccountNotifier{}, &fakeLogoutSender{}, DeleteAccountInput{
		Subject:  "sub-caller",
		Settings: settings,
		User:     other,
	})
	require.ErrorContains(t, err, "does not match subject")

	_, err = ChangePassword(ctx, db, accountvalidation.NewPasswordValidator(), &fakeAuditLogger{}, &fakeAccountNotifier{}, &fakeLogoutSender{}, ChangePasswordInput{
		Subject:     "sub-caller",
		NewPassword: "NewPassword123!",
		Settings:    settings,
		User:        other,
	})
	require.ErrorContains(t, err, "does not match subject")

	_, err = UploadProfilePicture(ctx, db, &fakeAuditLogger{}, other, UploadProfilePictureInput{
		Subject:        "sub-caller",
		PictureData:    testPNG(t),
		BaseURL:        "https://auth.example.com",
		MaxUploadBytes: 1024 * 1024,
	})
	require.ErrorContains(t, err, "does not match subject")
}

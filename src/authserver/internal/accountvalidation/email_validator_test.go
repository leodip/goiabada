package accountvalidation

import (
	"context"
	"strings"
	"testing"

	"errors"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The English sentence each validator.email.* code renders, transcribed from
// src/core/i18n/catalogs/active.en.toml. Stated once per code because the
// tables below carry many rows per code; a code reaching a table without an
// entry here asserts against the empty string and fails. The one argument in
// the group, the 254-character cap, is fixed in the validator, so the rendered
// sentence is constant.
var emailErrorMessages = map[string]string{
	i18n.ErrCodeEmailRequired:          "Please enter an email address.",
	i18n.ErrCodeEmailInvalidFormat:     "Please enter a valid email address.",
	i18n.ErrCodeEmailTooLong:           "The email address cannot exceed a maximum length of 254 characters.",
	i18n.ErrCodeEmailAlreadyRegistered: "Apologies, but this email address is already registered.",
}

func TestValidateEmailAddress(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewEmailValidator(mockDB)

	tests := []struct {
		name         string
		email        string
		expectedCode string
	}{
		{"Valid email", "test@example.com", ""},
		{"Invalid email - no @", "testexample.com", i18n.ErrCodeEmailInvalidFormat},
		{"Invalid email - no domain", "test@.com", i18n.ErrCodeEmailInvalidFormat},
		{"Invalid email - double dots", "test..email@example.com", i18n.ErrCodeEmailInvalidFormat},
		{"Invalid email - starting with dot", ".test@example.com", i18n.ErrCodeEmailInvalidFormat},
		{"Invalid email - ending with dot", "test.@example.com", i18n.ErrCodeEmailInvalidFormat},
		{"Valid email with subdomains", "test@subdomain.example.com", ""},
		// Decision 3 of #275: the address pattern is the only guard against markup
		// in an email address once nothing sanitizes.
		{"Pins decision 3 of #275 - no less-than", "a<b@example.com", i18n.ErrCodeEmailInvalidFormat},
		{"Pins decision 3 of #275 - no greater-than", "a>b@example.com", i18n.ErrCodeEmailInvalidFormat},
		// RFC 5321 section 4.5.3.1.1 caps a local part at 64 octets, and the shape admits ASCII
		// alone, so 64 characters is the most a deliverable address holds before the @ (#632).
		{"a local part of 64 characters", strings.Repeat("a", 64) + "@example.com", ""},
		{"a local part of 65 characters", strings.Repeat("a", 65) + "@example.com", i18n.ErrCodeEmailInvalidFormat},
		// Domain label rule and local-part checks shared through core/emailaddress (#713 decisions 6 and 11).
		{"Invalid email - leading dot in domain", "user@.example.com", i18n.ErrCodeEmailInvalidFormat},
		{"Invalid email - leading hyphen in domain label", "user@-example.com", i18n.ErrCodeEmailInvalidFormat},
		{"Invalid email - trailing hyphen in domain label", "user@example-.com", i18n.ErrCodeEmailInvalidFormat},
		{"Invalid email - 64-character domain label", "user@" + strings.Repeat("a", 64) + ".com", i18n.ErrCodeEmailInvalidFormat},
		{"Invalid email - 64-character final label", "user@example." + strings.Repeat("a", 64), i18n.ErrCodeEmailInvalidFormat},
		{"Invalid email - space in local part", "a b@example.com", i18n.ErrCodeEmailInvalidFormat},
		{"Invalid email - consecutive dots in local part", "a..b@example.com", i18n.ErrCodeEmailInvalidFormat},
		{"Invalid email - numeric final label", "user@host.1", i18n.ErrCodeEmailInvalidFormat},
		{"Invalid email - IPv4 literal as domain", "user@10.0.0.5", i18n.ErrCodeEmailInvalidFormat},
		{"Invalid email - punycode final label", "user@example.xn--p1ai", i18n.ErrCodeEmailInvalidFormat},
		{"Valid email - 63-character domain label", "user@" + strings.Repeat("a", 63) + ".com", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validator.ValidateEmailAddress(tt.email)
			if tt.expectedCode == "" {
				assert.NoError(t, err)
			} else {
				require.Error(t, err)
				var locErr *i18n.LocalizedError
				ok := errors.As(err, &locErr)
				assert.True(t, ok, "expected *i18n.LocalizedError, got %T", err)
				if ok {
					assert.Equal(t, tt.expectedCode, locErr.Code)
					assert.Equal(t, emailErrorMessages[tt.expectedCode], locErr.EnglishFallback())
				}
			}
		})
	}
}

// TestValidateEmailAddress_AcceptsEveryGeneratedAddress is the cross-check that
// used to live in the fake package's own test, where it constructed this
// validator directly. Core may not import the auth server, so #344 inverted it
// rather than dropping it or copying the pattern into core: the property is the
// same, proven against the real validator, and it now sits in the package that
// owns the rule.
//
// It is worth keeping on either side. fake.Email() feeds the handler tests, so a
// generator that drifted into a shape this validator refuses would surface as
// unexplained failures a long way from the cause.
//
// ValidateEmailAddress reads no database, so a nil one is enough.
func TestValidateEmailAddress_AcceptsEveryGeneratedAddress(t *testing.T) {
	validator := NewEmailValidator(nil)
	for i := 0; i < 1000; i++ {
		got := fake.Email()
		if err := validator.ValidateEmailAddress(got); err != nil {
			t.Fatalf("fake.Email(): %q rejected by the validator: %v", got, err)
		}
	}
}

// ValidateEmail checks presence, format and the 254-character limit without touching the database
// (#947 decision 6). Passing a strict mock with no expectations proves no lookup is made.
func TestValidateEmail(t *testing.T) {
	t.Run("accepts well-formed addresses up to 254 characters without any database lookup", func(t *testing.T) {
		validator := NewEmailValidator(datamocks.NewDatabase(t))
		atLimit := addressOfLength(MaxEmailLength)
		require.Len(t, atLimit, MaxEmailLength)

		for _, address := range []string{"user@example.com", atLimit} {
			assert.NoError(t, validator.ValidateEmail(address), address)
		}
	})

	t.Run("refuses empty, malformed and over-long addresses without any database lookup", func(t *testing.T) {
		tooLong := addressOfLength(MaxEmailLength + 1)
		require.Len(t, tooLong, MaxEmailLength+1)
		originalTooLong := strings.Repeat("a", 64) + "@" + strings.Repeat("b", 186) + ".com"
		require.Len(t, originalTooLong, MaxEmailLength+1)
		overlongLeadingHyphen := "user@-" + strings.Repeat("b", 250) + ".com"
		require.Greater(t, len(overlongLeadingHyphen), MaxEmailLength)
		overlongMalformed := "user@" + strings.Repeat("b", 250) + ".1"
		require.Greater(t, len(overlongMalformed), MaxEmailLength)

		for _, tc := range []struct {
			name string
			addr string
			code string
		}{
			{"empty", "", i18n.ErrCodeEmailRequired},
			{"malformed", "not-an-address", i18n.ErrCodeEmailInvalidFormat},
			{"local part over 64", strings.Repeat("a", 65) + "@example.com", i18n.ErrCodeEmailInvalidFormat},
			{"previously malformed overlong address", overlongMalformed, i18n.ErrCodeEmailInvalidFormat},
			// Refused after the length check, so it is refused only once the length passes.
			{"a domain label starting with a hyphen", "user@-example.com", i18n.ErrCodeEmailInvalidFormat},
			{"over 254 characters with valid labels", tooLong, i18n.ErrCodeEmailTooLong},
			{"over 254 characters rejected only by new label length rule", originalTooLong, i18n.ErrCodeEmailTooLong},
			{"over 254 characters rejected only by new leading hyphen label rule", overlongLeadingHyphen, i18n.ErrCodeEmailTooLong},
		} {
			t.Run(tc.name, func(t *testing.T) {
				validator := NewEmailValidator(datamocks.NewDatabase(t))
				err := validator.ValidateEmail(tc.addr)
				require.Error(t, err)
				var locErr *i18n.LocalizedError
				require.ErrorAs(t, err, &locErr)
				assert.Equal(t, tc.code, locErr.Code)
				assert.Equal(t, emailErrorMessages[tc.code], locErr.EnglishFallback())
			})
		}
	})
}

// =============================================================================
// Tests for ValidateEmailChange
//
// Used by the admin and account APIs to change an address without a
// confirmation field. Changing an email is an account-recovery path, so the
// uniqueness check is what stops one account from claiming another's address.
// =============================================================================

func TestValidateEmailChange_Accepted(t *testing.T) {
	subject := fake.UUID()

	t.Run("address is free", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		validator := NewEmailValidator(mockDB)

		mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, subject).Return(
			&record.User{ID: 1, Subject: subject}, nil).Once()
		mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "new@example.com").Return(nil, nil).Once()

		err := validator.ValidateEmailChange(context.Background(), "new@example.com", subject)

		assert.NoError(t, err)
	})

	t.Run("address already belongs to the same user", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		validator := NewEmailValidator(mockDB)

		user := &record.User{ID: 1, Subject: subject}
		mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, subject).Return(user, nil).Once()
		mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "same@example.com").Return(user, nil).Once()

		err := validator.ValidateEmailChange(context.Background(), "same@example.com", subject)

		assert.NoError(t, err, "keeping your own address must not be reported as taken")
	})

	t.Run("exactly 254 characters", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		validator := NewEmailValidator(mockDB)

		email := addressOfLength(254)
		assert.Len(t, email, 254)

		mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, subject).Return(
			&record.User{ID: 1, Subject: subject}, nil).Once()
		mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, email).Return(nil, nil).Once()

		err := validator.ValidateEmailChange(context.Background(), email, subject)

		assert.NoError(t, err)
	})
}

// addressOfLength is a well-formed address of exactly n characters, n at least 70: a local part of
// 64, the most RFC 5321 allows, and a domain of labels no longer than 63 ending in .com.
func addressOfLength(n int) string {
	// What is left for the domain's labels and the dots between them, beside its final "com".
	remaining := n - 64 - len("@.com")
	var labels []string
	for remaining > 63 {
		labels = append(labels, strings.Repeat("d", 61))
		remaining -= 62
	}
	labels = append(labels, strings.Repeat("d", remaining), "com")
	return strings.Repeat("a", 64) + "@" + strings.Join(labels, ".")
}

func TestValidateEmailChange_AddressTakenByAnotherUser(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewEmailValidator(mockDB)

	subject := fake.UUID()
	otherSubject := fake.UUID()

	mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, subject).Return(
		&record.User{ID: 1, Subject: subject}, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "taken@example.com").Return(
		&record.User{ID: 2, Subject: otherSubject}, nil).Once()

	err := validator.ValidateEmailChange(context.Background(), "taken@example.com", subject)

	assertLocalizedError(t, err, i18n.ErrCodeEmailAlreadyRegistered,
		emailErrorMessages[i18n.ErrCodeEmailAlreadyRegistered])
}

// Presence, format and length are all checked before any database lookup, so
// none of these cases may reach the mock.
func TestValidateEmailChange_RejectedBeforeAnyLookup(t *testing.T) {
	testCases := []struct {
		name         string
		email        string
		expectedCode string
	}{
		{"empty", "", i18n.ErrCodeEmailRequired},
		{"no at sign", "notanemail", i18n.ErrCodeEmailInvalidFormat},
		{"no domain", "user@", i18n.ErrCodeEmailInvalidFormat},
		{"no local part", "@example.com", i18n.ErrCodeEmailInvalidFormat},
		{"double dots", "us..er@example.com", i18n.ErrCodeEmailInvalidFormat},
		{"leading dot", ".user@example.com", i18n.ErrCodeEmailInvalidFormat},
		{"trailing dot in local part", "user.@example.com", i18n.ErrCodeEmailInvalidFormat},
		{"single-character tld", "user@example.c", i18n.ErrCodeEmailInvalidFormat},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// NewDatabase(t) fails the test on any unexpected call, which is what
			// proves the short circuit.
			validator := NewEmailValidator(datamocks.NewDatabase(t))

			err := validator.ValidateEmailChange(context.Background(), tc.email, fake.UUID())

			assertLocalizedError(t, err, tc.expectedCode, emailErrorMessages[tc.expectedCode])
		})
	}
}

func TestValidateEmailChange_TooLong(t *testing.T) {
	validator := NewEmailValidator(datamocks.NewDatabase(t))

	email := addressOfLength(255)
	require.Len(t, email, 255)
	require.NoError(t, validator.ValidateEmailAddress(email), "only the length may refuse it")

	err := validator.ValidateEmailChange(context.Background(), email, fake.UUID())

	assertLocalizedError(t, err, i18n.ErrCodeEmailTooLong,
		emailErrorMessages[i18n.ErrCodeEmailTooLong])

	var locErr *i18n.LocalizedError
	ok := errors.As(err, &locErr)
	assert.True(t, ok)
	if ok {
		assert.Equal(t, 254, locErr.Args["max"], "the message must carry the limit for interpolation")
	}
}

func TestValidateEmailChange_DatabaseErrorsPropagate(t *testing.T) {
	subject := fake.UUID()
	dbErr := errors.New("database is down")

	t.Run("GetUserBySubject fails", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		validator := NewEmailValidator(mockDB)

		mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, subject).Return(nil, dbErr).Once()

		err := validator.ValidateEmailChange(context.Background(), "new@example.com", subject)

		require.Error(t, err)
		var localizedError *i18n.LocalizedError
		isLocalized := errors.As(err, &localizedError)
		assert.False(t, isLocalized, "a database failure is not a validation error")
	})

	t.Run("GetUserByEmail fails", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		validator := NewEmailValidator(mockDB)

		mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, subject).Return(
			&record.User{ID: 1, Subject: subject}, nil).Once()
		mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "new@example.com").Return(nil, dbErr).Once()

		err := validator.ValidateEmailChange(context.Background(), "new@example.com", subject)

		require.Error(t, err)
		var localizedError *i18n.LocalizedError
		isLocalized := errors.As(err, &localizedError)
		assert.False(t, isLocalized)
	})
}

// An unresolvable subject is rejected outright rather than quietly bypassing the
// uniqueness check. The earlier `user != nil` guard avoided the nil dereference by
// making the whole comparison false, which reported the change as valid even when
// the address belonged to another account: a uniqueness gate that fails open.
// NewDatabase(t) fails the test on any unexpected call, so the absence of a
// GetUserByEmail expectation also proves the function short circuits.
func TestValidateEmailChange_UnresolvableSubjectReturnsError(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewEmailValidator(mockDB)

	mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, "unknown-subject").Return(nil, nil).Once()

	err := validator.ValidateEmailChange(context.Background(), "new@example.com", "unknown-subject")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "subject not found: unknown-subject")
	var localizedError *i18n.LocalizedError
	isLocalized := errors.As(err, &localizedError)
	assert.False(t, isLocalized, "an unresolvable subject is not a user-facing validation error")
}

// The two validators that resolve a subject before a uniqueness comparison both
// behave the same way on an unresolvable one. This guards against the guard being
// reintroduced in only one of them.
func TestSubjectResolutionIsConsistentAcrossValidators(t *testing.T) {
	t.Run("ValidateEmailChange", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, "unknown-subject").Return(nil, nil).Once()

		err := NewEmailValidator(mockDB).ValidateEmailChange(context.Background(), "new@example.com", "unknown-subject")

		assert.ErrorContains(t, err, "subject not found")
	})

	t.Run("ValidateProfile", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, "unknown-subject").Return(nil, nil).Once()

		err := NewProfileValidator(mockDB).ValidateProfile(context.Background(), &ValidateProfileInput{
			Username: "jdoe",
			Subject:  "unknown-subject",
		})

		assert.ErrorContains(t, err, "subject not found")
	})
}

// TestValidateEmailChange_CarriesTheCallersContextToBothReads is the validator arm of #386's
// seam 4. Neither validator holds a request, so each takes a context and its only obligation is
// to hand THAT one to the two reads it makes: the subject lookup and the uniqueness check.
//
// A read that received context.Background() matches nothing and the strict mock reports an
// unexpected call, which is how this fails for its stated reason rather than on a count.
func TestValidateEmailChange_CarriesTheCallersContextToBothReads(t *testing.T) {
	type marker struct{}
	ctx := context.WithValue(context.Background(), marker{}, "the caller's own")
	callersContext := mock.MatchedBy(func(got context.Context) bool {
		return got.Value(marker{}) == "the caller's own"
	})

	mockDB := datamocks.NewDatabase(t)
	mockDB.On("GetUserBySubject", callersContext, mock.Anything, "sub-1").
		Return(&record.User{ID: 1, Subject: "sub-1", Email: "old@example.com"}, nil).Once()
	mockDB.On("GetUserByEmail", callersContext, mock.Anything, "new@example.com").
		Return(nil, nil).Once()

	err := NewEmailValidator(mockDB).ValidateEmailChange(ctx, "new@example.com", "sub-1")

	require.NoError(t, err)
	mockDB.AssertExpectations(t)
}

// The reject arm: an address the syntax rules refuse is answered before either read, so there is
// no context to carry. Without it the accept arm would also pass on a validator that queried
// unconditionally.
func TestValidateEmailChange_AMalformedAddressReachesNoRead(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)

	err := NewEmailValidator(mockDB).ValidateEmailChange(context.Background(), "not-an-address", "sub-1")

	require.Error(t, err)
	mockDB.AssertNotCalled(t, "GetUserBySubject", mock.Anything, mock.Anything, mock.Anything)
	mockDB.AssertNotCalled(t, "GetUserByEmail", mock.Anything, mock.Anything, mock.Anything)
}

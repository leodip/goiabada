package protocolvalidation

import (
	"context"
	"net/http"
	"testing"

	"errors"

	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/permissions"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation/mocks"
)

// =============================================================================
// ROPC (Resource Owner Password Credentials) Tests - RFC 6749 Section 4.3
// =============================================================================

// passwordComparison is one call to the validator's password verifier.
type passwordComparison struct {
	hashedPassword string
	password       string
}

// passwordVerifierRecorder stands in for the validator's password verifier: it records every
// comparison and answers what the test chose, so a refusal can be held to exactly one comparison
// against the hash it should compare (#681 decision 1).
type passwordVerifierRecorder struct {
	answer bool
	calls  []passwordComparison
}

func (r *passwordVerifierRecorder) verify(hashedPassword string, password string) bool {
	r.calls = append(r.calls, passwordComparison{hashedPassword: hashedPassword, password: password})
	return r.answer
}

// expectNoLegalDocumentsOwed answers the password grant's question about the acceptance step: no
// legal document is in effect, so nothing is owed.
func expectNoLegalDocumentsOwed(mockDB *datamocks.Database) {
	mockDB.On("GetLegalDocumentClientsByClientID", mock.Anything, mock.Anything, mock.Anything).
		Return([]record.LegalDocumentClient{}, nil).Once()
	mockDB.On("GetAllLegalDocuments", mock.Anything, mock.Anything).Return([]record.LegalDocument{}, nil).Once()
}

// A user who owes the acceptance step a legal document for the client is refused invalid_grant
// after the password and before any scope is looked at: the grant can never show the step (#622
// decision 7). The description depends on whether the client has a browser sign-in (#909 decisions
// 2 and 3).
func TestValidateTokenRequest_ROPC_ALegalDocumentOwedIsRefused(t *testing.T) {
	const browserSignInDesc = "The user has not accepted a legal document this app requires. " +
		"Sign in to the app in a browser to accept it, then try again."
	const noBrowserSignInDesc = "The user has not accepted a legal document this app requires. " +
		"This app has no browser sign-in. " +
		"Have the user sign in to another app the document applies to, accept it, then try again. " +
		"If needed, add a browser app those users can sign in to alongside the apps already selected on the document's 'Applies to' tab. " +
		"'All apps' already covers it. " +
		"To offer sign-in here instead, turn on 'Authorization code with PKCE' under 'OAuth2 flows', register a redirect URI, and have this app start a browser sign-in."

	on, off := true, false
	passwordHash, err := passwordhash.Hash("correctpassword")
	require.NoError(t, err)

	tests := []struct {
		name            string
		authCodeEnabled bool
		implicitEnabled *bool
		globalImplicit  bool
		wantDescription string
	}{
		{
			name:            "authorization code flow on",
			authCodeEnabled: true,
			implicitEnabled: nil,
			globalImplicit:  false,
			wantDescription: browserSignInDesc,
		},
		{
			name:            "implicit flow on by client override",
			authCodeEnabled: false,
			implicitEnabled: &on,
			globalImplicit:  false,
			wantDescription: browserSignInDesc,
		},
		{
			name:            "implicit flow on by global setting",
			authCodeEnabled: false,
			implicitEnabled: nil,
			globalImplicit:  true,
			wantDescription: browserSignInDesc,
		},
		{
			name:            "both browser sign-in flows off",
			authCodeEnabled: false,
			implicitEnabled: nil,
			globalImplicit:  false,
			wantDescription: noBrowserSignInDesc,
		},
		{
			name:            "implicit flow off on client overrides global on",
			authCodeEnabled: false,
			implicitEnabled: &off,
			globalImplicit:  true,
			wantDescription: noBrowserSignInDesc,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			validator := NewTokenValidator(mockDB, protocolvalidationmocks.NewTokenParser(t),
				protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)

			user := &record.User{ID: 1, Email: "user@example.com", PasswordHash: passwordHash, Enabled: true}
			ropcEnabled := true
			client := &record.Client{
				ID:                                      7,
				ClientIdentifier:                        "ropc-client",
				Enabled:                                 true,
				IsPublic:                                true,
				AuthorizationCodeEnabled:                tt.authCodeEnabled,
				ImplicitGrantEnabled:                    tt.implicitEnabled,
				ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
			}

			mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
			mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()
			mockDB.On("GetLegalDocumentClientsByClientID", mock.Anything, mock.Anything, int64(7)).
				Return([]record.LegalDocumentClient{{LegalDocumentID: 3, ClientID: 7}}, nil).Once()
			mockDB.On("GetAllLegalDocuments", mock.Anything, mock.Anything).Return([]record.LegalDocument{
				{ID: 3, ShortName: "terms", Kind: record.LegalDocumentKindMustAccept},
			}, nil).Once()
			mockDB.On("GetCurrentLegalDocumentVersionsByLegalDocumentIDs", mock.Anything, mock.Anything, []int64{3}).
				Return([]record.LegalDocumentVersion{{ID: 31, LegalDocumentID: 3, VersionNumber: 1}}, nil).Once()
			mockDB.On("GetLegalDocumentAcceptancesByUserID", mock.Anything, mock.Anything, int64(1)).
				Return([]record.LegalDocumentAcceptance{}, nil).Once()

			result, err := validator.ValidateTokenRequest(context.Background(),
				&record.Settings{
					ResourceOwnerPasswordCredentialsEnabled: true,
					ImplicitFlowEnabled:                     tt.globalImplicit,
				}, &ValidateTokenRequestInput{
					GrantType: "password", ClientID: "ropc-client", Username: "user@example.com",
					Password: "correctpassword", Scope: "openid",
				})

			assert.Nil(t, result)
			var detail *oauth.ErrorDetail
			require.ErrorAs(t, err, &detail)
			assert.Equal(t, "invalid_grant", detail.Code())
			assert.Equal(t, tt.wantDescription, detail.Description())
			assert.Equal(t, http.StatusBadRequest, detail.HTTPStatus())
			var wrong *WrongCredentialsError
			assert.NotErrorAs(t, err, &wrong,
				"the password was right, so the token handler charges no failure budget (#908 decision 1)")
		})
	}
}

// What the user owes can't be read: the grant answers the fault, never reads it as nothing owed,
// which would issue tokens to a user who owes the acceptance step a document (#622 decision 7).
func TestValidateTokenRequest_ROPC_AFailedReadOfTheDocumentsOwedIsAnError(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewTokenValidator(mockDB, protocolvalidationmocks.NewTokenParser(t),
		protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)

	passwordHash, _ := passwordhash.Hash("correctpassword")
	user := &record.User{ID: 1, Email: "user@example.com", PasswordHash: passwordHash, Enabled: true}
	ropcEnabled := true
	client := &record.Client{ID: 7, ClientIdentifier: "ropc-client", Enabled: true, IsPublic: true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled}
	failure := errors.New("database down")

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()
	mockDB.On("GetLegalDocumentClientsByClientID", mock.Anything, mock.Anything, int64(7)).
		Return([]record.LegalDocumentClient{}, nil).Once()
	mockDB.On("GetAllLegalDocuments", mock.Anything, mock.Anything).Return(nil, failure).Once()

	result, err := validator.ValidateTokenRequest(context.Background(),
		&record.Settings{ResourceOwnerPasswordCredentialsEnabled: true}, &ValidateTokenRequestInput{
			GrantType: "password", ClientID: "ropc-client", Username: "user@example.com",
			Password: "correctpassword", Scope: "openid",
		})

	assert.Nil(t, result)
	require.ErrorIs(t, err, failure)
}

func TestValidateTokenRequest_ROPC_Success(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	passwordHash, _ := passwordhash.Hash("correctpassword")
	user := &record.User{
		ID:           1,
		Email:        "user@example.com",
		PasswordHash: passwordHash,
		Enabled:      true,
		OTPEnabled:   false,
	}

	ropcEnabled := true
	client := &record.Client{
		ID:                                      1,
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "user@example.com",
		Password:  "correctpassword",
		Scope:     "openid",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()
	expectNoLegalDocumentsOwed(mockDB)

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	require.NoError(t, err)
	assert.NotNil(t, result)
	assert.Equal(t, client, grantAs[*PasswordGrant](t, result).Client)
	assert.Equal(t, user, grantAs[*PasswordGrant](t, result).User)
	assert.Equal(t, "openid", grantAs[*PasswordGrant](t, result).Scope)
}

func TestValidateTokenRequest_ROPC_GlobalDisabled(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: false, // Globally disabled
	}
	ctx := context.Background()

	// Public, so the client authenticates and the refusal is the grant's: a confidential client
	// without its secret is answered invalid_client first (#905).
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: nil, // Inherit from global
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "user@example.com",
		Password:  "password",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	assert.Nil(t, result)
	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	ok := errors.As(err, &customErr)
	assert.True(t, ok)
	assert.Equal(t, "unauthorized_client", customErr.Code())
	assert.Contains(t, customErr.Description(), "not authorized to use the resource owner password credentials")
	assert.Equal(t, 400, customErr.HTTPStatus())
}

func TestValidateTokenRequest_ROPC_ClientOverrideEnabled(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: false, // Globally disabled
	}
	ctx := context.Background()

	passwordHash, _ := passwordhash.Hash("correctpassword")
	user := &record.User{
		ID:           1,
		Email:        "user@example.com",
		PasswordHash: passwordHash,
		Enabled:      true,
		OTPEnabled:   false,
	}

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled, // Client overrides to enable
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "user@example.com",
		Password:  "correctpassword",
		Scope:     "openid",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()
	expectNoLegalDocumentsOwed(mockDB)

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	require.NoError(t, err)
	assert.NotNil(t, result)
	assert.Equal(t, client, grantAs[*PasswordGrant](t, result).Client)
	assert.Equal(t, user, grantAs[*PasswordGrant](t, result).User)
}

func TestValidateTokenRequest_ROPC_ClientOverrideDisabled(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true, // Globally enabled
	}
	ctx := context.Background()

	ropcDisabled := false
	// Public, so the client authenticates and the refusal is the grant's (#905).
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcDisabled, // Client overrides to disable
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "user@example.com",
		Password:  "password",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	assert.Nil(t, result)
	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	ok := errors.As(err, &customErr)
	assert.True(t, ok)
	assert.Equal(t, "unauthorized_client", customErr.Code())
}

func TestValidateTokenRequest_ROPC_MissingUsername(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "", // Missing
		Password:  "password",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	assert.Nil(t, result)
	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	ok := errors.As(err, &customErr)
	assert.True(t, ok)
	assert.Equal(t, "invalid_request", customErr.Code())
	assert.Equal(t, "Missing required username parameter.", customErr.Description())
	assert.Equal(t, 400, customErr.HTTPStatus())
}

func TestValidateTokenRequest_ROPC_MissingPassword(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "user@example.com",
		Password:  "", // Missing
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	assert.Nil(t, result)
	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	ok := errors.As(err, &customErr)
	assert.True(t, ok)
	assert.Equal(t, "invalid_request", customErr.Code())
	assert.Equal(t, "Missing required password parameter.", customErr.Description())
	assert.Equal(t, 400, customErr.HTTPStatus())
}

func TestValidateTokenRequest_ROPC_PublicClientWithSecret_Fails(t *testing.T) {
	// Decision 11's symmetry, the password arm. Its own branch, independent of the
	// refresh_token arm's, so neutralising one leaves the other proving itself (#245).
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	// Username and password are both present, so nothing above the rejection can answer.
	input := &ValidateTokenRequestInput{
		GrantType:    "password",
		ClientID:     "ropc-client",
		ClientSecret: "a_secret_this_client_does_not_have",
		Username:     "user@example.com",
		Password:     "the-password",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	assert.Nil(t, result)
	var customErr *oauth.ErrorDetail
	ok := errors.As(err, &customErr)
	if assert.True(t, ok, "expected *oauth.ErrorDetail, got %T: %v", err, err) {
		assert.Equal(t, "invalid_request", customErr.Code())
		assert.Equal(t, http.StatusBadRequest, customErr.HTTPStatus())
		assert.Contains(t, customErr.Description(), "remove the client_secret from your request")
	}
	// The strict mock is the second assertion: the refusal answers before the resource
	// owner's credentials are ever looked up, so no rate-limited guess is spent on it.
}

func TestValidateTokenRequest_ROPC_UserNotFound(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "nonexistent@example.com",
		Password:  "password",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "nonexistent@example.com").Return(nil, nil).Once()

	// The recorder answers "match", so only ignoring the dummy comparison's result refuses.
	recorder := &passwordVerifierRecorder{answer: true}
	validator.verifyPassword = recorder.verify

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	assert.Nil(t, result)
	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	ok := errors.As(err, &customErr)
	assert.True(t, ok)
	assert.Equal(t, "invalid_grant", customErr.Code())
	assert.Equal(t, "Invalid resource owner credentials.", customErr.Description())
	assert.Equal(t, 400, customErr.HTTPStatus())
	require.Len(t, recorder.calls, 1)
	assert.Equal(t, testDummyHash, recorder.calls[0].hashedPassword)
	assert.Equal(t, "password", recorder.calls[0].password)
	var wrong *WrongCredentialsError
	assert.ErrorAs(t, err, &wrong, "a wrong guess, which the token handler charges to the failure budgets")
}

// TestValidateTokenRequest_ROPC_UserWithoutPassword pins the refusal for an account with no
// password yet, as one an administrator created with the setup email keeps until its user sets
// one. bcrypt refuses an empty hash before doing any work, so comparing against it would answer
// such an account fast; the grant compares against the dummy hash instead, and refuses whatever
// that comparison says, with the wrong-password answer (#681 decision 3).
func TestValidateTokenRequest_ROPC_UserWithoutPassword(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	user := &record.User{
		ID:           1,
		Email:        "user@example.com",
		PasswordHash: "",
		Enabled:      true,
	}

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "user@example.com",
		Password:  "guessedpassword",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()

	// The recorder answers "match", so only ignoring the dummy comparison's result refuses.
	recorder := &passwordVerifierRecorder{answer: true}
	validator.verifyPassword = recorder.verify

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	assert.Nil(t, result)
	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	ok := errors.As(err, &customErr)
	assert.True(t, ok)
	assert.Equal(t, "invalid_grant", customErr.Code())
	assert.Equal(t, "Invalid resource owner credentials.", customErr.Description())
	assert.Equal(t, 400, customErr.HTTPStatus())
	require.Len(t, recorder.calls, 1)
	assert.Equal(t, testDummyHash, recorder.calls[0].hashedPassword)
	assert.Equal(t, "guessedpassword", recorder.calls[0].password)
	var wrong *WrongCredentialsError
	assert.ErrorAs(t, err, &wrong, "a wrong guess, which the token handler charges to the failure budgets")
}

// TestValidateTokenRequest_ROPC_UsernameNormalizedForLookup pins that the username
// reaches GetUserByEmail lowercased and trimmed, which is what the rate limiter's
// per-account key does. If the two spellings diverge, the limiter and the account it
// protects disagree about which account a request is and a case variant buys a fresh
// bucket. It is also the live cross-engine fix: mysql and mssql compare email
// case-insensitively and postgres and sqlite do not (#219).
//
// The mock's expectation is exact-argument, so with the normalization removed the
// lookup is called with "  Bob@Example.com  " and no expectation matches.
func TestValidateTokenRequest_ROPC_UsernameNormalizedForLookup(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "  Bob@Example.com  ",
		Password:  "password",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "bob@example.com").Return(nil, nil).Once()

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	assert.Nil(t, result)
	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	ok := errors.As(err, &customErr)
	assert.True(t, ok)
	assert.Equal(t, "invalid_grant", customErr.Code())
}

// TestValidateTokenRequest_ROPC_WhitespaceOnlyUsernameIsInvalidGrant pins the one
// place the normalization deliberately does not reach: the missing-username check
// stays on the raw value, so a whitespace-only username is a failed credential
// (invalid_grant) rather than a malformed request (invalid_request). The distinction
// is what the per-account failure counter keys on, so moving the trim above the check
// would silently stop counting a whole class of guess (#219 decision 7).
func TestValidateTokenRequest_ROPC_WhitespaceOnlyUsernameIsInvalidGrant(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "   ",
		Password:  "password",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "").Return(nil, nil).Once()

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	assert.Nil(t, result)
	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	ok := errors.As(err, &customErr)
	assert.True(t, ok)
	assert.Equal(t, "invalid_grant", customErr.Code())
	var wrong *WrongCredentialsError
	assert.ErrorAs(t, err, &wrong, "a wrong guess, which the token handler charges to the failure budgets")
}

func TestValidateTokenRequest_ROPC_InvalidPassword(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	user := &record.User{
		ID:           1,
		Email:        "user@example.com",
		PasswordHash: "$2a$10$abcdefghijklmnopqrstuuVkFBHFf8f6TBkO6PkS5Lg2Y4LZHn8a2",
		Enabled:      true,
	}

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "user@example.com",
		Password:  "wrongpassword",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()

	recorder := &passwordVerifierRecorder{answer: false}
	validator.verifyPassword = recorder.verify

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	assert.Nil(t, result)
	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	ok := errors.As(err, &customErr)
	assert.True(t, ok)
	assert.Equal(t, "invalid_grant", customErr.Code())
	assert.Equal(t, "Invalid resource owner credentials.", customErr.Description())
	assert.Equal(t, 400, customErr.HTTPStatus())
	require.Len(t, recorder.calls, 1)
	assert.Equal(t, "$2a$10$abcdefghijklmnopqrstuuVkFBHFf8f6TBkO6PkS5Lg2Y4LZHn8a2", recorder.calls[0].hashedPassword)
	assert.Equal(t, "wrongpassword", recorder.calls[0].password)
	var wrong *WrongCredentialsError
	assert.ErrorAs(t, err, &wrong, "a wrong guess, which the token handler charges to the failure budgets")
}

func TestValidateTokenRequest_ROPC_UserDisabled(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	passwordHash, _ := passwordhash.Hash("correctpassword")
	user := &record.User{
		ID:           47,
		Email:        "user@example.com",
		PasswordHash: passwordHash,
		Enabled:      false, // Disabled
	}

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "user@example.com",
		Password:  "correctpassword",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	assert.Nil(t, result)
	// Still named plainly, unlike a disabled user's code or refresh token (#137): this caller
	// has just proved the password. The type is what the handler writes EventUserDisabled from.
	var disabled *UserDisabledError
	require.ErrorAs(t, err, &disabled)
	// The user refused, which the handler's user_disabled record names (#522 decision 7).
	assert.Equal(t, int64(47), disabled.UserID)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "invalid_grant", customErr.Code())
	assert.Equal(t, "The user account is disabled.", customErr.Description())
	assert.Equal(t, 400, customErr.HTTPStatus())
	var wrong *WrongCredentialsError
	assert.NotErrorAs(t, err, &wrong,
		"the password was right, so the token handler charges no failure budget (#908 decision 1)")
}

func TestValidateTokenRequest_ROPC_UserWith2FA(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	passwordHash, _ := passwordhash.Hash("correctpassword")
	user := &record.User{
		ID:           1,
		Email:        "user@example.com",
		PasswordHash: passwordHash,
		Enabled:      true,
		OTPEnabled:   true, // 2FA enabled
	}

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "user@example.com",
		Password:  "correctpassword",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	assert.Nil(t, result)
	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	ok := errors.As(err, &customErr)
	assert.True(t, ok)
	assert.Equal(t, "invalid_grant", customErr.Code())
	assert.Equal(t, "Resource owner password credentials grant is not available for accounts with "+
		"two-factor authentication enabled. Please use the authorization code flow instead.",
		customErr.Description())
	assert.Equal(t, 400, customErr.HTTPStatus())
	var wrong *WrongCredentialsError
	assert.NotErrorAs(t, err, &wrong,
		"the password was right, so the token handler charges no failure budget (#908 decision 1)")
}

// A client whose default ACR level is level 2 (mandatory) is refused before the account is
// looked up, as unauthorized_client: the answer depends on the client alone, so the mock fails
// if GetUserByEmail is called, and a right password and a wrong one get the same answer, which
// the token handler neither charges to the account's budget nor audits as a guess (#533).
func TestValidateTokenRequest_ROPC_ClientACRLevel2MandatoryRefused(t *testing.T) {
	for _, tc := range []struct {
		name     string
		password string
	}{
		{"the right password", "correctpassword"},
		{"a wrong password", "wrongpassword"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
			mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

			validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

			settings := &record.Settings{
				ResourceOwnerPasswordCredentialsEnabled: true,
			}
			ctx := context.Background()

			ropcEnabled := true
			client := &record.Client{
				ID:                                      1,
				ClientIdentifier:                        "ropc-client",
				Enabled:                                 true,
				IsPublic:                                true,
				AuthorizationCodeEnabled:                true,
				ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
				DefaultACRLevel:                         record.ACRLevel2Mandatory,
			}

			input := &ValidateTokenRequestInput{
				GrantType: "password",
				ClientID:  "ropc-client",
				Username:  "user@example.com",
				Password:  tc.password,
			}

			mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()

			result, err := validator.ValidateTokenRequest(ctx, settings, input)

			assert.Nil(t, result)
			require.Error(t, err)
			var customErr *oauth.ErrorDetail
			require.ErrorAs(t, err, &customErr)
			assert.Equal(t, "unauthorized_client", customErr.Code())
			assert.Equal(t, "Resource owner password credentials grant is not available for a client whose "+
				"default ACR level is urn:goiabada:level2_mandatory. Please use the authorization code flow instead.",
				customErr.Description())
			assert.Equal(t, 400, customErr.HTTPStatus())
		})
	}
}

// With the authorization code flow off, a client's default ACR level is not applicable: the
// admin console hides it and the Admin API refuses to change it, so a level 2 (mandatory) value
// stored while the flow was on does not refuse the password grant (#533).
func TestValidateTokenRequest_ROPC_ClientACRLevel2MandatoryWithCodeFlowOffStillValidates(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	passwordHash, _ := passwordhash.Hash("correctpassword")
	user := &record.User{
		ID:           1,
		Email:        "user@example.com",
		PasswordHash: passwordHash,
		Enabled:      true,
		OTPEnabled:   false,
	}

	ropcEnabled := true
	client := &record.Client{
		ID:                                      1,
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		AuthorizationCodeEnabled:                false,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
		DefaultACRLevel:                         record.ACRLevel2Mandatory,
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "user@example.com",
		Password:  "correctpassword",
		Scope:     "openid",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()
	expectNoLegalDocumentsOwed(mockDB)

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	require.NoError(t, err)
	assert.Equal(t, client, grantAs[*PasswordGrant](t, result).Client)
	assert.Equal(t, user, grantAs[*PasswordGrant](t, result).User)
	assert.Equal(t, "openid", grantAs[*PasswordGrant](t, result).Scope)
}

// The floor a password can meet: a level 2 optional client asks a second factor only of users
// who have one, and the two-factor refusal already answers those, so this client still gets its
// password-only grants. Refusing it too would turn the grant off for every client left at its
// default, since the admin console, the Admin API and the seed create clients at level 2
// optional (#533).
func TestValidateTokenRequest_ROPC_ClientACRLevel2OptionalStillValidates(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	passwordHash, _ := passwordhash.Hash("correctpassword")
	user := &record.User{
		ID:           1,
		Email:        "user@example.com",
		PasswordHash: passwordHash,
		Enabled:      true,
		OTPEnabled:   false,
	}

	ropcEnabled := true
	client := &record.Client{
		ID:                                      1,
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		AuthorizationCodeEnabled:                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
		DefaultACRLevel:                         record.ACRLevel2Optional,
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "user@example.com",
		Password:  "correctpassword",
		Scope:     "openid",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()
	expectNoLegalDocumentsOwed(mockDB)

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	require.NoError(t, err)
	assert.NotNil(t, result)
	assert.Equal(t, client, grantAs[*PasswordGrant](t, result).Client)
	assert.Equal(t, user, grantAs[*PasswordGrant](t, result).User)
	assert.Equal(t, "openid", grantAs[*PasswordGrant](t, result).Scope)
}

func TestValidateTokenRequest_ROPC_ConfidentialClient_MissingSecret(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                false, // Confidential client
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	input := &ValidateTokenRequestInput{
		GrantType:    "password",
		ClientID:     "ropc-client",
		ClientSecret: "", // Missing secret
		Username:     "user@example.com",
		Password:     "password",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	assert.Nil(t, result)
	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	ok := errors.As(err, &customErr)
	assert.True(t, ok)
	// RFC 6749 Section 5.2: invalid_client for missing client credentials
	assert.Equal(t, "invalid_client", customErr.Code())
	assert.Contains(t, customErr.Description(), "client_secret")
	assert.Equal(t, http.StatusUnauthorized, customErr.HTTPStatus())
}

func TestValidateTokenRequest_ROPC_ConfidentialClient_InvalidSecret(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	encryptedSecret, _ := testDataCipher.Encrypt("correct-secret")

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                false, // Confidential client
		ClientSecretEncrypted:                   encryptedSecret,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	input := &ValidateTokenRequestInput{
		GrantType:    "password",
		ClientID:     "ropc-client",
		ClientSecret: "wrong-secret",
		Username:     "user@example.com",
		Password:     "password",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	assert.Nil(t, result)
	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	ok := errors.As(err, &customErr)
	assert.True(t, ok)
	assert.Equal(t, "invalid_client", customErr.Code())
	assert.Equal(t, "Client authentication failed. Please review your client_secret.", customErr.Description())
	assert.Equal(t, 401, customErr.HTTPStatus())
}

// TestValidateTokenRequest_ROPC_ConfidentialClient_OpensTheSecretWithItsOwnCipher holds the client
// secret to the cipher the validator was built with, where it used to be opened with a process-wide
// key: the right secret, sealed under another key than the validator's, does not authenticate. The
// refusal is the decrypt failure itself, not an invalid_client answer, since the stored row cannot
// be read at all (#434).
func TestValidateTokenRequest_ROPC_ConfidentialClient_OpensTheSecretWithItsOwnCipher(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	otherCipher, err := encryption.NewDataCipher([]byte("fedcba9876543210fedcba9876543210"))
	require.NoError(t, err)
	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, otherCipher)

	encryptedSecret, err := testDataCipher.Encrypt("correct-secret")
	require.NoError(t, err)

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                false,
		ClientSecretEncrypted:                   encryptedSecret,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}
	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()

	result, err := validator.ValidateTokenRequest(context.Background(),
		&record.Settings{ResourceOwnerPasswordCredentialsEnabled: true},
		&ValidateTokenRequestInput{
			GrantType:    "password",
			ClientID:     "ropc-client",
			ClientSecret: "correct-secret",
			Username:     "user@example.com",
			Password:     "password",
		})

	assert.Nil(t, result)
	require.Error(t, err)
	var errorDetail *oauth.ErrorDetail
	assert.NotErrorAs(t, err, &errorDetail, "a secret the cipher cannot open answered %v", err)
}

func TestValidateTokenRequest_ROPC_ConfidentialClient_Success(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	encryptedSecret, _ := testDataCipher.Encrypt("correct-secret")

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	passwordHash, _ := passwordhash.Hash("userpassword")
	user := &record.User{
		ID:           1,
		Email:        "user@example.com",
		PasswordHash: passwordHash,
		Enabled:      true,
		OTPEnabled:   false,
	}

	ropcEnabled := true
	client := &record.Client{
		ID:                                      1,
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                false, // Confidential client
		ClientSecretEncrypted:                   encryptedSecret,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	input := &ValidateTokenRequestInput{
		GrantType:    "password",
		ClientID:     "ropc-client",
		ClientSecret: "correct-secret",
		Username:     "user@example.com",
		Password:     "userpassword",
		Scope:        "openid profile",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()
	expectNoLegalDocumentsOwed(mockDB)

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	require.NoError(t, err)
	assert.NotNil(t, result)
	assert.Equal(t, client, grantAs[*PasswordGrant](t, result).Client)
	assert.Equal(t, user, grantAs[*PasswordGrant](t, result).User)
	assert.Equal(t, "openid profile", grantAs[*PasswordGrant](t, result).Scope)
}

func TestValidateTokenRequest_ROPC_EmptyScope_DefaultsToOpenID(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	passwordHash, _ := passwordhash.Hash("correctpassword")
	user := &record.User{
		ID:           1,
		Email:        "user@example.com",
		PasswordHash: passwordHash,
		Enabled:      true,
		OTPEnabled:   false,
	}

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "user@example.com",
		Password:  "correctpassword",
		Scope:     "", // Empty scope
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()
	expectNoLegalDocumentsOwed(mockDB)

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	require.NoError(t, err)
	assert.NotNil(t, result)
	assert.Equal(t, "openid", grantAs[*PasswordGrant](t, result).Scope) // Should default to openid
}

func TestValidateTokenRequest_ROPC_WithOfflineAccess(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	passwordHash, _ := passwordhash.Hash("correctpassword")
	user := &record.User{
		ID:           1,
		Email:        "user@example.com",
		PasswordHash: passwordHash,
		Enabled:      true,
		OTPEnabled:   false,
	}

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "user@example.com",
		Password:  "correctpassword",
		Scope:     "openid offline_access",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()
	expectNoLegalDocumentsOwed(mockDB)

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	require.NoError(t, err)
	assert.NotNil(t, result)
	assert.Contains(t, grantAs[*PasswordGrant](t, result).Scope, "offline_access")
}

// TestValidateTokenRequest_ROPC_ClaimScopesWithoutOpenid pins that a password grant asking for a
// claim scope without openid is admitted as it asked (#449 decision 2). OIDC Core 1.0 section 3.1.2.1
// leaves such a request "entirely unspecified", and the groups and attributes scopes put claims into
// the access token without openid, so refusing it would break a request that works. A claim scope is
// not a permission, so the checker is never asked.
func TestValidateTokenRequest_ROPC_ClaimScopesWithoutOpenid(t *testing.T) {
	for _, scope := range []string{"profile", "groups"} {
		t.Run(scope, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
			mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

			validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

			settings := &record.Settings{
				ResourceOwnerPasswordCredentialsEnabled: true,
			}
			ctx := context.Background()

			passwordHash, err := passwordhash.Hash("correctpassword")
			require.NoError(t, err)
			user := &record.User{
				ID:           1,
				Email:        "user@example.com",
				PasswordHash: passwordHash,
				Enabled:      true,
			}

			ropcEnabled := true
			client := &record.Client{
				ClientIdentifier:                        "ropc-client",
				Enabled:                                 true,
				IsPublic:                                true,
				ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
			}

			input := &ValidateTokenRequestInput{
				GrantType: "password",
				ClientID:  "ropc-client",
				Username:  "user@example.com",
				Password:  "correctpassword",
				Scope:     scope,
			}

			mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
			mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()
			expectNoLegalDocumentsOwed(mockDB)

			result, err := validator.ValidateTokenRequest(ctx, settings, input)

			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, scope, grantAs[*PasswordGrant](t, result).Scope)
			mockPermissionChecker.AssertNotCalled(t, "UserHasScopePermission", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestValidateTokenRequest_ROPC_InvalidScopeFormat(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	passwordHash, _ := passwordhash.Hash("correctpassword")
	user := &record.User{
		ID:           1,
		Email:        "user@example.com",
		PasswordHash: passwordHash,
		Enabled:      true,
		OTPEnabled:   false,
	}

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "user@example.com",
		Password:  "correctpassword",
		Scope:     "openid invalid_scope_without_colon",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()
	expectNoLegalDocumentsOwed(mockDB)

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	assert.Nil(t, result)
	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	ok := errors.As(err, &customErr)
	assert.True(t, ok)
	assert.Equal(t, "invalid_scope", customErr.Code())
	assert.Contains(t, customErr.Description(), "Invalid scope format")
	assert.Equal(t, 400, customErr.HTTPStatus())
}

func TestValidateTokenRequest_ROPC_ResourcePermission_Success(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	passwordHash, _ := passwordhash.Hash("correctpassword")
	user := &record.User{
		ID:           1,
		Email:        "user@example.com",
		PasswordHash: passwordHash,
		Enabled:      true,
		OTPEnabled:   false,
	}

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	resource := &record.Resource{
		ID:                 1,
		ResourceIdentifier: "api",
	}

	permissions := []record.Permission{
		{ID: 1, PermissionIdentifier: "read", ResourceID: 1},
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "user@example.com",
		Password:  "correctpassword",
		Scope:     "openid api:read",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()
	expectNoLegalDocumentsOwed(mockDB)
	mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "api").Return(resource, nil).Once()
	mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(1)).Return(permissions, nil).Once()
	mockPermissionChecker.On("UserHasScopePermission", mock.Anything, int64(1), "api:read").Return(true, nil).Once()

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	require.NoError(t, err)
	assert.NotNil(t, result)
	assert.Contains(t, grantAs[*PasswordGrant](t, result).Scope, "api:read")
}

func TestValidateTokenRequest_ROPC_ResourcePermission_UserLacksPermission(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
	mockPermissionChecker := protocolvalidationmocks.NewPermissionChecker(t)

	validator := NewTokenValidator(mockDB, mockTokenParser, mockPermissionChecker, testDataCipher)

	settings := &record.Settings{
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
	ctx := context.Background()

	passwordHash, _ := passwordhash.Hash("correctpassword")
	user := &record.User{
		ID:           1,
		Email:        "user@example.com",
		PasswordHash: passwordHash,
		Enabled:      true,
		OTPEnabled:   false,
	}

	ropcEnabled := true
	client := &record.Client{
		ClientIdentifier:                        "ropc-client",
		Enabled:                                 true,
		IsPublic:                                true,
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	resource := &record.Resource{
		ID:                 1,
		ResourceIdentifier: "api",
	}

	permissions := []record.Permission{
		{ID: 1, PermissionIdentifier: "read", ResourceID: 1},
	}

	input := &ValidateTokenRequestInput{
		GrantType: "password",
		ClientID:  "ropc-client",
		Username:  "user@example.com",
		Password:  "correctpassword",
		Scope:     "openid api:read",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
	mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()
	expectNoLegalDocumentsOwed(mockDB)
	mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "api").Return(resource, nil).Once()
	mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(1)).Return(permissions, nil).Once()
	mockPermissionChecker.On("UserHasScopePermission", mock.Anything, int64(1), "api:read").Return(false, nil).Once()

	result, err := validator.ValidateTokenRequest(ctx, settings, input)

	assert.Nil(t, result)
	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	ok := errors.As(err, &customErr)
	assert.True(t, ok)
	assert.Equal(t, "invalid_scope", customErr.Code())
	assert.Contains(t, customErr.Description(), "does not have permission")
	assert.Equal(t, 400, customErr.HTTPStatus())
}

// The two rejections ROPC reaches before the user's own permissions are consulted: a resource that
// does not exist, and a permission that does not exist on a resource that does. Each description is
// asserted in full rather than by substring, because ROPC's wording is not the authorize endpoint's
// for the same outcome - "is not recognized ... doesn't grant" here against "is invalid ... does not
// have" there - and the shared resolver behind all three sites (#124) returns an outcome precisely
// so each site keeps its own text. A resolver that grew a message would show up here first.
func TestValidateTokenRequest_ROPC_ResourcePermission_ResolutionFailures(t *testing.T) {
	for _, tc := range []struct {
		name     string
		scope    string
		setup    func(*datamocks.Database)
		wantDesc string
	}{
		{
			name:  "unknown resource",
			scope: "openid nope-api:read",
			setup: func(mockDB *datamocks.Database) {
				mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "nope-api").Return(nil, nil).Once()
			},
			wantDesc: "Invalid scope: 'nope-api:read'. Could not find a resource with identifier 'nope-api'.",
		},
		{
			name:  "permission does not exist on the requested resource",
			scope: "openid api:delete",
			setup: func(mockDB *datamocks.Database) {
				mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "api").
					Return(&record.Resource{ID: 1, ResourceIdentifier: "api"}, nil).Once()
				mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(1)).
					Return([]record.Permission{{ID: 1, PermissionIdentifier: "read", ResourceID: 1}}, nil).Once()
			},
			wantDesc: "Scope 'api:delete' is not recognized. The resource identified by 'api' doesn't grant the 'delete' permission.",
		},
		{
			// The authserver resource has no userinfo permission since #449, so an explicit
			// request for it is refused as any unknown permission is.
			name:  "authserver:userinfo, a permission the authserver resource no longer has",
			scope: "openid authserver:userinfo",
			setup: func(mockDB *datamocks.Database) {
				builtIns := make([]record.Permission, 0, len(builtin.AuthServerPermissionIdentifiers()))
				for i, identifier := range builtin.AuthServerPermissionIdentifiers() {
					builtIns = append(builtIns, record.Permission{ID: int64(40 + i), PermissionIdentifier: identifier, ResourceID: 4})
				}
				mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, builtin.AuthServerResourceIdentifier).
					Return(&record.Resource{ID: 4, ResourceIdentifier: builtin.AuthServerResourceIdentifier}, nil).Once()
				mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(4)).Return(builtIns, nil).Once()
			},
			wantDesc: "Scope 'authserver:userinfo' is not recognized. The resource identified by 'authserver' doesn't grant the 'userinfo' permission.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			validator := NewTokenValidator(mockDB, protocolvalidationmocks.NewTokenParser(t), protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)

			settings := &record.Settings{ResourceOwnerPasswordCredentialsEnabled: true}
			ctx := context.Background()

			passwordHash, _ := passwordhash.Hash("correctpassword")
			user := &record.User{
				ID:           1,
				Email:        "user@example.com",
				PasswordHash: passwordHash,
				Enabled:      true,
			}

			ropcEnabled := true
			client := &record.Client{
				ClientIdentifier:                        "ropc-client",
				Enabled:                                 true,
				IsPublic:                                true,
				ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
			}

			mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
			mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()
			expectNoLegalDocumentsOwed(mockDB)
			tc.setup(mockDB)

			result, err := validator.ValidateTokenRequest(ctx, settings, &ValidateTokenRequestInput{
				GrantType: "password",
				ClientID:  "ropc-client",
				Username:  "user@example.com",
				Password:  "correctpassword",
				Scope:     tc.scope,
			})

			assert.Nil(t, result)
			var customErr *oauth.ErrorDetail
			ok := errors.As(err, &customErr)
			require.True(t, ok, "expected an ErrorDetail, got %v", err)
			assert.Equal(t, "invalid_scope", customErr.Code())
			assert.Equal(t, tc.wantDesc, customErr.Description())
			assert.Equal(t, 400, customErr.HTTPStatus())
		})
	}
}

// TestValidateTokenRequest_ROPC_OfflineAccessAlone pins decision 4 of #903: the password grant
// refuses scope=offline_access alone with invalid_scope and the authorization endpoint's sentence,
// checked after the password is verified so an unauthenticated caller learns nothing about the
// scope; the scope's earlier syntax check keeps its place before password verification, an omitted
// scope still defaults to openid, and offline_access beside another scope still succeeds.
func TestValidateTokenRequest_ROPC_OfflineAccessAlone(t *testing.T) {
	const offlineOnlyDesc = "The 'scope' parameter holds only 'offline_access', which grants nothing by itself. Include at least one other scope, such as 'openid' or a resource:permission scope."

	passwordHash, err := passwordhash.Hash("correctpassword")
	require.NoError(t, err)

	for _, tc := range []struct {
		name           string
		password       string
		scope          string
		wantScope      string // non-empty means accepted with this validated scope
		wantCode       string
		wantDesc       string
		wantMalformed  bool
		wantWrongCreds bool
	}{
		{
			name:     "offline_access alone is refused after password verification",
			password: "correctpassword",
			scope:    "offline_access",
			wantCode: "invalid_scope",
			wantDesc: offlineOnlyDesc,
		},
		{
			name:     "repeated offline_access alone is refused after normalization",
			password: "correctpassword",
			scope:    "offline_access offline_access",
			wantCode: "invalid_scope",
			wantDesc: offlineOnlyDesc,
		},
		{
			name:           "wrong password with offline_access alone still fails as invalid_grant",
			password:       "wrongpassword",
			scope:          "offline_access",
			wantCode:       "invalid_grant",
			wantDesc:       "Invalid resource owner credentials.",
			wantWrongCreds: true,
		},
		{
			name:          "malformed scope syntax still fails before password verification",
			password:      "wrongpassword",
			scope:         " offline_access",
			wantCode:      "invalid_scope",
			wantDesc:      ErrMalformedScope.Description(),
			wantMalformed: true,
		},
		{
			name:      "omitted scope still defaults to openid",
			password:  "correctpassword",
			scope:     "",
			wantScope: "openid",
		},
		{
			name:      "offline_access beside openid still succeeds",
			password:  "correctpassword",
			scope:     "openid offline_access",
			wantScope: "openid offline_access",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			validator := NewTokenValidator(mockDB, protocolvalidationmocks.NewTokenParser(t), protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)

			settings := &record.Settings{ResourceOwnerPasswordCredentialsEnabled: true}
			user := &record.User{
				ID:           1,
				Email:        "user@example.com",
				PasswordHash: passwordHash,
				Enabled:      true,
			}
			ropcEnabled := true
			client := &record.Client{
				ClientIdentifier:                        "ropc-client",
				Enabled:                                 true,
				IsPublic:                                true,
				ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
			}

			mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
			if !tc.wantMalformed {
				mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()
			}
			if !tc.wantMalformed && !tc.wantWrongCreds {
				expectNoLegalDocumentsOwed(mockDB)
			}

			result, err := validator.ValidateTokenRequest(context.Background(), settings, &ValidateTokenRequestInput{
				GrantType: "password",
				ClientID:  "ropc-client",
				Username:  "user@example.com",
				Password:  tc.password,
				Scope:     tc.scope,
			})

			if tc.wantScope != "" {
				require.NoError(t, err)
				grant, ok := result.(*PasswordGrant)
				require.True(t, ok, "expected *PasswordGrant, got %T", result)
				assert.Equal(t, tc.wantScope, grant.Scope)
				return
			}

			assert.Nil(t, result)
			var customErr *oauth.ErrorDetail
			require.ErrorAs(t, err, &customErr)
			assert.Equal(t, tc.wantCode, customErr.Code())
			assert.Equal(t, tc.wantDesc, customErr.Description())
			assert.Equal(t, http.StatusBadRequest, customErr.HTTPStatus())
			assert.Equal(t, tc.wantMalformed, errors.Is(err, ErrMalformedScope),
				"only malformed scope syntax may match ErrMalformedScope; offline_access alone must stay audited as token_scope_denied")
			var wrongCreds *WrongCredentialsError
			assert.Equal(t, tc.wantWrongCreds, errors.As(err, &wrongCreds))
		})
	}
}

// TestValidateTokenRequest_ROPC_SkipsUserPermissionAndGroupLoads pins decision 2 of #912: the
// password grant's validator makes neither UserLoadPermissions nor UserLoadGroups on its own
// database port, and the permission check is untouched — a resource scope the user holds (directly
// or through a group) is allowed and one they do not hold is refused with the same invalid_scope
// answer. The validator and the real permissions.Checker each read from their own strict database
// stub, so neither removed read can be hidden behind the checker's own fresh loads.
func TestValidateTokenRequest_ROPC_SkipsUserPermissionAndGroupLoads(t *testing.T) {
	passwordHash, err := passwordhash.Hash("correctpassword")
	require.NoError(t, err)

	resource := &record.Resource{ID: 1, ResourceIdentifier: "api"}
	resourcePermissions := []record.Permission{
		{ID: 10, PermissionIdentifier: "read", ResourceID: 1},
		{ID: 11, PermissionIdentifier: "report", ResourceID: 1},
		{ID: 12, PermissionIdentifier: "write", ResourceID: 1},
	}

	for _, tc := range []struct {
		name             string
		scope            string
		hasResourceScope bool
		wantScope        string
		wantErrorCode    string
		wantErrorDesc    string
	}{
		{
			name:      "email-only scope validates without loading permissions or groups",
			scope:     "openid email",
			wantScope: "openid email",
		},
		{
			name:             "resource scope held directly is allowed without validator user loads",
			scope:            "openid api:read",
			hasResourceScope: true,
			wantScope:        "openid api:read",
		},
		{
			name:             "resource scope held through a group is allowed without validator user loads",
			scope:            "openid api:report",
			hasResourceScope: true,
			wantScope:        "openid api:report",
		},
		{
			name:             "resource scope not held is refused without validator user loads",
			scope:            "openid api:write",
			hasResourceScope: true,
			wantErrorCode:    "invalid_scope",
			wantErrorDesc:    "The user does not have permission for scope 'api:write'.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			validatorDB := datamocks.NewDatabase(t)
			checkerDB := datamocks.NewDatabase(t)
			validator := NewTokenValidator(validatorDB, nil, permissions.NewChecker(checkerDB), testDataCipher)

			user := &record.User{
				ID:           1,
				Email:        "user@example.com",
				PasswordHash: passwordHash,
				Enabled:      true,
			}
			ropcEnabled := true
			client := &record.Client{
				ID:                                      7,
				ClientIdentifier:                        "ropc-client",
				Enabled:                                 true,
				IsPublic:                                true,
				ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
			}

			// Neither UserLoadPermissions nor UserLoadGroups is stubbed on validatorDB.
			validatorDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
			validatorDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()
			expectNoLegalDocumentsOwed(validatorDB)

			if tc.hasResourceScope {
				validatorDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "api").Return(resource, nil).Once()
				validatorDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(1)).Return(resourcePermissions, nil).Once()

				checkerUser := &record.User{ID: 1, Email: "user@example.com", Enabled: true}
				checkerDB.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(checkerUser, nil).Once()
				checkerDB.On("UserLoadPermissions", mock.Anything, mock.Anything, checkerUser).
					Run(func(args mock.Arguments) {
						u := args.Get(2).(*record.User)
						u.Permissions = []record.Permission{{ID: 10, PermissionIdentifier: "read", ResourceID: 1}}
					}).Return(nil).Once()
				checkerDB.On("UserLoadGroups", mock.Anything, mock.Anything, checkerUser).
					Run(func(args mock.Arguments) {
						u := args.Get(2).(*record.User)
						u.Groups = []record.Group{{ID: 5, GroupIdentifier: "reporters"}}
					}).Return(nil).Once()
				checkerDB.On("GroupsLoadPermissions", mock.Anything, mock.Anything, mock.Anything).
					Run(func(args mock.Arguments) {
						groups := args.Get(2).([]record.Group)
						if len(groups) == 1 && groups[0].ID == 5 {
							groups[0].Permissions = []record.Permission{{ID: 11, PermissionIdentifier: "report", ResourceID: 1}}
						}
					}).Return(nil).Once()
				checkerDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "api").Return(resource, nil).Once()
				checkerDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(1)).Return(resourcePermissions, nil).Once()
			}

			result, err := validator.ValidateTokenRequest(context.Background(),
				&record.Settings{ResourceOwnerPasswordCredentialsEnabled: true},
				&ValidateTokenRequestInput{
					GrantType: "password",
					ClientID:  "ropc-client",
					Username:  "user@example.com",
					Password:  "correctpassword",
					Scope:     tc.scope,
				})

			if tc.wantErrorCode == "" {
				require.NoError(t, err)
				grant := grantAs[*PasswordGrant](t, result)
				assert.Same(t, client, grant.Client)
				assert.Same(t, user, grant.User)
				assert.Equal(t, tc.wantScope, grant.Scope)
				assert.Empty(t, user.Permissions)
				assert.Empty(t, user.Groups)
				return
			}

			assert.Nil(t, result)
			var detail *oauth.ErrorDetail
			require.ErrorAs(t, err, &detail)
			assert.Equal(t, tc.wantErrorCode, detail.Code())
			assert.Equal(t, tc.wantErrorDesc, detail.Description())
			assert.Equal(t, http.StatusBadRequest, detail.HTTPStatus())
		})
	}
}

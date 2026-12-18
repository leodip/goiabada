// Package usercreation creates a user account: the user row, the account-management permission
// every user is given, and the configured new-user default roles and groups, written together in
// one transaction under the shared administrators' lock. Registration, activation and the admin
// API's create go through Creator rather than writing the rows themselves; the first-run seed
// writes its administrator inside its own transaction, in internal/bootstrap.
package usercreation

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/uuid"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/identity"
)

// userCreatorDatabase is what user creation needs: the shared administrators' lock, the user row,
// the account permission, and the live new-user default grants, in one transaction.
type userCreatorDatabase interface {
	GetSettingsByIDForShare(context.Context, *sql.Tx, int64) (*record.Settings, error)
	AcquireManagePermissionRowForShare(ctx context.Context, tx *sql.Tx) (int64, error)
	ApplyNewUserDefaults(ctx context.Context, tx *sql.Tx, userID int64) (record.NewUserDefaults, error)
	CreateUser(ctx context.Context, tx *sql.Tx, user *record.User) error
	CreateUserPermission(ctx context.Context, tx *sql.Tx, userPermission *record.UserPermission) error
	GetPermissionsByResourceID(ctx context.Context, tx *sql.Tx, resourceID int64) ([]record.Permission, error)
	GetResourceByResourceIdentifier(ctx context.Context, tx *sql.Tx, resourceIdentifier string) (*record.Resource, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

type Creator struct {
	database userCreatorDatabase
}

func New(database userCreatorDatabase) *Creator {
	return &Creator{
		database: database,
	}
}

type Input struct {
	Username         string
	SelfRegistration bool
	Email            string
	EmailVerified    bool
	PasswordHash     string
	GivenName        string
	MiddleName       string
	FamilyName       string

	// The password-reset code a user the administrator creates with a set-password email is
	// inserted holding, the code the emailed link carries: its ciphertext, the hash the link finds
	// the row by, and when it was issued. Zero for every other create. Carried into the insert so
	// nothing writes the row after it (#471 decision 4).
	ForgotPasswordCodeEncrypted []byte
	ForgotPasswordCodeHash      string
	ForgotPasswordCodeIssuedAt  sql.NullTime
}

// Result is the committed outcome of creating an account: the user row and the direct default
// roles and groups granted inside the same transaction (#1122 decisions 4 and 6).
type Result struct {
	User     *record.User
	Defaults record.NewUserDefaults
}

// AuditDetails returns the created_user audit event payload for this committed creation: user_id,
// digests for the identifiers supplied, and the direct default roles and group memberships granted inside the creation
// transaction (always non-nil slices so empty defaults serialize as [] rather than null). Callers
// with an acting administrator add logged_in_user (#1122 decision 6).
func (r *Result) AuditDetails() map[string]interface{} {
	roles := make([]map[string]interface{}, len(r.Defaults.Roles))
	for i, role := range r.Defaults.Roles {
		roles[i] = map[string]interface{}{
			"id":              role.ID,
			"role_identifier": role.RoleIdentifier,
		}
	}
	groups := make([]map[string]interface{}, len(r.Defaults.Groups))
	for i, group := range r.Defaults.Groups {
		groups[i] = map[string]interface{}{
			"id":               group.ID,
			"group_identifier": group.GroupIdentifier,
		}
	}
	details := map[string]interface{}{
		"user_id":        r.User.ID,
		"default_roles":  roles,
		"default_groups": groups,
	}
	if r.User.Email != "" {
		details["email_digest"] = hashutil.HashString(r.User.Email)
	}
	if r.User.Username != "" {
		details["username_digest"] = hashutil.HashString(strings.ToLower(r.User.Username))
	}
	return details
}

func (uc *Creator) CreateUser(ctx context.Context, input *Input) (*Result, error) {

	user, err := uc.newUser(ctx, nil, input)
	if err != nil {
		return nil, err
	}

	// The shared administrators' lock opens every attempt first so concurrent sign-ups observe a
	// coherent default policy and serialize against defaults saves and role or group deletions
	// (#1122 decision 5). The user row, its account permission and its live default grants land
	// together in one transaction opened through RunInTransaction so a deadlock reruns the body
	// (#301). The body is safe to rerun: the id CreateUser assigns onto user is reassigned by the
	// next attempt before the permission and default inserts read it, and applied is replaced by
	// the winning attempt.
	var applied record.NewUserDefaults
	err = uc.database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		applied = record.NewUserDefaults{}
		if _, lockErr := uc.database.AcquireManagePermissionRowForShare(ctx, tx); lockErr != nil {
			return lockErr
		}
		if policyErr := uc.checkPolicy(ctx, tx, input); policyErr != nil {
			return policyErr
		}
		attemptDefaults, insertErr := uc.insertUser(ctx, tx, user)
		if insertErr != nil {
			return insertErr
		}
		applied = attemptDefaults
		return nil
	})
	if err != nil {
		return nil, err
	}

	return &Result{
		User:     user,
		Defaults: applied,
	}, nil
}

// CreateUserInTransaction is CreateUser on the caller's transaction, for a caller whose request
// writes other rows beside the account and must commit or roll back all of them together:
// activation, which consumes the pending registration with the account it creates (#207). Every
// read and write runs on tx, which is required, since a nil one would commit the account on its
// own. The shared administrators' lock runs as the first statement on tx, ahead of the
// account-permission reads so MySQL REPEATABLE READ does not fix a snapshot before the lock is
// acquired (#1122 decision 5). The caller's RunInTransaction body may rerun it after a deadlock:
// each call builds a fresh user and returns fresh defaults.
func (uc *Creator) CreateUserInTransaction(ctx context.Context, tx *sql.Tx, input *Input) (*Result, error) {

	if tx == nil {
		return nil, errs.New("creating a user in the caller's transaction requires a transaction")
	}

	if _, err := uc.database.AcquireManagePermissionRowForShare(ctx, tx); err != nil {
		return nil, err
	}

	if err := uc.checkPolicy(ctx, tx, input); err != nil {
		return nil, err
	}
	user, err := uc.newUser(ctx, tx, input)
	if err != nil {
		return nil, err
	}

	defaults, err := uc.insertUser(ctx, tx, user)
	if err != nil {
		return nil, err
	}

	return &Result{
		User:     user,
		Defaults: defaults,
	}, nil
}

// newUser builds the user the input describes, given the account-management permission every user
// is given, read on tx.
func (uc *Creator) newUser(ctx context.Context, tx *sql.Tx, input *Input) (*record.User, error) {

	user := &record.User{
		Subject:       uuid.New(),
		Enabled:       true,
		Email:         input.Email,
		Username:      input.Username,
		EmailVerified: input.Email != "" && input.EmailVerified,
		GivenName:     input.GivenName,
		MiddleName:    input.MiddleName,
		FamilyName:    input.FamilyName,
		PasswordHash:  input.PasswordHash,

		ForgotPasswordCodeEncrypted: input.ForgotPasswordCodeEncrypted,
		ForgotPasswordCodeHash:      input.ForgotPasswordCodeHash,
		ForgotPasswordCodeIssuedAt:  input.ForgotPasswordCodeIssuedAt,
	}

	authServerResource, err := uc.database.GetResourceByResourceIdentifier(ctx, tx, builtin.AuthServerResourceIdentifier)
	if err != nil {
		return nil, err
	}
	// The seed creates this resource and nothing deletes it through the product, but a lookup
	// answers (nil, nil) for a row that is not there, and the id below dereferenced it (#425).
	if authServerResource == nil {
		return nil, errs.Errorf("unable to find the %v resource", builtin.AuthServerResourceIdentifier)
	}

	permissions, err := uc.database.GetPermissionsByResourceID(ctx, tx, authServerResource.ID)
	if err != nil {
		return nil, err
	}

	var accountPermission *record.Permission
	for idx, permission := range permissions {
		if permission.PermissionIdentifier == builtin.ManageAccountPermissionIdentifier {
			accountPermission = &permissions[idx]
			break
		}
	}

	if accountPermission == nil {
		return nil, errs.New("unable to find the account permission")
	}

	user.Permissions = []record.Permission{*accountPermission}

	return user, nil
}

// insertUser writes the user row, its account permission, and the live new-user default roles and
// groups on tx, each naming the id the user insert assigned.
func (uc *Creator) insertUser(ctx context.Context, tx *sql.Tx, user *record.User) (record.NewUserDefaults, error) {

	if err := uc.database.CreateUser(ctx, tx, user); err != nil {
		return record.NewUserDefaults{}, err
	}

	for _, permission := range user.Permissions {
		err := uc.database.CreateUserPermission(ctx, tx, &record.UserPermission{
			UserID:       user.ID,
			PermissionID: permission.ID,
		})
		if err != nil {
			return record.NewUserDefaults{}, err
		}
	}

	return uc.database.ApplyNewUserDefaults(ctx, tx, user.ID)
}

var ErrIdentifierPolicy = errors.New("account does not meet current identifier requirements")

// IdentifierPolicyError wraps ErrIdentifierPolicy with the committed policy that
// refused the account identifiers, so callers can report the specific missing or
// disallowed identifier while preserving errors.Is(err, ErrIdentifierPolicy).
type IdentifierPolicyError struct {
	Policy identity.Policy
}

func (e *IdentifierPolicyError) Error() string { return ErrIdentifierPolicy.Error() }

func (e *IdentifierPolicyError) Unwrap() error { return ErrIdentifierPolicy }

// Hold the current settings through insertion. A switch waiting for this
// writer will see the new row when it counts incompatible accounts.
func (uc *Creator) checkPolicy(ctx context.Context, tx *sql.Tx, input *Input) error {
	s, err := uc.database.GetSettingsByIDForShare(ctx, tx, 1)
	if err != nil {
		return err
	}
	if s == nil {
		return errs.New("missing settings during account creation")
	}
	p := s.Identity()
	if !p.Accepts(input.Email, input.Username) || (input.Username != "" && !identity.ValidUsername(input.Username)) {
		return &IdentifierPolicyError{Policy: p}
	}
	// Activation has already proved control of the address. Neither a working
	// mail server nor a new verification requirement is needed to use a link
	// already sent (#526). A direct signup still needs to meet today's rule.
	if input.SelfRegistration && (!s.SelfRegistrationEnabled || (s.SelfRegistrationRequiresEmailVerification && !input.EmailVerified)) {
		return ErrIdentifierPolicy
	}
	return nil
}
